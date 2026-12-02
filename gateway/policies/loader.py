"""Cargador de políticas YAML (AgentGuard Prime, Fase 3).

Fail-closed: ante CUALQUIER archivo inválido (YAML roto, esquema no
válido, dos archivos para el mismo tenant) se lanza PolicyError y no
se devuelve un bundle parcial. El gateway, al no poder cargar las
políticas, deniega todo en vez de servir con reglas a medias.

Un directorio vacío o inexistente no es un error: devuelve un bundle
vacío y el evaluador deniega por defecto, que es el comportamiento
seguro cuando aún no hay políticas escritas.
"""

from dataclasses import dataclass, field
from pathlib import Path

import yaml
from pydantic import ValidationError

from gateway.policies.schema import PolicyFile


class PolicyError(Exception):
    """Error al cargar políticas: el gateway debe denegar todo."""


@dataclass
class PolicyBundle:
    """Todas las políticas cargadas, indexadas por tenant.

    ``version`` es la mayor versión entre los archivos cargados
    (0 si el bundle está vacío): sirve para detectar en el log si
    las políticas cambiaron tras un hot-reload.
    """

    version: int = 0
    files: dict[str, PolicyFile] = field(default_factory=dict)


def _load_one(path: Path) -> PolicyFile:
    """Valida un archivo YAML contra el esquema o lanza PolicyError."""
    try:
        raw = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise PolicyError(f"no se pudo leer {path}: {exc}") from exc
    try:
        data = yaml.safe_load(raw)
    except yaml.YAMLError as exc:
        raise PolicyError(f"YAML inválido en {path}: {exc}") from exc
    if data is None:
        raise PolicyError(f"archivo vacío: {path}")
    if not isinstance(data, dict):
        raise PolicyError(
            f"{path}: el documento debe ser un objeto YAML con "
            "version, tenant y rules, no un "
            f"{type(data).__name__}"
        )
    try:
        return PolicyFile.model_validate(data)
    except ValidationError as exc:
        raise PolicyError(f"esquema inválido en {path}: {exc}") from exc


def load_policies(policy_dir: str | Path = "policies") -> PolicyBundle:
    """Lee todos los ``*.yaml``/``*.yml`` de un directorio.

    Orden determinista (por nombre de archivo) para que dos cargas del
    mismo directorio produzcan el mismo bundle y el mismo Rego.
    """
    directory = Path(policy_dir)
    if not directory.is_dir():
        return PolicyBundle()
    files: dict[str, PolicyFile] = {}
    version = 0
    # Orden determinista (por nombre de archivo) para que dos cargas
    # del mismo directorio produzcan el mismo bundle y el mismo Rego.
    paths = sorted(directory.glob("*.yaml")) + sorted(directory.glob("*.yml"))
    paths.sort(key=lambda p: p.name)
    for path in paths:
        policy = _load_one(path)
        if policy.tenant in files:
            raise PolicyError(
                f"el tenant '{policy.tenant}' aparece en dos archivos: "
                f"revisa {path} (ya cargado desde otro archivo)"
            )
        files[policy.tenant] = policy
        version = max(version, policy.version)
    return PolicyBundle(version=version, files=files)
