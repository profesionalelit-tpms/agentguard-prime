"""Anclaje opcional de lotes de auditoría en Sigstore Rekor (stub honesto).

Este módulo es el único punto del sistema que habla con Rekor, y lo
hace con una regla dura: **del sistema solo salen hashes, nunca el
contenido de los eventos**. Un anclaje publica el hash del último
evento de un lote firmado; el contenido del ledger no sale del
servidor.

Procedimiento exacto de activación (ver ADR-0030):

1. Instalar ``rekor-cli`` (https://docs.sigstore.dev/) en el servidor.
2. Activar el anclaje con la variable de entorno::

       AGENTGUARD_AUDIT_REKOR=1

   Por defecto el anclaje está **apagado** (``AGENTGUARD_AUDIT_REKOR=0``)
   y :func:`anchor` devuelve ``None`` sin hacer nada.
3. Publicar el hash de cada lote firmado::

       rekor-cli upload --artifact-hash <hash-del-lote>

   ``--artifact-hash`` sube solo el hash: Rekor nunca recibe el
   contenido del evento. La salida es el UUID de la entrada en el log.
4. Guardar ese UUID en ``<tenant>.anchors.jsonl`` junto al
   ``batch_hash`` y el estado ``anchored``.
5. Para comprobar un anclaje, verificar la entrada contra el log
   público de Rekor **y verificar la clave del log desde el TUF
   trusted root de Sigstore** (``rekor-cli`` lo hace con su
   configuración por defecto). La clave del log **nunca** se acepta
   desde el propio log ni desde un archivo que el operador pueda
   haber escrito: si la clave viniera del log, el operador podría
   fabricar un log falso y "verificarlo" consigo mismo.

Honestidad del stub: si el anclaje está activado pero no hay
``rekor-cli`` instalado o no hay red, :func:`anchor` **falla con un
error claro** y :func:`verify_anchor` devuelve ``None`` (no
comprobable). Nunca se devuelve un éxito fingido: un anclaje que no
se pudo comprobar se traduce en ``INCOMPLETE`` en el verificador,
jamás en ``OK``.
"""

from __future__ import annotations

import base64
import json
import os
import shutil
import subprocess
from pathlib import Path

# URL del TUF trusted root de Sigstore: de ahí sale la clave pública
# del log de Rekor que se usa para verificar las entradas. No es un
# secreto; se documenta para que nadie la sustituya por una clave
# servida por el propio log.
SIGSTORE_TUF_ROOT_URL = "https://tuf-repo-cdn.sigstore.dev"

_REKOR_CLI_TIMEOUT_S = 60


class RekorError(Exception):
    """Error al hablar con Rekor (la operación no se pudo completar)."""


class RekorUnavailableError(RekorError):
    """Rekor está activado pero no se puede usar (sin CLI o sin red)."""


def rekor_enabled() -> bool:
    """True solo si ``AGENTGUARD_AUDIT_REKOR=1`` (apagado por defecto)."""
    return os.environ.get("AGENTGUARD_AUDIT_REKOR", "0") == "1"


def rekor_cli_path() -> str | None:
    """Ruta de ``rekor-cli`` si está instalado, o None."""
    return shutil.which("rekor-cli")


def anchor(batch_hash: str, batch_seq: int | None = None,
           tenant: str | None = None) -> str | None:
    """Publica el hash de un lote en Rekor y devuelve el UUID de la entrada.

    Solo sale el hash del lote; nunca el contenido de los eventos.

    - Anclaje apagado (``AGENTGUARD_AUDIT_REKOR != "1"``): devuelve
      ``None`` sin hacer nada.
    - Anclaje activado sin ``rekor-cli`` o sin red: lanza
      :class:`RekorUnavailableError` con un mensaje claro. Nunca
      devuelve un éxito fingido.
    - Anclaje activado con ``rekor-cli``: ejecuta
      ``rekor-cli upload --artifact-hash <hash>`` y devuelve el UUID
      que imprime el log.
    """
    if not rekor_enabled():
        return None
    cli = rekor_cli_path()
    if cli is None:
        raise RekorUnavailableError(
            "anclaje Rekor activado (AGENTGUARD_AUDIT_REKOR=1) pero "
            "'rekor-cli' no está instalado; instala rekor-cli o apaga "
            "el anclaje con AGENTGUARD_AUDIT_REKOR=0"
        )
    try:
        proc = subprocess.run(
            [cli, "upload", "--artifact-hash", batch_hash],
            capture_output=True, text=True, timeout=_REKOR_CLI_TIMEOUT_S,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise RekorUnavailableError(
            f"no se pudo contactar con Rekor ({exc}); el anclaje no se "
            "completó y no se devuelve ningún éxito"
        ) from exc
    if proc.returncode != 0:
        raise RekorError(
            "rekor-cli upload falló "
            f"(código {proc.returncode}): {proc.stderr.strip()}"
        )
    uuid = _parse_upload_output(proc.stdout)
    if uuid is None:
        raise RekorError(
            "rekor-cli no devolvió un UUID reconocible; el anclaje no "
            "se puede registrar como completado"
        )
    return uuid


def _parse_upload_output(stdout: str) -> str | None:
    """Extrae el UUID de la salida de ``rekor-cli upload``.

    La salida habitual es el UUID en una línea propia; se acepta
    también un JSON con campo ``uuid``/``UUID``.
    """
    text = stdout.strip()
    if not text:
        return None
    try:
        data = json.loads(text)
        if isinstance(data, dict):
            for key in ("uuid", "UUID", "entryUUID"):
                value = data.get(key)
                if isinstance(value, str) and value:
                    return value
    except json.JSONDecodeError:
        pass
    for line in reversed(text.splitlines()):
        candidate = line.strip()
        # Un UUID tiene 5 grupos hex separados por guiones.
        parts = candidate.split("-")
        if len(parts) == 5 and all(
            part and all(c in "0123456789abcdefABCDEF" for c in part)
            for part in parts
        ):
            return candidate
    return None


def verify_anchor(record: dict) -> bool | None:
    """Comprueba un registro de anclaje contra Rekor.

    Devuelve:

    - ``True``: Rekor confirma una entrada cuyo hash coincide con
      ``record["batch_hash"]``.
    - ``False``: Rekor responde y la entrada existe pero su hash **no**
      coincide (el registro de anclaje contradice al log: manipulación).
    - ``None``: no se puede comprobar (anclaje apagado, sin
      ``rekor-cli``, sin red, sin UUID o estado ``pending`` /
      ``unverified``). El verificador lo traduce en ``INCOMPLETE``,
      nunca en éxito.
    """
    if record.get("status") in ("pending", "unverified"):
        return None
    uuid = record.get("rekor_uuid")
    batch_hash = record.get("batch_hash")
    if not uuid or not batch_hash:
        return None
    if not rekor_enabled():
        return None
    cli = rekor_cli_path()
    if cli is None:
        return None
    try:
        proc = subprocess.run(
            [cli, "get", "--uuid", str(uuid), "--format", "json"],
            capture_output=True, text=True, timeout=_REKOR_CLI_TIMEOUT_S,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    if proc.returncode != 0:
        # No se distingue "entrada no encontrada" de "sin red": en
        # ambos casos no se puede comprobar, y se devuelve None.
        return None
    entry_hash = _entry_hash_from_rekor_json(proc.stdout)
    if entry_hash is None:
        return None
    return entry_hash.lower() == str(batch_hash).lower()


def _entry_hash_from_rekor_json(stdout: str) -> str | None:
    """Extrae el hash sha256 de la entrada devuelta por ``rekor-cli get``.

    La entrada trae el cuerpo en base64 (campo ``body``), que es el
    JSON del ``hashedrekord`` con ``spec.data.hash.value``.
    """
    try:
        entry = json.loads(stdout)
    except json.JSONDecodeError:
        return None
    body = entry.get("body") or entry.get("Body")
    if not body:
        return None
    try:
        if isinstance(body, str):
            decoded = json.loads(base64.b64decode(body))
        else:
            decoded = body
        return decoded["spec"]["data"]["hash"]["value"]
    except (ValueError, KeyError, TypeError):
        return None


def anchor_record_path(audit_dir: str | Path, tenant: str) -> Path:
    """Ruta del archivo de registros de anclaje de un tenant."""
    return Path(audit_dir) / f"{tenant}.anchors.jsonl"
