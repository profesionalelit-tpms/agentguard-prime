"""CLI de políticas: YAML -> Rego (AgentGuard Prime, Fase 3).

Uso desde la raíz del repo::

    python -m gateway.policies.cli

Lee ``policies/`` (o el directorio de ``AGENTGUARD_POLICIES_DIR``) y
escribe ``policies/agentguard.rego``. Si algún YAML es inválido no
escribe nada y sale con código 1: un Rego desactualizado es preferible
a uno generado a partir de políticas rotas, y el gateway en
fail-closed deniega todo hasta que las políticas se arreglen.
"""

import os
import sys
from pathlib import Path

from gateway.policies.loader import PolicyError, load_policies
from gateway.policies.rego import write_compiled


def main() -> int:
    """Carga las políticas y escribe el Rego compilado. 0 = OK, 1 = error."""
    policy_dir = Path(os.environ.get("AGENTGUARD_POLICIES_DIR", "policies"))
    try:
        bundle = load_policies(policy_dir)
    except PolicyError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    output = write_compiled(bundle, policy_dir / "agentguard.rego")
    print(
        f"compiladas {sum(len(f.rules) for f in bundle.files.values())} "
        f"reglas de {len(bundle.files)} tenant(s) "
        f"(versión {bundle.version}) -> {output}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
