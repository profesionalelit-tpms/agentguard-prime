"""CLI del verificador de auditoría: ``python -m gateway.audit verify``.

Uso::

    python -m gateway.audit verify <tenant> [--audit-dir DIR]
        [--public-key PATH] [--no-anchors]

Imprime un resumen legible (entradas verificadas, lotes, firmas,
anclajes y resultado) y sale con el código del resultado: 0 para OK y
PARTIAL, 1 para FAIL, 2 para INCOMPLETE. Ver ADR-0031 para la
semántica de cada resultado.
"""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

from gateway.audit.verify import (
    OUTCOME_FAIL,
    OUTCOME_INCOMPLETE,
    OUTCOME_OK,
    OUTCOME_PARTIAL,
    verify_ledger,
)


def build_parser() -> argparse.ArgumentParser:
    """Construye el parser de ``python -m gateway.audit``."""
    parser = argparse.ArgumentParser(
        prog="python -m gateway.audit",
        description=(
            "Verifica el ledger de auditoría encadenado por hash de un "
            "tenant: recalcula la cadena desde el génesis, comprueba las "
            "firmas Ed25519 por lotes y, si hay anclajes, los comprueba "
            "contra Rekor."
        ),
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    verify_parser = subparsers.add_parser(
        "verify",
        help="verifica el ledger de un tenant",
        description=(
            "Recalcula la cadena desde el génesis (seq 1), comprueba que "
            "no haya huecos, verifica cada firma de lote con la clave "
            "pública de confianza y revisa los anclajes en Rekor. "
            "Resultados: OK (0), PARTIAL (0), FAIL (1), INCOMPLETE (2)."
        ),
    )
    verify_parser.add_argument(
        "tenant", help="tenant cuyo ledger se verifica (archivo <tenant>.jsonl)"
    )
    verify_parser.add_argument(
        "--audit-dir",
        default=None,
        help=(
            "directorio con los ledgers (por defecto, "
            "AGENTGUARD_AUDIT_DIR o <raíz del repo>/audit-data)"
        ),
    )
    verify_parser.add_argument(
        "--public-key",
        default=None,
        help=(
            "ruta al archivo .pub con la clave pública de confianza; si "
            "no se da, se busca en AGENTGUARD_AUDIT_KEYS_DIR/<tenant>.pub"
        ),
    )
    verify_parser.add_argument(
        "--no-anchors",
        action="store_true",
        help=(
            "no comprobar los anclajes; el mejor resultado posible pasa "
            "a ser PARTIAL"
        ),
    )
    return parser


def _audit_dir_from(args: argparse.Namespace) -> Path:
    """Directorio de auditoría: --audit-dir, AGENTGUARD_AUDIT_DIR o audit-data.

    El valor por defecto es el mismo que el del ledger
    (``<raíz del repo>/audit-data``), para que el verificador encuentre
    los archivos sin opciones.
    """
    if args.audit_dir:
        return Path(args.audit_dir)
    env = os.environ.get("AGENTGUARD_AUDIT_DIR")
    if env:
        return Path(env)
    return Path(__file__).resolve().parents[2] / "audit-data"


def main(argv: list[str] | None = None) -> int:
    """Ejecuta el CLI; devuelve el código de salida del resultado."""
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command == "verify":
        return _cmd_verify(args)
    parser.error(f"subcomando desconocido: {args.command}")
    return 2  # inalcanzable: error() ya sale


def _cmd_verify(args: argparse.Namespace) -> int:
    result = verify_ledger(
        tenant=args.tenant,
        audit_dir=_audit_dir_from(args),
        public_key_path=args.public_key,
        check_anchors=not args.no_anchors,
    )
    print(f"Verificación del ledger de auditoría — tenant: {args.tenant}")
    for check in result.checks:
        print(f"  - {check}")
    for error in result.errors:
        print(f"  ! {error}", file=sys.stderr)
    print(f"Resultado: {result.outcome}")
    if result.outcome == OUTCOME_PARTIAL:
        print(
            "  (PARTIAL no es una verificación total: la cadena y las "
            "firmas están bien, pero sin anclaje externo no hay "
            "protección contra el operador.)"
        )
    elif result.outcome == OUTCOME_OK:
        print("  (cadena + firmas + anclajes comprobados contra Rekor.)")
    elif result.outcome == OUTCOME_FAIL:
        print("  (manipulación detectada: no confiar en este ledger.)")
    elif result.outcome == OUTCOME_INCOMPLETE:
        print("  (no se pudo comprobar algo: no es una verificación.)")
    return result.exit_code


if __name__ == "__main__":
    raise SystemExit(main())
