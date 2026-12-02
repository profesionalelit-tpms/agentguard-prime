"""Auditoría con hash encadenado (AgentGuard Prime, Fase 5).

El ledger (``ledger.py``) guarda una línea JSON por entrada, un archivo
por tenant, con firmas Ed25519 por lotes (``keys.py``). La verificación
de la cadena y de las firmas vive en el verificador CLI; este paquete
solo escribe y relee el ledger.
"""

from __future__ import annotations

import threading

from .keys import get_public_key, get_signing_key, key_id, load_public_key_from_file
from .ledger import AuditLedger, canonical_json

__all__ = [
    "AuditLedger",
    "canonical_json",
    "get_ledger",
    "get_public_key",
    "get_signing_key",
    "key_id",
    "load_public_key_from_file",
]

_lock = threading.Lock()
_ledger: AuditLedger | None = None


def get_ledger() -> AuditLedger:
    """Singleton perezoso del ledger.

    Lee ``AGENTGUARD_AUDIT_DIR`` (y ``AGENTGUARD_AUDIT_BATCH_SIZE``) del
    entorno en cada llamada: si cambian, se crea un ledger nuevo
    apuntando al directorio actual. Así los tests pueden cambiar el
    directorio sin reiniciar el proceso.
    """
    global _ledger
    with _lock:
        probe = AuditLedger()
        if (
            _ledger is None
            or probe.audit_dir != _ledger.audit_dir
            or probe.batch_size != _ledger.batch_size
        ):
            _ledger = probe
        return _ledger
