"""Idempotencia para llamadas mutantes (AgentGuard Prime).

Store en memoria con TTL. Clave: (tenant, agent_id, Idempotency-Key).
Solo aplica a llamadas mutantes (tools/call), nunca a lecturas: el
gateway (main.py) decide cuándo consultar/guardar; este módulo solo
guarda y recupera respuestas.

Una respuesta guardada se devuelve tal cual ante una repetición con la
misma clave, sin volver a ejecutar la operación.
"""

from __future__ import annotations

import copy
import logging
import os
import threading
import time

logger = logging.getLogger(__name__)

# TTL por defecto de las respuestas guardadas: 24 horas.
DEFAULT_TTL_SECONDS = 24 * 60 * 60

# Nombre del header de idempotencia.
IDEMPOTENCY_KEY_HEADER = "Idempotency-Key"


def _default_ttl() -> int:
    """TTL por defecto, configurable por entorno."""
    try:
        return int(
            os.environ.get("AGENTGUARD_IDEMPOTENCY_TTL_SECONDS", DEFAULT_TTL_SECONDS)
        )
    except ValueError:
        logger.warning(
            "AGENTGUARD_IDEMPOTENCY_TTL_SECONDS no es un entero; se usa %d s",
            DEFAULT_TTL_SECONDS,
        )
        return DEFAULT_TTL_SECONDS


def make_key(tenant: str, agent_id: str, idempotency_key: str) -> tuple[str, str, str]:
    """Construye la clave compuesta (tenant, agent_id, Idempotency-Key)."""
    return (tenant, agent_id, idempotency_key)


class IdempotencyStore:
    """Store en memoria de respuestas idempotentes, con TTL por entrada."""

    def __init__(self, ttl_seconds: int | None = None) -> None:
        self.ttl_seconds = ttl_seconds if ttl_seconds is not None else _default_ttl()
        # clave -> (status_code, body_json, expira_en_monotonic)
        self._entries: dict[tuple[str, str, str], tuple[int, object, float]] = {}
        self._lock = threading.Lock()

    def lookup(
        self, key: tuple[str, str, str]
    ) -> tuple[int, object] | None:
        """Devuelve (status_code, body_json) guardados para la clave, o
        None si no hay nada o la entrada caducó."""
        with self._lock:
            entry = self._entries.get(key)
            if entry is None:
                return None
            status_code, body, expires_at = entry
            if time.monotonic() >= expires_at:
                # Entrada caducada: se borra y se trata como inexistente.
                del self._entries[key]
                return None
            return status_code, copy.deepcopy(body)

    def store(
        self,
        key: tuple[str, str, str],
        status_code: int,
        body_json: object,
    ) -> None:
        """Guarda la respuesta de una llamada mutante bajo la clave."""
        with self._lock:
            self._entries[key] = (
                status_code,
                copy.deepcopy(body_json),
                time.monotonic() + self.ttl_seconds,
            )

    def clear(self) -> None:
        """Vacía el store (útil en tests)."""
        with self._lock:
            self._entries.clear()


# Instancia por defecto del gateway (TTL desde entorno).
default_store = IdempotencyStore()


def lookup(key: tuple[str, str, str]) -> tuple[int, object] | None:
    """Busca una respuesta guardada en el store por defecto."""
    return default_store.lookup(key)


def store(key: tuple[str, str, str], status_code: int, body_json: object) -> None:
    """Guarda una respuesta en el store por defecto."""
    default_store.store(key, status_code, body_json)
