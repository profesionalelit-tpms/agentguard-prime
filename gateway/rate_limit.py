"""Rate limiting por tenant+agente (AgentGuard Prime).

Ventana deslizante en memoria (sin Redis en esta fase; Redis llega
después). Clave: (tenant, agent_id).

FAIL-CLOSED (ADR-0016): si el limitador falla internamente por cualquier
motivo, deniega la petición (allowed=False) y registra el fallo; nunca
deja pasar por error.
"""

from __future__ import annotations

import logging
import math
import os
import threading
import time
from collections import deque

logger = logging.getLogger(__name__)

DEFAULT_LIMIT_PER_MINUTE = 60
DEFAULT_WINDOW_SECONDS = 60

# Límite por tenant (Fase 8, ADR-0042/ADR-0043): además del límite
# por agente, el tenant entero tiene su propio techo, mucho más alto.
# Un tenant que agota su cuota no afecta a los demás tenants; un
# agente que agota su límite no agota el del resto de su tenant
# (salvo que el tenant entero llegue a su cuota).
DEFAULT_TENANT_LIMIT_PER_MINUTE = 600


def _default_limit() -> int:
    """Límite por defecto, configurable por entorno."""
    try:
        return int(
            os.environ.get(
                "AGENTGUARD_RATE_LIMIT_PER_MINUTE", DEFAULT_LIMIT_PER_MINUTE
            )
        )
    except ValueError:
        logger.warning(
            "AGENTGUARD_RATE_LIMIT_PER_MINUTE no es un entero; se usa %d",
            DEFAULT_LIMIT_PER_MINUTE,
        )
        return DEFAULT_LIMIT_PER_MINUTE


def _default_tenant_limit() -> int:
    """Límite por tenant, configurable por entorno."""
    try:
        return int(
            os.environ.get(
                "AGENTGUARD_TENANT_RATE_LIMIT_PER_MINUTE",
                DEFAULT_TENANT_LIMIT_PER_MINUTE,
            )
        )
    except ValueError:
        logger.warning(
            "AGENTGUARD_TENANT_RATE_LIMIT_PER_MINUTE no es un entero; "
            "se usa %d",
            DEFAULT_TENANT_LIMIT_PER_MINUTE,
        )
        return DEFAULT_TENANT_LIMIT_PER_MINUTE


class RateLimiter:
    """Limitador de ventana deslizante en memoria, por (tenant, agente).

    Cada clave guarda las marcas de tiempo (monótonas) de sus peticiones
    dentro de la ventana. Al superar el límite se deniega.
    """

    def __init__(
        self,
        limit_per_minute: int | None = None,
        window_seconds: int = DEFAULT_WINDOW_SECONDS,
    ) -> None:
        self.limit = (
            limit_per_minute if limit_per_minute is not None else _default_limit()
        )
        self.window_seconds = window_seconds
        self._windows: dict[tuple[str, ...], deque[float]] = {}
        self._lock = threading.Lock()

    def _prune(self, key: tuple[str, ...], now: float) -> deque[float]:
        """Elimina de la ventana las marcas más viejas que la ventana."""
        window = self._windows.setdefault(key, deque())
        cutoff = now - self.window_seconds
        while window and window[0] <= cutoff:
            window.popleft()
        return window

    def _check_key(self, key: tuple[str, ...]) -> tuple[bool, int, int]:
        """Ventana deslizante sobre una clave arbitraria.

        FAIL-CLOSED: ante cualquier fallo interno devuelve
        (False, 0, window_seconds) y registra el error.
        """
        try:
            now = time.monotonic()
            with self._lock:
                window = self._prune(key, now)
                if len(window) >= self.limit:
                    # Ventana llena: denegar. El reset es cuando sale la
                    # petición más antigua de la ventana.
                    reset = math.ceil(self.window_seconds - (now - window[0]))
                    return False, 0, max(reset, 0)
                window.append(now)
                remaining = self.limit - len(window)
                reset = (
                    math.ceil(self.window_seconds - (now - window[0]))
                    if window
                    else 0
                )
                return True, remaining, max(reset, 0)
        except Exception:  # noqa: BLE001 - fail-closed deliberado.
            logger.exception(
                "Fallo interno del rate limiter (clave=%r); "
                "denegando por fail-closed",
                key,
            )
            return False, 0, self.window_seconds

    def check(self, tenant: str, agent_id: str) -> tuple[bool, int, int]:
        """Comprueba si la petición pasa el límite.

        Devuelve (allowed, remaining, reset_seconds):
        - allowed: True si la petición entra en la ventana.
        - remaining: peticiones que quedan en esta ventana.
        - reset_seconds: segundos hasta que la ventana más antigua caduque
          (0 si la ventana está vacía).

        FAIL-CLOSED: ante cualquier fallo interno devuelve
        (False, 0, window_seconds) y registra el error.
        """
        return self._check_key((tenant, agent_id))

    def reset(self) -> None:
        """Vacía todas las ventanas (útil en tests)."""
        with self._lock:
            self._windows.clear()


class TenantRateLimiter(RateLimiter):
    """Limitador de ventana deslizante en memoria, por tenant.

    Misma ventana y mismo fail-closed que ``RateLimiter``, pero la
    clave es solo el tenant: todas las llamadas de todos los agentes
    de un tenant comparten el mismo techo. El límite por defecto
    (600/min) es 10x el per-agente para que un solo agente no pueda
    agotar el tenant entero con su propio límite, y un tenant no
    pueda ahogar a los demás.
    """

    def __init__(
        self,
        limit_per_minute: int | None = None,
        window_seconds: int = DEFAULT_WINDOW_SECONDS,
    ) -> None:
        super().__init__(
            limit_per_minute
            if limit_per_minute is not None
            else _default_tenant_limit(),
            window_seconds,
        )

    def check(self, tenant: str, agent_id: str | None = None) -> tuple[bool, int, int]:
        """Comprueba si el tenant pasa su límite (el agente no importa)."""
        return self._check_key((tenant,))


# Instancia por defecto del gateway (límite desde entorno).
default_limiter = RateLimiter()

# Instancia por defecto del límite por tenant (límite desde entorno).
default_tenant_limiter = TenantRateLimiter()


def check(tenant: str, agent_id: str) -> tuple[bool, int, int]:
    """Comprueba el límite con el limitador por defecto del gateway."""
    return default_limiter.check(tenant, agent_id)


def check_tenant(tenant: str) -> tuple[bool, int, int]:
    """Comprueba el límite por tenant con el limitador por defecto."""
    return default_tenant_limiter.check(tenant)
