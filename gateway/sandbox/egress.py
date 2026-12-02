"""Allowlist de egress del sandbox (Fase 4).

Regla: sin red por defecto. El runtime solo añade red/proxy cuando
el spec pide egress (``SandboxSpec.egress_allowlist`` no vacío) y
el destino está permitido. La comparación es por host exacto, sin
subdominios implícitos: permitir ``api.example.com`` NO permite
``sub.api.example.com`` ni ``evilapi.example.com``.

Techo por entorno: ``AGENTGUARD_SANDBOX_EGRESS_ALLOWLIST``
(coma-separado) es el techo que fija el operador. Si la variable
NO está definida, no hay techo y manda lo que pide el spec (el
gateway ya decidió); si está definida — aunque sea vacía — es el
techo: lista vacía = cero egress, cualquier destino pedido se
bloquea. El proxy es ``AGENTGUARD_SANDBOX_EGRESS_PROXY`` (URL del
proxy controlado por el gateway; vacío por defecto = sin proxy).
"""

from __future__ import annotations

import os
import urllib.parse
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from gateway.sandbox import SandboxSpec

EGRESS_ALLOWLIST_ENV = "AGENTGUARD_SANDBOX_EGRESS_ALLOWLIST"
EGRESS_PROXY_ENV = "AGENTGUARD_SANDBOX_EGRESS_PROXY"

PROXY_ENV_VARS = ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy")


def normalize_host(raw: str) -> str:
    """Host normalizado de un host, ``host:puerto`` o URL.

    Minúsculas, sin puerto, sin punto final. ``https://API.Example.com:8443/x``
    -> ``api.example.com``. Entrada vacía o inválida -> ``""``.
    """
    if not isinstance(raw, str):
        return ""
    text = raw.strip().lower()
    if not text:
        return ""
    candidate = text if "://" in text else f"//{text}"
    try:
        host = urllib.parse.urlparse(candidate).hostname
    except ValueError:
        host = None
    if not host:
        host = text.split("/")[0].split(":")[0]
    return host.rstrip(".")


def split_hosts(raw: str | None) -> list[str]:
    """Lista coma-separada de hosts -> hosts normalizados no vacíos."""
    if not raw:
        return []
    return [host for host in (normalize_host(part) for part in raw.split(",")) if host]


class EgressPolicy:
    """Allowlist de hosts (comparación exacta, sin subdominios implícitos)."""

    def __init__(self, allowed_hosts: list[str] | tuple[str, ...] | None = None):
        hosts = [normalize_host(host) for host in (allowed_hosts or [])]
        self.allowed_hosts: tuple[str, ...] = tuple(sorted(set(filter(None, hosts))))
        self._allowed = frozenset(self.allowed_hosts)

    def is_allowed(self, host: str) -> bool:
        """True solo si el host (o la URL que lo contiene) está en la lista."""
        normalized = normalize_host(host)
        if not normalized:
            return False
        return normalized in self._allowed

    @classmethod
    def from_env(cls) -> "EgressPolicy":
        """Política desde ``AGENTGUARD_SANDBOX_EGRESS_ALLOWLIST``."""
        return cls(split_hosts(os.environ.get(EGRESS_ALLOWLIST_ENV)))


def egress_proxy_from_env() -> str:
    """URL del proxy de egress o ``""`` si no hay proxy configurado."""
    return (os.environ.get(EGRESS_PROXY_ENV) or "").strip()


def egress_blocked_reason(spec: "SandboxSpec") -> str | None:
    """Motivo de bloqueo de egress o None si el spec puede salir.

    - Sin egress pedido (allowlist del spec vacía) -> None.
    - ``AGENTGUARD_SANDBOX_EGRESS_ALLOWLIST`` no definida -> None
      (manda lo que pide el spec; el gateway ya decidió).
    - Definida -> cada host pedido debe estar en ese techo; el
      primero que no esté devuelve el motivo de bloqueo.
    """
    requested = list(getattr(spec, "egress_allowlist", None) or [])
    if not requested:
        return None
    if EGRESS_ALLOWLIST_ENV not in os.environ:
        return None
    ceiling = EgressPolicy.from_env()
    for host in requested:
        if not ceiling.is_allowed(host):
            return (
                f"egress to {normalize_host(host) or host!r} not allowed "
                f"by {EGRESS_ALLOWLIST_ENV}"
            )
    return None


def sanitize_env_for_sandbox(
    env: dict[str, str], egress_allowed: bool, proxy: str = ""
) -> dict[str, str]:
    """Entorno hijo sin fugas de proxy.

    Quita las variables de proxy heredadas del proceso padre, salvo
    que haya egress permitido y proxy configurado, en cuyo caso las
    fija al proxy controlado. Así un sandbox sin egress no puede
    salir por un proxy heredado del entorno del gateway.
    """
    cleaned = dict(env)
    for var in PROXY_ENV_VARS:
        cleaned.pop(var, None)
    if egress_allowed and proxy:
        for var in PROXY_ENV_VARS:
            cleaned[var] = proxy
    return cleaned
