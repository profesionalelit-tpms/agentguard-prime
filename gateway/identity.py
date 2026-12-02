"""Resolución de tenant y autenticación de agentes (AgentGuard Prime).

El tenant se resuelve del claim ``tenant`` del JWT (fuente principal).
Como fallback se usa el subdominio del Host (``acme.localhost`` ->
``acme``). Si ambos existen y difieren, la petición se rechaza
(tenant mismatch): un token de un tenant no puede usarse desde el
subdominio de otro.
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass

from fastapi import HTTPException, Request

from gateway.tokens import (
    TokenError,
    TokenExpired,
    TokenInvalid,
    TokenWrongAlg,
    TokenWrongResource,
    verify_token,
)


class TenantMismatchError(Exception):
    """El tenant del JWT difiere del tenant del subdominio del Host."""


@dataclass(frozen=True)
class AgentIdentity:
    """Identidad verificada de un agente que llama al gateway."""

    agent_id: str
    tenant: str
    resource: str
    scopes: list[str]
    # Rol RBAC del agente en su tenant (ADR-0042): owner/admin/member.
    # Los tokens sin claim ``role`` llegan como ``member``.
    role: str = "member"


def _subdomain_tenant(host: str) -> str | None:
    """Extrae el tenant del subdominio del Host, si lo hay.

    Reglas: ``acme.localhost`` -> ``acme``; ``acme.example.com`` ->
    ``acme``. El dominio pelado (``example.com``), ``localhost`` solo y
    las IPs no aportan tenant (devuelven None). ``www`` no se considera
    tenant.
    """
    host = host.split(":")[0].strip().lower()
    if not host:
        return None
    # Las direcciones IP (v4 o v6) nunca aportan tenant.
    try:
        ipaddress.ip_address(host.strip("[]"))
        return None
    except ValueError:
        pass
    labels = host.split(".")
    if len(labels) >= 3:
        candidate = labels[0]
    elif len(labels) == 2 and labels[1] == "localhost":
        candidate = labels[0]
    else:
        return None
    if not candidate or candidate == "www":
        return None
    return candidate


def resolve_tenant(request: Request, claims: dict) -> str:
    """Resuelve el tenant de la petición a partir de los claims del JWT.

    Fuente principal: claim ``tenant`` del JWT. Fallback: subdominio
    del Host. Si ambos existen y difieren -> TenantMismatchError.
    """
    jwt_tenant = claims.get("tenant")
    if not jwt_tenant:
        raise TokenInvalid("El token no trae el claim obligatorio 'tenant'")
    host_tenant = _subdomain_tenant(request.headers.get("host", ""))
    if host_tenant is not None and host_tenant != jwt_tenant:
        raise TenantMismatchError(
            f"Tenant del JWT ({jwt_tenant!r}) distinto al del "
            f"subdominio ({host_tenant!r})"
        )
    return jwt_tenant


def authenticate(request: Request) -> AgentIdentity:
    """Dependencia FastAPI: autentica al agente por Bearer JWT.

    Lee el header ``Authorization: Bearer <token>``, lo verifica y
    devuelve la identidad del agente. Sin header o con token inválido
    o caducado -> 401; tenant mismatch -> 403.
    """
    auth = request.headers.get("authorization", "")
    if not auth.lower().startswith("bearer "):
        raise HTTPException(
            status_code=401,
            detail="Falta el header Authorization: Bearer <token>",
        )
    token = auth[7:].strip()
    if not token:
        raise HTTPException(status_code=401, detail="Token Bearer vacío")

    try:
        claims = verify_token(token)
    except (TokenExpired, TokenInvalid, TokenWrongAlg, TokenWrongResource) as exc:
        raise HTTPException(status_code=401, detail=f"Token inválido: {exc}") from exc
    except TokenError as exc:  # Cualquier otro error de token -> 401.
        raise HTTPException(status_code=401, detail=f"Token inválido: {exc}") from exc

    try:
        tenant = resolve_tenant(request, claims)
    except TenantMismatchError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except TokenInvalid as exc:
        raise HTTPException(status_code=401, detail=str(exc)) from exc

    return AgentIdentity(
        agent_id=claims["sub"],
        tenant=tenant,
        resource=claims["resource"],
        scopes=list(claims["scope"]),
        role=claims.get("role", "member"),
    )
