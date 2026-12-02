"""Emisión y verificación de tokens JWT de laboratorio (AgentGuard Prime).

Diseño (ADR-0012): JWT con algorithm pinning y resource binding (RFC 8707).
Solo se acepta el algoritmo EdDSA (Ed25519); cualquier otro algoritmo,
incluidos ``none`` y HS256, se rechaza de forma explícita.

La clave de firma es efímera en laboratorio: si la variable de entorno
``AGENTGUARD_ED25519_PRIVATE_KEY_PEM`` contiene una clave PEM se usa esa;
si no, se genera una clave Ed25519 en memoria al arrancar el proceso y se
registra en el log. La clave NUNCA se escribe en un archivo ni en el repo.
"""

from __future__ import annotations

import logging
import os
import time
import uuid

import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

logger = logging.getLogger(__name__)

# Algoritmo permitido. El verificador NUNCA acepta otro: esto es el
# "alg pinning" del ADR-0012 y cierra el agujero clásico de confusión
# de algoritmos (un atacante cambia `alg` a `none` o a HS256).
ALGORITHM = "EdDSA"

# TTL por defecto de los tokens: 15 minutos (tokens de corta duración).
DEFAULT_TTL_SECONDS = 900

# Roles RBAC (Fase 8, ADR-0042): jerarquía owner > admin > member.
# El claim ``role`` del JWT es la fuente de verdad del rol del agente
# en su tenant. Un token sin claim ``role`` se trata como ``member``
# (compatibilidad con los tokens emitidos antes de esta fase).
ROLES = frozenset({"owner", "admin", "member"})
DEFAULT_ROLE = "member"


def validate_role(role: str) -> str:
    """Valida un rol RBAC; devuelve el rol o lanza TokenError."""
    if role not in ROLES:
        raise TokenError(
            f"Rol desconocido: {role!r} (roles válidos: "
            f"{', '.join(sorted(ROLES))})"
        )
    return role


class TokenError(Exception):
    """Error genérico de token (clase base de los errores tipados)."""


class TokenExpired(TokenError):
    """El token ha caducado (claim `exp` en el pasado)."""


class TokenInvalid(TokenError):
    """El token no es válido: firma rota, formato incorrecto o claims
    obligatorios ausentes."""


class TokenWrongResource(TokenError):
    """El token no va dirigido al recurso esperado (resource binding,
    RFC 8707)."""


class TokenWrongAlg(TokenError):
    """El token usa un algoritmo distinto de EdDSA (incluidos `none`
    y HS256): rechazo por alg pinning."""


def _default_ttl() -> int:
    """TTL por defecto, configurable por entorno."""
    try:
        return int(os.environ.get("AGENTGUARD_TOKEN_TTL_SECONDS", DEFAULT_TTL_SECONDS))
    except ValueError:
        logger.warning(
            "AGENTGUARD_TOKEN_TTL_SECONDS no es un entero; se usa %d s",
            DEFAULT_TTL_SECONDS,
        )
        return DEFAULT_TTL_SECONDS


# --- Gestión de la clave de firma (caché en memoria, nunca en disco) ---

_signing_key_pem: bytes | None = None
_verify_key_pem: bytes | None = None


def _load_keys() -> tuple[bytes, bytes]:
    """Devuelve (clave_privada_pem, clave_publica_pem).

    Si existe AGENTGUARD_ED25519_PRIVATE_KEY_PEM se usa esa clave; si no,
    se genera una clave Ed25519 efímera en memoria (modo laboratorio: la
    clave muere con el proceso y los tokens dejan de ser válidos).
    """
    global _signing_key_pem, _verify_key_pem
    if _signing_key_pem is not None and _verify_key_pem is not None:
        return _signing_key_pem, _verify_key_pem

    pem_env = os.environ.get("AGENTGUARD_ED25519_PRIVATE_KEY_PEM")
    if pem_env:
        private_key = serialization.load_pem_private_key(
            pem_env.encode("utf-8"), password=None
        )
        if not isinstance(private_key, Ed25519PrivateKey):
            raise TokenError(
                "AGENTGUARD_ED25519_PRIVATE_KEY_PEM no es una clave Ed25519"
            )
        logger.info("Clave Ed25519 cargada desde AGENTGUARD_ED25519_PRIVATE_KEY_PEM")
    else:
        private_key = Ed25519PrivateKey.generate()
        logger.warning(
            "AGENTGUARD_ED25519_PRIVATE_KEY_PEM no definida: se generó una "
            "clave Ed25519 efímera en memoria (modo laboratorio). Los tokens "
            "dejarán de ser válidos al reiniciar el proceso."
        )

    _signing_key_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    _verify_key_pem = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return _signing_key_pem, _verify_key_pem


def _reset_key_cache() -> None:
    """Limpia la caché de claves (solo para tests)."""
    global _signing_key_pem, _verify_key_pem
    _signing_key_pem = None
    _verify_key_pem = None


# --- Emisión ---


def issue_token(
    agent_id: str,
    tenant: str,
    resource: str,
    scopes: list[str],
    ttl_seconds: int | None = None,
    role: str = DEFAULT_ROLE,
) -> str:
    """Emite un JWT EdDSA de corta duración para un agente.

    Claims: ``sub`` (id del agente), ``tenant``, ``resource`` (RFC 8707:
    la herramienta o servicio concreto al que va dirigido), ``scope``
    (lista), ``role`` (RBAC: owner/admin/member, ADR-0042), ``jti``
    (id único del token), ``iat`` y ``exp``.

    Un rol desconocido lanza TokenError.
    """
    validate_role(role)
    if ttl_seconds is None:
        ttl_seconds = _default_ttl()
    signing_key_pem, _ = _load_keys()
    now = int(time.time())
    payload = {
        "sub": agent_id,
        "tenant": tenant,
        "resource": resource,
        "scope": list(scopes),
        "role": role,
        "jti": uuid.uuid4().hex,
        "iat": now,
        "exp": now + ttl_seconds,
    }
    return jwt.encode(payload, signing_key_pem, algorithm=ALGORITHM)


# --- Verificación ---


def verify_token(token: str, expected_resource: str | None = None) -> dict:
    """Verifica un JWT y devuelve sus claims.

    Comprueba, en este orden: formato, alg pinning (solo EdDSA),
    firma, caducidad, claims obligatorios y resource binding (si se
    pasa ``expected_resource`` y no coincide con el claim ``resource``).

    Lanza: TokenWrongAlg, TokenExpired, TokenInvalid o TokenWrongResource.
    """
    # 1. Alg pinning: leer la cabecera SIN verificar y rechazar todo lo
    # que no sea EdDSA antes de tocar la firma. Esto bloquea `none`,
    # HS256 y cualquier otro algoritmo, aunque la firma "cuadre".
    try:
        header = jwt.get_unverified_header(token)
    except jwt.PyJWTError as exc:
        raise TokenInvalid(f"Token con formato inválido: {exc}") from exc
    if header.get("alg") != ALGORITHM:
        raise TokenWrongAlg(
            f"Algoritmo no permitido: {header.get('alg')!r} (solo se acepta EdDSA)"
        )

    # 2. Firma + caducidad + claims obligatorios.
    _, verify_key_pem = _load_keys()
    try:
        claims = jwt.decode(
            token,
            verify_key_pem,
            algorithms=[ALGORITHM],
            options={"require": ["exp", "iat", "sub", "jti"]},
        )
    except jwt.ExpiredSignatureError as exc:
        raise TokenExpired("El token ha caducado") from exc
    except jwt.InvalidSignatureError as exc:
        raise TokenInvalid("Firma del token inválida") from exc
    except jwt.PyJWTError as exc:
        raise TokenInvalid(f"Token inválido: {exc}") from exc

    # 3. Claims obligatorios propios del gateway.
    for claim in ("tenant", "resource", "scope"):
        if claim not in claims:
            raise TokenInvalid(f"Falta el claim obligatorio {claim!r}")
    if not isinstance(claims["scope"], list):
        raise TokenInvalid("El claim 'scope' debe ser una lista")

    # 3b. Claim ``role`` (RBAC, ADR-0042): opcional por compatibilidad
    # con los tokens emitidos antes de esta fase; sin él el agente es
    # ``member``. Un rol desconocido se rechaza (token forjado o de
    # un emisor que no conoce los roles válidos).
    if "role" not in claims:
        claims["role"] = DEFAULT_ROLE
    elif claims["role"] not in ROLES:
        raise TokenInvalid(f"Rol desconocido en el claim 'role': {claims['role']!r}")

    # 4. Resource binding (RFC 8707): el token solo vale para el
    # recurso al que fue emitido.
    if expected_resource is not None and claims["resource"] != expected_resource:
        raise TokenWrongResource(
            f"Token emitido para {claims['resource']!r}, "
            f"no para {expected_resource!r}"
        )

    return claims
