"""Tests de gateway/tokens.py: emisión y verificación JWT EdDSA."""

import base64
import json

import jwt
import pytest

from gateway.tokens import (
    TokenExpired,
    TokenInvalid,
    TokenWrongAlg,
    TokenWrongResource,
    issue_token,
    verify_token,
)

RESOURCE_ECHO = "mcp://mock/echo"
RESOURCE_READ = "mcp://mock/read_file"


def _b64url(data: bytes) -> str:
    """Codifica en base64url sin padding (formato JWT)."""
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _craft_none_token() -> str:
    """Fabrica a mano un token con alg=none (sin firma)."""
    header = _b64url(json.dumps({"alg": "none", "typ": "JWT"}).encode())
    payload = _b64url(
        json.dumps(
            {
                "sub": "agente-ventas",
                "tenant": "acme",
                "resource": RESOURCE_ECHO,
                "scope": ["tools:call"],
            }
        ).encode()
    )
    return f"{header}.{payload}."


def test_issue_and_verify_valid_token():
    token = issue_token(
        "agente-ventas", "acme", RESOURCE_ECHO, ["tools:call"]
    )
    claims = verify_token(token, expected_resource=RESOURCE_ECHO)
    assert claims["sub"] == "agente-ventas"
    assert claims["tenant"] == "acme"
    assert claims["resource"] == RESOURCE_ECHO
    assert claims["scope"] == ["tools:call"]
    assert claims["jti"]
    assert claims["exp"] > claims["iat"]
    # TTL por defecto: 15 minutos.
    assert claims["exp"] - claims["iat"] == 900


def test_expired_token_rejected():
    token = issue_token(
        "agente-ventas", "acme", RESOURCE_ECHO, ["tools:call"], ttl_seconds=-60
    )
    with pytest.raises(TokenExpired):
        verify_token(token)


def test_none_alg_rejected():
    with pytest.raises(TokenWrongAlg):
        verify_token(_craft_none_token())


def test_hs256_alg_rejected():
    # Token HS256 válido en sí mismo, pero con algoritmo no permitido.
    payload = {
        "sub": "agente-ventas",
        "tenant": "acme",
        "resource": RESOURCE_ECHO,
        "scope": ["tools:call"],
    }
    token = jwt.encode(payload, "secreto-compartido", algorithm="HS256")
    with pytest.raises(TokenWrongAlg):
        verify_token(token)


def test_resource_binding_token_for_echo_does_not_work_for_read_file():
    token = issue_token(
        "agente-ventas", "acme", RESOURCE_ECHO, ["tools:call"]
    )
    with pytest.raises(TokenWrongResource):
        verify_token(token, expected_resource=RESOURCE_READ)
    # Sin expected_resource el token sí verifica (el binding se aplica
    # cuando el gateway conoce el recurso destino).
    assert verify_token(token)["resource"] == RESOURCE_ECHO


def test_tampered_token_rejected():
    token = issue_token(
        "agente-ventas", "acme", RESOURCE_ECHO, ["tools:call"]
    )
    header, payload, signature = token.split(".")
    # Manipula el payload: cambia el tenant sin tocar la firma.
    tampered_payload = _b64url(
        base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)).replace(
            b"acme", b"otro"
        )
    )
    with pytest.raises(TokenInvalid):
        verify_token(f"{header}.{tampered_payload}.{signature}")


def test_garbage_token_rejected():
    with pytest.raises(TokenInvalid):
        verify_token("esto.no.es.un.token")
