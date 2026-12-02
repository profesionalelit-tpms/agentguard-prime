"""Tests de gateway/identity.py: autenticación Bearer y tenant."""

from fastapi import Depends, FastAPI
from fastapi.testclient import TestClient

from gateway.identity import AgentIdentity, authenticate
from gateway.tokens import issue_token

RESOURCE_ECHO = "mcp://mock/echo"


def _build_app() -> TestClient:
    """App mínima con un endpoint protegido por authenticate()."""
    app = FastAPI()

    @app.get("/protegido")
    def protegido(identity: AgentIdentity = Depends(authenticate)):
        return {
            "agent_id": identity.agent_id,
            "tenant": identity.tenant,
            "resource": identity.resource,
            "scopes": identity.scopes,
        }

    return TestClient(app, raise_server_exceptions=False)


def _token(tenant: str = "acme") -> str:
    return issue_token("agente-ventas", tenant, RESOURCE_ECHO, ["tools:call"])


def test_no_bearer_returns_401():
    client = _build_app()
    response = client.get("/protegido")
    assert response.status_code == 401


def test_invalid_bearer_returns_401():
    client = _build_app()
    response = client.get(
        "/protegido", headers={"Authorization": "Bearer token-basura"}
    )
    assert response.status_code == 401


def test_expired_bearer_returns_401():
    client = _build_app()
    token = issue_token(
        "agente-ventas", "acme", RESOURCE_ECHO, ["tools:call"], ttl_seconds=-60
    )
    response = client.get(
        "/protegido", headers={"Authorization": f"Bearer {token}"}
    )
    assert response.status_code == 401


def test_tenant_mismatch_jwt_vs_subdomain_returns_403():
    client = _build_app()
    # Token del tenant acme, pero el Host dice que es el subdominio globex.
    response = client.get(
        "/protegido",
        headers={
            "Authorization": f"Bearer {_token('acme')}",
            "Host": "globex.localhost",
        },
    )
    assert response.status_code == 403


def test_valid_token_returns_correct_identity():
    client = _build_app()
    response = client.get(
        "/protegido",
        headers={
            "Authorization": f"Bearer {_token('acme')}",
            "Host": "acme.localhost",
        },
    )
    assert response.status_code == 200
    body = response.json()
    assert body["agent_id"] == "agente-ventas"
    assert body["tenant"] == "acme"
    assert body["resource"] == RESOURCE_ECHO
    assert body["scopes"] == ["tools:call"]


def test_valid_token_without_subdomain_returns_identity():
    # Sin subdominio en el Host, el tenant viene solo del JWT.
    client = _build_app()
    response = client.get(
        "/protegido", headers={"Authorization": f"Bearer {_token('acme')}"}
    )
    assert response.status_code == 200
    assert response.json()["tenant"] == "acme"


def test_valid_token_with_ip_host_returns_identity():
    # Regresión: una IP como Host (127.0.0.1) no es un subdominio de
    # tenant; el tenant viene solo del JWT y no hay mismatch.
    client = _build_app()
    response = client.get(
        "/protegido",
        headers={
            "Authorization": f"Bearer {_token('acme')}",
            "Host": "127.0.0.1:8000",
        },
    )
    assert response.status_code == 200
    assert response.json()["tenant"] == "acme"


def test_valid_token_with_ipv6_host_returns_identity():
    client = _build_app()
    response = client.get(
        "/protegido",
        headers={
            "Authorization": f"Bearer {_token('acme')}",
            "Host": "[::1]:8000",
        },
    )
    assert response.status_code == 200
    assert response.json()["tenant"] == "acme"
