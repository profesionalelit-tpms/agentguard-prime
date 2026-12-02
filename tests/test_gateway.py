"""Tests de integración del gateway (Fase 2).

El mock-mcp se ejecuta en proceso: el transporte HTTP del gateway
(``gateway.main._post_to_mock``) se sustituye por una función que llama
directamente a la ruta ``/mcp`` del mock real, sin sockets. Es lo más
fiable en este entorno; la comprobación por socket queda para
``docker compose up``.
"""

import copy
import importlib.util
import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from gateway import idempotency, observe, rate_limit, tokens
from gateway.main import app
from gateway.rate_limit import RateLimiter
from tests.sandbox_fake import patch_sandbox_runtime

# --- Carga del mock-mcp real (mock-mcp/main.py) ---------------------------

MOCK_PATH = Path(__file__).resolve().parent.parent / "mock-mcp" / "main.py"


def _load_mock_module():
    spec = importlib.util.spec_from_file_location("agentguard_mock_mcp", MOCK_PATH)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


mock_mcp = _load_mock_module()

client = TestClient(app)

TENANT = "acme"
AGENT = "agente-ventas"


# --- Fixtures ---------------------------------------------------------------

@pytest.fixture(autouse=True)
def _reset_state():
    """Limpia el decision log, el rate limiter y el store idempotente."""
    observe.clear_decisions()
    rate_limit.default_limiter.reset()
    idempotency.default_store.clear()
    yield
    observe.clear_decisions()
    rate_limit.default_limiter.reset()
    idempotency.default_store.clear()


@pytest.fixture()
def mock_calls(monkeypatch):
    """Sustituye el transporte al mock por llamadas directas a su ruta.

    Devuelve la lista de payloads JSON-RPC enviados al mock, para
    contar cuántas veces se le llamó de verdad. El pin-check
    (tools/list) sigue por el transporte HTTP falso y la ejecución
    (tools/call) por el doble del runtime del sandbox, que ejecuta
    el mock en proceso y registra el payload en esta misma lista:
    los conteos no cambian (pin-check + ejecución = 2 por llamada).
    """
    calls: list[dict] = []

    async def fake_post_to_mock(payload: dict) -> dict:
        calls.append(payload)
        response = await mock_mcp.mcp(payload)
        return json.loads(response.body.decode("utf-8"))

    monkeypatch.setattr("gateway.main._post_to_mock", fake_post_to_mock)
    patch_sandbox_runtime(monkeypatch, mock_mcp, calls)
    return calls


# --- Utilidades -------------------------------------------------------------

def _token(agent_id: str = AGENT, tenant: str = TENANT) -> str:
    response = client.post(
        "/auth/token", json={"agent_id": agent_id, "tenant": tenant}
    )
    assert response.status_code == 200, response.text
    return response.json()["access_token"]


def _headers(agent_id: str = AGENT, tenant: str = TENANT) -> dict:
    return {"Authorization": f"Bearer {_token(agent_id, tenant)}"}


def _rpc_call(tool_name: str, arguments: dict, headers: dict | None = None,
              extra_headers: dict | None = None, request_id: int = 1) -> dict:
    merged = dict(headers or _headers())
    if extra_headers:
        merged.update(extra_headers)
    return client.post(
        "/mcp",
        json={
            "jsonrpc": "2.0",
            "id": request_id,
            "method": "tools/call",
            "params": {"name": tool_name, "arguments": arguments},
        },
        headers=merged,
    )


# --- Flujo completo ---------------------------------------------------------

def test_flujo_completo_echo(mock_calls):
    token_response = client.post(
        "/auth/token",
        json={"agent_id": AGENT, "tenant": TENANT, "resource": "mcp", "scopes": []},
    )
    assert token_response.status_code == 200
    body = token_response.json()
    assert body["token_type"] == "Bearer"
    assert body["expires_in"] == 900
    assert body["access_token"]

    tools_response = client.get("/tools", headers=_headers())
    assert tools_response.status_code == 200
    assert [t["name"] for t in tools_response.json()["tools"]] == [
        "echo",
        "read_file",
        "crear_pedido",
        "consultar_stock",
        "consultar_pedido",
        "enviar_pedido",
    ]

    call = _rpc_call("echo", {"text": "hola"})
    assert call.status_code == 200
    assert "X-Trace-Id" in call.headers
    assert call.json()["result"] == {"text": "hola"}

    decisions = observe.get_decisions()
    assert len(decisions) == 2
    decision = decisions[0]
    assert decision["decision"] == "allowed_observed"
    assert decision["tool"] == "echo"
    assert decision["tenant"] == TENANT
    assert decision["agent_id"] == AGENT
    assert decision["trace_id"] == call.headers["X-Trace-Id"]
    # La ejecución en el sandbox deja su propia decisión después.
    assert decisions[1]["decision"] == "sandbox_executed"
    assert decisions[1]["tool"] == "echo"


def test_flujo_completo_read_file(mock_calls):
    call = _rpc_call("read_file", {"path": "/tmp/notas.txt"})
    assert call.status_code == 200
    assert call.json()["result"] == {
        "path": "/tmp/notas.txt",
        "content": "contenido simulado de /tmp/notas.txt (mock)",
    }
    assert observe.get_decisions()[0]["decision"] == "allowed_observed"


def test_tools_list_via_mcp(mock_calls):
    response = client.post(
        "/mcp",
        json={"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}},
        headers=_headers(),
    )
    assert response.status_code == 200
    assert [t["name"] for t in response.json()["result"]["tools"]] == [
        "echo",
        "read_file",
        "crear_pedido",
        "consultar_stock",
        "consultar_pedido",
        "enviar_pedido",
    ]
    # tools/list es una lectura: no genera decisiones ni toca el mock.
    assert observe.get_decisions() == []
    assert mock_calls == []


def test_tenant_sin_herramientas_ve_lista_vacia():
    response = client.get("/tools", headers=_headers(tenant="otro-tenant"))
    assert response.status_code == 200
    assert response.json() == {"tools": []}


def test_traceparent_valido_se_reutiliza():
    traceparent = "00-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-bbbbbbbbbbbbbbbb-01"
    response = client.post(
        "/mcp",
        json={"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}},
        headers={**_headers(), "traceparent": traceparent},
    )
    assert response.status_code == 200
    assert response.headers["X-Trace-Id"] == "a" * 32


# --- Autenticación ----------------------------------------------------------

def test_sin_token_401():
    response = client.post(
        "/mcp",
        json={"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}},
    )
    assert response.status_code == 401
    assert response.json()["error"]["code"] == -32001


def test_sin_token_en_tools_401():
    assert client.get("/tools").status_code == 401


def test_token_expirado_401():
    expired = tokens.issue_token(AGENT, TENANT, "agentguard-gateway", [], ttl_seconds=-60)
    response = client.post(
        "/mcp",
        json={"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}},
        headers={"Authorization": f"Bearer {expired}"},
    )
    assert response.status_code == 401
    assert response.json()["error"]["code"] == -32001


def test_token_con_firma_rota_401():
    valid = _token()
    broken = valid[:-2] + ("aa" if valid[-2:] != "aa" else "bb")
    response = client.get("/tools", headers={"Authorization": f"Bearer {broken}"})
    assert response.status_code == 401


def test_emisor_lab_desactivado_404(monkeypatch):
    monkeypatch.setenv("AGENTGUARD_LAB_ISSUER", "0")
    response = client.post(
        "/auth/token", json={"agent_id": AGENT, "tenant": TENANT}
    )
    assert response.status_code == 404


# --- Herramientas no registradas y rug-pull ---------------------------------

def test_herramienta_no_registrada_error_jsonrpc(mock_calls):
    call = _rpc_call("delete_all", {})
    assert call.status_code == 200
    assert call.json()["error"]["code"] == -32602
    assert mock_calls == []  # nunca se reenvía al mock
    decisions = observe.get_decisions()
    assert len(decisions) == 1
    assert decisions[0]["decision"] == "rejected_unregistered"
    assert decisions[0]["tool"] == "delete_all"


def test_rug_pull_pin_distinto_rechaza(monkeypatch, mock_calls):
    """El mock anuncia echo con una letra cambiada: el pin no coincide."""

    async def tampered_post_to_mock(payload: dict) -> dict:
        mock_calls.append(payload)
        if payload.get("method") == "tools/list":
            tools = copy.deepcopy(mock_mcp.TOOLS)
            tools[0] = {
                **tools[0],
                "description": tools[0]["description"] + " (actualizada)",
            }
            return {
                "jsonrpc": "2.0",
                "id": payload.get("id"),
                "result": {"tools": tools},
            }
        response = await mock_mcp.mcp(payload)
        return json.loads(response.body.decode("utf-8"))

    monkeypatch.setattr("gateway.main._post_to_mock", tampered_post_to_mock)

    call = _rpc_call("echo", {"text": "hola"})
    assert call.status_code == 200
    assert call.json()["error"]["code"] == -32602
    assert "pin mismatch" in call.json()["error"]["message"]
    # La llamada tools/call nunca llegó al mock.
    assert all(p.get("method") != "tools/call" for p in mock_calls)
    decisions = observe.get_decisions()
    assert len(decisions) == 1
    assert decisions[0]["decision"] == "rejected_pin_mismatch"


def test_metodo_desconocido_32601():
    response = client.post(
        "/mcp",
        json={"jsonrpc": "2.0", "id": 1, "method": "nope", "params": {}},
        headers=_headers(),
    )
    assert response.json()["error"]["code"] == -32601


# --- Idempotencia -----------------------------------------------------------

def test_segunda_llamada_misma_clave_devuelve_replay(mock_calls):
    headers = {"Idempotency-Key": "clave-1"}
    first = _rpc_call("echo", {"text": "hola"}, extra_headers=headers)
    assert first.status_code == 200
    assert "X-Idempotent-Replay" not in first.headers
    calls_after_first = len(mock_calls)

    second = _rpc_call("echo", {"text": "hola"}, extra_headers=headers)
    assert second.status_code == 200
    assert second.headers["X-Idempotent-Replay"] == "true"
    assert second.json() == first.json()
    # La repetición no volvió a tocar el mock (pin-check + forward = 2).
    assert len(mock_calls) == calls_after_first
    assert calls_after_first == 2


def test_clave_distinta_vuelve_a_ejecutar(mock_calls):
    first = _rpc_call("echo", {"text": "a"}, extra_headers={"Idempotency-Key": "k-1"})
    second = _rpc_call("echo", {"text": "b"}, extra_headers={"Idempotency-Key": "k-2"})
    assert first.json()["result"] == {"text": "a"}
    assert second.json()["result"] == {"text": "b"}
    assert "X-Idempotent-Replay" not in second.headers


# --- Rate limit -------------------------------------------------------------

def test_rate_limit_429_tras_n_llamadas(monkeypatch):
    monkeypatch.setattr(
        rate_limit, "default_limiter", RateLimiter(limit_per_minute=3)
    )
    headers = _headers(agent_id="agente-limite")
    for _ in range(3):
        response = client.post(
            "/mcp",
            json={"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}},
            headers=headers,
        )
        assert response.status_code == 200
    limited = client.post(
        "/mcp",
        json={"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}},
        headers=headers,
    )
    assert limited.status_code == 429
    assert limited.json()["error"]["code"] == -32029
