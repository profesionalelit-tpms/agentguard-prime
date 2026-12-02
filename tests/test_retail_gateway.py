"""Tests de punta a punta: gateway -> retail-mcp (Fase 7).

El retail-mcp se levanta de verdad con uvicorn en un hilo (patrón
de tests/test_live_forward.py) y el gateway lo alcanza por socket:
el pin-check por HTTP real y la ejecución por el FakeRuntime
(``AGENTGUARD_SANDBOX_RUNTIME=fake``), cuyo runner reenvía a
retail-mcp por urllib. El pin-check del mock sigue en proceso
(``_post_to_mock`` parcheado, como en tests/test_gateway.py).

Las políticas van en modo enforce (el YAML real de
policies/acme-v1.yaml con el modo cambiado) para que
``enviar_pedido`` pida aprobación de verdad.
"""

import importlib.util
import json
import os
import socket
import threading
import time
from pathlib import Path

import pytest
import uvicorn
from fastapi.testclient import TestClient

from gateway import approvals, idempotency, mode, observe, rate_limit, registry
from gateway.billing.ledger import UsageLedger
from gateway.main import _reset_policy_cache, app
from gateway.sandbox import reset_runtime_cache
from tests.test_retail_mcp import (
    INTERNAL_TOKEN,
    ITEMS_ARROZ_2,
    _seed_order,
)

MOCK_PATH = Path(__file__).resolve().parent.parent / "mock-mcp" / "main.py"
RETAIL_MCP_PATH = Path(__file__).resolve().parent.parent / "retail-mcp" / "main.py"
POLICIES_PATH = Path(__file__).resolve().parent.parent / "policies" / "acme-v1.yaml"

client = TestClient(app)

TENANT = "acme"
AGENT = "agente-ventas"


def _load_module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


mock_mcp = _load_module("agentguard_mock_mcp_gw", MOCK_PATH)


@pytest.fixture(scope="module")
def retail_mcp(tmp_path_factory):
    """Carga retail-mcp/main.py una vez (app de módulo con tmp db)."""
    db = tmp_path_factory.mktemp("retail-mcp-gw") / "retail.db"
    old = {
        key: os.environ.get(key)
        for key in ("RETAIL_DB_PATH", "RETAIL_INTERNAL_TOKEN")
    }
    os.environ["RETAIL_DB_PATH"] = str(db)
    os.environ["RETAIL_INTERNAL_TOKEN"] = INTERNAL_TOKEN
    try:
        yield _load_module("agentguard_retail_mcp_gw", RETAIL_MCP_PATH)
    finally:
        for key, value in old.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value


def _free_port() -> int:
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    return port


@pytest.fixture()
def live_retail(tmp_path, monkeypatch, retail_mcp):
    """Retail-mcp vivo en un puerto efímero + entorno del gateway.

    Cada test tiene su propia base (tmp) y su propio servidor, así
    que el stock y los pedidos no se arrastran entre tests. Las
    políticas son las reales en modo enforce.
    """
    policies_dir = tmp_path / "policies"
    policies_dir.mkdir()
    enforce_yaml = POLICIES_PATH.read_text(encoding="utf-8").replace(
        "mode: observe", "mode: enforce", 1
    )
    (policies_dir / "acme-v1.yaml").write_text(enforce_yaml, encoding="utf-8")

    monkeypatch.setenv("AGENTGUARD_POLICIES_DIR", str(policies_dir))
    monkeypatch.setenv("AGENTGUARD_SANDBOX_RUNTIME", "fake")
    monkeypatch.setenv("RETAIL_INTERNAL_TOKEN", INTERNAL_TOKEN)

    port = _free_port()
    monkeypatch.setenv("RETAIL_MCP_URL", f"http://127.0.0.1:{port}")
    retail_app = retail_mcp.create_app(store_path=str(tmp_path / "retail.db"))
    config = uvicorn.Config(
        retail_app, host="127.0.0.1", port=port, log_level="error"
    )
    server = uvicorn.Server(config)
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    for _ in range(100):
        if server.started:
            break
        time.sleep(0.05)
    assert server.started, "retail-mcp no arrancó"
    yield retail_app
    server.should_exit = True
    thread.join(timeout=5)


@pytest.fixture(autouse=True)
def _reset_state():
    """Limpia decisiones, aprobaciones, rate limiter, idempotencia, caché y overrides."""
    observe.clear_decisions()
    approvals.clear()
    rate_limit.default_limiter.reset()
    idempotency.default_store.clear()
    _reset_policy_cache()
    mode.clear()
    reset_runtime_cache()
    yield
    observe.clear_decisions()
    approvals.clear()
    rate_limit.default_limiter.reset()
    idempotency.default_store.clear()
    _reset_policy_cache()
    mode.clear()
    reset_runtime_cache()


@pytest.fixture()
def gateway_env(monkeypatch):
    """Pin-check al mock en proceso; retail-mcp por HTTP real."""
    calls: list[dict] = []

    async def fake_post_to_mock(payload: dict) -> dict:
        calls.append(payload)
        response = await mock_mcp.mcp(payload)
        return json.loads(response.body.decode("utf-8"))

    monkeypatch.setattr("gateway.main._post_to_mock", fake_post_to_mock)
    return calls


def _token(agent_id=AGENT, tenant=TENANT, scopes=None):
    body = {"agent_id": agent_id, "tenant": tenant}
    if scopes is not None:
        body["scopes"] = scopes
    response = client.post("/auth/token", json=body)
    assert response.status_code == 200, response.text
    return response.json()["access_token"]


def _headers(agent_id=AGENT, tenant=TENANT, scopes=None):
    return {"Authorization": f"Bearer {_token(agent_id, tenant, scopes)}"}


def _rpc_call(tool_name, arguments, headers=None, extra_headers=None, request_id=1):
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


def _seed_confirmed(app, order_id="ORD-CONFIRMADO"):
    app.state.runner.call(
        _seed_order, order_id, ITEMS_ARROZ_2, 2 * 2850
    )
    return order_id


# --- Registro y pin ---------------------------------------------------------

def test_registry_definitions_match_retail_mcp(retail_mcp):
    """Las 4 definiciones del registro son byte a byte las de retail-mcp."""
    for definition in retail_mcp.TOOLS:
        name = definition["name"]
        registered = registry.get_tool(TENANT, AGENT, name)
        assert registered == definition, name
        assert registry.verify_pin(name, definition) is True
    assert registry.is_sensitive(TENANT, AGENT, "crear_pedido") is True
    assert registry.is_sensitive(TENANT, AGENT, "enviar_pedido") is True
    assert registry.is_sensitive(TENANT, AGENT, "consultar_stock") is False
    assert registry.is_sensitive(TENANT, AGENT, "consultar_pedido") is False


def test_tools_list_incluye_retail(gateway_env):
    response = client.post(
        "/mcp",
        json={"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}},
        headers=_headers(),
    )
    names = [t["name"] for t in response.json()["result"]["tools"]]
    assert names == [
        "echo", "read_file", "crear_pedido",
        "consultar_stock", "consultar_pedido", "enviar_pedido",
    ]


# --- Flujo completo ----------------------------------------------------------

def test_gateway_crear_pedido_e2e(gateway_env, live_retail):
    """token -> registro -> pin (retail-mcp) -> política -> detección
    -> sandbox (runner -> retail-mcp) -> pedido creado."""
    response = _rpc_call(
        "crear_pedido", {"items": ITEMS_ARROZ_2, "customer": "Ana"}
    )
    assert response.status_code == 200, response.text
    result = response.json()["result"]
    assert result["order_id"].startswith("ORD-")
    assert result["status"] == "notified"
    assert result["total_cents"] == 2 * 2850
    decisions = [d["decision"] for d in observe.get_decisions()]
    assert "sandbox_executed" in decisions


def test_gateway_consultar_stock_tras_pedido(gateway_env, live_retail):
    _rpc_call("crear_pedido", {"items": ITEMS_ARROZ_2})
    response = _rpc_call("consultar_stock", {"sku": "ARROZ-5KG"})
    assert response.status_code == 200, response.text
    stock = response.json()["result"]["stock"]["ARROZ-5KG"]
    assert stock["available"] == 38
    assert stock["reserved"] == 0


def test_gateway_segunda_llamada_misma_clave_replay(gateway_env, live_retail):
    """La segunda llamada con la misma Idempotency-Key es replay del
    gateway: no vuelve a retail-mcp ni duplica el pedido."""
    headers = {"Idempotency-Key": "pedido-gw-1"}
    first = _rpc_call(
        "crear_pedido", {"items": ITEMS_ARROZ_2}, extra_headers=headers
    )
    assert first.status_code == 200, first.text
    assert "X-Idempotent-Replay" not in first.headers

    second = _rpc_call(
        "crear_pedido", {"items": ITEMS_ARROZ_2}, extra_headers=headers
    )
    assert second.status_code == 200
    assert second.headers["X-Idempotent-Replay"] == "true"
    assert second.json() == first.json()

    stock = _rpc_call("consultar_stock", {"sku": "ARROZ-5KG"}).json()
    assert stock["result"]["stock"]["ARROZ-5KG"]["available"] == 38


# --- Aprobación de enviar_pedido ---------------------------------------------

def test_enviar_pedido_sin_aprobacion(gateway_env, live_retail):
    order_id = _seed_confirmed(live_retail)
    response = _rpc_call("enviar_pedido", {"order_id": order_id})
    assert response.status_code == 200, response.text
    result = response.json()["result"]
    assert result["status"] == "approval_required"
    assert result["approval_id"]
    assert result["tool"] == "enviar_pedido"
    # No se ejecutó: el pedido sigue confirmado.
    order = _rpc_call("consultar_pedido", {"order_id": order_id}).json()
    assert order["result"]["order"]["status"] == "confirmed"


def test_enviar_pedido_con_aprobacion_admin(gateway_env, live_retail):
    order_id = _seed_confirmed(live_retail)
    first = _rpc_call("enviar_pedido", {"order_id": order_id})
    approval_id = first.json()["result"]["approval_id"]

    approve = client.post(
        f"/approvals/{approval_id}/approve",
        headers=_headers(agent_id="admin-ventas", scopes=["admin"]),
    )
    assert approve.status_code == 200, approve.text
    assert approve.json()["status"] == "approved"

    retry = _rpc_call(
        "enviar_pedido", {"order_id": order_id},
        extra_headers={"X-Approval-Id": approval_id},
    )
    assert retry.status_code == 200, retry.text
    result = retry.json()["result"]
    assert result["status"] == "shipped"
    assert result["tracking"].startswith("TRK-")

    order = _rpc_call("consultar_pedido", {"order_id": order_id}).json()
    assert order["result"]["order"]["status"] == "shipped"


# --- Fallos fail-closed -------------------------------------------------------

def test_pin_cambiado_en_retail_mcp_rechaza(gateway_env, live_retail, monkeypatch, retail_mcp):
    """retail-mcp anuncia crear_pedido con otra descripción: el pin
    no coincide y el gateway rechaza sin ejecutar nada."""
    tampered = [dict(tool) for tool in retail_mcp.TOOLS]
    tampered[0] = {
        **tampered[0],
        "description": tampered[0]["description"] + " (actualizada)",
    }
    monkeypatch.setattr(retail_mcp, "TOOLS", tampered)

    response = _rpc_call("crear_pedido", {"items": ITEMS_ARROZ_2})
    assert response.status_code == 200, response.text
    error = response.json()["error"]
    assert error["code"] == -32602
    assert "pin mismatch" in error["message"]
    decisions = observe.get_decisions()
    assert len(decisions) == 1
    assert decisions[0]["decision"] == "rejected_pin_mismatch"


def test_retail_sin_token_interno_502(gateway_env, live_retail, monkeypatch):
    """Sin RETAIL_INTERNAL_TOKEN el pin-check contra retail-mcp da
    401: el gateway falla cerrado con 502, no ejecuta nada."""
    monkeypatch.delenv("RETAIL_INTERNAL_TOKEN")
    response = _rpc_call("crear_pedido", {"items": ITEMS_ARROZ_2})
    assert response.status_code == 502, response.text
    assert response.json()["error"]["code"] == -32603


def test_pin_ningun_servidor_anuncia_la_herramienta(gateway_env, live_retail, monkeypatch):
    """El mock responde sin echo y retail-mcp tampoco lo lista:
    el pin no se puede verificar contra nada -> pin mismatch."""
    async def empty_post_to_mock(payload: dict) -> dict:
        return {
            "jsonrpc": "2.0", "id": payload.get("id"),
            "result": {"tools": []},
        }

    monkeypatch.setattr("gateway.main._post_to_mock", empty_post_to_mock)
    response = _rpc_call("echo", {"text": "hola"})
    assert response.status_code == 200, response.text
    error = response.json()["error"]
    assert error["code"] == -32602
    assert "pin mismatch" in error["message"]


# --- Runner en proceso (sin subproceso) ---------------------------------------
# El runner corre como subproceso del FakeRuntime, así que la
# cobertura no lo ve ahí: estos tests lo ejercitan en proceso
# contra el retail-mcp vivo.

RUNNER_PATH = Path(__file__).resolve().parent.parent / "gateway" / "sandbox" / "runner.py"


@pytest.fixture()
def runner():
    return _load_module("agentguard_sandbox_runner", RUNNER_PATH)


def test_runner_retail_en_proceso(gateway_env, live_retail, runner):
    """handle_call reenvía crear_pedido a retail-mcp y devuelve el result."""
    response = runner.handle_call(
        {
            "tool": "crear_pedido",
            "arguments": {"items": ITEMS_ARROZ_2, "customer": "Ana"},
            "tenant": "acme",
        }
    )
    assert response["result"]["status"] == "notified"
    assert response["result"]["total_cents"] == 2 * 2850


def test_runner_retail_error_tal_cual(gateway_env, live_retail, runner):
    """El error de retail-mcp vuelve tal cual (result o error, sin tocar)."""
    response = runner.handle_call(
        {"tool": "consultar_pedido", "arguments": {"order_id": "ORD-NOPE"}, "tenant": "acme"}
    )
    assert response["error"]["code"] == -32603
    assert "ORD-NOPE" in response["error"]["message"]


def test_runner_retail_sin_servidor(gateway_env, live_retail, monkeypatch, runner):
    """Sin retail-mcp alcanzable, el runner devuelve -32603."""
    monkeypatch.setenv("RETAIL_MCP_URL", "http://127.0.0.1:1")
    response = runner.handle_call(
        {"tool": "consultar_stock", "arguments": {"sku": "ARROZ-5KG"}, "tenant": "acme"}
    )
    assert response["error"]["code"] == -32603
    assert "no disponible" in response["error"]["message"]


def test_runner_retail_http_401(gateway_env, live_retail, monkeypatch, runner):
    """retail-mcp responde 401 (sin token): el runner reenvía el error tal cual.

    Fase 9: el 401 ya no se reescribe a -32603 "retail-mcp HTTP
    401"; el error JSON-RPC de retail-mcp (-32001) viaja intacto
    para que el gateway lo traduzca a 403 limpio.
    """
    monkeypatch.delenv("RETAIL_INTERNAL_TOKEN")
    response = runner.handle_call(
        {"tool": "consultar_stock", "arguments": {"sku": "ARROZ-5KG"}, "tenant": "acme"}
    )
    assert response["error"]["code"] == -32001
    assert "falta el token interno" in response["error"]["message"]


def test_runner_retail_respuesta_invalida(gateway_env, live_retail, monkeypatch, runner):
    """Un servidor que responde JSON sin result ni error -> -32603."""
    import http.server

    class _Handler(http.server.BaseHTTPRequestHandler):
        def do_POST(self):  # noqa: N802 - nombre del stdlib
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b'{"foo": 1}')

        def log_message(self, *args):  # noqa: D102 - silencia el log
            pass

    port = _free_port()
    server = http.server.ThreadingHTTPServer(("127.0.0.1", port), _Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    monkeypatch.setenv("RETAIL_MCP_URL", f"http://127.0.0.1:{port}")
    try:
        response = runner.handle_call(
            {"tool": "consultar_stock", "arguments": {}, "tenant": "acme"}
        )
    finally:
        server.shutdown()
    assert response["error"]["code"] == -32603
    assert "inválida" in response["error"]["message"]


def test_runner_retail_url_por_defecto(monkeypatch, runner):
    monkeypatch.delenv("RETAIL_MCP_URL", raising=False)
    assert runner._retail_mcp_url() == "http://127.0.0.1:8082"


# --- Denegación cross-tenant: 403 limpio, sin facturar (Fase 9) ---------

BAD_TENANT = "bad/tenant"  # no es un nombre de tenant válido para retail-mcp


def _register_bad_tenant(monkeypatch):
    """Registra el tenant inválido en el gateway (sus herramientas)."""
    import copy

    monkeypatch.setitem(
        registry.REGISTRY, BAD_TENANT,
        {AGENT: copy.deepcopy(registry.REGISTRY[TENANT][AGENT])},
    )


def test_retail_tenant_invalido_devuelve_403(
    gateway_env, live_retail, monkeypatch
):
    """Fase 9 (ADR-0048): un tenant con nombre inválido para
    retail-mcp devuelve 403 limpio con mensaje claro, no -32603,
    y queda registrado en auditoría (``sandbox_failed`` con el
    401 de retail-mcp en el motivo)."""
    _register_bad_tenant(monkeypatch)
    response = _rpc_call(
        "consultar_stock", {"sku": "ARROZ-5KG"},
        headers=_headers(tenant=BAD_TENANT),
    )
    assert response.status_code == 403, response.text
    body = response.json()
    assert body["error"]["code"] == -32003
    assert "Cross-tenant" in body["error"]["message"]
    decisions = observe.get_decisions()
    assert "sandbox_failed" in [d["decision"] for d in decisions]
    failed = next(
        d for d in decisions if d["decision"] == "sandbox_failed"
    )
    assert "401" in failed["reason"]


def test_llamada_denegada_en_retail_no_se_factura(
    gateway_env, live_retail, monkeypatch
):
    """Fase 9 (punto 6): la llamada denegada en retail-mcp no
    genera cargo. Control: una llamada exitosa sí factura el
    tool_call (y el sandbox_second); la denegada no factura nada,
    aunque ``allowed_observed`` quede registrado antes."""
    _register_bad_tenant(monkeypatch)
    observe._reset_billing_cache()
    ok = _rpc_call("consultar_stock", {"sku": "ARROZ-5KG"})
    assert ok.status_code == 200, ok.text
    # El singleton del ledger vive en el hilo de la petición
    # (TestClient), así que se lee con una conexión nueva sobre el
    # mismo archivo: las filas están confirmadas.
    ledger = UsageLedger(os.environ["AGENTGUARD_BILLING_DB_PATH"])
    assert ledger.totals(TENANT)["tool_call"]["quantity"] == 1

    denied = _rpc_call(
        "consultar_stock", {"sku": "ARROZ-5KG"},
        headers=_headers(tenant=BAD_TENANT),
    )
    assert denied.status_code == 403, denied.text
    assert ledger.totals(BAD_TENANT) == {}
    # El orden de decisiones no cambia: la denegación llega tras
    # el allowed_observed (no se ejecuta nada).
    decisions = [d["decision"] for d in observe.get_decisions()]
    assert "allowed_observed" in decisions
    assert "sandbox_failed" in decisions
