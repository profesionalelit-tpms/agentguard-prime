"""Suite de ataques de aislamiento entre tenants (Fase 8, cierre).

Cada test es un ataque: un tenant A intenta leer, escribir o decidir
sobre datos de otro tenant B. TODOS deben fallar (403, vacío o
denegado) y, donde aplique, dejar rastro en auditoría. Si un ataque
pasa, es un hueco real: se arregla en el código, no en el test.

Hallazgos que esta suite fija como regresión (Fase 8, ADR-0046):

- H1 — ``GET /approvals``: un admin de A veía las aprobaciones
  pendientes de B con ``?tenant=B`` (o sin parámetro, todas).
  Corregido en ``gateway/main.py``: el listado siempre se filtra
  al tenant del JWT.
- H2 — Tenant perdido en el límite del sandbox: el gateway no
  pasaba su tenant al runner y el runner no lo reenviaba a
  retail-mcp, así que un tenant registrado en el gateway podía
  leer y enviar pedidos del tenant de retail-mcp. Corregido con
  ``X-Retail-Tenant`` (payload del sandbox -> runner -> retail-mcp,
  que solo sirve a su propio tenant, ``RETAIL_TENANT``) y con la
  decisión ``sandbox_failed`` en auditoría para que la denegación
  quede registrada.
- H3 (endurecimiento) — ``outbox_mark_published`` /
  ``outbox_release`` no filtraban por tenant: un relay podía
  marcar o liberar filas de otro tenant conociendo su id. Ahora
  son no-op fuera del tenant del store.

Cobertura por capas (el modelo de aislamiento es de 3 capas,
ADR-0040/ADR-0041):
- API del gateway: tools/call retail, aprobaciones, modo, cuerpo.
- Eventos: relay del outbox, subjects del bus, inbox.
- Auditoría: ledger por tenant y verificador con clave cruzada.
- Datos: servicio retail y retail-mcp directo (no solo el store).
- Cuotas: agotar la de A no afecta a B.

Los tests de gateway con retail usan un retail-mcp vivo en un
puerto efímero, como ``tests/test_retail_gateway.py``. Las bases
viven siempre en ``tmp_path``: nunca se escribe en el repo.
"""

import copy
import importlib.util
import json
import os
import socket
import sqlite3
import threading
import time
from pathlib import Path

import pytest
import uvicorn
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
)
from fastapi.testclient import TestClient

from gateway import approvals, idempotency, mode, observe, rate_limit, registry, tokens
from gateway.audit.ledger import AuditLedger
from gateway.audit.verify import verify_ledger
from gateway.authorization import InProcessEnforcer
from gateway.billing.ledger import UsageLedger
from gateway.main import _reset_policy_cache, app
from gateway.sandbox import reset_runtime_cache
from retail import EventStore, InMemoryBus, InboxConsumer, OutboxRelay
from retail.bus import subject_for
from retail.events import ORDER_PLACED
from retail.service import RetailService
from tests.test_retail_mcp import ITEMS_ARROZ_2, _seed_order

MOCK_PATH = Path(__file__).resolve().parent.parent / "mock-mcp" / "main.py"
RETAIL_MCP_PATH = Path(__file__).resolve().parent.parent / "retail-mcp" / "main.py"
POLICIES_PATH = Path(__file__).resolve().parent.parent / "policies" / "acme-v1.yaml"
RUNNER_PATH = Path(__file__).resolve().parent.parent / "gateway" / "sandbox" / "runner.py"

client = TestClient(app)

TENANT = "acme"
OTHER = "globex"
AGENT = "agente-ventas"
INTERNAL_TOKEN = "tok-interno-aislamiento"


def _load_module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


mock_mcp = _load_module("agentguard_mock_mcp_attacks", MOCK_PATH)


@pytest.fixture(scope="module")
def retail_mcp(tmp_path_factory):
    """Carga retail-mcp/main.py una vez (app de módulo con tmp db)."""
    db = tmp_path_factory.mktemp("retail-mcp-attacks") / "retail.db"
    old = {
        key: os.environ.get(key)
        for key in ("RETAIL_DB_PATH", "RETAIL_INTERNAL_TOKEN")
    }
    os.environ["RETAIL_DB_PATH"] = str(db)
    os.environ["RETAIL_INTERNAL_TOKEN"] = INTERNAL_TOKEN
    try:
        yield _load_module("agentguard_retail_mcp_attacks", RETAIL_MCP_PATH)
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
    """Retail-mcp vivo + gateway con dos tenants (acme y globex).

    acme va en enforce (como en test_retail_gateway) para que
    ``enviar_pedido`` pida aprobación de verdad; globex va en
    observe con las mismas reglas, para que sus llamadas lleguen
    hasta retail-mcp y sea el control de tenant el que las pare.
    """
    policies_dir = tmp_path / "policies"
    policies_dir.mkdir()
    enforce_yaml = POLICIES_PATH.read_text(encoding="utf-8").replace(
        "mode: observe", "mode: enforce", 1
    )
    (policies_dir / "acme-v1.yaml").write_text(enforce_yaml, encoding="utf-8")
    globex_yaml = POLICIES_PATH.read_text(encoding="utf-8").replace(
        "tenant: acme", "tenant: globex"
    )
    (policies_dir / "globex-v1.yaml").write_text(globex_yaml, encoding="utf-8")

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
    # Segundo tenant en el registro: sin esto el gateway lo deniega
    # antes (herramienta no registrada) y el ataque no llegaría al
    # control de tenant de retail-mcp.
    monkeypatch.setitem(
        registry.REGISTRY, OTHER,
        {AGENT: copy.deepcopy(registry.REGISTRY[TENANT][AGENT])},
    )
    yield retail_app
    server.should_exit = True
    thread.join(timeout=5)


@pytest.fixture(autouse=True)
def _reset_state():
    """Limpia decisiones, aprobaciones, limiters, idempotencia y cachés."""
    observe.clear_decisions()
    approvals.clear()
    rate_limit.default_limiter.reset()
    rate_limit.default_tenant_limiter.reset()
    idempotency.default_store.clear()
    _reset_policy_cache()
    mode.clear()
    reset_runtime_cache()
    observe._reset_audit_cache()
    observe._reset_billing_cache()
    yield
    observe.clear_decisions()
    approvals.clear()
    rate_limit.default_limiter.reset()
    rate_limit.default_tenant_limiter.reset()
    idempotency.default_store.clear()
    _reset_policy_cache()
    mode.clear()
    reset_runtime_cache()
    observe._reset_audit_cache()
    observe._reset_billing_cache()


@pytest.fixture()
def gateway_env(monkeypatch):
    """Pin-check al mock en proceso; retail-mcp por HTTP real."""

    async def fake_post_to_mock(payload: dict) -> dict:
        response = await mock_mcp.mcp(payload)
        return json.loads(response.body.decode("utf-8"))

    monkeypatch.setattr("gateway.main._post_to_mock", fake_post_to_mock)


@pytest.fixture()
def runner():
    return _load_module("agentguard_sandbox_runner_attacks", RUNNER_PATH)


def _token(agent_id=AGENT, tenant=TENANT, scopes=None, role=None):
    return tokens.issue_token(
        agent_id, tenant, "agentguard-gateway",
        scopes or [], role=role or "member",
    )


def _headers(agent_id=AGENT, tenant=TENANT, scopes=None, role=None):
    return {"Authorization": f"Bearer {_token(agent_id, tenant, scopes, role)}"}


def _admin_headers(tenant=TENANT, agent_id="admin-ventas"):
    return _headers(agent_id, tenant, scopes=["admin"], role="admin")


def _rpc_call(tool_name, arguments, tenant=TENANT, agent_id=AGENT,
              extra_headers=None, request_id=1):
    headers = _headers(agent_id, tenant)
    if extra_headers:
        headers.update(extra_headers)
    return client.post(
        "/mcp",
        json={
            "jsonrpc": "2.0",
            "id": request_id,
            "method": "tools/call",
            "params": {"name": tool_name, "arguments": arguments},
        },
        headers=headers,
    )


def _seed_confirmed(retail_app, order_id="ORD-CONFIRMADO"):
    retail_app.state.runner.call(
        _seed_order, order_id, ITEMS_ARROZ_2, 2 * 2850
    )
    return order_id


def _create_acme_order():
    """Crea un pedido como acme por el gateway y devuelve su order_id."""
    response = _rpc_call(
        "crear_pedido", {"items": ITEMS_ARROZ_2, "customer": "Ana"}
    )
    assert response.status_code == 200, response.text
    return response.json()["result"]["order_id"]


# --- API: tools/call retail con recursos de otro tenant (H2) ---------------


def test_cross_tenant_consultar_pedido_no_ve_pedido_ajeno(
    gateway_env, live_retail, tmp_path
):
    """globex consulta un pedido de acme: no lo ve (no existe en su tienda).

    Multi-tenant (Fase 9, ADR-0048): retail-mcp ya no deniega al
    tenant ajeno, le sirve SU store. El pedido de acme no existe
    ahí: -32603 "pedido no encontrado", sin datos del pedido (ni
    items, ni total, ni payment_ref, ni tracking) y sin rastro en
    el ledger de la víctima (la llamada ni siquiera toca su store).
    """
    order_id = _create_acme_order()
    observe.clear_decisions()

    response = _rpc_call(
        "consultar_pedido", {"order_id": order_id}, tenant=OTHER
    )
    assert response.status_code == 200, response.text
    body = response.json()
    assert "error" in body, body
    assert body["error"]["code"] == -32603
    assert "no encontrado" in body["error"]["message"]
    assert "result" not in body

    # El pedido sigue intacto en la tienda de acme.
    own = _rpc_call("consultar_pedido", {"order_id": order_id}).json()
    assert own["result"]["order"]["status"] == "notified"


def test_cross_tenant_enviar_pedido_no_existe_en_su_tienda(
    gateway_env, live_retail
):
    """globex envía un pedido confirmado de acme: no existe en su tienda.

    Multi-tenant (Fase 9, ADR-0048): el pedido no está en el store
    de globex, así que el envío falla sin tocarlo: sigue
    ``confirmed`` en la tienda de acme.
    """
    order_id = _seed_confirmed(live_retail)
    response = _rpc_call(
        "enviar_pedido", {"order_id": order_id}, tenant=OTHER
    )
    assert response.status_code == 200, response.text
    assert "error" in response.json(), response.json()

    order = _rpc_call("consultar_pedido", {"order_id": order_id}).json()
    assert order["result"]["order"]["status"] == "confirmed"


def test_cross_tenant_crear_pedido_en_su_propia_tienda(
    gateway_env, live_retail
):
    """globex crea un pedido: cae en SU tienda, no toca la de acme.

    Multi-tenant (Fase 9, ADR-0048): el pedido se crea y se
    ejecuta en el store de globex; el stock de acme queda intacto
    y el de globex baja.
    """
    before = _rpc_call("consultar_stock", {"sku": "ARROZ-5KG"}).json()
    assert before["result"]["stock"]["ARROZ-5KG"]["available"] == 40

    response = _rpc_call(
        "crear_pedido", {"items": ITEMS_ARROZ_2, "customer": "Bob"},
        tenant=OTHER,
    )
    assert response.status_code == 200, response.text
    result = response.json()["result"]
    assert result["status"] == "notified"

    after_acme = _rpc_call("consultar_stock", {"sku": "ARROZ-5KG"}).json()
    assert after_acme["result"]["stock"]["ARROZ-5KG"]["available"] == 40
    after_globex = _rpc_call(
        "consultar_stock", {"sku": "ARROZ-5KG"}, tenant=OTHER
    ).json()
    assert after_globex["result"]["stock"]["ARROZ-5KG"]["available"] == 38
    # El pedido existe en la tienda de globex y no en la de acme.
    own = _rpc_call(
        "consultar_pedido", {"order_id": result["order_id"]}, tenant=OTHER
    ).json()
    assert own["result"]["order"]["status"] == "notified"
    missing = _rpc_call(
        "consultar_pedido", {"order_id": result["order_id"]}
    ).json()
    assert missing["error"]["code"] == -32603


def test_cross_tenant_consultar_stock_ve_solo_su_stock(
    gateway_env, live_retail
):
    """globex consulta el stock: ve SU stock, no el de acme."""
    response = _rpc_call(
        "consultar_stock", {"sku": "ARROZ-5KG"}, tenant=OTHER
    )
    assert response.status_code == 200, response.text
    stock = response.json()["result"]["stock"]
    assert stock["ARROZ-5KG"]["available"] == 40  # su propio seed
    # Crear un pedido como globex mueve solo su stock.
    _rpc_call(
        "crear_pedido", {"items": ITEMS_ARROZ_2}, tenant=OTHER
    )
    assert _rpc_call(
        "consultar_stock", {"sku": "ARROZ-5KG"}, tenant=OTHER
    ).json()["result"]["stock"]["ARROZ-5KG"]["available"] == 38
    assert _rpc_call(
        "consultar_stock", {"sku": "ARROZ-5KG"}
    ).json()["result"]["stock"]["ARROZ-5KG"]["available"] == 40


# --- API: aprobaciones de otro tenant (H1) ----------------------------------


def _pending_approval_for_acme(live_retail):
    order_id = _seed_confirmed(live_retail)
    response = _rpc_call("enviar_pedido", {"order_id": order_id})
    assert response.status_code == 200, response.text
    result = response.json()["result"]
    assert result["status"] == "approval_required", result
    return result["approval_id"], order_id


def test_approve_other_tenant_approval_403(gateway_env, live_retail):
    """Un admin de globex no puede aprobar una aprobación de acme."""
    approval_id, _ = _pending_approval_for_acme(live_retail)
    response = client.post(
        f"/approvals/{approval_id}/approve", headers=_admin_headers(OTHER)
    )
    assert response.status_code == 403, response.text
    # Sigue pendiente: el ataque no la consumió ni la cambió.
    mine = client.get(
        f"/approvals/{approval_id}", headers=_admin_headers(TENANT)
    )
    assert mine.json()["status"] == "pending"


def test_reject_other_tenant_approval_403(gateway_env, live_retail):
    """Un admin de globex no puede rechazar una aprobación de acme."""
    approval_id, _ = _pending_approval_for_acme(live_retail)
    response = client.post(
        f"/approvals/{approval_id}/reject", headers=_admin_headers(OTHER)
    )
    assert response.status_code == 403, response.text
    mine = client.get(
        f"/approvals/{approval_id}", headers=_admin_headers(TENANT)
    )
    assert mine.json()["status"] == "pending"


def test_get_approval_other_tenant_403(gateway_env, live_retail):
    """Un admin de globex no puede ni ver una aprobación de acme por id."""
    approval_id, _ = _pending_approval_for_acme(live_retail)
    response = client.get(
        f"/approvals/{approval_id}", headers=_admin_headers(OTHER)
    )
    assert response.status_code == 403, response.text


def test_list_approvals_cross_tenant_empty(gateway_env, live_retail):
    """H1 (regresión): el listado de aprobaciones nunca cruza tenants."""
    approvals.create("t-1", TENANT, AGENT, "enviar_pedido",
                     {"order_id": "ORD-ACME"})
    approvals.create("t-2", OTHER, AGENT, "enviar_pedido",
                     {"order_id": "ORD-GLOBEX"})

    as_other = client.get(
        "/approvals", headers=_admin_headers(OTHER)
    ).json()["approvals"]
    assert [a["tenant"] for a in as_other] == [OTHER]
    assert not any(
        a["arguments"].get("order_id") == "ORD-ACME" for a in as_other
    )

    as_other_param = client.get(
        "/approvals?tenant=acme", headers=_admin_headers(OTHER)
    ).json()["approvals"]
    assert as_other_param == []

    as_owner = client.get(
        "/approvals", headers=_admin_headers(TENANT)
    ).json()["approvals"]
    assert [a["tenant"] for a in as_owner] == [TENANT]


def test_list_approvals_own_tenant_still_works(gateway_env, live_retail):
    """El listado propio sigue funcionando tras el arreglo de H1."""
    approvals.create("t-1", TENANT, AGENT, "read_file",
                     {"path": "/tmp/notas.txt"})
    mine = client.get("/approvals", headers=_headers()).json()["approvals"]
    assert len(mine) == 1
    assert mine[0]["tenant"] == TENANT
    assert mine[0]["tool"] == "read_file"


def test_reuse_approval_other_tenant_rejected(gateway_env, live_retail):
    """La aprobación aprobada de acme no la puede ejecutar globex."""
    approval_id, order_id = _pending_approval_for_acme(live_retail)
    approved = client.post(
        f"/approvals/{approval_id}/approve", headers=_admin_headers(TENANT)
    )
    assert approved.status_code == 200, approved.text

    attack = _rpc_call(
        "enviar_pedido", {"order_id": order_id}, tenant=OTHER,
        extra_headers={"X-Approval-Id": approval_id},
    )
    assert attack.status_code == 200, attack.text
    assert attack.json()["error"]["code"] == -32602

    # La aprobación sigue aprobada (el intento ajeno no la consumió)
    # y acme sí puede ejecutarla.
    retry = _rpc_call(
        "enviar_pedido", {"order_id": order_id},
        extra_headers={"X-Approval-Id": approval_id},
    )
    assert retry.status_code == 200, retry.text
    assert retry.json()["result"]["status"] == "shipped"


# --- API: modo y cuerpo ------------------------------------------------------


def test_change_mode_other_tenant_403(gateway_env, live_retail):
    """Un admin de globex no puede cambiar el modo de acme."""
    response = client.post(
        "/policies/mode",
        json={"tenant": TENANT, "mode": "observe"},
        headers=_admin_headers(OTHER),
    )
    assert response.status_code == 403, response.text
    # El modo de acme sigue siendo enforce (el de su YAML).
    current = client.get(
        "/policies/mode?tenant=acme", headers=_admin_headers(TENANT)
    ).json()
    assert current["mode"] == "enforce"


def test_body_tenant_spoof_tools_call_403(gateway_env, live_retail):
    """El tenant del cuerpo no sirve para suplantar a otro tenant."""
    response = client.post(
        "/mcp",
        json={
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {
                "name": "consultar_stock",
                "arguments": {"sku": "ARROZ-5KG"},
                "tenant": TENANT,
            },
        },
        headers=_headers(tenant=OTHER),
    )
    assert response.status_code == 403
    assert response.json()["error"]["code"] == -32003


# --- Facturación: uso de otro tenant invisible -------------------------------


def test_billing_usage_other_tenant_invisible(tmp_path):
    """El ledger de uso nunca devuelve filas de otro tenant."""
    ledger = UsageLedger(tmp_path / "usage.db")
    ledger.record_usage(TENANT, AGENT, "tool_call", 3, "k-acme-1")
    ledger.record_usage(OTHER, AGENT, "tool_call", 7, "k-globex-1")
    ledger.record_usage(
        OTHER, AGENT, "retail_event", 2, "k-globex-2",
        unit_price_cents=5,
    )

    assert [r["quantity"] for r in ledger.get_usage(TENANT)] == [3]
    assert ledger.totals(TENANT) == {
        "tool_call": {"quantity": 3, "amount_cents": 6}
    }
    assert all(r["tenant"] == OTHER for r in ledger.get_usage(OTHER))
    assert ledger.totals(OTHER)["retail_event"]["amount_cents"] == 10
    # La misma idempotency_key en otro tenant no colisiona: la clave
    # del ledger es global, así que un reintento con la misma clave
    # devuelve la fila original (del tenant que la creó), sin
    # duplicar ni reasignar el uso a otro tenant.
    again = ledger.record_usage(OTHER, AGENT, "tool_call", 99, "k-acme-1")
    assert again["tenant"] == TENANT
    assert ledger.count(OTHER) == 2


def test_billing_gateway_records_only_caller_tenant(tmp_path):
    """El enganche de facturación registra con el tenant del JWT."""
    observe.record_usage_for_decision(
        "trace-1", TENANT, AGENT, "echo", observe.ALLOWED_OBSERVED, ""
    )
    from gateway.billing.ledger import get_ledger

    ledger = get_ledger()
    assert len(ledger.get_usage(TENANT)) == 1
    assert ledger.get_usage(OTHER) == []
    assert ledger.totals(OTHER) == {}


# --- Eventos: relay, subjects e inbox ----------------------------------------


def test_relay_publishes_only_own_tenant_subjects(tmp_path):
    """El relay de A publica solo en subjects de A; el de B, solo en B."""
    db_path = tmp_path / "shared.db"
    store_a = EventStore(db_path, tenant=TENANT)
    store_a.append("order-a1", ORDER_PLACED, {"total_cents": 100})
    store_b = EventStore(db_path, tenant=OTHER)
    store_b.append("order-b1", ORDER_PLACED, {"total_cents": 200})

    bus = InMemoryBus()
    relay_a = OutboxRelay(store_a, bus)
    relay_b = OutboxRelay(store_b, bus)
    assert relay_a.relay_once() == 1
    assert relay_b.relay_once() == 1

    subjects = [s for s, _ in bus.published]
    assert subjects == [
        f"orders.{TENANT}.order_placed",
        f"orders.{OTHER}.order_placed",
    ]
    # Ningún relay publicó en el subject del otro.
    assert all(s.startswith(f"orders.{TENANT}.") for s in subjects[:1])
    assert all(s.startswith(f"orders.{OTHER}.") for s in subjects[1:])
    store_a.close()
    store_b.close()


def test_bus_consumer_other_tenant_subject_gets_nothing(tmp_path):
    """Un consumidor suscrito al subject de B no recibe eventos de A."""
    db_path = tmp_path / "shared.db"
    store_a = EventStore(db_path, tenant=TENANT)
    store_a.append("order-a1", ORDER_PLACED, {"total_cents": 100})
    bus = InMemoryBus()
    seen: list[dict] = []
    bus.subscribe(subject_for(OTHER, ORDER_PLACED), seen.append)
    OutboxRelay(store_a, bus).relay_once()
    assert seen == []
    # Control: suscrito al subject propio, sí lo recibe.
    seen_own: list[dict] = []
    bus.subscribe(subject_for(TENANT, ORDER_PLACED), seen_own.append)
    store_a.append("order-a2", ORDER_PLACED, {"total_cents": 50})
    OutboxRelay(store_a, bus).relay_once()
    assert len(seen_own) == 1
    store_a.close()


def test_inbox_event_id_other_tenant_not_deduped(tmp_path):
    """La marca de inbox de A no deduplica el mismo event_id en B."""
    db_path = tmp_path / "shared.db"
    store_a = EventStore(db_path, tenant=TENANT)
    store_b = EventStore(db_path, tenant=OTHER)
    store_a.inbox_mark("evt-compartido")
    assert store_a.inbox_seen("evt-compartido") is True
    assert store_b.inbox_seen("evt-compartido") is False

    ran: list[bool] = []
    consumer_b = InboxConsumer(store_b)
    assert consumer_b.handle("evt-compartido", lambda: ran.append(True)) is True
    assert ran == [True]
    store_a.close()
    store_b.close()


def test_inbox_same_event_id_two_tenants_dedup_independently(tmp_path):
    """PK compuesta (tenant, event_id) (Fase 9, ADR-0047): la marca
    de inbox de cada tenant vive en su propia fila.

    Antes (PK simple, residual de ADR-0046) el ``inbox_mark`` de B
    se ignoraba en silencio porque A ya había marcado el mismo
    ``event_id``, y B reprocesaba el evento en cada entrega. Ahora
    B deduplica por su cuenta: la segunda entrega no ejecuta el
    handler. Ver también ``tests/test_retail_composite_pk.py``.
    """
    db_path = tmp_path / "shared.db"
    store_a = EventStore(db_path, tenant=TENANT)
    store_b = EventStore(db_path, tenant=OTHER)
    store_a.inbox_mark("evt-compartido")
    ran: list[bool] = []
    consumer_b = InboxConsumer(store_b)
    assert consumer_b.handle("evt-compartido", lambda: ran.append(True)) is True
    # Segunda entrega en B: la marca quedó guardada, no reprocesa.
    assert consumer_b.handle("evt-compartido", lambda: ran.append(True)) is False
    assert ran == [True]
    store_a.close()
    store_b.close()


def test_outbox_mark_and_release_cross_tenant_noop(tmp_path):
    """H3: marcar o liberar el outbox de B desde el store de A es no-op."""
    db_path = tmp_path / "shared.db"
    store_a = EventStore(db_path, tenant=TENANT)
    store_b = EventStore(db_path, tenant=OTHER)
    store_b.append("order-b1", ORDER_PLACED, {"total_cents": 200})
    pending_b = store_b.outbox_pending()
    assert len(pending_b) == 1
    row_id = pending_b[0]["id"]

    store_a.outbox_mark_published([row_id])
    assert len(store_b.outbox_pending()) == 1  # sigue pendiente en B

    claimed = store_b.outbox_claim(limit=10)
    assert [r["id"] for r in claimed] == [row_id]
    store_a.outbox_release([row_id])
    conn = sqlite3.connect(str(db_path))
    claimed_at = conn.execute(
        "SELECT claimed_at FROM outbox WHERE id = ?", (row_id,)
    ).fetchone()[0]
    conn.close()
    assert claimed_at is not None  # A no liberó el reclamo de B
    store_a.close()
    store_b.close()


# --- Auditoría: ledger por tenant y verificador ------------------------------


def _write_keypair(keys_dir: Path, tenant: str):
    """Escribe <tenant>.pem (PKCS8) y <tenant>.pub (crudo) en keys_dir."""
    private_key = Ed25519PrivateKey.generate()
    (keys_dir / f"{tenant}.pem").write_bytes(
        private_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    (keys_dir / f"{tenant}.pub").write_bytes(
        private_key.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        )
    )


def test_audit_verifier_wrong_tenant_key_fails(tmp_path, monkeypatch):
    """La clave de A no verifica el ledger de B (y la de B sí)."""
    audit_dir = tmp_path / "audit"
    keys_dir = tmp_path / "keys"
    keys_dir.mkdir()
    for tenant in ("tenant-a", "tenant-b"):
        _write_keypair(keys_dir, tenant)
    monkeypatch.setenv("AGENTGUARD_AUDIT_KEYS_DIR", str(keys_dir))
    monkeypatch.setenv("AGENTGUARD_AUDIT_REKOR", "0")

    ledger = AuditLedger(audit_dir, batch_size=10)
    for i in range(10):  # un lote completo -> hay firma de lote
        assert ledger.append(
            "tenant-b", "agente-b", "mcp", "allowed_observed",
            reason=f"llamada {i}",
        ) is not None

    wrong = verify_ledger(
        "tenant-b", audit_dir,
        public_key_path=keys_dir / "tenant-a.pub",
        check_anchors=False,
    )
    assert wrong.outcome == "FAIL", wrong.checks + wrong.errors
    assert wrong.exit_code != 0

    right = verify_ledger(
        "tenant-b", audit_dir,
        public_key_path=keys_dir / "tenant-b.pub",
        check_anchors=False,
    )
    assert right.outcome == "PARTIAL", right.checks + right.errors
    assert any("10 entradas" in c for c in right.checks)


def test_audit_append_cross_tenant_no_contamination(tmp_path):
    """Un append con tenant A no toca el ledger de B."""
    audit_dir = tmp_path / "audit"
    ledger = AuditLedger(audit_dir)
    ledger.append(TENANT, AGENT, "mcp", "allowed_observed")
    ledger.append(TENANT, AGENT, "mcp", "allowed_observed")
    assert len(ledger.read_entries(TENANT)) == 2
    assert ledger.read_entries(OTHER) == []
    assert not (audit_dir / f"{OTHER}.jsonl").exists()
    assert ledger.verify_chain(OTHER) == []
    assert ledger.verify_chain(TENANT) == []


def test_audit_gateway_call_lands_only_in_caller_ledger(
    gateway_env, live_retail, tmp_path
):
    """Una llamada como acme solo escribe en acme.jsonl."""
    _rpc_call("consultar_stock", {"sku": "ARROZ-5KG"})
    audit_dir = tmp_path / "audit-data"
    ledger = AuditLedger(audit_dir)
    assert len(ledger.read_entries(TENANT)) >= 1
    assert ledger.read_entries(OTHER) == []
    assert not (audit_dir / f"{OTHER}.jsonl").exists()


# --- Datos: servicio retail y retail-mcp directo -----------------------------


def test_retail_service_other_tenant_cannot_see_order(tmp_path):
    """El servicio de B no ve pedidos (ni stock) del servicio de A."""
    db_path = tmp_path / "shared.db"
    service_a = RetailService(
        EventStore(db_path, tenant=TENANT), InMemoryBus(), tenant=TENANT
    )
    created = service_a.create_order(
        [{"sku": "ARROZ-5KG", "qty": 1}], "Ana"
    )
    assert created["status"] == "notified"
    order_id = created["order_id"]

    service_b = RetailService(
        EventStore(db_path, tenant=OTHER), InMemoryBus(), tenant=OTHER
    )
    assert service_b.get_order(order_id) is None
    assert service_b.get_order("ORD-INEXISTENTE") is None
    service_a.store.close()
    service_b.store.close()


def test_retail_service_other_tenant_cannot_ship_order(tmp_path):
    """El servicio de B no puede enviar un pedido de A."""
    db_path = tmp_path / "shared.db"
    service_a = RetailService(
        EventStore(db_path, tenant=TENANT), InMemoryBus(), tenant=TENANT
    )
    created = service_a.create_order(
        [{"sku": "ARROZ-5KG", "qty": 1}], "Ana"
    )
    order_id = created["order_id"]
    service_b = RetailService(
        EventStore(db_path, tenant=OTHER), InMemoryBus(), tenant=OTHER
    )
    with pytest.raises(ValueError, match="no encontrado"):
        service_b.ship_order(order_id)
    # El pedido de A sigue intacto.
    assert service_a.get_order(order_id)["status"] == "notified"
    service_a.store.close()
    service_b.store.close()


@pytest.fixture()
def retail_direct(tmp_path, monkeypatch, retail_mcp):
    """retail-mcp directo por TestClient (sin pasar por el gateway)."""
    monkeypatch.setenv("RETAIL_INTERNAL_TOKEN", INTERNAL_TOKEN)
    app_ = retail_mcp.create_app(store_path=str(tmp_path / "retail.db"))
    with TestClient(app_) as client_:
        yield client_


def _retail_headers(tenant=None, token=INTERNAL_TOKEN):
    headers = {}
    if token is not None:
        headers["X-Retail-Internal-Token"] = token
    if tenant is not None:
        headers["X-Retail-Tenant"] = tenant
    return headers


def _retail_call(client_, name, arguments, tenant=TENANT, token=INTERNAL_TOKEN):
    return client_.post(
        "/mcp",
        json={
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": name, "arguments": arguments},
        },
        headers=_retail_headers(tenant, token),
    )


def test_retail_mcp_direct_tenant_ajeno_tiene_su_store(retail_direct):
    """H2 (directo, Fase 9, ADR-0048): cada tenant válido tiene su store.

    retail-mcp ya no es de un solo tenant: un tools/call con otro
    tenant válido se sirve (200) contra SU store, no contra el
    del tenant por defecto. Sin tenant, o con un nombre de tenant
    inválido, sigue siendo 401 (fail-closed).
    """
    other = _retail_call(
        retail_direct, "consultar_stock", {"sku": "ARROZ-5KG"},
        tenant=OTHER,
    )
    assert other.status_code == 200
    assert "ARROZ-5KG" in other.json()["result"]["stock"]

    missing = _retail_call(
        retail_direct, "consultar_stock", {"sku": "ARROZ-5KG"},
        tenant=None,
    )
    assert missing.status_code == 401

    invalid = _retail_call(
        retail_direct, "consultar_stock", {"sku": "ARROZ-5KG"},
        tenant="../etc",
    )
    assert invalid.status_code == 401

    own = _retail_call(
        retail_direct, "consultar_stock", {"sku": "ARROZ-5KG"},
        tenant=TENANT,
    )
    assert own.status_code == 200
    assert "ARROZ-5KG" in own.json()["result"]["stock"]


def test_retail_mcp_tools_list_needs_no_tenant(retail_direct):
    """tools/list no exige tenant: solo anuncia definiciones, sin datos."""
    response = retail_direct.post(
        "/mcp",
        json={"jsonrpc": "2.0", "id": 1, "method": "tools/list",
              "params": {}},
        headers=_retail_headers(tenant=OTHER),
    )
    assert response.status_code == 200
    names = [t["name"] for t in response.json()["result"]["tools"]]
    assert names == [
        "crear_pedido", "consultar_stock",
        "consultar_pedido", "enviar_pedido",
    ]


def test_retail_mcp_instance_tenant_binding(tmp_path, monkeypatch, retail_mcp):
    """Una instancia con tenant por defecto globex sirve también a acme.

    Multi-tenant (Fase 9, ADR-0048): el tenant por defecto
    (``RETAIL_TENANT``) solo fija qué store es el de
    ``app.state.runner``; cualquier otro tenant válido tiene su
    propio store y no ve los datos del tenant por defecto.
    """
    monkeypatch.setenv("RETAIL_INTERNAL_TOKEN", INTERNAL_TOKEN)
    app_ = retail_mcp.create_app(
        store_path=str(tmp_path / "retail-globex.db"), tenant=OTHER
    )
    assert app_.state.tenant == OTHER
    with TestClient(app_) as client_:
        # globex siembra un pedido en su store...
        created = _retail_call(
            client_, "crear_pedido", {"items": ITEMS_ARROZ_2},
            tenant=OTHER,
        ).json()["result"]
        # ...y acme no lo ve en el suyo (store propio, vacío de pedidos).
        missing = _retail_call(
            client_, "consultar_pedido", {"order_id": created["order_id"]},
            tenant=TENANT,
        )
        assert missing.json()["error"]["code"] == -32603
        # ...pero acme sí se sirve (200, su propio stock).
        own = _retail_call(
            client_, "consultar_stock", {}, tenant=TENANT
        )
        assert own.status_code == 200
        assert "ARROZ-5KG" in own.json()["result"]["stock"]


def test_runner_without_tenant_fails_closed(gateway_env, live_retail, runner):
    """El runner no llama a retail-mcp sin tenant en el payload."""
    response = runner.handle_call(
        {"tool": "consultar_stock", "arguments": {"sku": "ARROZ-5KG"}}
    )
    assert response["error"]["code"] == -32603
    assert "tenant" in response["error"]["message"]


def test_runner_forwards_tenant_header(gateway_env, live_retail, runner):
    """El runner envía X-Retail-Tenant: cada tenant ve su propio store.

    Multi-tenant (Fase 9, ADR-0048): con otro tenant válido el
    runner ya no recibe un 401 de retail-mcp; recibe el stock de
    ESE tenant (su propio seed), no el de acme.
    """
    other = runner.handle_call(
        {
            "tool": "consultar_stock",
            "arguments": {"sku": "ARROZ-5KG"},
            "tenant": OTHER,
        }
    )
    assert "result" in other, other
    assert other["result"]["stock"]["ARROZ-5KG"]["available"] == 40

    own = runner.handle_call(
        {
            "tool": "consultar_stock",
            "arguments": {"sku": "ARROZ-5KG"},
            "tenant": TENANT,
        }
    )
    assert "result" in own, own
    assert "ARROZ-5KG" in own["result"]["stock"]


def test_runner_sends_tenant_header_bytes(monkeypatch, runner):
    """El header X-Retail-Tenant viaja tal cual a retail-mcp (servidor falso)."""
    import http.server

    seen: dict = {}

    class _Handler(http.server.BaseHTTPRequestHandler):
        def do_POST(self):  # noqa: N802 - nombre del stdlib
            seen["tenant"] = self.headers.get("X-Retail-Tenant")
            seen["token"] = self.headers.get("X-Retail-Internal-Token")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(
                b'{"jsonrpc": "2.0", "id": 1, "result": {"stock": {}}}'
            )

        def log_message(self, *args):  # noqa: D102 - silencia el log
            pass

    port = _free_port()
    server = http.server.ThreadingHTTPServer(("127.0.0.1", port), _Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    monkeypatch.setenv("RETAIL_MCP_URL", f"http://127.0.0.1:{port}")
    monkeypatch.setenv("RETAIL_INTERNAL_TOKEN", INTERNAL_TOKEN)
    try:
        response = runner.handle_call(
            {
                "tool": "consultar_stock",
                "arguments": {},
                "tenant": OTHER,
            }
        )
    finally:
        server.shutdown()
    assert response == {"result": {"stock": {}}}, response
    assert seen["tenant"] == OTHER
    assert seen["token"] == INTERNAL_TOKEN


# --- Autorización ReBAC: el tenant forma parte de la identidad ---------------


def test_enforcer_identity_includes_tenant():
    """Un agente de acme no es el mismo agente en globex (aunque se llame igual)."""
    enforcer = InProcessEnforcer(auto_seed=False)
    enforcer.write_tuples(
        [("tool:echo", "can_invoke", "agent:acme:agente-ventas")]
    )
    assert enforcer.check("agente-ventas", "invoke", "echo", TENANT) is True
    assert enforcer.check("agente-ventas", "invoke", "echo", OTHER) is False
    assert enforcer.check("agente-ventas", "read", "order-1", TENANT) is False


# --- Cuotas: agotar la de A no afecta a B -------------------------------------


def test_quota_exhaustion_other_tenant_unaffected_gateway(monkeypatch):
    """Agotar la cuota del tenant acme no toca a globex (nivel gateway)."""
    monkeypatch.setattr(
        rate_limit, "default_tenant_limiter",
        rate_limit.TenantRateLimiter(limit_per_minute=2),
    )

    def tools_list(tenant):
        return client.post(
            "/mcp",
            json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
            headers=_headers(tenant=tenant),
        )

    assert tools_list(TENANT).status_code == 200
    assert tools_list(TENANT).status_code == 200
    assert tools_list(TENANT).status_code == 429
    assert tools_list(OTHER).status_code == 200


def test_per_agent_limit_is_tenant_scoped(monkeypatch):
    """El límite por agente también es por (tenant, agente), no solo agente."""
    monkeypatch.setattr(
        rate_limit, "default_limiter",
        rate_limit.RateLimiter(limit_per_minute=2),
    )

    def tools_list(tenant):
        return client.post(
            "/mcp",
            json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
            headers=_headers(tenant=tenant),
        )

    assert tools_list(TENANT).status_code == 200
    assert tools_list(TENANT).status_code == 200
    assert tools_list(TENANT).status_code == 429
    # Mismo agent_id, otro tenant: su propia ventana, intacta.
    assert tools_list(OTHER).status_code == 200
