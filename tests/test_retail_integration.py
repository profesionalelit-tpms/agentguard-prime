"""Pruebas de integración del núcleo retail (Fase 7).

Cubre el camino feliz de punta a punta vía ``RetailService``
(seed -> pedido -> saga -> proyecciones -> outbox -> bus ->
inbox), el fallo de cobro, la caída del orquestador a mitad con
reanudación en una segunda instancia, el fallo de envío con los
servicios reales (saga ``failed``, decisión humana) y que
``crear_pedido`` por el gateway deja entradas en el ledger de
auditoría del tenant.

La base sqlite vive en ``tmp_path``: nunca se escribe en el repo.
El test del gateway levanta retail-mcp de verdad con uvicorn en
un hilo, como ``tests/test_live_forward.py`` y
``tests/test_retail_gateway.py``.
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

from gateway import approvals, idempotency, mode, observe, rate_limit
from gateway.audit import get_ledger
from gateway.main import _reset_policy_cache, app
from gateway.sandbox import reset_runtime_cache
from retail import (
    EventStore,
    InMemoryBus,
    OrderProjection,
    StockProjection,
    seed_store,
)
from retail.bus import InboxConsumer, OutboxRelay, subject_for
from retail.events import (
    ORDER_PLACED,
    PAYMENT_RECEIVED,
    PAYMENT_REFUNDED,
    SAGA_STEP_COMPLETED,
    STOCK_COMMITTED,
    STOCK_RELEASED,
    STOCK_RESERVED,
)
from retail.saga import (
    RetailSagaServices,
    SagaError,
    SagaOrchestrator,
)
from retail.service import RetailService

ITEMS = [
    {"sku": "ARROZ-5KG", "qty": 2, "price_cents": 2850},
    {"sku": "ACEITE-1L", "qty": 1, "price_cents": 1200},
]
TOTAL = 2 * 2850 + 1200


class SimulatedCrash(BaseException):
    """Caída dura: BaseException, no la captura el orquestador."""


@pytest.fixture
def store(tmp_path):
    s = EventStore(tmp_path / "integration.db")
    seed_store(s)
    yield s
    s.close()


@pytest.fixture
def service(store):
    return RetailService(store, InMemoryBus())


def _order(order_id="order-1", **overrides):
    order = {
        "order_id": order_id,
        "tenant": "acme",
        "customer": "Cliente 1",
        "items": [dict(item) for item in ITEMS],
        "total_cents": TOTAL,
        "fail_payment": False,
    }
    order.update(overrides)
    return order


def _count(store, type, aggregate_id=None):
    return len(
        [
            event
            for event in store.all_events()
            if event.type == type
            and (aggregate_id is None or event.aggregate_id == aggregate_id)
        ]
    )


def _stock(store):
    projection = StockProjection()
    projection.rebuild(store)
    return projection


def _order_status(store, order_id="order-1"):
    projection = OrderProjection()
    projection.rebuild(store)
    entry = projection.get(order_id)
    return entry["status"] if entry else None


# -- Camino feliz de punta a punta -------------------------------------------


def test_happy_path_end_to_end_outbox_relay_and_inbox(service, store):
    """seed -> pedido -> saga completed -> notified -> proyecciones
    coherentes -> OutboxRelay publica en el bus con subjects
    ``orders.acme.*`` -> el InboxConsumer que recibe el mismo
    evento dos veces lo procesa una sola vez."""
    result = service.create_order(
        [{"sku": "ARROZ-5KG", "qty": 2}, {"sku": "CAFE-200G", "qty": 1}],
        "Ana",
    )
    assert result["status"] == "notified"
    assert result["total_cents"] == 2 * 2850 + 1890

    saga = service.orchestrator.get(result["saga_id"])
    assert saga["status"] == "completed"
    assert saga["completed_steps"] == SagaOrchestrator.STEPS

    order = service.get_order(result["order_id"])
    assert order["status"] == "notified"
    assert order["tracking"].startswith("TRK-")
    assert order["payment_ref"].startswith("PAY-")

    # Proyecciones coherentes: stock descontado, nada reservado.
    stock = service.get_stock()
    assert stock["ARROZ-5KG"] == {
        "available": 38,
        "reserved": 0,
        "price_cents": 2850,
        "name": "Arroz extra 5 kg",
    }
    assert stock["CAFE-200G"]["available"] == 24
    assert stock["CAFE-200G"]["reserved"] == 0

    # El relay publica TODOS los eventos pendientes en el bus, con
    # el tenant en el subject y en el payload.
    bus = service.bus
    relay = OutboxRelay(store, bus)
    pending_before = len(store.outbox_pending())
    assert pending_before > 0
    assert relay.relay_once() == pending_before
    assert store.outbox_pending() == []

    subjects = {subject for subject, _ in bus.published}
    assert subjects, "el relay no publicó nada"
    assert all(s.startswith("orders.acme.") for s in subjects)
    assert "orders.acme.order_placed" in subjects
    assert "orders.acme.stock_reserved" in subjects
    assert "orders.acme.payment_received" in subjects
    assert "orders.acme.order_shipped" in subjects
    assert "orders.acme.order_notified" in subjects
    assert "orders.acme.saga_step_completed" in subjects
    for subject, payload in bus.published:
        assert subject == subject_for(payload["tenant"], payload["type"])
        assert payload["tenant"] == "acme"

    # Segunda pasada del relay: no hay nada pendiente, no republica.
    assert relay.relay_once() == 0

    # Inbox: el mismo evento dos veces se procesa una sola vez
    # (at-least-once en la entrega, exactly-once en el efecto).
    consumer = InboxConsumer(store)
    placed = next(
        e for e in store.all_events() if e.type == ORDER_PLACED
    )
    processed = []
    assert consumer.handle(placed.event_id, lambda: processed.append(1))
    assert not consumer.handle(
        placed.event_id, lambda: processed.append(1)
    )
    assert processed == [1]


# -- Fallo de cobro ----------------------------------------------------------


def test_payment_failure_compensates_via_service(service, store):
    """fail_payment=True: la saga compensa, libera el stock y el
    pedido queda en payment_failed (reintentable), no cancelado."""
    result = service.create_order(
        [{"sku": "ARROZ-5KG", "qty": 2}], "Ana", fail_payment=True
    )
    assert result["status"] == "payment_failed"

    saga = service.orchestrator.get(result["saga_id"])
    assert saga["status"] == "compensated"
    assert saga["failed_step"] == "charge"
    assert saga["compensations_done"] == ["release_stock"]

    assert _order_status(store, result["order_id"]) == "payment_failed"
    assert _count(store, PAYMENT_RECEIVED, result["order_id"]) == 0
    assert _count(store, STOCK_RELEASED, result["order_id"]) == 1
    stock = service.get_stock("ARROZ-5KG")["ARROZ-5KG"]
    assert stock == {
        "available": 40,
        "reserved": 0,
        "price_cents": 2850,
        "name": "Arroz extra 5 kg",
    }


# -- Caída del orquestador a mitad -------------------------------------------


def test_orchestrator_crash_midway_resume_second_instance(store):
    """El orquestador se cae en el paso 3 (confirmación) con 2
    pasos ya completos; una SEGUNDA instancia con el mismo store
    retoma con ``resume_all()`` y termina ``completed`` sin
    duplicar pasos ni eventos de dominio."""
    real = RetailSagaServices(store).as_dict()
    calls = {"confirm": 0}

    def _crashing_confirm(order):
        calls["confirm"] += 1
        if calls["confirm"] == 1:
            raise SimulatedCrash("caída en confirm_order")
        return real["confirm_order"](order)

    orch1 = SagaOrchestrator(
        store, InMemoryBus(), dict(real, confirm_order=_crashing_confirm)
    )
    saga_id = orch1.start(_order())
    with pytest.raises(SimulatedCrash):
        orch1.run(saga_id)

    crashed = orch1.get(saga_id)
    assert crashed["status"] == "running"
    assert crashed["completed_steps"] == ["reserve_stock", "charge"]
    assert crashed["current_step"] == "confirm_order"

    orch2 = SagaOrchestrator(
        store, InMemoryBus(), RetailSagaServices(store).as_dict()
    )
    finals = orch2.resume_all()
    assert [f["saga_id"] for f in finals] == [saga_id]
    assert finals[0]["status"] == "completed"
    assert finals[0]["completed_steps"] == SagaOrchestrator.STEPS

    # Ni un paso ni un evento de dominio duplicado.
    assert _count(store, SAGA_STEP_COMPLETED) == 5
    steps = [
        e.data["step"]
        for e in store.all_events()
        if e.type == SAGA_STEP_COMPLETED
    ]
    assert sorted(steps) == sorted(SagaOrchestrator.STEPS)
    assert _count(store, ORDER_PLACED, "order-1") == 1
    assert _count(store, STOCK_RESERVED, "order-1") == 1
    assert _count(store, PAYMENT_RECEIVED, "order-1") == 1
    assert _count(store, STOCK_COMMITTED, "order-1") == 1
    assert _count(store, ORDER_PLACED) == 1

    assert _order_status(store) == "notified"
    stock = _stock(store)
    assert stock.get("ARROZ-5KG")["available"] == 38
    assert stock.get("ARROZ-5KG")["reserved"] == 0


# -- Fallo de envío con servicios reales --------------------------------------
# Comportamiento documentado de la oleada 2 (ver ADR-0039): el
# agregado prohíbe cancelar desde ``confirmed``; la compensación se
# detiene en cancel_order ANTES de reembolsar, la saga queda en
# ``failed`` y el pedido (pagado y confirmado) queda pendiente de
# decisión humana. NO se cambia el agregado para "arreglarlo":
# reembolsar a ciegas movería el dinero sin deshacer el resto, y
# fingir una cancelación que el agregado no permite sería mentir
# sobre el resultado de la saga.


def test_ship_failure_with_real_services_needs_human_decision(store):
    """Fallo de envío con servicios reales: saga ``failed``, pedido
    pagado+confirmado, sin reembolso; el humano decide (aquí:
    enviarlo a mano con el servicio, que es el camino diseñado)."""
    real = RetailSagaServices(store).as_dict()

    def _failing_ship(order):
        raise SagaError("transportista caído")

    orch = SagaOrchestrator(
        store, InMemoryBus(), dict(real, ship_order=_failing_ship)
    )
    saga_id = orch.start(_order())
    final = orch.run(saga_id)

    assert final["status"] == "failed"
    assert final["failed_step"] == "ship_order"
    assert "cancel_order" in final["error"]
    assert final["compensations_done"] == []
    # El dinero NO se movió: ningún reembolso sin el resto de la
    # deshecha.
    assert _count(store, PAYMENT_REFUNDED, "order-1") == 0
    assert _count(store, PAYMENT_RECEIVED, "order-1") == 1
    assert _order_status(store) == "confirmed"
    # El stock sigue reservado (el envío no confirmó la venta).
    stock = _stock(store)
    assert stock.get("ARROZ-5KG")["available"] == 38
    assert stock.get("ARROZ-5KG")["reserved"] == 2

    # La decisión humana: el pedido sigue siendo enviable por el
    # servicio (confirmed -> shipped) y el envío confirma el stock.
    service = RetailService(store, InMemoryBus())
    shipped = service.ship_order("order-1")
    assert shipped["status"] == "shipped"
    assert shipped["tracking"].startswith("TRK-")
    assert _order_status(store) == "shipped"
    stock = _stock(store)
    assert stock.get("ARROZ-5KG")["available"] == 38
    assert stock.get("ARROZ-5KG")["reserved"] == 0


# -- Gateway de punta a punta: ledger de auditoría ---------------------------
# El flujo gateway -> retail-mcp ya existe en
# tests/test_retail_gateway.py (pin, políticas, aprobación de
# enviar_pedido); aquí solo se comprueba lo que ese archivo no
# cubre: que crear_pedido por /mcp deja entradas en el ledger de
# auditoría del tenant, con la cadena íntegra.

MOCK_PATH = Path(__file__).resolve().parent.parent / "mock-mcp" / "main.py"
RETAIL_MCP_PATH = Path(__file__).resolve().parent.parent / "retail-mcp" / "main.py"
POLICIES_PATH = Path(__file__).resolve().parent.parent / "policies" / "acme-v1.yaml"

client = TestClient(app)

TENANT = "acme"
AGENT = "agente-ventas"
INTERNAL_TOKEN = "test-internal-token"
ITEMS_ARROZ_2 = [{"sku": "ARROZ-5KG", "qty": 2}]


def _load_module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


mock_mcp = _load_module("agentguard_mock_mcp_integration", MOCK_PATH)


@pytest.fixture(scope="module")
def retail_mcp(tmp_path_factory):
    """Carga retail-mcp/main.py una vez (app de módulo con tmp db)."""
    db = tmp_path_factory.mktemp("retail-mcp-integration") / "retail.db"
    old = {
        key: os.environ.get(key)
        for key in ("RETAIL_DB_PATH", "RETAIL_INTERNAL_TOKEN")
    }
    os.environ["RETAIL_DB_PATH"] = str(db)
    os.environ["RETAIL_INTERNAL_TOKEN"] = INTERNAL_TOKEN
    try:
        yield _load_module("agentguard_retail_mcp_integration", RETAIL_MCP_PATH)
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
    """Retail-mcp vivo en un puerto efímero + entorno del gateway."""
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

    async def fake_post_to_mock(payload: dict) -> dict:
        response = await mock_mcp.mcp(payload)
        return json.loads(response.body.decode("utf-8"))

    monkeypatch.setattr("gateway.main._post_to_mock", fake_post_to_mock)


def _token(agent_id=AGENT, tenant=TENANT, scopes=None):
    body = {"agent_id": agent_id, "tenant": tenant}
    if scopes is not None:
        body["scopes"] = scopes
    response = client.post("/auth/token", json=body)
    assert response.status_code == 200, response.text
    return response.json()["access_token"]


def _rpc_call(tool_name, arguments, request_id=1):
    return client.post(
        "/mcp",
        json={
            "jsonrpc": "2.0",
            "id": request_id,
            "method": "tools/call",
            "params": {"name": tool_name, "arguments": arguments},
        },
        headers={"Authorization": f"Bearer {_token()}"},
    )


def test_gateway_crear_pedido_leaves_audit_ledger_entries(
    gateway_env, live_retail
):
    """crear_pedido por /mcp deja entradas en el ledger del tenant
    acme (token, auth, decisión, ejecución en sandbox) y la cadena
    queda íntegra."""
    response = _rpc_call(
        "crear_pedido", {"items": ITEMS_ARROZ_2, "customer": "Ana"}
    )
    assert response.status_code == 200, response.text
    assert response.json()["result"]["status"] == "notified"

    entries = get_ledger().read_entries(TENANT)
    assert entries, "el ledger del tenant está vacío tras crear_pedido"
    decisions = [e["decision"] for e in entries]
    assert "token_issued" in decisions
    assert "auth_ok" in decisions
    assert "sandbox_executed" in decisions

    executed = [
        e for e in entries if e["decision"] == "sandbox_executed"
    ]
    assert len(executed) == 1
    assert executed[0]["action"] == "crear_pedido"
    assert executed[0]["tenant"] == TENANT
    assert executed[0]["agent_id"] == AGENT
    assert executed[0]["trace_id"]

    # La cadena está íntegra (hashes y prev_hash encadenados).
    assert get_ledger().verify_chain(TENANT) == []
