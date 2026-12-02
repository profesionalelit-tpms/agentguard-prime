"""Tests del orquestador de saga durable (Fase 7).

Cubre el camino feliz, la compensación por fallo de cobro, el orden
LIFO de las compensaciones, el reintento de cobro, la idempotencia
de ``run`` y de los servicios, la reanudación tras una caída
simulada y la revisión manual cuando el envío ya salió. La base
sqlite vive en ``tmp_path``: nunca se escribe en el repo.
"""

import pytest

from retail import EventStore, OrderProjection, StockProjection, seed_store
from retail.bus import InMemoryBus
from retail.events import (
    ORDER_CANCELLED,
    ORDER_PLACED,
    PAYMENT_FAILED,
    PAYMENT_RECEIVED,
    PAYMENT_REFUNDED,
    SAGA_COMPENSATED,
    SAGA_STARTED,
    SAGA_STEP_COMPLETED,
    STOCK_COMMITTED,
    STOCK_RELEASED,
    STOCK_RESERVED,
)
from retail.saga import (
    PaymentError,
    RetailSagaServices,
    SagaError,
    SagaOrchestrator,
)

ITEMS = [
    {"sku": "ARROZ-5KG", "qty": 2, "price_cents": 2850},
    {"sku": "ACEITE-1L", "qty": 1, "price_cents": 1200},
]
TOTAL = 2 * 2850 + 1200


def _order(order_id="order-1", fail_payment=False, **overrides):
    order = {
        "order_id": order_id,
        "tenant": "acme",
        "customer": "Cliente 1",
        "items": [dict(item) for item in ITEMS],
        "total_cents": TOTAL,
        "fail_payment": fail_payment,
    }
    order.update(overrides)
    return order


@pytest.fixture
def store(tmp_path):
    s = EventStore(tmp_path / "saga.db")
    seed_store(s)
    yield s
    s.close()


def _services(store, **overrides):
    services = RetailSagaServices(store).as_dict()
    services.update(overrides)
    return services


def _orchestrator(store, **overrides):
    return SagaOrchestrator(store, InMemoryBus(), _services(store, **overrides))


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


# -- Camino feliz ---------------------------------------------------------


def test_happy_path_completes_all_five_steps(store):
    orch = _orchestrator(store)
    saga_id = orch.start(_order())
    final = orch.run(saga_id)

    assert final["status"] == "completed"
    assert final["completed_steps"] == SagaOrchestrator.STEPS
    assert final["compensations_done"] == []
    assert final["error"] is None
    assert final["attempts"] == 5
    assert final["current_step"] is None

    # Eventos en el log: inicio + un completado por paso.
    assert _count(store, SAGA_STARTED) == 1
    assert _count(store, SAGA_STEP_COMPLETED) == 5
    assert _count(store, ORDER_PLACED, "order-1") == 1
    assert _count(store, PAYMENT_RECEIVED, "order-1") == 1

    # Pedido avisado, con pago y tracking.
    projection = OrderProjection()
    projection.rebuild(store)
    order = projection.get("order-1")
    assert order["status"] == "notified"
    assert order["payment_ref"] == "PAY-ORDER-1"
    assert order["tracking"] == "TRK-ORDER-1"

    # Stock final: disponible descontado una sola vez, reservado a 0.
    # Los espejos por SKU existen en el log pero la proyección los
    # cuenta una sola vez (regla de StockProjection).
    assert _count(store, STOCK_RESERVED, "stock:ARROZ-5KG") == 1
    assert _count(store, STOCK_COMMITTED, "stock:ARROZ-5KG") == 1
    stock = _stock(store)
    assert stock.get("ARROZ-5KG") == {
        "available": 38,
        "reserved": 0,
        "price_cents": 2850,
        "name": "Arroz extra 5 kg",
    }
    assert stock.get("ACEITE-1L")["available"] == 29
    assert stock.get("ACEITE-1L")["reserved"] == 0


# -- Fallo de cobro -------------------------------------------------------


def test_charge_failure_compensates_and_frees_stock(store):
    orch = _orchestrator(store)
    saga_id = orch.start(_order(fail_payment=True))
    final = orch.run(saga_id)

    assert final["status"] == "compensated"
    assert final["failed_step"] == "charge"
    assert final["error"].startswith("charge:")
    assert final["completed_steps"] == ["reserve_stock"]
    assert final["compensations_done"] == ["release_stock"]
    assert _count(store, SAGA_COMPENSATED) == 1

    # El pedido queda en payment_failed (estado de reintento, no
    # cancelado) y el stock vuelve a su sitio.
    assert _order_status(store) == "payment_failed"
    assert _count(store, PAYMENT_FAILED, "order-1") == 1
    assert _count(store, PAYMENT_RECEIVED, "order-1") == 0
    stock = _stock(store)
    assert stock.get("ARROZ-5KG")["available"] == 40
    assert stock.get("ARROZ-5KG")["reserved"] == 0
    assert stock.get("ACEITE-1L")["available"] == 30
    assert stock.get("ACEITE-1L")["reserved"] == 0


def test_confirm_failure_compensates_refund_and_frees_stock(store):
    """Fallo de confirmación (ADR-0045): la saga compensada deja
    el dinero devuelto Y el stock libre.

    La compensación LIFO es refund + release_stock; como refund
    corre antes, cuando release_stock ve el pedido `paid` ya hay
    un PaymentRefunded en el historial y la reserva se libera
    sola. El pedido queda `paid` + reembolsado (el estado no
    cambia al liberar) y el stock vuelve a su sitio.
    """

    def _failing_confirm(order):
        raise SagaError("confirmación rechazada")

    orch = _orchestrator(store, confirm_order=_failing_confirm)
    saga_id = orch.start(_order())
    final = orch.run(saga_id)

    assert final["status"] == "compensated"
    assert final["failed_step"] == "confirm_order"
    assert final["completed_steps"] == ["reserve_stock", "charge"]
    assert final["compensations_done"] == ["refund", "release_stock"]
    assert _count(store, SAGA_COMPENSATED) == 1

    assert _order_status(store) == "paid"
    assert _count(store, PAYMENT_REFUNDED, "order-1") == 1
    assert _count(store, STOCK_RELEASED, "order-1") == 1
    stock = _stock(store)
    assert stock.get("ARROZ-5KG")["available"] == 40
    assert stock.get("ARROZ-5KG")["reserved"] == 0
    assert stock.get("ACEITE-1L")["available"] == 30
    assert stock.get("ACEITE-1L")["reserved"] == 0

    # Idempotencia: volver a liberar no duplica el StockReleased.
    RetailSagaServices(store).release_stock(_order())
    assert _count(store, STOCK_RELEASED, "order-1") == 1


def test_release_stock_paid_without_refund_is_noop(store):
    """Pedido `paid` SIN reembolso: release_stock no toca el stock.

    El pedido pagado aún se puede enviar; liberar su reserva por
    programa dejaría el envío sin stock. Solo el reembolso
    habilita la liberación (ADR-0045).
    """
    services = RetailSagaServices(store)
    order = _order()
    _orchestrator(store).start(order)  # crea el pedido (OrderPlaced)
    services.reserve_stock(order)
    services.charge(order)
    assert _order_status(store) == "paid"

    services.release_stock(order)

    assert _count(store, STOCK_RELEASED, "order-1") == 0
    assert _count(store, PAYMENT_REFUNDED, "order-1") == 0
    stock = _stock(store)
    assert stock.get("ARROZ-5KG")["available"] == 38
    assert stock.get("ARROZ-5KG")["reserved"] == 2
    assert stock.get("ACEITE-1L")["available"] == 29
    assert stock.get("ACEITE-1L")["reserved"] == 1


def test_stock_insufficient_compensates_without_reserving(store):
    orch = _orchestrator(store)
    huge = _order(
        items=[{"sku": "ARROZ-5KG", "qty": 999, "price_cents": 2850}],
        total_cents=999 * 2850,
    )
    saga_id = orch.start(huge)
    final = orch.run(saga_id)

    assert final["status"] == "compensated"
    assert final["failed_step"] == "reserve_stock"
    assert "stock insuficiente" in final["error"]
    assert final["completed_steps"] == []
    assert final["compensations_done"] == []
    assert _order_status(store) == "created"
    assert _count(store, STOCK_RESERVED, "order-1") == 0
    assert _stock(store).get("ARROZ-5KG")["available"] == 40


# -- Compensaciones LIFO --------------------------------------------------


def _recording_services(calls, fail_step=None, fail_exc=None):
    """Servicios de mentira que solo registran cada llamada."""

    def _make(name, result=None):
        def fn(order):
            calls.append(name)
            if name == fail_step:
                raise fail_exc
            return result

        return fn

    return {
        "reserve_stock": _make("reserve_stock"),
        "charge": _make("charge"),
        "confirm_order": _make("confirm_order"),
        "ship_order": _make("ship_order", result="TRK-ORDER-1"),
        "notify_customer": _make("notify_customer"),
        "release_stock": _make("release_stock"),
        "refund": _make("refund"),
        "cancel_order": _make("cancel_order"),
        "cancel_shipment": _make("cancel_shipment", result=True),
    }


def test_ship_failure_compensates_lifo(store):
    calls = []
    services = _recording_services(
        calls,
        fail_step="ship_order",
        fail_exc=SagaError("transportista caído"),
    )
    orch = SagaOrchestrator(store, InMemoryBus(), services)
    saga_id = orch.start(_order())
    final = orch.run(saga_id)

    assert final["status"] == "compensated"
    assert final["failed_step"] == "ship_order"
    assert final["compensations_done"] == [
        "cancel_order",
        "refund",
        "release_stock",
    ]
    # Pasos en orden, luego compensaciones en orden inverso.
    assert calls == [
        "reserve_stock",
        "charge",
        "confirm_order",
        "ship_order",
        "cancel_order",
        "refund",
        "release_stock",
    ]


def test_ship_failure_with_real_services_ends_failed(store):
    """Con los servicios reales el pedido confirmado no se puede
    cancelar (el agregado lo prohíbe), así que la compensación
    falla en cancel_order y la saga queda en failed SIN reembolsar:
    el dinero no se mueve sin el resto de la deshecha. Un humano
    decide (p. ej. enviar el pedido, que sigue pagado y confirmado).
    """
    orch = _orchestrator(
        store, ship_order=_failing_step("ship_order", "transportista caído")
    )
    saga_id = orch.start(_order())
    final = orch.run(saga_id)

    assert final["status"] == "failed"
    assert "cancel_order" in final["error"]
    assert final["compensations_done"] == []
    assert _count(store, PAYMENT_REFUNDED, "order-1") == 0
    assert _order_status(store) == "confirmed"


def _failing_step(name, message):
    def fn(order):
        raise SagaError(message)

    return fn


def test_notify_failure_after_ship_needs_manual_review(store):
    """Si el aviso falla tras el envío, cancel_shipment devuelve
    False (el pedido ya salió) y la saga queda en
    needs_manual_review: la compensación se detiene y NO se
    reembolsa un pedido en camino."""
    orch = _orchestrator(
        store, notify_customer=_failing_step("notify_customer", "SMS caído")
    )
    saga_id = orch.start(_order())
    final = orch.run(saga_id)

    assert final["status"] == "needs_manual_review"
    assert final["failed_step"] == "notify_customer"
    assert "cancel_shipment" in final["error"]
    assert final["compensations_done"] == []
    assert _order_status(store) == "shipped"
    assert _count(store, PAYMENT_REFUNDED, "order-1") == 0
    # El envío se confirmó: stock descontado, reservado a 0.
    stock = _stock(store)
    assert stock.get("ARROZ-5KG") == {
        "available": 38,
        "reserved": 0,
        "price_cents": 2850,
        "name": "Arroz extra 5 kg",
    }


# -- Reintento de cobro ---------------------------------------------------


def test_payment_retry_after_payment_failed(store):
    services = RetailSagaServices(store)
    orch = _orchestrator(store)
    order = _order(fail_payment=True)
    saga_id = orch.start(order)
    assert orch.run(saga_id)["status"] == "compensated"

    # Un segundo intento fallido no duplica el PaymentFailed.
    with pytest.raises(PaymentError):
        services.charge(order)
    assert _count(store, PAYMENT_FAILED, "order-1") == 1

    # Con el flag apagado, el cobro desde payment_failed funciona.
    services.charge({**order, "fail_payment": False})
    assert _order_status(store) == "paid"
    assert _count(store, PAYMENT_FAILED, "order-1") == 1
    assert _count(store, PAYMENT_RECEIVED, "order-1") == 1


# -- Idempotencia ---------------------------------------------------------


def test_run_twice_does_not_duplicate_steps_or_events(store):
    orch = _orchestrator(store)
    saga_id = orch.start(_order())
    final1 = orch.run(saga_id)
    n_events = len(store.all_events())
    final2 = orch.run(saga_id)

    assert final1 == final2
    assert final2["status"] == "completed"
    assert len(store.all_events()) == n_events
    assert _count(store, SAGA_STEP_COMPLETED) == 5
    assert _count(store, STOCK_RESERVED, "order-1") == 1
    assert _count(store, STOCK_COMMITTED, "order-1") == 1


def test_start_with_same_idempotency_key_returns_same_saga(store):
    orch = _orchestrator(store)
    saga_id = orch.start(_order(), idempotency_key="key-1")
    assert orch.run(saga_id)["status"] == "completed"

    # Reintento tras terminar: misma saga, sin duplicar el pedido.
    assert orch.start(_order(), idempotency_key="key-1") == saga_id
    assert _count(store, ORDER_PLACED, "order-1") == 1
    assert _count(store, SAGA_STARTED) == 1


def test_start_returns_running_saga_for_same_order(store):
    orch = _orchestrator(store)
    saga_id = orch.start(_order())
    assert orch.start(_order()) == saga_id
    assert _count(store, ORDER_PLACED, "order-1") == 1


def test_release_stock_is_idempotent(store):
    services = RetailSagaServices(store)
    orch = _orchestrator(store)
    order = _order()
    orch.start(order)
    services.reserve_stock(order)
    services.release_stock(order)
    services.release_stock(order)  # segunda vez: no-op

    assert _count(store, STOCK_RELEASED, "order-1") == 1
    assert _count(store, STOCK_RELEASED, "stock:ARROZ-5KG") == 1
    stock = _stock(store)
    assert stock.get("ARROZ-5KG")["available"] == 40
    assert stock.get("ARROZ-5KG")["reserved"] == 0


def test_refund_is_idempotent(store):
    services = RetailSagaServices(store)
    orch = _orchestrator(store)
    order = _order()
    orch.start(order)
    services.reserve_stock(order)
    services.charge(order)
    services.refund(order)
    services.refund(order)  # segunda vez: no-op

    assert _count(store, PAYMENT_REFUNDED, "order-1") == 1


def test_refund_without_payment_fails(store):
    services = RetailSagaServices(store)
    orch = _orchestrator(store)
    order = _order()
    orch.start(order)
    with pytest.raises(SagaError, match="no hay pago que reembolsar"):
        services.refund(order)


# -- Caída y reanudación --------------------------------------------------


class SimulatedCrash(BaseException):
    """Caída dura: BaseException, no la captura el orquestador
    (como un kill del proceso a mitad de la saga)."""


def test_crash_resume_does_not_reexecute_completed_steps(store):
    real = RetailSagaServices(store).as_dict()
    calls = {"confirm": 0}

    def _crashing_confirm(order):
        calls["confirm"] += 1
        if calls["confirm"] == 1:
            raise SimulatedCrash("caída en confirm_order")
        return real["confirm_order"](order)

    crashing = dict(real, confirm_order=_crashing_confirm)
    orch1 = SagaOrchestrator(store, InMemoryBus(), crashing)
    saga_id = orch1.start(_order())
    with pytest.raises(SimulatedCrash):
        orch1.run(saga_id)

    # Estado persistido antes del paso que se cayó.
    crashed = orch1.get(saga_id)
    assert crashed["status"] == "running"
    assert crashed["completed_steps"] == ["reserve_stock", "charge"]
    assert crashed["current_step"] == "confirm_order"
    assert crashed["attempts"] == 3

    # Nueva instancia, mismo store: retoma sin repetir pasos.
    orch2 = _orchestrator(store)
    finals = orch2.resume_all()
    assert [final["saga_id"] for final in finals] == [saga_id]
    assert finals[0]["status"] == "completed"
    assert finals[0]["attempts"] == 6  # 3 antes + 3 tras la caída
    assert finals[0]["completed_steps"] == SagaOrchestrator.STEPS

    # Cada paso aparece una sola vez en el log.
    assert _count(store, STOCK_RESERVED, "order-1") == 1
    assert _count(store, PAYMENT_RECEIVED, "order-1") == 1
    assert _count(store, ORDER_CANCELLED, "order-1") == 0
    assert _count(store, SAGA_STEP_COMPLETED) == 5
    assert _order_status(store) == "notified"
    stock = _stock(store)
    assert stock.get("ARROZ-5KG")["available"] == 38
    assert stock.get("ARROZ-5KG")["reserved"] == 0


def test_crash_during_compensation_resumes_compensation(store):
    """Caída a mitad de la compensación: la reanudación NO reintenta
    el paso fallido (failed_step persistido), sigue compensando
    desde donde quedó y no duplica la liberación."""
    real = RetailSagaServices(store).as_dict()
    calls = {"release": 0}

    def _crashing_release(order):
        calls["release"] += 1
        if calls["release"] == 1:
            raise SimulatedCrash("caída en release_stock")
        return real["release_stock"](order)

    crashing = dict(real, release_stock=_crashing_release)
    orch1 = SagaOrchestrator(store, InMemoryBus(), crashing)
    saga_id = orch1.start(_order(fail_payment=True))
    with pytest.raises(SimulatedCrash):
        orch1.run(saga_id)

    crashed = orch1.get(saga_id)
    assert crashed["status"] == "running"
    assert crashed["failed_step"] == "charge"
    assert crashed["compensations_done"] == []
    assert _count(store, STOCK_RELEASED, "order-1") == 0

    orch2 = _orchestrator(store)
    finals = orch2.resume_all()
    assert finals[0]["status"] == "compensated"
    assert finals[0]["failed_step"] == "charge"
    assert finals[0]["compensations_done"] == ["release_stock"]
    assert _count(store, STOCK_RELEASED, "order-1") == 1
    assert _count(store, SAGA_COMPENSATED) == 1
    stock = _stock(store)
    assert stock.get("ARROZ-5KG")["available"] == 40
    assert stock.get("ARROZ-5KG")["reserved"] == 0


def test_resume_all_with_nothing_running_returns_empty(store):
    orch = _orchestrator(store)
    assert orch.resume_all() == []


# -- Lectura y cableado ---------------------------------------------------


def test_get_returns_none_for_unknown_saga(store):
    assert _orchestrator(store).get("saga-inexistente") is None


def test_run_unknown_saga_raises(store):
    with pytest.raises(SagaError, match="saga desconocida"):
        _orchestrator(store).run("saga-inexistente")


def test_services_as_dict_covers_all_steps_and_compensations(store):
    services = RetailSagaServices(store).as_dict()
    assert set(services) == set(SagaOrchestrator.STEPS) | set(
        SagaOrchestrator.COMPENSATIONS.values()
    )


def test_orchestrator_rejects_missing_services(store):
    with pytest.raises(ValueError, match="faltan servicios"):
        SagaOrchestrator(store, InMemoryBus(), {"charge": lambda o: None})
