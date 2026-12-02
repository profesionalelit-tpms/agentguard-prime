"""Tests del agregado de pedido y de los upcasters (Fase 7).

Cubre la máquina de estados completa (transiciones válidas y cada
inválida), el replay con y sin snapshot, y la migración v1 -> v2.
"""

import pytest

from retail import EventStore, InvalidTransition, OrderAggregate
from retail.events import ORDER_PLACED, STOCK_SEEDED
from retail.upcasters import upcast

ITEMS = [
    {"sku": "ARROZ-5KG", "qty": 2, "price_cents": 2850},
    {"sku": "ACEITE-1L", "qty": 1, "price_cents": 1200},
]
TOTAL = 2 * 2850 + 1200


def _event(seq, type, data=None, version=1, aggregate_id="order-1"):
    return {
        "event_id": f"evt-{seq}-{type}",
        "aggregate_id": aggregate_id,
        "tenant": "acme",
        "seq": seq,
        "type": type,
        "version": version,
        "data": data or {},
        "occurred_at": "2026-12-02T00:00:00+00:00",
        "idempotency_key": None,
    }


def _placed(seq=1, version=2):
    return _event(
        seq,
        ORDER_PLACED,
        {
            "order_id": "order-1",
            "tenant": "acme",
            "items": ITEMS,
            "total_cents": TOTAL,
            "currency": "PEN",
        },
        version=version,
    )


def agg_at(status):
    """Agregado reconstruido por replay en el estado pedido."""
    events = [_placed()]
    path = {
        "created": [],
        "stock_reserved": ["StockReserved"],
        "paid": ["StockReserved", "PaymentReceived"],
        "confirmed": ["StockReserved", "PaymentReceived", "OrderConfirmed"],
        "shipped": [
            "StockReserved",
            "PaymentReceived",
            "OrderConfirmed",
            "OrderShipped",
        ],
        "notified": [
            "StockReserved",
            "PaymentReceived",
            "OrderConfirmed",
            "OrderShipped",
            "OrderNotified",
        ],
        "payment_failed": ["StockReserved", "PaymentFailed"],
        "cancelled": ["OrderCancelled"],
    }[status]
    for i, type in enumerate(path, start=2):
        data = {"order_id": "order-1"}
        if type == "StockReserved":
            data["items"] = [{"sku": "ARROZ-5KG", "qty": 2}]
        if type == "PaymentReceived":
            data["payment_ref"] = "pay-1"
        if type == "OrderShipped":
            data["tracking"] = "TRK-1"
        events.append(_event(i, type, data))
    return OrderAggregate.replay(events)


# -- Creación -----------------------------------------------------------


def test_create_emits_order_placed_v2_with_currency():
    event = OrderAggregate.create("order-1", "acme", ITEMS, TOTAL)
    assert event.type == ORDER_PLACED
    assert event.seq == 1
    assert event.version == 2
    assert event.data["currency"] == "PEN"
    assert event.data["total_cents"] == TOTAL
    assert event.aggregate_id == "order-1"


def test_create_rejects_empty_items_or_bad_item():
    with pytest.raises(ValueError):
        OrderAggregate.create("order-1", "acme", [], 0)
    with pytest.raises(ValueError):
        OrderAggregate.create("order-1", "acme", [{"sku": "X"}], 0)
    with pytest.raises(ValueError):
        OrderAggregate.create(
            "order-1", "acme", [{"sku": "X", "qty": 0, "price_cents": 1}], 0
        )
    with pytest.raises(ValueError):
        OrderAggregate.create(
            "order-1", "acme", [{"sku": "X", "qty": 1, "price_cents": 1}], -5
        )


def test_replay_empty_aggregate_has_no_order():
    agg = OrderAggregate.replay([])
    assert agg.order_id is None
    assert agg.status == ""
    assert agg.seq == 0


# -- Camino feliz -------------------------------------------------------


def test_happy_path_full_lifecycle():
    agg = OrderAggregate.replay([_placed()])
    assert agg.status == "created"
    assert agg.total_cents == TOTAL

    ev = agg.reserve_stock()
    assert ev.type == "StockReserved" and ev.seq == 2
    assert ev.data["items"] == [
        {"sku": "ARROZ-5KG", "qty": 2},
        {"sku": "ACEITE-1L", "qty": 1},
    ]
    agg.apply(ev)
    assert agg.status == "stock_reserved"

    ev = agg.receive_payment("pay-123")
    assert ev.type == "PaymentReceived" and ev.seq == 3
    agg.apply(ev)
    assert agg.status == "paid" and agg.payment_ref == "pay-123"

    agg.apply(agg.confirm())
    assert agg.status == "confirmed"

    ev = agg.ship("TRK-999")
    agg.apply(ev)
    assert agg.status == "shipped" and agg.tracking == "TRK-999"

    agg.apply(agg.notify())
    assert agg.status == "notified" and agg.seq == 6


def test_full_lifecycle_through_store_with_expected_seq(tmp_path):
    """El flujo real: método -> append con expected_seq -> apply."""
    store = EventStore(tmp_path / "s.db")
    try:
        created = OrderAggregate.create("order-1", "acme", ITEMS, TOTAL)
        agg = OrderAggregate.replay(
            [store.append(created.aggregate_id, created.type, created.data,
                          version=created.version)]
        )
        # Los pasos se generan DENTRO del bucle: cada método valida
        # contra el estado actual, y los métodos no mutan el agregado
        # (eso lo hace apply tras appendear), así que una tupla
        # evaluada de golpe llamaría a receive_payment() en "created".
        steps = [
            lambda: agg.reserve_stock(),
            lambda: agg.receive_payment("pay-1"),
            lambda: agg.confirm(),
            lambda: agg.ship("TRK-1"),
            lambda: agg.notify(),
        ]
        for make_step in steps:
            step = make_step()
            stored = store.append(
                step.aggregate_id, step.type, step.data,
                version=step.version, expected_seq=agg.seq,
            )
            assert stored.seq == step.seq
            agg.apply(stored)
        assert agg.status == "notified"
        assert len(store.load("order-1")) == 6
    finally:
        store.close()


# -- Transiciones inválidas ----------------------------------------------


@pytest.mark.parametrize(
    "status,method,kwargs",
    [
        ("created", "receive_payment", {"payment_ref": "p"}),
        ("created", "fail_payment", {"reason": "x"}),
        ("created", "release_stock", {"reason": "x"}),
        ("created", "confirm", {}),
        ("created", "ship", {"tracking": "t"}),
        ("created", "notify", {}),
        ("stock_reserved", "reserve_stock", {}),
        ("stock_reserved", "confirm", {}),
        ("stock_reserved", "ship", {"tracking": "t"}),
        ("stock_reserved", "notify", {}),
        ("payment_failed", "reserve_stock", {}),
        ("payment_failed", "fail_payment", {"reason": "x"}),
        ("payment_failed", "confirm", {}),
        ("payment_failed", "ship", {"tracking": "t"}),
        ("payment_failed", "notify", {}),
        ("paid", "reserve_stock", {}),
        ("paid", "receive_payment", {"payment_ref": "p"}),
        ("paid", "fail_payment", {"reason": "x"}),
        ("paid", "ship", {"tracking": "t"}),
        ("paid", "notify", {}),
        ("paid", "cancel", {"reason": "x"}),
        ("confirmed", "reserve_stock", {}),
        ("confirmed", "release_stock", {"reason": "x"}),
        ("confirmed", "receive_payment", {"payment_ref": "p"}),
        ("confirmed", "fail_payment", {"reason": "x"}),
        ("confirmed", "confirm", {}),
        ("confirmed", "notify", {}),
        ("confirmed", "cancel", {"reason": "x"}),
        ("shipped", "reserve_stock", {}),
        ("shipped", "release_stock", {"reason": "x"}),
        ("shipped", "receive_payment", {"payment_ref": "p"}),
        ("shipped", "fail_payment", {"reason": "x"}),
        ("shipped", "confirm", {}),
        ("shipped", "ship", {"tracking": "t"}),
        ("shipped", "cancel", {"reason": "x"}),
        ("notified", "reserve_stock", {}),
        ("notified", "release_stock", {"reason": "x"}),
        ("notified", "receive_payment", {"payment_ref": "p"}),
        ("notified", "fail_payment", {"reason": "x"}),
        ("notified", "confirm", {}),
        ("notified", "ship", {"tracking": "t"}),
        ("notified", "notify", {}),
        ("notified", "cancel", {"reason": "x"}),
        ("cancelled", "reserve_stock", {}),
        ("cancelled", "release_stock", {"reason": "x"}),
        ("cancelled", "receive_payment", {"payment_ref": "p"}),
        ("cancelled", "fail_payment", {"reason": "x"}),
        ("cancelled", "confirm", {}),
        ("cancelled", "ship", {"tracking": "t"}),
        ("cancelled", "notify", {}),
        ("cancelled", "cancel", {"reason": "x"}),
    ],
)
def test_invalid_transitions_raise(status, method, kwargs):
    agg = agg_at(status)
    with pytest.raises(InvalidTransition):
        getattr(agg, method)(**kwargs)


# -- Pago fallido, cancelación y liberación ------------------------------


def test_fail_payment_then_retry_payment():
    agg = agg_at("stock_reserved")
    agg.apply(agg.fail_payment("tarjeta rechazada"))
    assert agg.status == "payment_failed"
    # Reintento: desde payment_failed se puede volver a cobrar.
    agg.apply(agg.receive_payment("pay-retry"))
    assert agg.status == "paid"


@pytest.mark.parametrize("status", ["created", "stock_reserved", "payment_failed"])
def test_cancel_from_each_allowed_state(status):
    agg = agg_at(status)
    agg.apply(agg.cancel("cliente lo pidió"))
    assert agg.status == "cancelled"


@pytest.mark.parametrize(
    "status", ["stock_reserved", "payment_failed", "paid"]
)
def test_release_stock_keeps_order_status(status):
    agg = agg_at(status)
    agg.apply(agg.release_stock("cancelación"))
    assert agg.status == status  # liberar toca el stock, no el pedido


def test_paid_refunded_stays_paid_never_cancelled():
    """Pedido `paid` + reembolsado se queda en `paid` (ADR-0045, Fase 9).

    El reembolso es constancia en el historial, no un cambio de
    estado: ni el ``PaymentRefunded`` ni el ``StockReleased``
    posterior mueven el ``status``, y ``cancel()`` desde ``paid``
    sigue siendo inválido. La URL retail-mcp en Compose
    (``http://retail-mcp:8082``) es la definitiva para el
    laboratorio (ADR-0045).
    """
    agg = agg_at("paid")
    agg.apply(
        _event(
            4, "PaymentRefunded",
            {
                "order_id": "order-1",
                "payment_ref": "pay-1",
                "amount_cents": TOTAL,
            },
        )
    )
    assert agg.status == "paid"
    agg.apply(agg.release_stock("reembolso"))
    assert agg.status == "paid"
    with pytest.raises(InvalidTransition):
        agg.cancel("reembolsado")
    assert agg.status == "paid"


def test_apply_same_event_twice_is_idempotent():
    agg = agg_at("created")
    ev = agg.reserve_stock()
    agg.apply(ev)
    agg.apply(ev)
    assert agg.status == "stock_reserved" and agg.seq == 2


# -- Upcasters ------------------------------------------------------------


def test_upcast_order_placed_v1_adds_currency():
    event = _placed(version=1)
    del event["data"]["currency"]
    migrated = upcast(event)
    assert migrated["version"] == 2
    assert migrated["data"]["currency"] == "PEN"
    assert event["version"] == 1  # no muta el original
    # El agregado pliega el v1 como si fuera v2.
    agg = OrderAggregate.replay([event])
    assert agg.status == "created" and agg.total_cents == TOTAL


def test_upcast_order_placed_v1_keeps_existing_currency():
    event = _placed(version=1)
    event["data"]["currency"] = "USD"
    assert upcast(event)["data"]["currency"] == "USD"


def test_upcast_stock_seeded_v1_adds_name_from_sku():
    event = _event(
        1, STOCK_SEEDED, {"sku": "ARROZ-5KG", "price_cents": 2850, "stock": 40},
        version=1,
    )
    migrated = upcast(event)
    assert migrated["version"] == 2
    assert migrated["data"]["name"] == "Arroz 5kg"


def test_upcast_v2_passthrough_and_unknown_type_passthrough():
    assert upcast(_placed(version=2))["version"] == 2
    other = _event(1, "SagaStarted", {"saga_id": "s1"}, version=1)
    assert upcast(other) == other


def test_upcast_unknown_version_raises():
    with pytest.raises(ValueError):
        upcast(_placed(version=99))
    with pytest.raises(ValueError):
        upcast(_event(1, STOCK_SEEDED, {"sku": "X"}, version=3))


# -- Snapshots y replay parcial -------------------------------------------


def test_load_with_snapshot_replays_only_after_snapshot(tmp_path):
    store = EventStore(tmp_path / "s.db")
    try:
        store.append("order-1", ORDER_PLACED, _placed()["data"], version=2)
        store.append("order-1", "StockReserved", {"order_id": "order-1"})
        # Snapshot en seq 2 (stock_reserved) y un evento posterior.
        snap_agg = OrderAggregate.replay(store.load("order-1"))
        store.save_snapshot("order-1", 2, snap_agg.to_state())
        store.append("order-1", "PaymentReceived",
                     {"order_id": "order-1", "payment_ref": "pay-1"})
        store.append("order-1", "OrderConfirmed", {"order_id": "order-1"})

        loaded = OrderAggregate.load_with_snapshot(store, "order-1")
        assert loaded.status == "confirmed"
        assert loaded.seq == 4
        assert loaded.payment_ref == "pay-1"
        # Igual que el replay completo desde cero.
        full = OrderAggregate.replay(store.load("order-1"))
        assert (loaded.status, loaded.seq, loaded.payment_ref) == (
            full.status, full.seq, full.payment_ref,
        )
    finally:
        store.close()


def test_load_with_snapshot_ahead_of_events_uses_snapshot_as_is(tmp_path):
    store = EventStore(tmp_path / "s.db")
    try:
        store.append("order-1", ORDER_PLACED, _placed()["data"], version=2)
        # Snapshot "del futuro" (seq 99): no hay eventos después.
        store.save_snapshot(
            "order-1",
            99,
            {
                "order_id": "order-1",
                "tenant": "acme",
                "items": ITEMS,
                "total_cents": TOTAL,
                "status": "confirmed",
                "seq": 99,
                "payment_ref": "pay-1",
                "tracking": None,
            },
        )
        loaded = OrderAggregate.load_with_snapshot(store, "order-1")
        assert loaded.status == "confirmed" and loaded.seq == 99
    finally:
        store.close()


def test_load_with_snapshot_without_snapshot_replays_all(tmp_path):
    store = EventStore(tmp_path / "s.db")
    try:
        store.append("order-1", ORDER_PLACED, _placed()["data"], version=2)
        store.append("order-1", "StockReserved", {"order_id": "order-1"})
        loaded = OrderAggregate.load_with_snapshot(store, "order-1")
        assert loaded.status == "stock_reserved" and loaded.seq == 2
    finally:
        store.close()
