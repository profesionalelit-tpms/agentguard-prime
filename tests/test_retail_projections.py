"""Tests de proyecciones y siembra (Fase 7).

La proyección reconstruida desde cero debe reproducir el estado que
se fue construyendo evento a evento; la reserva, la liberación y el
commit deben mover las cantidades exactas.
"""

from retail import (
    SEED_PRODUCTS,
    EventStore,
    OrderAggregate,
    OrderProjection,
    StockProjection,
    seed_store,
)
from retail.events import STOCK_COMMITTED, STOCK_RELEASED, STOCK_RESERVED

ITEMS = [
    {"sku": "ARROZ-5KG", "qty": 2, "price_cents": 2850},
    {"sku": "ACEITE-1L", "qty": 1, "price_cents": 1200},
]
TOTAL = 2 * 2850 + 1200


def _run_order_lifecycle(store, order_id="order-1", pay=True):
    """Pedido completo (o cancelado) guardado en el store."""
    agg = OrderAggregate.replay(
        [
            store.append(
                order_id, "OrderPlaced",
                {
                    "order_id": order_id,
                    "tenant": "acme",
                    "items": ITEMS,
                    "total_cents": TOTAL,
                    "currency": "PEN",
                },
                version=2,
            )
        ]
    )
    for event in (agg.reserve_stock(),):
        agg.apply(store.append(event.aggregate_id, event.type, event.data))
    if pay:
        agg.apply(
            store.append(
                order_id,
                "PaymentReceived",
                {"order_id": order_id, "payment_ref": "pay-1"},
            )
        )
        agg.apply(store.append(order_id, "OrderConfirmed", {"order_id": order_id}))
        agg.apply(
            store.append(
                order_id, "OrderShipped",
                {"order_id": order_id, "tracking": "TRK-1"},
            )
        )
        agg.apply(store.append(order_id, "OrderNotified", {"order_id": order_id}))
    return agg


def test_seed_is_idempotent_and_returns_six():
    store = EventStore()
    assert seed_store(store) == 6
    assert seed_store(store) == 6  # re-ejecutable sin duplicar
    assert len(store.all_events()) == 6
    assert store.all_events()[0].aggregate_id == "stock:ARROZ-5KG"


def test_stock_projection_after_seed_matches_products():
    store = EventStore()
    seed_store(store)
    projection = StockProjection()
    projection.rebuild(store)
    for product in SEED_PRODUCTS:
        level = projection.get(product["sku"])
        assert level == {
            "available": product["stock"],
            "reserved": 0,
            "price_cents": product["price_cents"],
            "name": product["name"],
        }
    assert projection.get("NO-EXISTE") is None


def test_stock_reserve_release_commit_moves_quantities():
    store = EventStore()
    seed_store(store)
    projection = StockProjection()
    projection.rebuild(store)

    # Reservar 2 de arroz y 1 de aceite (pedido order-1).
    projection.apply(
        {
            "aggregate_id": "order-1",
            "tenant": "acme",
            "seq": 2,
            "type": STOCK_RESERVED,
            "version": 1,
            "data": {
                "order_id": "order-1",
                "items": [
                    {"sku": "ARROZ-5KG", "qty": 2},
                    {"sku": "ACEITE-1L", "qty": 1},
                ],
            },
        }
    )
    assert projection.get("ARROZ-5KG")["available"] == 38
    assert projection.get("ARROZ-5KG")["reserved"] == 2
    assert projection.get("ACEITE-1L") == {
        "available": 29,
        "reserved": 1,
        "price_cents": 1200,
        "name": "Aceite vegetal 1 L",
    }

    # Liberar la reserva de arroz: vuelve a disponible.
    projection.apply(
        {
            "aggregate_id": "order-1",
            "tenant": "acme",
            "seq": 3,
            "type": STOCK_RELEASED,
            "version": 1,
            "data": {
                "order_id": "order-1",
                "items": [{"sku": "ARROZ-5KG", "qty": 2}],
            },
        }
    )
    assert projection.get("ARROZ-5KG")["available"] == 40
    assert projection.get("ARROZ-5KG")["reserved"] == 0

    # Reservar y confirmar (commit): descuenta de reservado.
    projection.apply(
        {
            "aggregate_id": "order-1",
            "tenant": "acme",
            "seq": 4,
            "type": STOCK_RESERVED,
            "version": 1,
            "data": {
                "order_id": "order-1",
                "items": [{"sku": "ARROZ-5KG", "qty": 2}],
            },
        }
    )
    projection.apply(
        {
            "aggregate_id": "order-1",
            "tenant": "acme",
            "seq": 5,
            "type": STOCK_COMMITTED,
            "version": 1,
            "data": {
                "order_id": "order-1",
                "items": [{"sku": "ARROZ-5KG", "qty": 2}],
            },
        }
    )
    assert projection.get("ARROZ-5KG") == {
        "available": 38,
        "reserved": 0,
        "price_cents": 2850,
        "name": "Arroz extra 5 kg",
    }


def test_stock_projection_accepts_single_sku_form():
    store = EventStore()
    seed_store(store)
    projection = StockProjection()
    projection.rebuild(store)
    projection.apply(
        {
            "aggregate_id": "order-1",
            "tenant": "acme",
            "seq": 7,
            "type": STOCK_RESERVED,
            "version": 1,
            "data": {"order_id": "order-1", "sku": "CAFE-200G", "qty": 3},
        }
    )
    assert projection.get("CAFE-200G")["available"] == 22
    assert projection.get("CAFE-200G")["reserved"] == 3


def test_stock_rebuild_from_zero_reproduces_incremental_state():
    store = EventStore()
    seed_store(store)
    incremental = StockProjection()
    for event in store.all_events():
        incremental.apply(event)
    _run_order_lifecycle(store)
    for event in store.all_events():
        incremental.apply(event)

    rebuilt = StockProjection()
    rebuilt.rebuild(store)
    assert rebuilt.as_dict() == incremental.as_dict()
    assert rebuilt.get("ARROZ-5KG")["available"] == 38
    assert rebuilt.get("ARROZ-5KG")["reserved"] == 2
    assert rebuilt.get("ACEITE-1L")["reserved"] == 1


def test_order_projection_lifecycle():
    store = EventStore()
    seed_store(store)
    _run_order_lifecycle(store)

    projection = OrderProjection()
    projection.rebuild(store)
    order = projection.get("order-1")
    assert order == {
        "status": "notified",
        "items": ITEMS,
        "total_cents": TOTAL,
        "tenant": "acme",
        "payment_ref": "pay-1",
        "tracking": "TRK-1",
    }
    assert projection.get("order-404") is None


def test_order_projection_ignores_stock_seed_events():
    store = EventStore()
    seed_store(store)
    projection = OrderProjection()
    projection.rebuild(store)
    assert projection.as_dict() == {}  # ningún pedido fantasma por SKU


def test_order_projection_tracks_payment_failed_and_cancelled():
    store = EventStore()
    projection = OrderProjection()
    agg = OrderAggregate.replay(
        [
            store.append(
                "order-9", "OrderPlaced",
                {
                    "order_id": "order-9",
                    "tenant": "acme",
                    "items": ITEMS,
                    "total_cents": TOTAL,
                    "currency": "PEN",
                },
                version=2,
            )
        ]
    )
    for event in store.all_events():
        projection.apply(event)
    assert projection.get("order-9")["status"] == "created"

    agg.apply(store.append("order-9", "StockReserved",
                           {"order_id": "order-9", "items": ITEMS}))
    projection.apply(store.all_events()[-1])
    assert projection.get("order-9")["status"] == "stock_reserved"

    agg.apply(store.append("order-9", "PaymentFailed",
                           {"order_id": "order-9", "reason": "sin fondos"}))
    projection.apply(store.all_events()[-1])
    assert projection.get("order-9")["status"] == "payment_failed"

    agg.apply(store.append("order-9", "OrderCancelled",
                           {"order_id": "order-9", "reason": "cliente"}))
    projection.apply(store.all_events()[-1])
    assert projection.get("order-9")["status"] == "cancelled"


def test_projection_get_returns_copies():
    store = EventStore()
    seed_store(store)
    projection = StockProjection()
    projection.rebuild(store)
    level = projection.get("ARROZ-5KG")
    level["available"] = 999
    assert projection.get("ARROZ-5KG")["available"] == 40
