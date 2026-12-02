"""Tests del bus, el relay del outbox y el consumidor con inbox (Fase 7).
"""

import pytest

from retail import (
    EventStore,
    InboxConsumer,
    InMemoryBus,
    NatsBus,
    OutboxRelay,
    subject_for,
)
from retail.events import ORDER_PLACED, STOCK_RESERVED


@pytest.fixture
def store():
    return EventStore()


def test_subject_for():
    assert subject_for("acme", "OrderPlaced") == "orders.acme.order_placed"
    assert subject_for("acme", "StockSeeded") == "orders.acme.stock_seeded"
    assert subject_for("tienda-1", "PaymentFailed") == "orders.tienda-1.payment_failed"


def test_inmemory_bus_delivers_to_exact_subject_only():
    bus = InMemoryBus()
    received_orders, received_stock = [], []
    bus.subscribe("orders.acme.order_placed", received_orders.append)
    bus.subscribe("orders.acme.stock_reserved", received_stock.append)

    bus.publish("orders.acme.order_placed", {"order_id": "o1"})
    bus.publish("orders.acme.stock_reserved", {"sku": "ARROZ-5KG"})

    assert received_orders == [{"order_id": "o1"}]
    assert received_stock == [{"sku": "ARROZ-5KG"}]
    assert bus.published == [
        ("orders.acme.order_placed", {"order_id": "o1"}),
        ("orders.acme.stock_reserved", {"sku": "ARROZ-5KG"}),
    ]


def test_inmemory_bus_records_even_without_subscribers():
    bus = InMemoryBus()
    bus.publish("orders.acme.order_placed", {"order_id": "o1"})
    assert bus.published == [("orders.acme.order_placed", {"order_id": "o1"})]


def test_nats_bus_fails_fast_without_dependency(monkeypatch):
    monkeypatch.delenv("NATS_URL", raising=False)
    bus = NatsBus()
    assert bus.url == "nats://localhost:4222"
    with pytest.raises(RuntimeError, match="nats-py no instalado"):
        bus.publish("orders.acme.order_placed", {})
    with pytest.raises(RuntimeError, match="nats-py no instalado"):
        bus.subscribe("orders.acme.order_placed", lambda p: None)


def test_nats_bus_url_from_env(monkeypatch):
    monkeypatch.setenv("NATS_URL", "nats://nats:4222")
    assert NatsBus().url == "nats://nats:4222"
    assert NatsBus("nats://otro:4222").url == "nats://otro:4222"


def test_relay_publishes_and_marks_second_relay_publishes_nothing(store):
    store.append("order-1", ORDER_PLACED, {"total_cents": 100}, idempotency_key="k1")
    store.append("order-1", STOCK_RESERVED, {"sku": "ARROZ-5KG"}, idempotency_key="k2")
    bus = InMemoryBus()
    relay = OutboxRelay(store, bus)

    assert relay.relay_once() == 2
    assert [s for s, _ in bus.published] == [
        "orders.acme.order_placed",
        "orders.acme.stock_reserved",
    ]
    assert bus.published[0][1]["data"] == {"total_cents": 100}
    assert store.outbox_pending() == []

    # Segunda pasada: nada que republicar.
    assert relay.relay_once() == 0
    assert len(bus.published) == 2


def test_relay_failure_keeps_rest_pending_for_next_pass(store):
    store.append("order-1", ORDER_PLACED, {}, idempotency_key="k1")
    store.append("order-1", STOCK_RESERVED, {}, idempotency_key="k2")
    store.append("order-2", ORDER_PLACED, {}, idempotency_key="k3")

    class FlakyBus(InMemoryBus):
        def __init__(self):
            super().__init__()
            self.calls = 0

        def publish(self, subject, payload):
            self.calls += 1
            if self.calls == 2:
                raise ConnectionError("NATS caído")
            super().publish(subject, payload)

    flaky = FlakyBus()
    relay = OutboxRelay(store, flaky)
    with pytest.raises(ConnectionError, match="NATS caído"):
        relay.relay_once()
    # Lo publicado antes del fallo quedó marcado; el resto, pendiente.
    assert len(flaky.published) == 1
    assert len(store.outbox_pending()) == 2

    # La siguiente pasada (bus sano) publica lo que faltaba.
    good_bus = InMemoryBus()
    assert OutboxRelay(store, good_bus).relay_once() == 2
    assert store.outbox_pending() == []


def test_relay_respects_limit(store):
    for i in range(3):
        store.append(f"order-{i}", ORDER_PLACED, {}, idempotency_key=f"k{i}")
    bus = InMemoryBus()
    relay = OutboxRelay(store, bus)
    assert relay.relay_once(limit=2) == 2
    assert relay.relay_once(limit=2) == 1


def test_inbox_consumer_skips_second_delivery(store):
    consumer = InboxConsumer(store)
    calls = []
    assert consumer.handle("evt-1", lambda: calls.append(1)) is True
    assert calls == [1]
    # Segunda entrega del mismo evento: se salta, no se ejecuta.
    assert consumer.handle("evt-1", lambda: calls.append(1)) is False
    assert calls == [1]
    assert store.inbox_seen("evt-1") is True


def test_inbox_consumer_handler_failure_does_not_mark(store):
    consumer = InboxConsumer(store)

    def boom():
        raise ValueError("falló el envío")

    with pytest.raises(ValueError):
        consumer.handle("evt-9", boom)
    assert store.inbox_seen("evt-9") is False
    # Reintento con handler sano: ahora sí se procesa.
    assert consumer.handle("evt-9", lambda: None) is True
