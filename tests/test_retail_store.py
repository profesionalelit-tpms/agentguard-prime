"""Tests del EventStore: atomicidad, idempotencia, concurrencia,
snapshots, outbox, inbox y sagas (Fase 7).

La base SQLite vive siempre en ``tmp_path``: nunca se escribe en
el repo.
"""

import pytest

from retail import ConcurrencyError, Event, EventStore
from retail.events import ORDER_PLACED, STOCK_RESERVED


@pytest.fixture
def store(tmp_path):
    s = EventStore(tmp_path / "test.db")
    yield s
    s.close()


@pytest.fixture
def mem_store():
    return EventStore()


def test_append_creates_event_and_outbox_together(store):
    event = store.append(
        "order-1", ORDER_PLACED, {"total_cents": 1000}, idempotency_key="k1"
    )
    assert event.seq == 1
    assert event.aggregate_id == "order-1"
    assert event.tenant == "acme"

    # El evento está en el historial...
    assert [e.event_id for e in store.load("order-1")] == [event.event_id]
    # ...y su fila de outbox apareció en la misma transacción.
    pending = store.outbox_pending()
    assert len(pending) == 1
    assert pending[0]["event_id"] == event.event_id
    assert pending[0]["type"] == ORDER_PLACED
    assert pending[0]["payload"]["data"] == {"total_cents": 1000}
    assert pending[0]["published"] is False


def test_append_assigns_consecutive_seq_per_aggregate(mem_store):
    e1 = mem_store.append("order-1", ORDER_PLACED, {})
    e2 = mem_store.append("order-1", STOCK_RESERVED, {})
    e3 = mem_store.append("order-2", ORDER_PLACED, {})
    assert (e1.seq, e2.seq) == (1, 2)
    assert e3.seq == 1  # cada agregado lleva su propia secuencia


def test_append_idempotent_same_key_returns_same_event(mem_store):
    first = mem_store.append("order-1", ORDER_PLACED, {"x": 1}, idempotency_key="k")
    second = mem_store.append("order-1", ORDER_PLACED, {"x": 999}, idempotency_key="k")
    assert second.event_id == first.event_id
    assert second.data == {"x": 1}  # se devuelve el guardado, no el nuevo
    assert len(mem_store.load("order-1")) == 1
    assert len(mem_store.outbox_pending()) == 1  # sin duplicar outbox


def test_event_to_dict_from_dict_roundtrip(mem_store):
    event = mem_store.append("order-1", ORDER_PLACED, {"total_cents": 100})
    rebuilt = Event.from_dict(event.to_dict())
    assert rebuilt == event


def test_append_expected_seq_ok_and_stale_raises(mem_store):
    mem_store.append("order-1", ORDER_PLACED, {})
    # El agregado está en seq 1: expected_seq=1 appendea como seq 2.
    event = mem_store.append(
        "order-1", STOCK_RESERVED, {}, expected_seq=1
    )
    assert event.seq == 2
    # Otro escritor con la foto vieja (seq 1) ya no puede escribir.
    with pytest.raises(ConcurrencyError):
        mem_store.append("order-1", STOCK_RESERVED, {}, expected_seq=1)
    assert len(mem_store.load("order-1")) == 2  # el intento fallido no escribió


def test_append_many_single_commit(mem_store):
    events = mem_store.append_many(
        [
            {"aggregate_id": "order-1", "type": ORDER_PLACED, "data": {}},
            {"aggregate_id": "order-1", "type": STOCK_RESERVED, "data": {}},
            {"aggregate_id": "order-2", "type": ORDER_PLACED, "data": {}},
        ]
    )
    assert [e.seq for e in events] == [1, 2, 1]
    assert len(mem_store.outbox_pending()) == 3


def test_append_many_reuses_idempotent_item(mem_store):
    first = mem_store.append("order-1", ORDER_PLACED, {}, idempotency_key="k")
    events = mem_store.append_many(
        [
            {"aggregate_id": "order-1", "type": ORDER_PLACED, "data": {}, "idempotency_key": "k"},
            {"aggregate_id": "order-1", "type": STOCK_RESERVED, "data": {}},
        ]
    )
    assert events[0].event_id == first.event_id
    assert events[1].seq == 2
    assert len(mem_store.load("order-1")) == 2


def test_load_up_to_seq(mem_store):
    for i in range(3):
        mem_store.append("order-1", ORDER_PLACED, {"n": i})
    assert [e.seq for e in mem_store.load("order-1", up_to_seq=2)] == [1, 2]
    assert mem_store.load("missing") == []


def test_all_events_global_insertion_order_and_tenant_filter(mem_store):
    mem_store.append("order-1", ORDER_PLACED, {})
    mem_store.append("order-2", ORDER_PLACED, {})
    mem_store.append("order-1", STOCK_RESERVED, {})
    events = mem_store.all_events()
    assert [e.aggregate_id for e in events] == ["order-1", "order-2", "order-1"]
    assert mem_store.all_events(tenant="acme") == events
    assert mem_store.all_events(tenant="otro") == []


def test_snapshot_roundtrip(mem_store):
    assert mem_store.load_snapshot("order-1") is None
    mem_store.save_snapshot("order-1", 2, {"status": "paid"})
    assert mem_store.load_snapshot("order-1") == (2, {"status": "paid"})
    # Reemplaza el anterior, no duplica.
    mem_store.save_snapshot("order-1", 3, {"status": "confirmed"})
    assert mem_store.load_snapshot("order-1") == (3, {"status": "confirmed"})


def test_outbox_claim_marks_and_second_claim_gets_nothing(mem_store):
    mem_store.append("order-1", ORDER_PLACED, {})
    mem_store.append("order-1", STOCK_RESERVED, {})
    claimed = mem_store.outbox_claim(limit=1)
    assert len(claimed) == 1
    assert claimed[0]["payload"]["type"] == ORDER_PLACED
    # La fila reclamada ya no está pendiente; queda 1 sin reclamar.
    assert len(mem_store.outbox_pending()) == 1
    claimed_rest = mem_store.outbox_claim()
    assert len(claimed_rest) == 1
    assert claimed_rest[0]["payload"]["type"] == STOCK_RESERVED
    assert mem_store.outbox_claim() == []
    assert mem_store.outbox_pending() == []


def test_outbox_mark_published_and_release(mem_store):
    mem_store.append("order-1", ORDER_PLACED, {})
    claimed = mem_store.outbox_claim()
    mem_store.outbox_mark_published([claimed[0]["id"]])
    assert mem_store.outbox_pending() == []
    assert mem_store.outbox_claim() == []

    mem_store.append("order-2", ORDER_PLACED, {})
    claimed = mem_store.outbox_claim()
    mem_store.outbox_release([claimed[0]["id"]])
    assert len(mem_store.outbox_pending()) == 1  # vuelve a pendiente
    assert len(mem_store.outbox_claim()) == 1


def test_outbox_mark_published_empty_is_noop(mem_store):
    mem_store.outbox_mark_published([])
    mem_store.outbox_release([])


def test_inbox_seen_and_mark(mem_store):
    assert mem_store.inbox_seen("evt-1") is False
    mem_store.inbox_mark("evt-1")
    assert mem_store.inbox_seen("evt-1") is True
    mem_store.inbox_mark("evt-1")  # idempotente, no falla
    assert mem_store.inbox_seen("evt-1") is True


def test_saga_save_load_list_and_status_filter(mem_store):
    assert mem_store.load_saga("saga-1") is None
    mem_store.save_saga("saga-1", {"status": "running", "step": 1})
    mem_store.save_saga("saga-2", {"status": "completed", "step": 3})
    mem_store.save_saga("saga-3", {"status": "running", "step": 2})
    assert mem_store.load_saga("saga-1") == {"status": "running", "step": 1}
    assert [s["saga_id"] for s in mem_store.list_sagas()] == [
        "saga-1",
        "saga-2",
        "saga-3",
    ]
    assert [s["saga_id"] for s in mem_store.list_sagas(status="running")] == [
        "saga-1",
        "saga-3",
    ]
    assert mem_store.list_sagas(status="failed") == []
    # Guardar de nuevo reemplaza el estado.
    mem_store.save_saga("saga-1", {"status": "completed", "step": 3})
    assert mem_store.load_saga("saga-1")["status"] == "completed"


def test_file_store_persists_across_reopen(tmp_path):
    path = tmp_path / "sub" / "store.db"
    store = EventStore(path)
    store.append("order-1", ORDER_PLACED, {"total_cents": 500})
    store.close()
    reopened = EventStore(path)
    try:
        events = reopened.load("order-1")
        assert len(events) == 1
        assert events[0].data == {"total_cents": 500}
        assert len(reopened.outbox_pending()) == 1
    finally:
        reopened.close()
