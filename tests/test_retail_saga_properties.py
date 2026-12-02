"""Pruebas de propiedades del núcleo retail con Hypothesis (Fase 7).

En vez de fijar un puñado de casos, estas pruebas dibujan entradas
al azar (subconjuntos de pasos que fallan, órdenes de caída, claves
de idempotencia, secuencias de eventos) y comprueban invariantes
que tienen que valer para TODAS ellas:

1. **Saga:** para cualquier subconjunto de pasos que fallen y
   cualquier orden de caída, la saga termina en un estado terminal,
   el stock nunca es negativo, ``available + reserved`` se conserva
   salvo lo confirmado como vendido y ningún paso se ejecuta dos
   veces tras ``resume_all()``.
2. **Idempotencia:** el mismo ``idempotency_key`` en ``create_order``
   da el mismo pedido, un solo cobro y un solo descuento de stock.
3. **Proyecciones:** para cualquier secuencia de eventos válidos,
   ``rebuild()`` desde cero reproduce el mismo estado que el
   ``apply`` incremental evento a evento.

``max_examples=50``: suficiente para cazar regresiones sin
eternizar la suite (cada ejemplo levanta su propio store en
``tmp_path``; la suite completa sigue en segundos).
"""

from collections import Counter

from hypothesis import given, settings, strategies as st

from retail import (
    EventStore,
    InMemoryBus,
    OrderAggregate,
    OrderProjection,
    StockProjection,
    seed_store,
)
from retail.aggregate import InvalidTransition
from retail.events import (
    ORDER_PLACED,
    PAYMENT_RECEIVED,
    PAYMENT_REFUNDED,
    SAGA_STEP_COMPLETED,
    STOCK_COMMITTED,
    STOCK_RELEASED,
    STOCK_RESERVED,
    new_event,
)
from retail.saga import (
    TERMINAL_STATUSES,
    RetailSagaServices,
    SagaError,
    SagaOrchestrator,
)
from retail.seed import SEED_PRODUCTS
from retail.service import RetailService

STEPS = SagaOrchestrator.STEPS
SEEDED = {p["sku"]: p["stock"] for p in SEED_PRODUCTS}
SKUS = sorted(SEEDED)

ITEMS = [
    {"sku": "ARROZ-5KG", "qty": 2, "price_cents": 2850},
    {"sku": "ACEITE-1L", "qty": 1, "price_cents": 1200},
]
TOTAL = 2 * 2850 + 1200


class SimulatedCrash(BaseException):
    """Caída dura: BaseException, no la captura el orquestador."""


def _fresh_store():
    """Store en memoria + catálogo sembrado (sin tmp_path: Hypothesis
    no permite fixtures de ámbito función dentro de @given)."""
    store = EventStore()
    seed_store(store)
    return store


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


def _check_stock_conservation(store):
    """Stock nunca negativo y ``available + reserved`` conservado.

    Lo vendido (``StockCommitted`` del agregado del pedido) es lo
    único que puede bajar la suma: cada SKU sembrado con N tiene
    que cumplir ``available + reserved == N - vendido``. Los
    espejos en ``stock:<sku>`` no se cuentan (la proyección los
    ignora a propósito; ver ``StockProjection``).
    """
    projection = StockProjection()
    projection.rebuild(store)
    committed: dict[str, int] = Counter()
    for event in store.all_events():
        if event.type != STOCK_COMMITTED:
            continue
        if str(event.aggregate_id).startswith("stock:"):
            continue
        for item in event.data.get("items", []):
            committed[item["sku"]] += int(item["qty"])
    for sku, seeded in SEEDED.items():
        level = projection.get(sku)
        assert level is not None, sku
        assert level["available"] >= 0, (sku, level)
        assert level["reserved"] >= 0, (sku, level)
        assert level["available"] + level["reserved"] == (
            seeded - committed.get(sku, 0)
        ), (sku, level, committed.get(sku, 0))


def _check_steps_at_most_once(store, saga_id):
    """Ningún paso completado aparece dos veces en el log."""
    steps = [
        event.data["step"]
        for event in store.all_events()
        if event.type == SAGA_STEP_COMPLETED
        and event.aggregate_id == f"saga:{saga_id}"
    ]
    counts = Counter(steps)
    assert all(n <= 1 for n in counts.values()), counts
    assert set(steps) <= set(STEPS)


# -- 1. Saga: cualquier fallo, cualquier orden de caída --------------------


@settings(max_examples=50, deadline=None)
@given(
    fail_steps=st.frozensets(st.sampled_from(STEPS)),
    crash_step=st.one_of(st.none(), st.sampled_from(STEPS)),
)
def test_saga_any_failure_subset_ends_terminal(fail_steps, crash_step):
    """Cualquier subconjunto de pasos que falle (y cualquier caída
    antes) deja la saga en terminal, el stock conservado y cada paso
    ejecutado como mucho una vez.

    El fallo se inyecta envolviendo los servicios reales: el paso
    que falla lanza ``SagaError`` sin appendear nada, así que la
    compensación que corre es la real (con el agregado real, que
    prohíbe cancelar desde ``confirmed``: fallar en el envío deja
    la saga en ``failed`` sin reembolsar, y fallar en el aviso deja
    ``needs_manual_review``; ambos son terminales y el stock queda
    conservado).
    """
    store = _fresh_store()
    real = RetailSagaServices(store).as_dict()
    crashed = {"done": False}

    def _wrap(step, fn):
        def wrapped(order):
            if step == crash_step and not crashed["done"]:
                crashed["done"] = True
                raise SimulatedCrash(f"caída en {step}")
            if step in fail_steps:
                raise SagaError(f"fallo inyectado en {step}")
            return fn(order)

        return wrapped

    failing = {
        name: (_wrap(name, fn) if name in STEPS else fn)
        for name, fn in real.items()
    }
    orch1 = SagaOrchestrator(store, InMemoryBus(), failing)
    saga_id = orch1.start(_order())
    try:
        orch1.run(saga_id)
    except SimulatedCrash:
        pass  # la caída se retoma abajo con la segunda instancia

    # Segunda instancia, mismo store, mismos fallos (la caída ya
    # ocurrió una vez): retoma donde quedó sin repetir pasos.
    orch2 = SagaOrchestrator(store, InMemoryBus(), failing)
    finals = orch2.resume_all()
    if finals:
        assert [f["saga_id"] for f in finals] == [saga_id]
    final = orch2.get(saga_id)

    assert final["status"] in TERMINAL_STATUSES, final
    assert final["status"] != "running"
    _check_stock_conservation(store)
    _check_steps_at_most_once(store, saga_id)
    # Un solo cobro como mucho, aunque haya habido caída y reanudación.
    assert _count(store, PAYMENT_RECEIVED, "order-1") <= 1
    assert _count(store, ORDER_PLACED, "order-1") == 1
    # El estado final del pedido y el de la saga son coherentes.
    # - completed -> avisado.
    # - compensated -> la deshecha terminó: si falló la
    #   confirmación, el reembolso SE emite Y la reserva SE LIBERA
    #   (ADR-0045: "cuando hay reembolso, la reserva se libera
    #   sola"; el quirk de ADR-0039 §5 quedó resuelto). El pedido
    #   sigue "paid" con 2 unidades de vuelta en disponible.
    # - failed -> el pedido sigue pagado o confirmado: la
    #   compensación se detuvo en cancel_order (el agregado prohíbe
    #   cancelar desde ahí) ANTES de reembolsar; el dinero no se
    #   movió y un humano decide.
    # - needs_manual_review -> enviado: el aviso falló tras el envío.
    projection = OrderProjection()
    projection.rebuild(store)
    status = projection.get("order-1")["status"]
    if final["status"] == "completed":
        assert status == "notified"
    elif final["status"] == "compensated":
        assert status in (
            "created",
            "stock_reserved",
            "payment_failed",
            "paid",
        )
        if status == "paid":
            # Reembolso emitido (el dinero volvió) Y reserva
            # liberada (el stock volvió): ADR-0045.
            assert _count(store, PAYMENT_REFUNDED, "order-1") == 1
            assert _count(store, STOCK_RELEASED, "order-1") == 1
    elif final["status"] == "failed":
        assert status in ("paid", "confirmed")
    elif final["status"] == "needs_manual_review":
        assert status == "shipped"
    else:  # pragma: no cover - TERMINAL_STATUSES ya lo acota arriba
        raise AssertionError(final["status"])
    # El dinero nunca se reembolsa sin haberlo cobrado antes.
    assert _count(store, PAYMENT_REFUNDED, "order-1") <= _count(
        store, PAYMENT_RECEIVED, "order-1"
    )
    store.close()


# -- 2. Idempotencia de create_order ---------------------------------------


@settings(max_examples=50, deadline=None)
@given(
    items=st.lists(
        st.tuples(
            st.sampled_from(SKUS), st.integers(min_value=1, max_value=3)
        ),
        min_size=1,
        max_size=3,
        unique_by=lambda pair: pair[0],
    ),
    key=st.text(
        min_size=1,
        max_size=12,
        alphabet=st.characters(min_codepoint=97, max_codepoint=122),
    ),
)
def test_create_order_same_idempotency_key_is_one_order(items, key):
    """Mismo ``idempotency_key`` -> mismo ``order_id``, un solo
    pedido, un solo cobro y un solo descuento de stock, sean cuales
    sean los items y la clave."""
    store = _fresh_store()
    service = RetailService(store, InMemoryBus())
    payload = [{"sku": sku, "qty": qty} for sku, qty in items]

    first = service.create_order(payload, "Ana", idempotency_key=key)
    second = service.create_order(payload, "Ana", idempotency_key=key)

    assert second == first
    assert first["status"] == "notified"
    order_id = first["order_id"]
    assert _count(store, ORDER_PLACED, order_id) == 1
    assert _count(store, PAYMENT_RECEIVED, order_id) == 1
    assert _count(store, STOCK_RESERVED, order_id) == 1
    assert _count(store, STOCK_COMMITTED, order_id) == 1

    # El stock se descontó una sola vez por SKU.
    stock = StockProjection()
    stock.rebuild(store)
    for sku, qty in items:
        level = stock.get(sku)
        assert level["available"] == SEEDED[sku] - qty, (sku, level)
        assert level["reserved"] == 0
    # Una sola saga y un solo pedido en la proyección.
    assert len(store.list_sagas()) == 1
    orders = OrderProjection()
    orders.rebuild(store)
    assert list(orders.as_dict()) == [order_id]
    store.close()


# -- 3. Proyecciones: rebuild == incremental --------------------------------


_WALK_OPS = [
    "reserve",
    "pay",
    "fail_pay",
    "confirm",
    "ship",
    "notify",
    "release",
    "cancel",
]


def _walk_event(agg, op, released):
    """Evento del agregado para ``op`` (o None si no es válido).

    ``release`` solo se permite una vez: los servicios reales son
    idempotentes y la segunda liberación es un no-op, así que el
    paseo no la genera dos veces. El envío appendea además el
    ``StockCommitted`` del pedido, como hace la saga.
    """
    if op == "reserve":
        return [agg.reserve_stock()]
    if op == "pay":
        return [agg.receive_payment("PAY-WALK")]
    if op == "fail_pay":
        return [agg.fail_payment("rechazado")]
    if op == "confirm":
        return [agg.confirm()]
    if op == "ship":
        ship = agg.ship("TRK-WALK")
        commit = {
            "type": STOCK_COMMITTED,
            "data": {
                "order_id": agg.order_id,
                "items": [
                    {"sku": i["sku"], "qty": i["qty"]} for i in agg.items
                ],
            },
        }
        return [ship, commit]
    if op == "notify":
        return [agg.notify()]
    if op == "release":
        if released:
            return None
        return [agg.release_stock("paseo")]
    if op == "cancel":
        return [agg.cancel("paseo")]
    raise AssertionError(op)


@settings(max_examples=50, deadline=None)
@given(ops=st.lists(st.sampled_from(_WALK_OPS), min_size=0, max_size=12))
def test_projections_rebuild_matches_incremental(ops):
    """Para cualquier secuencia de eventos válidos, reconstruir
    desde cero da el mismo estado que aplicar evento a evento."""
    store = _fresh_store()
    order_id = "ORD-WALK"
    items = [{"sku": "ARROZ-5KG", "qty": 2, "price_cents": 2850}]
    created = OrderAggregate.create(order_id, "acme", items, 2 * 2850)
    store.append(
        created.aggregate_id,
        created.type,
        created.data,
        version=created.version,
        idempotency_key="order:ORD-WALK:placed",
    )
    agg = OrderAggregate.replay(store.load(order_id))

    stock_inc = StockProjection()
    order_inc = OrderProjection()
    for event in store.all_events():
        stock_inc.apply(event)
        order_inc.apply(event)

    released = False
    for op in ops:
        try:
            produced = _walk_event(agg, op, released)
        except InvalidTransition:
            continue  # transición inválida desde este estado: se salta
        if produced is None:
            continue
        for produced_event in produced:
            if isinstance(produced_event, dict):
                event = new_event(
                    order_id,
                    "acme",
                    agg.seq + 1,
                    produced_event["type"],
                    produced_event["data"],
                )
            else:
                event = produced_event
            stored = store.append(
                event.aggregate_id, event.type, event.data
            )
            agg.apply(stored)
            stock_inc.apply(stored)
            order_inc.apply(stored)
            if op == "release":
                released = True

    stock_rebuilt = StockProjection()
    stock_rebuilt.rebuild(store)
    order_rebuilt = OrderProjection()
    order_rebuilt.rebuild(store)
    assert stock_inc.as_dict() == stock_rebuilt.as_dict()
    assert order_inc.as_dict() == order_rebuilt.as_dict()
    store.close()
