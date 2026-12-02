"""Agregado de pedido (Fase 7): máquina de estados por event sourcing.

Por qué existe: el pedido no es una fila que se sobrescribe, es un
historial de eventos. El estado actual se reconstruye plegando
(``apply``) los eventos en orden de ``seq``; si el proceso se cae,
el pedido se reconstruye releyendo el store. Los snapshots
acortan ese replay: con un snapshot en ``seq`` N solo se pliegan
los eventos con ``seq > N``.

Máquina de estados (el estado es el ``status`` del pedido)::

    created -> stock_reserved -> paid -> confirmed -> shipped -> notified
    stock_reserved -> payment_failed (-> paid con un reintento de pago,
                      o -> cancelled, liberando antes la reserva)
    created | stock_reserved | payment_failed -> cancelled
    paid -> release_stock (solo si ya hay PaymentRefunded; ADR-0045):
    liberar no cambia el status, igual que en stock_reserved y
    payment_failed.

Los métodos de transición (``reserve_stock``, ``receive_payment``,
...) NO appendean ni mutan el agregado: validan la transición y
devuelven el :class:`retail.events.Event` a appendear. El llamador
(servicio u orquestador de saga) lo appendea en el store y después
aplica el evento al agregado con :meth:`apply` —o recarga el
agregado—. Así la única escritura pasa por el store, que es quien
garantiza atomicidad con el outbox e idempotencia. ``apply`` es
idempotente por evento: plegar dos veces el mismo evento deja el
mismo estado (fija ``status``/``seq`` a los valores del evento).
"""

from __future__ import annotations

from .events import (
    ORDER_CANCELLED,
    ORDER_CONFIRMED,
    ORDER_NOTIFIED,
    ORDER_PLACED,
    ORDER_SHIPPED,
    PAYMENT_FAILED,
    PAYMENT_RECEIVED,
    STOCK_RELEASED,
    STOCK_RESERVED,
    Event,
    new_event,
)
from .upcasters import upcast


class InvalidTransition(Exception):
    """Transición no permitida desde el estado actual del pedido."""


# Estado -> transiciones permitidas (método: estado destino).
_TRANSITIONS: dict[str, dict[str, str]] = {
    "created": {"reserve_stock": "stock_reserved", "cancel": "cancelled"},
    "stock_reserved": {
        "receive_payment": "paid",
        "fail_payment": "payment_failed",
        "release_stock": "stock_reserved",
        "cancel": "cancelled",
    },
    "payment_failed": {
        "receive_payment": "paid",
        "release_stock": "payment_failed",
        "cancel": "cancelled",
    },
    "paid": {"confirm": "confirmed", "release_stock": "paid"},
    "confirmed": {"ship": "shipped"},
    "shipped": {"notify": "notified"},
    "notified": {},
    "cancelled": {},
}


class OrderAggregate:
    """Pedido reconstruido desde sus eventos.

    ``status`` es uno de: ``created``, ``stock_reserved``, ``paid``,
    ``confirmed``, ``shipped``, ``notified``, ``payment_failed`` o
    ``cancelled``. Un agregado sin eventos tiene ``status == ""`` y
    ``order_id is None``.
    """

    def __init__(
        self,
        order_id: str | None = None,
        tenant: str = "acme",
        items: list[dict] | None = None,
        total_cents: int = 0,
        status: str = "",
        seq: int = 0,
        payment_ref: str | None = None,
        tracking: str | None = None,
    ) -> None:
        self.order_id = order_id
        self.tenant = tenant
        self.items: list[dict] = [dict(i) for i in (items or [])]
        self.total_cents = total_cents
        self.status = status
        self.seq = seq
        self.payment_ref = payment_ref
        self.tracking = tracking

    # -- Construcción ---------------------------------------------------

    @classmethod
    def create(
        cls, order_id: str, tenant: str, items: list[dict], total_cents: int
    ) -> Event:
        """Emite el ``OrderPlaced`` (seq 1) que crea el pedido.

        No appendea ni construye el agregado: el llamador appendea
        el evento y luego hace ``OrderAggregate.replay([event])`` o
        recarga desde el store. El evento ya sale en la versión
        actual (v2, con ``currency: "PEN"``); los v1 viejos los
        migra el upcaster al leer.
        """
        if not items:
            raise ValueError("el pedido necesita al menos un item")
        for item in items:
            if not {"sku", "qty", "price_cents"} <= set(item):
                raise ValueError(f"item incompleto: {item!r}")
            if item["qty"] <= 0 or item["price_cents"] < 0:
                raise ValueError(f"item inválido: {item!r}")
        if total_cents < 0:
            raise ValueError("total_cents no puede ser negativo")
        data = {
            "order_id": order_id,
            "tenant": tenant,
            "items": [dict(i) for i in items],
            "total_cents": total_cents,
            "currency": "PEN",
        }
        return new_event(order_id, tenant, 1, ORDER_PLACED, data, version=2)

    # -- Transiciones (devuelven el Event; no appendean ni mutan) ------

    def _require(self, method: str) -> str:
        """Valida la transición y devuelve el estado destino."""
        allowed = _TRANSITIONS.get(self.status, {})
        if method not in allowed:
            raise InvalidTransition(
                f"pedido {self.order_id!r}: no se puede {method}() desde"
                f" {self.status!r}"
            )
        return allowed[method]

    def _event(self, type: str, data: dict, version: int = 1) -> Event:
        return new_event(
            self.order_id or "",
            self.tenant,
            self.seq + 1,
            type,
            data,
            version=version,
        )

    def reserve_stock(self) -> Event:
        """Reserva el stock del pedido (created -> stock_reserved).

        El evento lleva los items (sku + qty) para que la
        proyección de stock y la saga sepan qué reservar; el precio
        no se repite aquí porque ya está en el ``OrderPlaced``.
        """
        self._require("reserve_stock")
        return self._event(
            STOCK_RESERVED,
            {
                "order_id": self.order_id,
                "items": [
                    {"sku": i["sku"], "qty": i["qty"]} for i in self.items
                ],
            },
        )

    def release_stock(self, reason: str) -> Event:
        """Libera la reserva (desde stock_reserved, payment_failed o paid).

        No cambia el ``status`` del pedido: liberar es un efecto
        sobre el stock, no un cambio de estado del pedido. La
        cancelación, si toca, es un paso aparte (``cancel``).

        La transición desde ``paid`` existe solo para el caso
        reembolsado: el servicio (``RetailSagaServices``) es quien
        exige que haya un ``PaymentRefunded`` en el historial
        antes de liberar; el agregado no puede saberlo porque no
        ve el historial. Ver ADR-0045.
        """
        self._require("release_stock")
        return self._event(
            STOCK_RELEASED,
            {
                "order_id": self.order_id,
                "items": [
                    {"sku": i["sku"], "qty": i["qty"]} for i in self.items
                ],
                "reason": reason,
            },
        )

    def receive_payment(self, payment_ref: str) -> Event:
        """Registra el pago (stock_reserved/payment_failed -> paid)."""
        self._require("receive_payment")
        return self._event(
            PAYMENT_RECEIVED,
            {
                "order_id": self.order_id,
                "payment_ref": payment_ref,
                "amount_cents": self.total_cents,
            },
        )

    def fail_payment(self, reason: str) -> Event:
        """Registra el fallo del pago (stock_reserved -> payment_failed)."""
        self._require("fail_payment")
        return self._event(
            PAYMENT_FAILED,
            {"order_id": self.order_id, "reason": reason},
        )

    def confirm(self) -> Event:
        """Confirma el pedido pagado (paid -> confirmed)."""
        self._require("confirm")
        return self._event(ORDER_CONFIRMED, {"order_id": self.order_id})

    def ship(self, tracking: str) -> Event:
        """Marca el pedido como enviado (confirmed -> shipped)."""
        self._require("ship")
        return self._event(
            ORDER_SHIPPED, {"order_id": self.order_id, "tracking": tracking}
        )

    def notify(self) -> Event:
        """Marca al cliente como avisado (shipped -> notified)."""
        self._require("notify")
        return self._event(ORDER_NOTIFIED, {"order_id": self.order_id})

    def cancel(self, reason: str) -> Event:
        """Cancela el pedido (created/stock_reserved/payment_failed).

        Si había stock reservado, la saga debe liberar la reserva
        con ``release_stock`` (antes o después, según su diseño):
        cancelar solo cambia el estado del pedido.
        """
        self._require("cancel")
        return self._event(
            ORDER_CANCELLED, {"order_id": self.order_id, "reason": reason}
        )

    # -- Replay ---------------------------------------------------------

    def apply(self, event: Event | dict) -> None:
        """Pliega un evento al estado (aplica el upcaster primero).

        Acepta un :class:`Event` o el dict de un evento. Los tipos
        que no son del pedido (p. ej. eventos de saga que comparten
        agregado) se ignoran salvo por el avance de ``seq``.
        """
        raw = event.to_dict() if isinstance(event, Event) else dict(event)
        ev = upcast(raw)
        data = ev["data"]
        event_type = ev["type"]

        if self.order_id is None:
            self.order_id = data.get("order_id") or ev["aggregate_id"]
        if event_type == ORDER_PLACED:
            self.order_id = data.get("order_id") or ev["aggregate_id"]
            self.tenant = data.get("tenant") or ev["tenant"]
            self.items = [dict(i) for i in data.get("items", [])]
            self.total_cents = data.get("total_cents", 0)
            self.status = "created"
            self.payment_ref = None
            self.tracking = None
        elif event_type == STOCK_RESERVED:
            self.status = "stock_reserved"
        elif event_type == STOCK_RELEASED:
            pass  # efecto sobre stock, no sobre el estado del pedido
        elif event_type == PAYMENT_RECEIVED:
            self.status = "paid"
            self.payment_ref = data.get("payment_ref")
        elif event_type == PAYMENT_FAILED:
            self.status = "payment_failed"
        elif event_type == ORDER_CONFIRMED:
            self.status = "confirmed"
        elif event_type == ORDER_SHIPPED:
            self.status = "shipped"
            self.tracking = data.get("tracking")
        elif event_type == ORDER_NOTIFIED:
            self.status = "notified"
        elif event_type == ORDER_CANCELLED:
            self.status = "cancelled"
        # Otros tipos: no tocan el pedido; solo avanza el seq.
        self.seq = ev["seq"]

    @classmethod
    def replay(cls, events: list[Event | dict]) -> "OrderAggregate":
        """Reconstruye el agregado plegando los eventos en orden."""
        agg = cls()
        for event in events:
            agg.apply(event)
        return agg

    # -- Snapshots ------------------------------------------------------

    def to_state(self) -> dict:
        """Estado serializable para guardar como snapshot."""
        return {
            "order_id": self.order_id,
            "tenant": self.tenant,
            "items": [dict(i) for i in self.items],
            "total_cents": self.total_cents,
            "status": self.status,
            "seq": self.seq,
            "payment_ref": self.payment_ref,
            "tracking": self.tracking,
        }

    @classmethod
    def from_state(cls, state: dict) -> "OrderAggregate":
        """Reconstruye el agregado desde un estado de snapshot."""
        return cls(
            order_id=state.get("order_id"),
            tenant=state.get("tenant", "acme"),
            items=state.get("items", []),
            total_cents=state.get("total_cents", 0),
            status=state.get("status", ""),
            seq=state.get("seq", 0),
            payment_ref=state.get("payment_ref"),
            tracking=state.get("tracking"),
        )

    @classmethod
    def load_with_snapshot(cls, store, order_id: str) -> "OrderAggregate":
        """Carga el pedido usando el snapshot si existe.

        Si hay snapshot en ``seq`` N, solo se repliegan los eventos
        con ``seq > N``. Si el snapshot está por delante de los
        eventos (no hay nada después de N), se usa tal cual: el
        snapshot manda, porque ya resume todo el historial hasta N.
        Sin snapshot, replay completo.
        """
        snapshot = store.load_snapshot(order_id)
        events = store.load(order_id)
        if snapshot is None:
            return cls.replay(events)
        snap_seq, state = snapshot
        agg = cls.from_state(state)
        for event in events:
            if event.seq > snap_seq:
                agg.apply(event)
        return agg
