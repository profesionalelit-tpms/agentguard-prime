"""Eventos del núcleo retail (AgentGuard Prime, Fase 7).

Por qué existe: el núcleo retail guarda el historial como eventos
inmutables (event sourcing, ADR-0009) en vez de sobrescribir filas.
Cada cambio —pedido creado, stock reservado, pago recibido— es un
evento con su secuencia por agregado, su tenant y, cuando hace falta,
una clave de idempotencia para que un reintento no duplique el efecto.

Reglas de dinero: los importes siempre van en céntimos enteros
(``price_cents``, ``total_cents``), nunca en floats: un float de
soles/pesos pierde céntimos por redondeo y dos servicios calcularían
totales distintos. La moneda va en el dato del evento (``currency``),
no en el tipo.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone

# ---------------------------------------------------------------------------
# Tipos de evento (nombres en CamelCase, como llegan al bus y al store).
# ---------------------------------------------------------------------------

ORDER_PLACED = "OrderPlaced"
STOCK_SEEDED = "StockSeeded"
STOCK_RESERVED = "StockReserved"
STOCK_RELEASED = "StockReleased"
STOCK_COMMITTED = "StockCommitted"
PAYMENT_RECEIVED = "PaymentReceived"
PAYMENT_FAILED = "PaymentFailed"
PAYMENT_REFUNDED = "PaymentRefunded"
ORDER_CONFIRMED = "OrderConfirmed"
ORDER_SHIPPED = "OrderShipped"
ORDER_NOTIFIED = "OrderNotified"
ORDER_CANCELLED = "OrderCancelled"
SAGA_STARTED = "SagaStarted"
SAGA_STEP_COMPLETED = "SagaStepCompleted"
SAGA_COMPENSATED = "SagaCompensated"


def utcnow_iso() -> str:
    """Instante actual en ISO 8601 UTC (``2026-12-02T16:19:31+00:00``)."""
    return datetime.now(timezone.utc).isoformat()


@dataclass
class Event:
    """Un hecho del dominio, inmutable una vez guardado.

    ``seq`` es la secuencia dentro de su agregado (1, 2, 3...): dos
    eventos del mismo pedido nunca comparten ``seq`` y el replay los
    aplica en ese orden. ``idempotency_key`` es opcional y, cuando se
    usa, el store la garantiza única: repetir el append con la misma
    clave devuelve el evento ya guardado sin duplicarlo.
    """

    event_id: str = field(default_factory=lambda: str(uuid.uuid4()), kw_only=True)
    aggregate_id: str
    tenant: str
    seq: int
    type: str
    version: int = 1
    data: dict = field(default_factory=dict)
    occurred_at: str = field(default_factory=utcnow_iso, kw_only=True)
    idempotency_key: str | None = None

    def to_dict(self) -> dict:
        """Serializa el evento a un dict JSON-able (el que guarda el
        store y publica el relay del outbox)."""
        return {
            "event_id": self.event_id,
            "aggregate_id": self.aggregate_id,
            "tenant": self.tenant,
            "seq": self.seq,
            "type": self.type,
            "version": self.version,
            "data": dict(self.data),
            "occurred_at": self.occurred_at,
            "idempotency_key": self.idempotency_key,
        }

    @classmethod
    def from_dict(cls, raw: dict) -> "Event":
        """Reconstruye un Event desde el dict de :meth:`to_dict`."""
        return cls(
            event_id=raw["event_id"],
            aggregate_id=raw["aggregate_id"],
            tenant=raw["tenant"],
            seq=raw["seq"],
            type=raw["type"],
            version=raw.get("version", 1),
            data=dict(raw.get("data") or {}),
            occurred_at=raw["occurred_at"],
            idempotency_key=raw.get("idempotency_key"),
        )


def new_event(
    aggregate_id: str,
    tenant: str,
    seq: int,
    type: str,
    data: dict,
    version: int = 1,
    idempotency_key: str | None = None,
) -> Event:
    """Crea un evento nuevo con id y marca temporal generados.

    No lo guarda: el llamador lo appendea con
    :meth:`retail.store.EventStore.append` (o lo devuelve desde el
    agregado para que el servicio lo appendee).
    """
    return Event(
        aggregate_id=aggregate_id,
        tenant=tenant,
        seq=seq,
        type=type,
        version=version,
        data=dict(data),
        idempotency_key=idempotency_key,
    )
