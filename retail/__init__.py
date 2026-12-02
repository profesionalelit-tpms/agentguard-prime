"""Núcleo distribuido retail (AgentGuard Prime, Fase 7).

Event sourcing + outbox + inbox + sagas para pedidos, stock y
envíos de la tienda (Bodega El Sol). Solo librería estándar +
sqlite3 en local/tests; en producción el mismo esquema vive en
PostgreSQL (``retail/schema_postgres.sql``) y el bus es NATS
JetStream (ADR-0008, ADR-0009).

El servicio de checkout (``RetailService``) y el orquestador de
saga (``SagaOrchestrator``) viven en este paquete y son lo que
usa ``retail-mcp``; el dominio que usan está en los demás
módulos.
"""

from .aggregate import InvalidTransition, OrderAggregate
from .bus import Bus, InboxConsumer, InMemoryBus, NatsBus, OutboxRelay, subject_for
from .events import (
    ORDER_CANCELLED,
    ORDER_CONFIRMED,
    ORDER_NOTIFIED,
    ORDER_PLACED,
    ORDER_SHIPPED,
    PAYMENT_FAILED,
    PAYMENT_RECEIVED,
    SAGA_COMPENSATED,
    SAGA_STARTED,
    SAGA_STEP_COMPLETED,
    STOCK_COMMITTED,
    STOCK_RELEASED,
    STOCK_RESERVED,
    STOCK_SEEDED,
    Event,
    new_event,
)
from .projections import OrderProjection, StockProjection
from .seed import SEED_PRODUCTS, seed_store
from .store import ConcurrencyError, DuplicateIdempotency, EventStore, TenantMismatchError
from .upcasters import upcast
# Saga y servicio van los últimos: service.py hace ``from . import``
# y necesita que EventStore, las proyecciones y seed_store ya estén
# ligados en el paquete.
from .saga import (
    TERMINAL_STATUSES,
    PaymentError,
    RetailSagaServices,
    SagaError,
    SagaOrchestrator,
)
from .service import RetailService

__all__ = [
    # Dominio
    "Event",
    "new_event",
    "EventStore",
    "OrderAggregate",
    "upcast",
    # Bus y relay
    "Bus",
    "InMemoryBus",
    "NatsBus",
    "OutboxRelay",
    "InboxConsumer",
    "subject_for",
    # Proyecciones y siembra
    "StockProjection",
    "OrderProjection",
    "seed_store",
    "SEED_PRODUCTS",
    # Saga y servicio de checkout
    "SagaOrchestrator",
    "RetailSagaServices",
    "RetailService",
    "SagaError",
    "PaymentError",
    "TERMINAL_STATUSES",
    # Excepciones
    "ConcurrencyError",
    "DuplicateIdempotency",
    "TenantMismatchError",
    "InvalidTransition",
    # Tipos de evento
    "ORDER_PLACED",
    "STOCK_SEEDED",
    "STOCK_RESERVED",
    "STOCK_RELEASED",
    "STOCK_COMMITTED",
    "PAYMENT_RECEIVED",
    "PAYMENT_FAILED",
    "ORDER_CONFIRMED",
    "ORDER_SHIPPED",
    "ORDER_NOTIFIED",
    "ORDER_CANCELLED",
    "SAGA_STARTED",
    "SAGA_STEP_COMPLETED",
    "SAGA_COMPENSATED",
]
