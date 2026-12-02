"""Servicio retail (AgentGuard Prime, Fase 7).

Capa fina sobre el núcleo de dominio (``retail/``): valida los
pedidos contra el catálogo sembrado, ejecuta el checkout con el
orquestador de saga (``retail/saga.py``) y expone las lecturas
(stock y pedidos) desde las proyecciones reconstruidas del store.

Reglas que impone este servicio (no el cliente):

- El precio lo fija el servidor: el cliente manda sku + qty y el
  servicio toma el ``price_cents`` del catálogo sembrado. Un
  ``price_cents`` que venga en el item se ignora.
- Un pedido lleva UNA sola voz de cobro: el checkout es síncrono
  (``start`` + ``run``) y el estado final se lee de la proyección,
  que es la verdad del historial, no del estado en memoria de la
  saga.
- ``ship_order`` es solo para pedidos en ``confirmed``: en el flujo
  normal la saga ya envía en el paso 4; esta operación existe para
  pedidos confirmados cuyo envío quedó pendiente (p. ej. saga
  interrumpida tras confirmar). Al enviar, el stock reservado se
  confirma (``StockCommitted`` por SKU): la reserva deja de contar
  como reservada y la venta queda cerrada.
"""

from __future__ import annotations

import hashlib
import uuid

from . import (
    EventStore,
    InMemoryBus,
    OrderAggregate,
    OrderProjection,
    StockProjection,
    seed_store,
)
from .events import STOCK_COMMITTED, STOCK_SEEDED
from .saga import RetailSagaServices, SagaOrchestrator


class RetailService:
    """Checkout y lecturas de la tienda (un tenant por instancia)."""

    def __init__(self, store: EventStore, bus: InMemoryBus, tenant: str = "acme") -> None:
        self.store = store
        self.bus = bus
        self.tenant = tenant
        self.services = RetailSagaServices(store, tenant)
        self.orchestrator = SagaOrchestrator(store, bus, self.services, tenant=tenant)

    # -- Checkout ---------------------------------------------------------

    def create_order(
        self,
        items: list[dict],
        customer: str = "",
        *,
        idempotency_key: str | None = None,
        fail_payment: bool = False,
    ) -> dict:
        """Crea un pedido y ejecuta el checkout completo.

        Valida los items contra el catálogo sembrado (sku conocido,
        qty entero > 0; el precio lo fija el servidor), calcula el
        total y arranca la saga (reserva, cobro, confirmación,
        envío, notificación). Devuelve ``{"order_id", "saga_id",
        "status", "total_cents"}`` con el estado final del pedido
        leído de la proyección.
        """
        priced_items = self._price_items(items)
        total_cents = sum(
            item["price_cents"] * item["qty"] for item in priced_items
        )
        # Con clave de idempotencia el order_id deriva de la clave
        # (mismo key -> mismo pedido, aunque se reintente): el
        # orquestador devuelve la saga ya creada y el run es un
        # no-op. Sin clave, uuid al azar. En ambos casos el id es
        # "ORD-" + 12 hex.
        if idempotency_key is not None:
            digest = hashlib.sha256(
                idempotency_key.encode("utf-8")
            ).hexdigest()
            order_id = "ORD-" + digest[:12]
        else:
            order_id = "ORD-" + uuid.uuid4().hex[:12]
        order = {
            "order_id": order_id,
            "tenant": self.tenant,
            "customer": customer,
            "items": priced_items,
            "total_cents": total_cents,
            "fail_payment": bool(fail_payment),
        }
        saga_id = self.orchestrator.start(order, idempotency_key=idempotency_key)
        self.orchestrator.run(saga_id)
        final = self.get_order(order_id)
        status = final["status"] if final is not None else "unknown"
        return {
            "order_id": order_id,
            "saga_id": saga_id,
            "status": status,
            "total_cents": total_cents,
        }

    def _price_items(self, items: list[dict]) -> list[dict]:
        """Valida los items y les pone el precio del catálogo.

        El cliente nunca fija el precio: si el item trae
        ``price_cents`` se ignora y se usa el sembrado.
        """
        if not isinstance(items, list) or not items:
            raise ValueError("el pedido necesita al menos un item")
        self.seed_if_empty()
        projection = StockProjection()
        projection.rebuild(self.store)
        priced = []
        for item in items:
            if not isinstance(item, dict):
                raise ValueError(f"item inválido: {item!r}")
            sku = item.get("sku")
            qty = item.get("qty")
            if not isinstance(sku, str) or not sku:
                raise ValueError(f"item sin sku válido: {item!r}")
            if isinstance(qty, bool) or not isinstance(qty, int) or qty <= 0:
                raise ValueError(
                    f"cantidad inválida para {sku!r}: {qty!r} (entero > 0)"
                )
            level = projection.get(sku)
            if level is None:
                raise ValueError(f"sku desconocido: {sku!r}")
            priced.append(
                {"sku": sku, "qty": qty, "price_cents": level["price_cents"]}
            )
        return priced

    # -- Lecturas ---------------------------------------------------------

    def get_stock(self, sku: str | None = None) -> dict:
        """Stock por SKU (``{sku: nivel}``) o de todos los SKUs.

        Un SKU desconocido devuelve ``{}`` (no es un error: es una
        consulta de lectura). El nivel es ``{"available",
        "reserved", "price_cents", "name"}``.
        """
        projection = StockProjection()
        projection.rebuild(self.store)
        if sku is not None:
            level = projection.get(sku)
            return {sku: level} if level is not None else {}
        return projection.as_dict()

    def get_order(self, order_id: str) -> dict | None:
        """Pedido por id (proyección) o None si no existe."""
        projection = OrderProjection()
        projection.rebuild(self.store)
        order = projection.get(order_id)
        if order is None:
            return None
        return {"order_id": order_id, **order}

    # -- Envío manual (pedido confirmado con envío pendiente) -----------

    def ship_order(self, order_id: str) -> dict:
        """Envía un pedido en ``confirmed`` y confirma su stock.

        Appendea en una transacción el ``OrderShipped`` del
        agregado (con tracking generado) y un ``StockCommitted``
        por SKU. Cualquier otro estado lanza ``ValueError``: un
        pedido ya enviado, notificado o cancelado no se vuelve a
        enviar.
        """
        agg = OrderAggregate.load_with_snapshot(self.store, order_id)
        if agg.order_id is None:
            raise ValueError(f"pedido no encontrado: {order_id!r}")
        if agg.status != "confirmed":
            raise ValueError(
                f"el pedido {order_id!r} está en {agg.status!r}: "
                "solo se puede enviar desde 'confirmed'"
            )
        tracking = "TRK-" + uuid.uuid4().hex[:10].upper()
        ship_event = agg.ship(tracking)
        # La proyección de stock solo cuenta los movimientos del
        # agregado del pedido: los eventos en ``stock:<sku>`` son
        # espejos que la proyección ignora a propósito (si no,
        # contarían dos veces). Por eso el commit efectivo va en el
        # agregado del pedido (con todos los items) y, además, un
        # espejo por SKU en su agregado de stock, como hace la saga
        # con la reserva (ver el comentario de StockProjection).
        stock_items = [
            {"sku": item["sku"], "qty": item["qty"]} for item in agg.items
        ]
        batch: list[dict] = [
            {
                "aggregate_id": order_id,
                "type": ship_event.type,
                "data": ship_event.data,
                "version": ship_event.version,
                "expected_seq": agg.seq,
            },
            {
                "aggregate_id": order_id,
                "type": STOCK_COMMITTED,
                "data": {"order_id": order_id, "items": stock_items},
            },
        ]
        for item in stock_items:
            batch.append(
                {
                    "aggregate_id": f"stock:{item['sku']}",
                    "type": STOCK_COMMITTED,
                    "data": {
                        "order_id": order_id,
                        "sku": item["sku"],
                        "qty": item["qty"],
                    },
                }
            )
        self.store.append_many(batch)
        return {"order_id": order_id, "status": "shipped", "tracking": tracking}

    # -- Siembra ----------------------------------------------------------

    def seed_if_empty(self) -> None:
        """Siembra el catálogo si el store no tiene ningún ``StockSeeded``."""
        if not any(
            event.type == STOCK_SEEDED for event in self.store.all_events()
        ):
            seed_store(self.store, self.tenant)
