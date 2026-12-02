"""Proyecciones de lectura (Fase 7): stock y pedidos.

Por qué existe: el event store es la fuente de verdad, pero nadie
quiere replegar todo el historial para saber cuánto arroz queda o
en qué estado está un pedido. Las proyecciones son vistas de
lectura que se reconstruyen releyendo los eventos
(:meth:`rebuild`) y se mantienen aplicando cada evento nuevo
(:meth:`apply`). Si una proyección se corrompe, se tira y se
reconstruye desde cero: el historial manda.

Los importes y cantidades son enteros (céntimos y unidades): las
proyecciones solo suman y restan enteros, nunca floats.
"""

from __future__ import annotations

import copy

from .events import (
    ORDER_CANCELLED,
    ORDER_CONFIRMED,
    ORDER_NOTIFIED,
    ORDER_PLACED,
    ORDER_SHIPPED,
    PAYMENT_FAILED,
    PAYMENT_RECEIVED,
    STOCK_COMMITTED,
    STOCK_RELEASED,
    STOCK_RESERVED,
    STOCK_SEEDED,
    Event,
)
from .upcasters import upcast


def _as_dict(event: Event | dict) -> dict:
    """Normaliza un Event o un dict de evento a dict (con upcast)."""
    raw = event.to_dict() if isinstance(event, Event) else dict(event)
    return upcast(raw)


def _items_of(data: dict) -> list[dict]:
    """Items de un evento de stock: lista ``items`` o un solo sku/qty."""
    if "items" in data:
        return list(data["items"])
    if "sku" in data:
        return [{"sku": data["sku"], "qty": data.get("qty", 0)}]
    return []


def _zero_level() -> dict:
    return {"available": 0, "reserved": 0, "price_cents": 0, "name": ""}


class StockProjection:
    """Niveles de stock por SKU: disponible, reservado, precio, nombre.

    - ``StockSeeded`` fija disponible + precio + nombre.
    - ``StockReserved`` mueve disponible -> reservado.
    - ``StockReleased`` mueve reservado -> disponible.
    - ``StockCommitted`` descuenta de reservado (venta cerrada).
    """

    def __init__(self) -> None:
        self.levels: dict[str, dict] = {}

    def apply(self, event: Event | dict) -> None:
        ev = _as_dict(event)
        data = ev["data"]
        event_type = ev["type"]

        if event_type == STOCK_SEEDED:
            sku = data["sku"]
            self.levels[sku] = {
                "available": int(data.get("stock", 0)),
                "reserved": 0,
                "price_cents": int(data.get("price_cents", 0)),
                "name": data.get("name", ""),
            }
            return

        # Espejos por SKU: la saga (``retail/saga.py``) appendea cada
        # movimiento de stock dos veces —el evento del agregado del
        # pedido (con ``items``) y su espejo en el agregado
        # ``stock:<sku>`` (con un solo ``sku``/``qty``)—. La
        # proyección cuenta solo el del pedido; contar el espejo
        # duplicaría el movimiento (reservar 2 de arroz restaría 4).
        # ``StockSeeded`` no es un espejo: es la siembra y ya se
        # aplicó arriba, así que el salto solo cubre los movimientos.
        if event_type in (STOCK_RESERVED, STOCK_RELEASED, STOCK_COMMITTED):
            if str(ev.get("aggregate_id", "")).startswith("stock:"):
                return

        for item in _items_of(data):
            sku = item["sku"]
            qty = int(item["qty"])
            level = self.levels.setdefault(sku, _zero_level())
            if event_type == STOCK_RESERVED:
                level["available"] -= qty
                level["reserved"] += qty
            elif event_type == STOCK_RELEASED:
                level["reserved"] -= qty
                level["available"] += qty
            elif event_type == STOCK_COMMITTED:
                level["reserved"] -= qty
            # Otros tipos no tocan el stock.

    def rebuild(self, store) -> None:
        """Reconstruye desde cero releyendo todo el historial."""
        self.levels = {}
        for event in store.all_events():
            self.apply(event)

    def get(self, sku: str) -> dict | None:
        """Nivel de un SKU (copia) o None si no existe."""
        level = self.levels.get(sku)
        return dict(level) if level is not None else None

    def as_dict(self) -> dict:
        """Copia profunda de todos los niveles."""
        return copy.deepcopy(self.levels)


class OrderProjection:
    """Pedidos por order_id: estado, items, total, pago y envío.

    ``StockReleased`` no cambia el estado del pedido (liberar es un
    efecto sobre el stock); el resto de eventos mueve el ``status``
    igual que la máquina del agregado.
    """

    def __init__(self) -> None:
        self.orders: dict[str, dict] = {}

    def _entry(self, order_id: str, tenant: str) -> dict:
        return self.orders.setdefault(
            order_id,
            {
                "status": "",
                "items": [],
                "total_cents": 0,
                "tenant": tenant,
                "payment_ref": None,
                "tracking": None,
            },
        )

    # Tipos que pertenecen al pedido; el resto (p. ej. StockSeeded,
    # cuyo agregado es "stock:<sku>") se ignora antes de crear nada:
    # si no, cada SKU sembrado aparecería como un pedido fantasma.
    _ORDER_TYPES = {
        ORDER_PLACED,
        STOCK_RESERVED,
        PAYMENT_RECEIVED,
        PAYMENT_FAILED,
        ORDER_CONFIRMED,
        ORDER_SHIPPED,
        ORDER_NOTIFIED,
        ORDER_CANCELLED,
    }

    def apply(self, event: Event | dict) -> None:
        ev = _as_dict(event)
        data = ev["data"]
        event_type = ev["type"]
        if event_type not in self._ORDER_TYPES:
            return
        order_id = data.get("order_id") or ev["aggregate_id"]
        entry = self._entry(order_id, ev["tenant"])

        if event_type == ORDER_PLACED:
            entry.update(
                {
                    "status": "created",
                    "items": [dict(i) for i in data.get("items", [])],
                    "total_cents": data.get("total_cents", 0),
                    "tenant": data.get("tenant") or ev["tenant"],
                    "payment_ref": None,
                    "tracking": None,
                }
            )
        elif event_type == STOCK_RESERVED:
            entry["status"] = "stock_reserved"
        elif event_type == PAYMENT_RECEIVED:
            entry["status"] = "paid"
            entry["payment_ref"] = data.get("payment_ref")
        elif event_type == PAYMENT_FAILED:
            entry["status"] = "payment_failed"
        elif event_type == ORDER_CONFIRMED:
            entry["status"] = "confirmed"
        elif event_type == ORDER_SHIPPED:
            entry["status"] = "shipped"
            entry["tracking"] = data.get("tracking")
        elif event_type == ORDER_NOTIFIED:
            entry["status"] = "notified"
        elif event_type == ORDER_CANCELLED:
            entry["status"] = "cancelled"
        # StockReleased y resto: no tocan el pedido.

    def rebuild(self, store) -> None:
        """Reconstruye desde cero releyendo todo el historial."""
        self.orders = {}
        for event in store.all_events():
            self.apply(event)

    def get(self, order_id: str) -> dict | None:
        """Pedido (copia) o None si no existe."""
        order = self.orders.get(order_id)
        return copy.deepcopy(order) if order is not None else None

    def as_dict(self) -> dict:
        """Copia profunda de todos los pedidos."""
        return copy.deepcopy(self.orders)
