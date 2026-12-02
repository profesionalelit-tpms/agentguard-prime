"""Siembra de stock inicial (Fase 7): Bodega El Sol, tienda peruana ficticia.

Por qué existe: para demo y tests, el stock tiene que existir antes
del primer pedido. Cada producto se siembra con un ``StockSeeded``
en su propio agregado (``stock:<sku>``) y una clave de idempotencia
(``seed:<tenant>:<sku>``): re-ejecutar la siembra no duplica eventos
ni resetea el stock que ya se movió (el store devuelve el evento
guardado sin tocar nada).

Precios en céntimos enteros (PEN), nunca floats.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from .events import STOCK_SEEDED

if TYPE_CHECKING:
    from .store import EventStore

SEED_PRODUCTS = [
    {"sku": "ARROZ-5KG", "name": "Arroz extra 5 kg", "price_cents": 2850, "stock": 40},
    {"sku": "ACEITE-1L", "name": "Aceite vegetal 1 L", "price_cents": 1200, "stock": 30},
    {"sku": "AZUCAR-1KG", "name": "Azúcar rubia 1 kg", "price_cents": 450, "stock": 50},
    {"sku": "CAFE-200G", "name": "Café molido 200 g", "price_cents": 1890, "stock": 25},
    {"sku": "ATUN-170G", "name": "Atún en aceite 170 g", "price_cents": 650, "stock": 60},
    {"sku": "HUEVO-12UD", "name": "Huevos 12 uds.", "price_cents": 900, "stock": 36},
]


def seed_store(store: "EventStore", tenant: str = "acme") -> int:
    """Siembra los 6 productos y devuelve cuántos dejó sembrados.

    Re-ejecutable: la segunda llamada devuelve 6 otra vez sin crear
    eventos nuevos (idempotencia por ``seed:<tenant>:<sku>``).
    El ``tenant`` de los eventos es el del store; el parámetro solo
    compone la clave de idempotencia y por defecto coincide con el
    tenant por defecto del store (``"acme"``).
    """
    for product in SEED_PRODUCTS:
        store.append(
            f"stock:{product['sku']}",
            STOCK_SEEDED,
            {
                "sku": product["sku"],
                "name": product["name"],
                "price_cents": product["price_cents"],
                "stock": product["stock"],
            },
            idempotency_key=f"seed:{tenant}:{product['sku']}",
            version=2,
        )
    return len(SEED_PRODUCTS)
