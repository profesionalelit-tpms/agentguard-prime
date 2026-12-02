"""Upcasters: migran eventos viejos a la versión actual (Fase 7).

Por qué existe: el historial es append-only y nunca se reescribe.
Cuando cambia la forma de un evento, los eventos ya guardados siguen
en su versión vieja y hay que migrarlos AL LEER, no al escribir.
Cada upcaster recibe el dict del evento y devuelve otro dict en la
versión actual, sin mutar el original.

Dónde se aplica: NO lo aplica el store (el store devuelve los
eventos tal como se guardaron, para que el historial sea fiel).
Lo aplica el agregado al hacer replay —ver
:meth:`retail.aggregate.OrderAggregate.apply`— y las proyecciones
al reconstruirse. Así un evento v1 guardado hace meses se pliega
igual que uno v2 de hoy.

Versiones actuales: ``OrderPlaced`` v2 (añade ``currency``),
``StockSeeded`` v2 (añade ``name``). Un evento de un tipo conocido
con una versión que el upcaster no conoce es un error de
programación o de datos corruptos: se lanza ``ValueError`` en vez
de plegarlo a ciegas. Los tipos que el upcaster no conoce pasan
tal cual (no son su responsabilidad).
"""

from __future__ import annotations

# Tipo de evento -> versión actual que entienden agregado y proyecciones.
CURRENT_VERSIONS = {
    "OrderPlaced": 2,
    "StockSeeded": 2,
}

# Moneda por defecto de la tienda (Bodega El Sol, Perú): los importes
# ya son céntimos enteros, así que la migración solo añade la etiqueta.
DEFAULT_CURRENCY = "PEN"


def _name_from_sku(sku: str) -> str:
    """Nombre legible derivado del SKU, solo como fallback.

    Los productos sembrados ya llevan su nombre real (ver
    ``retail/seed.py``); esto cubre eventos v1 viejos que se
    guardaron sin ``name``. ``"ARROZ-5KG"`` -> ``"Arroz 5kg"``.
    """
    return sku.replace("-", " ").replace("_", " ").capitalize()


def upcast(event: dict) -> dict:
    """Migra un evento (dict) a su versión actual y lo devuelve.

    No muta el dict recibido. Versión desconocida de un tipo
    conocido -> ``ValueError``. Tipos desconocidos -> se devuelven
    tal cual (copia).
    """
    ev = dict(event)
    data = dict(ev.get("data") or {})
    ev["data"] = data
    event_type = ev.get("type")
    version = ev.get("version", 1)

    if event_type == "OrderPlaced":
        if version == 1:
            # v1 -> v2: los importes ya eran céntimos enteros; solo
            # faltaba etiquetar la moneda.
            data.setdefault("currency", DEFAULT_CURRENCY)
            ev["version"] = 2
        elif version == 2:
            pass
        else:
            raise ValueError(
                f"OrderPlaced: versión desconocida {version!r}"
                f" (actual: {CURRENT_VERSIONS['OrderPlaced']})"
            )
    elif event_type == "StockSeeded":
        if version == 1:
            data.setdefault("name", _name_from_sku(str(data.get("sku", ""))))
            ev["version"] = 2
        elif version == 2:
            pass
        else:
            raise ValueError(
                f"StockSeeded: versión desconocida {version!r}"
                f" (actual: {CURRENT_VERSIONS['StockSeeded']})"
            )
    # Tipos sin migración registrada: se devuelven tal cual.
    return ev
