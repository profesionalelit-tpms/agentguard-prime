"""Precios y unidades facturables (AgentGuard Prime, Fase 8).

Las unidades facturables y sus precios viven en código (no en la
base de datos) para que el ledger registre el precio vigente en el
momento del uso (``unit_price_cents`` queda congelado en cada fila):
cambiar un precio nunca reescribe el pasado.

Precios de LABORATORIO, en céntimos de dólar, sin dinero real y sin
ninguna clave de Stripe: son defaults documentados, configurables
por entorno. El precio real de producción lo fija el plan comercial
y se inyecta por las mismas variables de entorno.
"""

from __future__ import annotations

import logging
import math
import os

logger = logging.getLogger(__name__)

# -- Unidades facturables -----------------------------------------------

#: Una por cada llamada gobernada que el gateway ejecuta
#: (``observe.ALLOWED_OBSERVED``). Las llamadas denegadas,
#: bloqueadas por detección o rechazadas por pin NO se facturan:
#: no hubo ejecución gobernada que cobrar.
TOOL_CALL = "tool_call"

#: Segundos de ejecución en el sandbox, redondeados hacia arriba,
#: con un mínimo de 1 s por ejecución (``observe.SANDBOX_EXECUTED``,
#: duración del ``reason`` ``duration=<s>s``).
SANDBOX_SECOND = "sandbox_second"

#: Uno por cada evento retail publicado por el núcleo retail
#: (``retail_event``; se registra con
#: :func:`gateway.billing.ledger.record_retail_event`).
RETAIL_EVENT = "retail_event"

#: meter -> (descripción, unidad, variable de entorno, precio por defecto)
METERS: dict[str, dict[str, object]] = {
    TOOL_CALL: {
        "description": "Llamada gobernada ejecutada por el gateway",
        "unit": "llamada",
        "env_var": "AGENTGUARD_BILLING_PRICE_TOOL_CALL_CENTS",
        "default_price_cents": 2,
    },
    SANDBOX_SECOND: {
        "description": "Segundo de ejecución en sandbox (redondeo hacia arriba, mín. 1 s)",
        "unit": "segundo",
        "env_var": "AGENTGUARD_BILLING_PRICE_SANDBOX_SECOND_CENTS",
        "default_price_cents": 1,
    },
    RETAIL_EVENT: {
        "description": "Evento retail publicado",
        "unit": "evento",
        "env_var": "AGENTGUARD_BILLING_PRICE_RETAIL_EVENT_CENTS",
        "default_price_cents": 5,
    },
}


def list_meters() -> dict[str, dict[str, object]]:
    """Copia de las unidades facturables con su precio vigente."""
    return {
        meter: {**spec, "price_cents": get_price_cents(meter)}
        for meter, spec in METERS.items()
    }


def get_price_cents(meter: str) -> int:
    """Precio vigente de un meter, en céntimos (entorno o default).

    Lanza :class:`ValueError` si el meter no existe. Un valor de
    entorno no entero o negativo se ignora con un warning y se usa
    el default documentado (nunca se factura con un precio roto).
    """
    spec = METERS.get(meter)
    if spec is None:
        raise ValueError(f"meter desconocido: {meter!r}")
    default = int(spec["default_price_cents"])  # type: ignore[arg-type]
    raw = os.environ.get(str(spec["env_var"]))
    if raw is None or raw.strip() == "":
        return default
    try:
        value = int(raw)
    except ValueError:
        logger.warning(
            "%s no es un entero (%r); se usa el default %d céntimos",
            spec["env_var"], raw, default,
        )
        return default
    if value < 0:
        logger.warning(
            "%s es negativo (%d); se usa el default %d céntimos",
            spec["env_var"], value, default,
        )
        return default
    return value


def sandbox_seconds(duration_seconds: float) -> int:
    """Segundos facturables de una ejecución: techo, mínimo 1 s.

    ``0.1 s -> 1``; ``2.3 s -> 3``; ``2.0 s -> 2``. Una duración
    negativa o no numérica lanza :class:`ValueError` (es un error
    de programación del llamador, no un uso que facturar).
    """
    if not isinstance(duration_seconds, (int, float)) or isinstance(
        duration_seconds, bool
    ):
        raise ValueError(
            f"duración no numérica: {duration_seconds!r}"
        )
    if duration_seconds < 0 or math.isnan(duration_seconds) or math.isinf(duration_seconds):
        raise ValueError(
            f"duración inválida: {duration_seconds!r}"
        )
    return max(1, math.ceil(duration_seconds))
