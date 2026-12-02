"""Mock de Stripe Billing Meters (AgentGuard Prime, Fase 8; ADR-0044).

Sustituto en memoria de la API real de Stripe Billing Meters, solo
para laboratorio y tests. NUNCA llama a la API real de Stripe y NO
acepta claves: el constructor rechaza cualquier ``api_key`` con
:class:`ValueError` (una clave real aquí sería un secreto en el
repo y un gasto real; el mock no la necesita para nada).

Comportamiento que imita de Stripe:

- **Deduplicación por identificador en ventana de 24 h**: un
  evento de meter con el mismo identificador (aquí, la
  ``idempotency_key`` del ledger) dentro de 24 h se rechaza como
  duplicado y no se registra dos veces. Fuera de la ventana, el
  mismo identificador se acepta de nuevo (como Stripe).
- **Eventos por tenant**: cada evento lleva su tenant; el sink
  nunca mezcla tenants en una consulta.

Funciones de nivel de módulo:

- :func:`sync_unsynced`: envía las filas no sincronizadas del
  ledger al sink y las marca ``synced`` (también las que el sink
  ya tenía como duplicadas: el envío ya ocurrió, solo faltaba la
  marca local).
- :func:`reconcile`: compara ledger local vs sink y devuelve las
  divergencias: filas locales sin enviar, eventos del sink sin
  fila local y cantidades distintas para la misma clave.
"""

from __future__ import annotations

import copy
import logging
from datetime import datetime, timedelta, timezone

logger = logging.getLogger(__name__)

#: Ventana de deduplicación de Stripe Billing Meters: 24 h.
DEDUP_WINDOW = timedelta(hours=24)


def _parse_iso(value: str) -> datetime:
    """Parsea un ISO 8601 (con ``Z`` o con offset) a datetime con tz."""
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


class StripeMockSink:
    """Sink en memoria que registra los eventos que recibiría Stripe."""

    def __init__(self, api_key: str | None = None) -> None:
        if api_key is not None:
            raise ValueError(
                "el mock de Stripe no acepta claves: no hay API real "
                "que llamar y una clave aquí sería un secreto en el "
                "repo; pasa el sink sin argumentos"
            )
        # Lista viva de eventos (dicts): la inspección la usa
        # ``reconcile`` y los tests; mutarla a mano es la forma
        # documentada de simular una divergencia del lado de
        # Stripe (p. ej. borrar un evento o cambiar su cantidad).
        self.events: list[dict] = []

    def record(self, event: dict, *, received_at: str | None = None) -> bool:
        """Registra un evento de meter; False si es duplicado en 24 h.

        ``event`` lleva ``tenant``, ``agent_id``, ``meter``,
        ``quantity``, ``idempotency_key`` y ``occurred_at`` (la
        forma de una fila del ledger). El identificador de
        deduplicación es ``(meter, idempotency_key)``. ``received_at``
        es inyectable (tests); por defecto, ahora en UTC.
        """
        for field in ("tenant", "meter", "quantity", "idempotency_key"):
            if field not in event:
                raise ValueError(f"al evento le falta {field!r}")
        now = received_at or datetime.now(timezone.utc).isoformat()
        now_dt = _parse_iso(now)
        for existing in self.events:
            if (
                existing["meter"] == event["meter"]
                and existing["idempotency_key"] == event["idempotency_key"]
                and abs(now_dt - _parse_iso(existing["received_at"]))
                < DEDUP_WINDOW
            ):
                logger.info(
                    "evento de meter duplicado en 24 h, se descarta "
                    "(meter=%s, idempotency_key=%s)",
                    event["meter"], event["idempotency_key"],
                )
                return False
        stored = {
            "tenant": event["tenant"],
            "agent_id": event.get("agent_id", ""),
            "meter": event["meter"],
            "quantity": event["quantity"],
            "unit_price_cents": event.get("unit_price_cents"),
            "occurred_at": event.get("occurred_at", now),
            "idempotency_key": event["idempotency_key"],
            "received_at": now,
        }
        self.events.append(stored)
        return True

    def delete(self, idempotency_key: str, *, meter: str | None = None) -> int:
        """Borra eventos del sink por clave (solo laboratorio/tests).

        Simula una pérdida del lado de Stripe: ``reconcile`` debe
        detectarlo como fila local sin enviar. Devuelve cuántos
        borró.
        """
        before = len(self.events)
        self.events = [
            e for e in self.events
            if not (
                e["idempotency_key"] == idempotency_key
                and (meter is None or e["meter"] == meter)
            )
        ]
        return before - len(self.events)

    def all_events(self, tenant: str | None = None) -> list[dict]:
        """Eventos del sink (copias), opcionalmente de un solo tenant."""
        events = self.events if tenant is None else [
            e for e in self.events if e["tenant"] == tenant
        ]
        return [copy.deepcopy(e) for e in events]

    def count(self, tenant: str | None = None) -> int:
        """Número de eventos del sink (de un tenant, o de todos)."""
        return len(self.all_events(tenant))


def sync_unsynced(ledger, sink: StripeMockSink, *, limit: int = 100) -> dict:
    """Envía las filas no sincronizadas del ledger al sink.

    Devuelve ``{"sent": n, "duplicates": n, "synced_ids": [...]}``.
    Cada fila aceptada por el sink se marca ``synced`` en el ledger;
    una fila que el sink rechaza como duplicada también se marca:
    el evento ya estaba en Stripe, solo faltaba la marca local
    (recuperación idempotente tras un fallo entre envío y marca).
    """
    rows = ledger.unsynced(limit=limit)
    sent = 0
    duplicates = 0
    synced_ids: list[int] = []
    for row in rows:
        if sink.record(row):
            sent += 1
        else:
            duplicates += 1
        synced_ids.append(row["id"])
    if synced_ids:
        ledger.mark_synced(synced_ids)
    return {"sent": sent, "duplicates": duplicates, "synced_ids": synced_ids}


def reconcile(ledger, sink: StripeMockSink) -> dict:
    """Compara el ledger local con el sink y devuelve las divergencias.

    - ``missing_in_sink``: filas locales que el sink no tiene
      (nunca enviadas, o borradas del lado de Stripe).
    - ``missing_in_ledger``: eventos del sink sin fila local
      (cobrados por Stripe sin registro local).
    - ``quantity_mismatch``: misma ``idempotency_key`` en ambos
      lados con cantidad distinta (cada entrada trae la fila local
      y el evento del sink).
    - ``ok``: True solo si las tres listas están vacías.
    """
    local_rows: list[dict] = []
    for tenant in ledger.tenants():
        local_rows.extend(ledger.get_usage(tenant, limit=10_000))
    local_by_key = {r["idempotency_key"]: r for r in local_rows}
    sink_by_key = {e["idempotency_key"]: e for e in sink.all_events()}
    missing_in_sink = [
        r for key, r in local_by_key.items() if key not in sink_by_key
    ]
    missing_in_ledger = [
        e for key, e in sink_by_key.items() if key not in local_by_key
    ]
    quantity_mismatch = [
        {"local": local_by_key[key], "sink": sink_by_key[key]}
        for key in local_by_key
        if key in sink_by_key
        and local_by_key[key]["quantity"] != sink_by_key[key]["quantity"]
    ]
    return {
        "missing_in_sink": missing_in_sink,
        "missing_in_ledger": missing_in_ledger,
        "quantity_mismatch": quantity_mismatch,
        "ok": not (missing_in_sink or missing_in_ledger or quantity_mismatch),
    }
