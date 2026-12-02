"""Job de sincronización y reconciliación de facturación (Fase 9, ADR-0044).

``sync_unsynced`` + ``reconcile`` corren como job en background
cada hora dentro del gateway: el job envía las filas no
sincronizadas del ledger local al sink de Stripe y después
reconcilia ledger ↔ sink. Cada ejecución queda registrada en el
ledger de auditoría (tenant ``system``, agente
``billing-scheduler``, acción ``billing/sync``; decisiones
``billing_sync`` y ``billing_reconcile`` en ``gateway/observe.py``)
con el resumen (enviados, duplicados, divergencias): si la
reconciliación no es ``ok``, el motivo lo dice y queda un aviso en
el log.

- Intervalo: ``AGENTGUARD_BILLING_SYNC_INTERVAL_SECONDS``, 3600 s
  (1 h) por defecto.
- Kill-switch: ``AGENTGUARD_BILLING_SCHEDULER=0`` desactiva el job
  (el gateway arranca sin él; el sync manual sigue disponible con
  :func:`run_billing_sync_once`).
- El sink es el mock de Stripe en memoria (``StripeMockSink``) en
  el laboratorio: una instancia global del proceso (ver
  :func:`get_sink`). En producción el sink es el cliente real de
  Stripe con el mismo contrato (``record`` / ``all_events``); el
  cambio es el sink, no el job. Limitación del laboratorio: el
  mock no persiste entre reinicios, así que tras reiniciar el
  gateway la reconciliación verá como ``missing_in_sink`` las filas
  ya marcadas ``synced`` (el sink perdió su memoria, no el ledger:
  las filas no se reenvían porque ya están marcadas).

El job nunca rompe el gateway: cualquier excepción en una pasada
se registra con ``logger.error`` y la siguiente pasada reintenta
en el siguiente intervalo.
"""

from __future__ import annotations

import asyncio
import logging
import os

from gateway import observe
from gateway.billing.ledger import UsageLedger, get_ledger
from gateway.billing.stripe_mock import StripeMockSink, reconcile, sync_unsynced

logger = logging.getLogger(__name__)

#: Intervalo por defecto entre pasadas del job (1 hora).
DEFAULT_INTERVAL_SECONDS = 3600

#: Tenant y agente con los que el job escribe en el ledger de auditoría.
SCHEDULER_TENANT = "system"
SCHEDULER_AGENT = "billing-scheduler"


def _scheduler_enabled() -> bool:
    """Job activo salvo AGENTGUARD_BILLING_SCHEDULER=0 (kill-switch)."""
    return os.environ.get("AGENTGUARD_BILLING_SCHEDULER", "1").strip() != "0"


def _interval_seconds() -> float:
    """Intervalo entre pasadas, en segundos (entorno o 3600 s).

    Un valor roto o no positivo cae al default con un warning:
    nunca se programa un intervalo absurdo.
    """
    raw = os.environ.get("AGENTGUARD_BILLING_SYNC_INTERVAL_SECONDS", "")
    try:
        value = float(raw) if raw.strip() else DEFAULT_INTERVAL_SECONDS
    except ValueError:
        logger.warning(
            "AGENTGUARD_BILLING_SYNC_INTERVAL_SECONDS no es un número "
            "(%r); se usa el default %d s",
            raw, DEFAULT_INTERVAL_SECONDS,
        )
        return float(DEFAULT_INTERVAL_SECONDS)
    if value <= 0:
        logger.warning(
            "AGENTGUARD_BILLING_SYNC_INTERVAL_SECONDS no positivo "
            "(%s); se usa el default %d s",
            raw, DEFAULT_INTERVAL_SECONDS,
        )
        return float(DEFAULT_INTERVAL_SECONDS)
    return value


# -- Sink global (mock de Stripe en laboratorio) --------------------------

_sink: StripeMockSink | None = None


def get_sink() -> StripeMockSink:
    """El sink de Stripe del proceso (mock en memoria, laboratorio).

    Una sola instancia por proceso: el job y los tests comparten el
    mismo sink, así que lo enviado en una pasada sigue ahí en la
    reconciliación de la siguiente. En producción es el cliente
    real de Stripe (mismo contrato); el cambio es el sink, no el job.
    """
    global _sink
    if _sink is None:
        _sink = StripeMockSink()
    return _sink


def _reset_sink_cache() -> None:
    """Olvida el sink cacheado (solo para tests)."""
    global _sink
    _sink = None


# -- Una pasada -------------------------------------------------------------

def _real_stripe_sink_configured() -> bool:
    """True si hay un sink real de Stripe configurado.

    Señal: ``AGENTGUARD_STRIPE_API_KEY`` no vacía (la clave del
    cliente real de Stripe, mismo contrato que el mock). Sin ella
    el job usa el mock de laboratorio. Cuando llegue el cliente
    real, ``get_sink()`` debe devolverlo con la clave puesta y
    este aviso desaparecerá solo.
    """
    return bool(os.environ.get("AGENTGUARD_STRIPE_API_KEY", "").strip())


def run_billing_sync_once(
    ledger: UsageLedger | None = None,
    sink: StripeMockSink | None = None,
) -> dict:
    """Una pasada de sync + reconcile; devuelve el informe.

    Envía las filas no sincronizadas al sink (las marca ``synced``)
    y reconcilia ledger ↔ sink. Cada ejecución queda en el ledger
    de auditoría (``billing_sync`` con enviados/duplicados y
    ``billing_reconcile`` con el resultado): si la reconciliación
    no es ``ok``, queda además un aviso en el log. Nunca lanza: un
    fallo se registra y se devuelve como informe con ``"ok": False``
    y el error en ``"error"``.

    Decisión del cierre de la Fase 9 (ADR-0050): en producción,
    si no hay sink real de Stripe configurado, cada pasada AVISA
    en el log (no falla en silencio ni rompe el gateway): sin
    el aviso, el job usaría el mock de laboratorio y el uso no
    saldría nunca a Stripe sin que nadie lo notara.
    """
    ledger = ledger if ledger is not None else get_ledger()
    sink = sink if sink is not None else get_sink()
    if isinstance(sink, StripeMockSink) and not _real_stripe_sink_configured():
        logger.warning(
            "sin sink real de Stripe configurado "
            "(AGENTGUARD_STRIPE_API_KEY vacío): el job usa el mock "
            "de laboratorio y NO envía uso a Stripe; las filas "
            "quedan en el ledger local pendientes de envío"
        )
    try:
        sync_result = sync_unsynced(ledger, sink)
    except Exception as exc:  # noqa: BLE001 - el job nunca rompe el gateway
        logger.error("sync de facturación falló: %s", exc)
        observe.audit_append(
            SCHEDULER_TENANT, SCHEDULER_AGENT, "billing/sync",
            observe.BILLING_SYNC, reason=f"error: {exc}",
        )
        return {"sent": 0, "duplicates": 0, "synced_ids": [],
                "reconcile": {"ok": False}, "error": str(exc)}
    observe.audit_append(
        SCHEDULER_TENANT, SCHEDULER_AGENT, "billing/sync",
        observe.BILLING_SYNC,
        reason=(
            f"enviados={sync_result['sent']} "
            f"duplicados={sync_result['duplicates']}"
        ),
    )
    try:
        report = reconcile(ledger, sink)
    except Exception as exc:  # noqa: BLE001 - ver arriba
        logger.error("reconciliación de facturación falló: %s", exc)
        observe.audit_append(
            SCHEDULER_TENANT, SCHEDULER_AGENT, "billing/sync",
            observe.BILLING_RECONCILE, reason=f"error: {exc}",
        )
        return {**sync_result,
                "reconcile": {"ok": False}, "error": str(exc)}
    observe.audit_append(
        SCHEDULER_TENANT, SCHEDULER_AGENT, "billing/sync",
        observe.BILLING_RECONCILE,
        reason=(
            "ok" if report["ok"] else
            f"divergencias: sin_enviar={len(report['missing_in_sink'])} "
            f"sin_fila_local={len(report['missing_in_ledger'])} "
            f"cantidad_distinta={len(report['quantity_mismatch'])}"
        ),
    )
    if not report["ok"]:
        logger.warning(
            "reconciliación de facturación con divergencias: "
            "sin_enviar=%d sin_fila_local=%d cantidad_distinta=%d",
            len(report["missing_in_sink"]),
            len(report["missing_in_ledger"]),
            len(report["quantity_mismatch"]),
        )
    return {**sync_result, "reconcile": report}


# -- Bucle en background ------------------------------------------------------

async def billing_scheduler_loop(
    interval_seconds: float | None = None,
    *,
    ledger: UsageLedger | None = None,
    sink: StripeMockSink | None = None,
) -> None:
    """Bucle del job: una pasada cada ``interval_seconds``.

    Corre hasta que se cancele la tarea (el lifespan del gateway la
    cancela al parar). La primera pasada es inmediata al arrancar:
    no se espera una hora para el primer sync.
    """
    interval = (
        _interval_seconds() if interval_seconds is None else interval_seconds
    )
    while True:
        run_billing_sync_once(ledger=ledger, sink=sink)
        await asyncio.sleep(interval)


_task: asyncio.Task | None = None


def start_billing_scheduler() -> asyncio.Task | None:
    """Arranca el job en background (o None si el kill-switch lo apaga).

    Idempotente: si ya hay una tarea viva, la devuelve sin crear
    otra. Debe llamarse con un bucle de eventos en curso (el
    lifespan del gateway). Con ``AGENTGUARD_BILLING_SCHEDULER=0``
    no arranca nada y avisa en el log.
    """
    global _task
    if _task is not None and not _task.done():
        return _task
    if not _scheduler_enabled():
        logger.warning(
            "job de facturación desactivado "
            "(AGENTGUARD_BILLING_SCHEDULER=0): sync y reconciliación "
            "solo manuales"
        )
        return None
    try:
        loop = asyncio.get_running_loop()
    except RuntimeError:
        logger.warning(
            "sin bucle de eventos en curso: el job de facturación "
            "no arranca"
        )
        return None
    _task = loop.create_task(
        billing_scheduler_loop(), name="billing-scheduler"
    )
    logger.info(
        "job de facturación arrancado (intervalo %ss)",
        _interval_seconds(),
    )
    return _task


def stop_billing_scheduler() -> None:
    """Cancela el job si está corriendo (parada del gateway)."""
    global _task
    if _task is not None and not _task.done():
        _task.cancel()
    _task = None
