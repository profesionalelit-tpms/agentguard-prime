"""Métricas Prometheus canónicas (AgentGuard Prime, Fase 9, ADR-0014).

Nombres y labels EXACTOS que usan los dashboards (Fase 9): no
renombrarlos. Dos servicios exponen ``GET /metrics`` con estos
nombres; cada uno registra solo lo que observa:

- gateway: duración de peticiones, decisiones de política,
  hallazgos de detección, ejecuciones de sandbox, céntimos
  facturados, errores HTTP y fallos de auditoría.
- retail-mcp: duración de peticiones, pedidos retail, estados de
  saga, stock disponible y sagas abiertas (la saga y el stock
  viven en su proceso; el enganche de la saga vive en
  ``retail/saga.py`` y el refresco de gauges en
  ``retail-mcp/observability.py``).

Los contadores y gauges de retail se DEFINEN también en el
gateway (sin que nadie los mueva ahí: en su scrape quedan a 0 /
sin series) para que el nombre exista en ambos scrapes y el
dashboard pueda sumar por job sin huecos (decisión del cierre
de la Fase 9, ADR-0050).

Sin ``prometheus-client`` instalado, todo es no-op: las funciones
de registro no hacen nada y ``/metrics`` no se añade (fail-open,
ADR-0049).
"""

from __future__ import annotations

import logging
import re

logger = logging.getLogger(__name__)

try:
    from prometheus_client import (
        REGISTRY,
        CollectorRegistry,
        Counter,
        Gauge,
        Histogram,
        generate_latest,
    )

    _PROMETHEUS_AVAILABLE = True
except ImportError:  # pragma: no cover - sin prometheus-client
    REGISTRY = None  # type: ignore[assignment]
    CollectorRegistry = None  # type: ignore[assignment]
    Counter = None  # type: ignore[assignment]
    Gauge = None  # type: ignore[assignment]
    Histogram = None  # type: ignore[assignment]
    generate_latest = None  # type: ignore[assignment]
    _PROMETHEUS_AVAILABLE = False

# -- Nombres canónicos (no renombrar: los usan los dashboards) --------
REQUEST_DURATION_SECONDS = "agentguard_gateway_request_duration_seconds"
POLICY_DECISIONS_TOTAL = "agentguard_policy_decisions_total"
DETECTION_FINDINGS_TOTAL = "agentguard_detection_findings_total"
SANDBOX_EXECUTIONS_TOTAL = "agentguard_sandbox_executions_total"
SAGA_STATES_TOTAL = "agentguard_saga_states_total"
BILLING_CENTS_TOTAL = "agentguard_billing_cents_total"
HTTP_ERRORS_TOTAL = "agentguard_http_errors_total"
AUDIT_FAILURES_TOTAL = "agentguard_audit_failures_total"
RETAIL_ORDERS_TOTAL = "agentguard_retail_orders_total"
# Gauges retail (Fase 9, cierre; ADR-0050): stock disponible por
# tenant/SKU (desde la proyección de stock) y sagas abiertas
# (en `running`, no terminales) por tenant. Los mueve retail-mcp
# tras cada tools/call (ver retail-mcp/observability.py); el
# gateway solo los define (a 0 en su scrape).
STOCK_UNITS = "agentguard_stock_units"
SAGA_OPEN = "agentguard_saga_open"

# Buckets de latencia del gateway (de 5 ms a 10 s).
DURATION_BUCKETS = (0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10)

# -- Decisiones de observe.py -> contadores ------------------------------
# Decisiones de política (gateway/policies + autorización + registro):
# el label `decision` es el nombre de la decisión tal cual.
POLICY_DECISIONS = frozenset(
    {
        "allowed_observed",
        "denied_observed",
        "denied_policy",
        "pending_approval",
        "approval_executed",
        "denied_authorization",
        "rejected_unregistered",
        "rejected_pin_mismatch",
        "mode_changed",
    }
)
# Decisiones de detección: el label `outcome` sale de la decisión.
DETECTION_FLAGGED = "detection_flagged"
DETECTION_BLOCKED = "detection_blocked"
# Decisiones de sandbox: el label `result` sale de la decisión.
SANDBOX_DECISIONS = {
    "sandbox_executed": "executed",
    "sandbox_blocked": "blocked",
    "sandbox_timeout": "timeout",
    "sandbox_failed": "failed",
    "sandbox_disabled": "disabled",
}
# La facturación NO se calcula aquí (Fase 9, cierre; ADR-0050):
# ``record_decision`` ve ``allowed_observed`` ANTES de ejecutar,
# así que mapear esa decisión a ``tool_call`` facturaba también
# las llamadas que luego se denegaban en el sandbox (p. ej.
# retail-mcp 401 por tenant no autorizado): la métrica
# sobre-contaba frente al ledger. El punto de verdad es el
# ledger de uso (``gateway/observe.py``: ``_BILLABLE_ON_RECORD``,
# solo ``SANDBOX_EXECUTED`` al registrarse, y el ``tool_call``
# explícito del gateway tras la ejecución confirmada). Los
# céntimos de ``agentguard_billing_cents_total`` los registra el
# envoltorio de ``observe.record_usage_for_decision`` en
# ``gateway/observability/middleware.py``: solo cuando el ledger
# escribe una fila de verdad, con el importe de la fila
# (cantidad x precio congelado). Una decisión denegada nunca
# llega ahí: su métrica queda en 0.
# Razón de hallazgo: "<capa> <patrón> conf=<x>: <mensaje>".
_FINDING_RE = re.compile(r"^(\S+)\s+(\S+)\s+conf=")


class GatewayMetrics:
    """Las 11 métricas canónicas sobre un registro."""

    def __init__(self, registry) -> None:
        self.registry = registry
        self.request_duration = _create_or_get(
            registry, Histogram,
            REQUEST_DURATION_SECONDS,
            "Duración de las peticiones HTTP del gateway (segundos).",
            ("method", "route", "status"),
            buckets=DURATION_BUCKETS,
        )
        self.policy_decisions = _create_or_get(
            registry, Counter,
            POLICY_DECISIONS_TOTAL,
            "Decisiones de política/registro del gateway.",
            ("tenant", "decision"),
        )
        self.detection_findings = _create_or_get(
            registry, Counter,
            DETECTION_FINDINGS_TOTAL,
            "Hallazgos de detección en capas.",
            ("layer", "pattern", "outcome"),
        )
        self.sandbox_executions = _create_or_get(
            registry, Counter,
            SANDBOX_EXECUTIONS_TOTAL,
            "Ejecuciones en el sandbox del gateway.",
            ("result",),
        )
        self.saga_states = _create_or_get(
            registry, Counter,
            SAGA_STATES_TOTAL,
            "Estados persistidos por la saga de checkout retail.",
            ("state",),
        )
        self.billing_cents = _create_or_get(
            registry, Counter,
            BILLING_CENTS_TOTAL,
            "Céntimos facturados por uso (ledger de facturación).",
            ("tenant", "unit"),
        )
        self.http_errors = _create_or_get(
            registry, Counter,
            HTTP_ERRORS_TOTAL,
            "Respuestas HTTP de error (>= 400).",
            ("tenant", "status"),
        )
        self.audit_failures = _create_or_get(
            registry, Counter,
            AUDIT_FAILURES_TOTAL,
            "Fallos al escribir en el ledger de auditoría.",
            (),
        )
        self.retail_orders = _create_or_get(
            registry, Counter,
            RETAIL_ORDERS_TOTAL,
            "Pedidos retail procesados (crear_pedido).",
            ("tenant", "status"),
        )
        self.stock_units = _create_or_get(
            registry, Gauge,
            STOCK_UNITS,
            "Stock disponible por tenant y SKU (proyección de stock).",
            ("tenant", "sku"),
        )
        self.saga_open = _create_or_get(
            registry, Gauge,
            SAGA_OPEN,
            "Sagas de checkout abiertas (en running, no terminales).",
            ("tenant",),
        )

    def exposition(self) -> tuple[bytes, str]:
        """Cuerpo y content-type de GET /metrics para este registro."""
        from prometheus_client import CONTENT_TYPE_LATEST

        return generate_latest(self.registry), CONTENT_TYPE_LATEST


def _create_or_get(registry, cls, name, doc, labelnames, **kwargs):
    """Crea una métrica en el registro, o reutiliza la existente.

    prometheus-client no deja registrar dos veces el mismo nombre
    en un registro (ValueError). En producción cada servicio tiene
    su propio registro y esto no pasa; en los tests gateway y
    retail-mcp comparten proceso y registro, y el segundo que
    llega reutiliza los colectores del primero (las definiciones
    son idénticas en ambos módulos). Sin esta guarda, instalar
    los dos servicios en un mismo proceso rompería.
    """
    try:
        return cls(name, doc, labelnames=labelnames, registry=registry, **kwargs)
    except ValueError:
        # El nombre tal cual ya es una de las claves registradas
        # (Counter: "<base>" y "<base>_total"; Histogram: "<base>"
        # y "<base>_bucket"): reutilizar el colector existente.
        existing = registry._names_to_collectors.get(name)
        if existing is None:
            raise
        return existing


# Caché por registro: prometheus-client no deja crear dos veces la
# misma métrica en un registro (ValueError); instalar dos veces
# sobre el mismo registro reutiliza el objeto ya creado.
_metrics_cache: dict[int, tuple[object, GatewayMetrics]] = {}


def get_metrics(registry=None) -> GatewayMetrics | None:
    """Métricas canónicas sobre el registro dado (o el global).

    Devuelve None si ``prometheus-client`` no está instalado
    (todo no-op). La caché guarda también el registro para que un
    id reutilizado tras un GC no devuelva métricas ajenas.
    """
    if not _PROMETHEUS_AVAILABLE:
        return None
    registry = registry if registry is not None else REGISTRY
    entry = _metrics_cache.get(id(registry))
    if entry is not None and entry[0] is registry:
        return entry[1]
    metrics = GatewayMetrics(registry)
    _metrics_cache[id(registry)] = (registry, metrics)
    return metrics


def reset_metrics_cache() -> None:
    """Olvida la caché de métricas (solo para tests)."""
    _metrics_cache.clear()


# -- Funciones de registro (mínimo acoplamiento: un import, una llamada) --


def observe_request_duration(
    method: str, route: str, status: str, seconds: float, metrics=None
) -> None:
    """Histograma de duración de una petición HTTP."""
    m = metrics if metrics is not None else get_metrics()
    if m is None:
        return
    try:
        m.request_duration.labels(
            method=method, route=route, status=status
        ).observe(seconds)
    except Exception:  # noqa: BLE001 - las métricas nunca rompen nada
        pass


def record_policy_decision(tenant: str, decision: str, metrics=None) -> None:
    """Una decisión de política/registro (label `decision` tal cual)."""
    m = metrics if metrics is not None else get_metrics()
    if m is None:
        return
    try:
        m.policy_decisions.labels(
            tenant=tenant or "unknown", decision=decision
        ).inc()
    except Exception:  # noqa: BLE001 - ver arriba
        pass


def record_detection_finding(
    layer: str, pattern: str, outcome: str, metrics=None
) -> None:
    """Un hallazgo de detección (capa, patrón, flagged/blocked)."""
    m = metrics if metrics is not None else get_metrics()
    if m is None:
        return
    try:
        m.detection_findings.labels(
            layer=layer or "unknown",
            pattern=pattern or "unknown",
            outcome=outcome,
        ).inc()
    except Exception:  # noqa: BLE001 - ver arriba
        pass


def record_sandbox_execution(result: str, metrics=None) -> None:
    """Una ejecución de sandbox (executed/blocked/timeout/failed/disabled)."""
    m = metrics if metrics is not None else get_metrics()
    if m is None:
        return
    try:
        m.sandbox_executions.labels(result=result).inc()
    except Exception:  # noqa: BLE001 - ver arriba
        pass


def record_saga_state(state: str, metrics=None) -> None:
    """Un estado persistido por la saga (running/completed/failed/...)."""
    m = metrics if metrics is not None else get_metrics()
    if m is None:
        return
    try:
        m.saga_states.labels(state=state or "unknown").inc()
    except Exception:  # noqa: BLE001 - ver arriba
        pass


def record_billing_cents(
    tenant: str, unit: str, cents: float, metrics=None
) -> None:
    """Céntimos facturados para un tenant y una unidad de uso."""
    m = metrics if metrics is not None else get_metrics()
    if m is None:
        return
    try:
        m.billing_cents.labels(tenant=tenant or "unknown", unit=unit).inc(cents)
    except Exception:  # noqa: BLE001 - ver arriba
        pass


def record_http_error(tenant: str, status: str, metrics=None) -> None:
    """Una respuesta HTTP de error (>= 400)."""
    m = metrics if metrics is not None else get_metrics()
    if m is None:
        return
    try:
        m.http_errors.labels(tenant=tenant or "unknown", status=status).inc()
    except Exception:  # noqa: BLE001 - ver arriba
        pass


def record_audit_failure(metrics=None) -> None:
    """Un fallo al escribir en el ledger de auditoría."""
    m = metrics if metrics is not None else get_metrics()
    if m is None:
        return
    try:
        m.audit_failures.inc()
    except Exception:  # noqa: BLE001 - ver arriba
        pass


def record_retail_order(tenant: str, status: str, metrics=None) -> None:
    """Un pedido retail procesado (crear_pedido ok/error)."""
    m = metrics if metrics is not None else get_metrics()
    if m is None:
        return
    try:
        m.retail_orders.labels(tenant=tenant or "unknown", status=status).inc()
    except Exception:  # noqa: BLE001 - ver arriba
        pass


def set_stock_units(tenant: str, sku: str, units: int, metrics=None) -> None:
    """Stock disponible de un SKU (gauge; lo mueve retail-mcp).

    ``units`` es el disponible de la proyección de stock
    (``retail/projections.py:StockProjection``). En el gateway
    nunca se llama: el gauge queda definido pero sin series.
    """
    m = metrics if metrics is not None else get_metrics()
    if m is None:
        return
    try:
        m.stock_units.labels(
            tenant=tenant or "unknown", sku=sku or "unknown"
        ).set(units)
    except Exception:  # noqa: BLE001 - ver arriba
        pass


def set_saga_open(tenant: str, count: int, metrics=None) -> None:
    """Sagas abiertas (en ``running``) de un tenant (gauge).

    Lo mueve retail-mcp tras cada ``tools/call``; en el gateway
    nunca se llama: el gauge queda definido pero sin series.
    """
    m = metrics if metrics is not None else get_metrics()
    if m is None:
        return
    try:
        m.saga_open.labels(tenant=tenant or "unknown").set(count)
    except Exception:  # noqa: BLE001 - ver arriba
        pass


def _finding_layer_pattern(reason: str) -> tuple[str, str]:
    """Capa y patrón de una razón de hallazgo, o ("unknown", "unknown").

    Formato que produce ``gateway/main.py:_finding_reason``:
    ``"<capa> <patrón> conf=<x>: <mensaje>"``.
    """
    match = _FINDING_RE.match(reason or "")
    if match is None:
        return "unknown", "unknown"
    return match.group(1), match.group(2)


def record_decision_metrics(
    decision: str,
    tenant: str,
    agent_id: str,
    tool: str,
    reason: str = "",
    metrics=None,
) -> None:
    """Contadores que derivan de una decisión de ``observe``.

    Es el ÚNICO punto de enganche de métricas del gateway para
    decisiones (el instalador envuelve ``observe.record_decision``
    y llama aquí). Cada decisión alimenta los contadores que le
    corresponden; las que no cuentan no tocan nada. NUNCA factura:
    los céntimos los registra el envoltorio de
    ``observe.record_usage_for_decision`` (ver el comentario del
    bloque de facturación de arriba): facturar aquí sobre-contaba
    las denegadas, porque ``allowed_observed`` se registra antes
    de ejecutar. Nunca lanza.
    """
    try:
        m = metrics if metrics is not None else get_metrics()
        if m is None:
            return
        if decision in POLICY_DECISIONS:
            record_policy_decision(tenant, decision, metrics=m)
        if decision == DETECTION_FLAGGED:
            layer, pattern = _finding_layer_pattern(reason)
            record_detection_finding(layer, pattern, "flagged", metrics=m)
        elif decision == DETECTION_BLOCKED:
            layer, pattern = _finding_layer_pattern(reason)
            record_detection_finding(layer, pattern, "blocked", metrics=m)
        if decision in SANDBOX_DECISIONS:
            record_sandbox_execution(SANDBOX_DECISIONS[decision], metrics=m)
    except Exception:  # noqa: BLE001 - las métricas nunca rompen nada
        logger.warning("no se pudo registrar la métrica de %s", decision)
