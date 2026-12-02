"""Observabilidad del gateway (AgentGuard Prime, Fase 9, ADR-0014).

OpenTelemetry (trazas), métricas Prometheus y logs JSON
estructurados. Todo fail-open: sin SDK, sin exportador o sin
``prometheus-client``, el gateway sigue funcionando y la
instrumentación degrada a no-op (ADR-0049).

Uso (el trabajador de cierre lo cablea en ``gateway/main.py``)::

    from gateway.observability import install, setup_logging

    setup_logging()   # logs JSON a stdout (AGENTGUARD_LOG_LEVEL)
    install(app)      # middleware OTel + GET /metrics + envoltorio observe
"""

from __future__ import annotations

from gateway.observability.logging import (
    JsonFormatter,
    get_json_logger,
    setup_logging,
)
from gateway.observability.metrics import (
    GatewayMetrics,
    get_metrics,
    record_audit_failure,
    record_billing_cents,
    record_decision_metrics,
    record_detection_finding,
    record_http_error,
    record_policy_decision,
    record_retail_order,
    record_saga_state,
    record_sandbox_execution,
    set_saga_open,
    set_stock_units,
)
from gateway.observability.middleware import install
from gateway.observability.tracing import (
    current_trace_id,
    init_tracing,
    otel_enabled,
)

__all__ = [
    "JsonFormatter",
    "GatewayMetrics",
    "get_json_logger",
    "setup_logging",
    "get_metrics",
    "record_audit_failure",
    "record_billing_cents",
    "record_decision_metrics",
    "record_detection_finding",
    "record_http_error",
    "record_policy_decision",
    "record_retail_order",
    "record_saga_state",
    "record_sandbox_execution",
    "set_saga_open",
    "set_stock_units",
    "install",
    "current_trace_id",
    "init_tracing",
    "otel_enabled",
]
