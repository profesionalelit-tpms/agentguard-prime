"""Middleware y cableado de observabilidad del gateway (Fase 9).

``install(app)`` es el único punto de cableado (el trabajador de
cierre lo llama desde ``gateway/main.py``):

1. Añade el middleware HTTP: extrae el traceparent W3C, abre el
   span de servidor OTel de la petición, fija ``request.state.trace_id``
   con el trace-id de OTel (el MISMO que lleva ``X-Trace-Id`` en la
   respuesta y que usa ``gateway.tracing``), mide la duración y
   cuenta errores HTTP. Sin SDK de OTel, el trace-id sale de
   ``gateway.tracing`` como antes (no-op).
2. Añade ``GET /metrics`` (Prometheus) si ``prometheus-client``
   está instalado.
3. Envuelve ``observe.record_decision`` y ``observe.audit_append``
   (idempotente): cada decisión alimenta los contadores Prometheus
   y abre un span hijo con el nombre de su etapa (autenticación,
   política, detección, sandbox, auditoría). El envoltorio es el
   ÚNICO enganche: ningún módulo existente se edita para las
   métricas; ``gateway/main.py`` sigue llamando a ``observe.*``
   como siempre y el envoltorio lo intercepta por atributo de
   módulo.

Todo fail-open: si algo de observabilidad falla, se registra el
error y la petición sigue.
"""

from __future__ import annotations

import logging
import time

from fastapi import Request
from starlette.middleware.base import BaseHTTPMiddleware

from gateway import tracing as gateway_tracing
from gateway.observability import logging as obs_logging
from gateway.observability import metrics as obs_metrics
from gateway.observability import tracing as obs_tracing

logger = logging.getLogger(__name__)

# Decisiones de observe.py -> nombre del span hijo que las representa.
_DECISION_SPAN = {
    "auth_ok": "auth.authenticate",
    "auth_failed": "auth.authenticate",
    "token_issued": "auth.token_issued",
    "denied_policy": "policy.evaluate",
    "denied_observed": "policy.evaluate",
    "pending_approval": "policy.evaluate",
    "approval_executed": "policy.evaluate",
    "denied_authorization": "policy.evaluate",
    "rejected_unregistered": "policy.evaluate",
    "rejected_pin_mismatch": "policy.evaluate",
    "mode_changed": "policy.evaluate",
    "allowed_observed": "policy.evaluate",
    "detection_flagged": "detection.scan",
    "detection_blocked": "detection.scan",
    "sandbox_executed": "sandbox.execute",
    "sandbox_blocked": "sandbox.execute",
    "sandbox_timeout": "sandbox.execute",
    "sandbox_failed": "sandbox.execute",
    "sandbox_disabled": "sandbox.execute",
    "approval_approved": "audit.append",
    "approval_rejected": "audit.append",
    "policy_reloaded": "audit.append",
    "policy_reload_failed": "audit.append",
}

def _span_for_decision(tracer, decision: str, tenant: str, agent_id: str, tool: str, name: str | None = None):
    """Abre el span hijo de una etapa (o un no-op si no hay tracer)."""
    if tracer is None:
        return None
    try:
        span = tracer.start_span(name or _DECISION_SPAN.get(decision, "gateway.decision"))
        span.set_attribute("agentguard.tenant", tenant or "unknown")
        span.set_attribute("agentguard.agent", agent_id or "unknown")
        span.set_attribute("agentguard.tool", tool or "")
        span.set_attribute("agentguard.decision", decision)
        return span
    except Exception:  # noqa: BLE001 - la traza nunca rompe la petición
        return None


def _end_span(span) -> None:
    if span is not None:
        try:
            span.end()
        except Exception:  # noqa: BLE001 - ver arriba
            pass


def _wrap_observe(metrics, tracer, app=None) -> None:
    """Envuelve observe.record_decision / audit_append /
    record_usage_for_decision (idempotente y reenlazable).

    El envoltorio es GLOBAL (observe es un módulo) y se liga a
    las métricas y al tracer de la instalación que lo reclamó:
    en producción hay una sola (la del gateway). Una instalación
    posterior en OTRA app no redirige las decisiones: esa app
    usa sus métricas solo en su middleware y en su /metrics
    (diseño original de la Fase 9). Solo una reinstalación de
    LA MISMA app reenlaza el envoltorio a otras métricas/tracer
    (es el caso de los tests, que instalan el gateway real de
    nuevo con otro registro; y el de ``gateway/main.py``, que
    instala al importar y luego el fixture instala de nuevo).
    Con las mismas métricas y tracer no se hace nada.

    La facturación se mide aquí, no en ``record_decision_metrics``:
    el envoltorio de ``record_usage_for_decision`` cuenta los
    céntimos SOLO cuando el ledger de uso registra de verdad una
    fila (lo que devuelve no es None). Es el punto de verdad de
    la Fase 8 (ADR-0044): solo lo ejecutado se factura — una
    llamada denegada o que falla en el sandbox nunca llega a
    ``record_usage_for_decision`` y su métrica queda en 0 (ver
    ``gateway/observability/metrics.py``). El importe es el de
    la fila del ledger (``amount_cents``: cantidad x precio
    congelado), no un precio recalculado.
    """
    try:
        from gateway import observe
    except ImportError:
        logger.warning("gateway.observe no importable: sin métricas de decisión")
        return
    current = observe.record_decision
    if getattr(current, "_agentguard_observability_wrapped", False):
        claimed_app = getattr(
            current, "_agentguard_observability_app", None
        )
        if (
            claimed_app is not None
            and app is not None
            and claimed_app is not app
        ):
            # Instalación en otra app: no redirige las decisiones.
            return
        if (
            getattr(current, "_agentguard_observability_metrics", None) is metrics
            and getattr(current, "_agentguard_observability_tracer", None) is tracer
        ):
            return
        # Reenlazar (misma app, otras métricas/tracer): restaurar
        # los originales guardados al envolver y seguir abajo.
        orig_record = getattr(
            current, "_agentguard_observability_original", None
        )
        orig_audit = getattr(
            observe.audit_append, "_agentguard_observability_original", None
        )
        orig_usage = getattr(
            observe.record_usage_for_decision,
            "_agentguard_observability_original", None,
        )
        if orig_record is None or orig_audit is None or orig_usage is None:
            logger.warning(
                "envoltorio de observe en estado incoherente: "
                "no se reenlaza"
            )
            return
        observe.record_decision = orig_record
        observe.audit_append = orig_audit
        observe.record_usage_for_decision = orig_usage

    orig_record = observe.record_decision
    orig_audit = observe.audit_append
    orig_usage = observe.record_usage_for_decision

    def record_decision(trace_id, tenant, agent_id, tool, decision, reason=""):
        entry = orig_record(trace_id, tenant, agent_id, tool, decision, reason)
        try:
            obs_metrics.record_decision_metrics(
                decision, tenant, agent_id, tool, reason, metrics=metrics
            )
            span = _span_for_decision(
                tracer, decision, tenant, agent_id, tool
            )
            _end_span(span)
            tokens = obs_logging.set_log_context(
                trace_id=trace_id, tenant=tenant, agent=agent_id, decision=decision
            )
            try:
                obs_logging.get_json_logger().info(
                    "decision %s tool=%s", decision, tool
                )
            finally:
                obs_logging.reset_log_context(tokens)
        except Exception:  # noqa: BLE001 - la observabilidad nunca rompe nada
            logger.warning("fallo de observabilidad en record_decision")
        return entry

    def audit_append(tenant, agent_id, action, decision, reason="", trace_id=""):
        entry = orig_audit(tenant, agent_id, action, decision, reason, trace_id)
        try:
            if entry is None:
                # ¿Fallo real o auditoría desactivada? Solo cuenta
                # si el ledger existe (si no hay ledger, no hay
                # fallo: la auditoría está desactivada a propósito).
                ledger = None
                try:
                    ledger = observe._audit_ledger()
                except Exception:  # noqa: BLE001 - ver arriba
                    ledger = None
                if ledger is not None:
                    obs_metrics.record_audit_failure(metrics=metrics)
            # Cada escritura en el ledger es un span "audit.append"
            # (los eventos de autenticación conservan su nombre de
            # etapa). Como record_decision escribe en el ledger por
            # dentro, cada decisión deja dos spans: el de su etapa
            # (policy/detection/sandbox) y este, el del registro.
            if decision in ("auth_ok", "auth_failed", "token_issued"):
                span_name = _DECISION_SPAN.get(decision, "audit.append")
            else:
                span_name = "audit.append"
            span = _span_for_decision(
                tracer, decision, tenant, agent_id, action,
                name=span_name,
            )
            _end_span(span)
        except Exception:  # noqa: BLE001 - ver arriba
            logger.warning("fallo de observabilidad en audit_append")
        return entry

    def record_usage_for_decision(
        trace_id, tenant, agent_id, tool, decision, reason=""
    ):
        row = orig_usage(trace_id, tenant, agent_id, tool, decision, reason)
        if row is not None:
            # Solo una fila registrada de verdad factura: el
            # ledger ya aplicó idempotencia (misma clave -> misma
            # fila, sin duplicar el cargo) y el kill-switch
            # (AGENTGUARD_BILLING=0 -> None). El importe es el de
            # la fila (cantidad x precio congelado).
            try:
                obs_metrics.record_billing_cents(
                    row.get("tenant") or tenant,
                    row.get("meter") or "",
                    row.get("amount_cents") or 0,
                    metrics=metrics,
                )
            except Exception:  # noqa: BLE001 - ver arriba
                logger.warning(
                    "fallo de observabilidad en record_usage_for_decision"
                )
        return row

    for wrapped, original in (
        (record_decision, orig_record),
        (audit_append, orig_audit),
        (record_usage_for_decision, orig_usage),
    ):
        wrapped._agentguard_observability_wrapped = True  # type: ignore[attr-defined]
        wrapped._agentguard_observability_original = original  # type: ignore[attr-defined]
        wrapped._agentguard_observability_metrics = metrics  # type: ignore[attr-defined]
        wrapped._agentguard_observability_tracer = tracer  # type: ignore[attr-defined]
        wrapped._agentguard_observability_app = app  # type: ignore[attr-defined]
    observe.record_decision = record_decision
    observe.audit_append = audit_append
    observe.record_usage_for_decision = record_usage_for_decision


class ObservabilityMiddleware(BaseHTTPMiddleware):
    """Span de servidor OTel + duración + errores HTTP + X-Trace-Id.

    El trace-id de OTel (del traceparent entrante, o uno nuevo) es
    el MISMO que se fija en ``request.state.trace_id`` y en el
    header ``X-Trace-Id`` de la respuesta: así las trazas, los logs
    y el ledger comparten un solo identificador por petición.
    """

    def __init__(self, app, *, tracer=None, metrics=None):
        super().__init__(app)
        self._tracer = tracer
        self._metrics = metrics

    async def dispatch(self, request: Request, call_next):
        started = time.monotonic()
        method = request.method
        path = request.url.path
        ctx = obs_tracing.extract_context(request.headers)
        tracer = self._tracer
        span = None
        span_cm = None
        if tracer is not None:
            try:
                from opentelemetry.trace import SpanKind

                kind = SpanKind.SERVER
            except Exception:  # noqa: BLE001 - sin OTel, kind no importa
                kind = None
            try:
                span = tracer.start_span(
                    f"HTTP {method} {path}", context=ctx, kind=kind
                )
            except Exception:  # noqa: BLE001 - sin span no se rompe nada
                span = None
        if span is not None:
            try:
                from opentelemetry import trace as otel_trace

                # El span es el contexto activo durante toda la
                # petición: los spans hijo (política, detección,
                # sandbox, auditoría) cuelgan de él con el mismo
                # trace-id. Se cierra al salir del `with`.
                span_cm = otel_trace.use_span(span, end_on_exit=True)
            except Exception:  # noqa: BLE001 - ver arriba
                span_cm = None
        if span_cm is None:
            import contextlib

            span_cm = contextlib.nullcontext()
        # Trace-id: el del span OTel si es válido; si no, el de
        # gateway.tracing (traceparent o aleatorio) como antes.
        trace_id = ""
        if span is not None:
            try:
                span_ctx = span.get_span_context()
                if span_ctx is not None and span_ctx.is_valid:
                    trace_id = obs_tracing.format_trace_id(span_ctx.trace_id)
            except Exception:  # noqa: BLE001 - ver arriba
                trace_id = ""
        if not trace_id:
            trace_id = gateway_tracing.get_or_create_trace_id(request)
        request.state.trace_id = trace_id
        tokens = obs_logging.set_log_context(trace_id=trace_id)
        try:
            with span_cm:
                status_code = 500
                response = None
                try:
                    response = await call_next(request)
                    status_code = response.status_code
                except Exception:
                    status_code = 500
                    raise
                finally:
                    duration = time.monotonic() - started
                    route = path
                    try:
                        matched = request.scope.get("route")
                        if matched is not None and getattr(matched, "path", None):
                            route = matched.path
                    except Exception:  # noqa: BLE001 - la ruta es informativa
                        pass
                    if span is not None:
                        try:
                            span.set_attribute("http.method", method)
                            span.set_attribute("http.route", route)
                            span.set_attribute("http.status_code", status_code)
                            span.update_name(f"HTTP {method} {route}")
                        except Exception:  # noqa: BLE001 - ver arriba
                            pass
                    try:
                        tenant = None
                        try:
                            from gateway.tenant_context import get_current_tenant

                            tenant = get_current_tenant()
                        except Exception:  # noqa: BLE001 - sin contexto no hay tenant
                            tenant = None
                        obs_metrics.observe_request_duration(
                            method, route, str(status_code), duration,
                            metrics=self._metrics,
                        )
                        if status_code >= 400:
                            obs_metrics.record_http_error(
                                tenant or "unknown", str(status_code),
                                metrics=self._metrics,
                            )
                        obs_logging.get_json_logger().info(
                            "http %s %s -> %s",
                            method, route, status_code,
                            extra={"fields": {
                                "method": method,
                                "route": route,
                                "status": status_code,
                                "duration_ms": round(duration * 1000, 2),
                                "tenant": tenant or "",
                            }},
                        )
                    except Exception:  # noqa: BLE001 - ver arriba
                        logger.warning("fallo de observabilidad en el middleware")
                response.headers["X-Trace-Id"] = trace_id
                return response
        finally:
            obs_logging.reset_log_context(tokens)


def install(
    app,
    *,
    service_name: str = "agentguard-prime-gateway",
    tracer_provider=None,
    registry=None,
    enable_tracing: bool = True,
):
    """Instala la observabilidad en una app FastAPI (idempotente).

    - Configura los logs JSON (``setup_logging``).
    - Inicializa OTel (o no-op sin exportador/SDK) y registra el
      middleware de traza + métricas HTTP.
    - Añade ``GET /metrics`` (si prometheus-client está instalado).
    - Envuelve ``observe.record_decision`` / ``audit_append`` /
      ``record_usage_for_decision``.

    Devuelve las métricas canónicas (o None sin prometheus-client).
    Llamarlo dos veces sobre la misma app no duplica nada: el
    middleware ya instalado se REENLAZA (se actualizan su tracer
    y sus métricas en vez de añadir otro, que contaría cada
    petición dos veces), la ruta ``/metrics`` no se añade dos
    veces y el envoltorio de observe se reenlaza a las métricas
    de la última instalación (ver ``_wrap_observe``). En
    producción hay una sola instalación y esto no hace nada.
    """
    obs_logging.setup_logging()
    metrics = obs_metrics.get_metrics(registry)
    tracer = None
    if enable_tracing:
        provider = tracer_provider
        if provider is None:
            provider = obs_tracing.init_tracing(service_name)
        try:
            tracer = obs_tracing.get_tracer("agentguard.gateway", provider)
        except Exception:  # noqa: BLE001 - sin OTel, trazas no-op
            tracer = None
    if getattr(app, "middleware_stack", None) is not None:
        # La app ya construyó su pila (p. ej. en tests, donde otros
        # tests usaron la app antes de instalar): Starlette no deja
        # añadir middleware después; se limpia para que se
        # reconstruya en la próxima petición con el nuevo middleware
        # dentro. En producción install() corre antes del primer
        # request y esto no hace nada.
        app.middleware_stack = None
    existing_middleware = next(
        (
            m
            for m in getattr(app, "user_middleware", [])
            if getattr(m, "cls", None) is ObservabilityMiddleware
        ),
        None,
    )
    if existing_middleware is not None:
        # Ya instalado (p. ej. gateway/main.py instala al importar
        # y los tests instalan de nuevo con otro registro): se
        # reenlazan tracer y métricas en el middleware existente
        # en vez de añadir otro, que contaría cada petición dos
        # veces. Y se mueve al frente: el middleware de
        # observabilidad debe ser el MÁS externo para que el span
        # de servidor sea el padre de ``tenant.resolve`` y de las
        # etapas, y para que ``X-Trace-Id`` coincida con el span
        # (Starlette ejecuta primero el último middleware
        # registrado). La pila se reconstruye en la próxima
        # petición (ver el middleware_stack=None de arriba).
        existing_middleware.kwargs = {"tracer": tracer, "metrics": metrics}
        app.user_middleware.remove(existing_middleware)
        app.user_middleware.insert(0, existing_middleware)
    else:
        app.add_middleware(
            ObservabilityMiddleware, tracer=tracer, metrics=metrics
        )
    if metrics is not None and not any(
        getattr(route, "path", None) == "/metrics"
        for route in getattr(app, "routes", [])
    ):
        from fastapi.responses import PlainTextResponse

        @app.get("/metrics", include_in_schema=False)
        def _metrics_endpoint() -> PlainTextResponse:
            body, content_type = metrics.exposition()
            return PlainTextResponse(body.decode("utf-8"), media_type=content_type)

    _wrap_observe(metrics, tracer, app=app)
    app.state.observability = {
        "service_name": service_name,
        "tracing_enabled": tracer is not None,
        "metrics_enabled": metrics is not None,
    }
    return metrics
