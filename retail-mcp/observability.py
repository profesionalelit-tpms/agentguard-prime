"""Observabilidad de retail-mcp (AgentGuard Prime, Fase 9, ADR-0014).

Módulo AUTOCONTENIDO: la imagen Docker de retail-mcp solo copia
``retail-mcp/`` y ``retail/`` (ver ``retail-mcp/Dockerfile``), así
que NO puede importar ``gateway.observability``. Las métricas
canónicas se definen aquí con los MISMOS nombres y labels que en
``gateway/observability/metrics.py`` (esa es la referencia: si un
nombre cambia, cambia en los dos sitios).

Lo que instala ``install(app)`` (el trabajador de cierre lo llama
desde ``create_app`` en ``retail-mcp/main.py``):

1. Middleware HTTP: extrae el traceparent W3C (el que el runner
   del sandbox reenvía desde el gateway), abre el span de servidor
   OTel nombrado por herramienta (``retail-mcp.crear_pedido``,
   ...), fija ``X-Trace-Id`` con el MISMO trace-id, mide la
   duración y cuenta ``agentguard_retail_orders_total`` para
   ``crear_pedido`` (ok/error según el cuerpo JSON-RPC).
2. ``GET /metrics`` (Prometheus) si ``prometheus-client`` está
   instalado.
3. Logs JSON a stdout (``setup_logging``).

Además, ``refresh_retail_gauges(service, tenant)`` actualiza los
gauges ``agentguard_stock_units`` (disponible por SKU, desde la
proyección de stock) y ``agentguard_saga_open`` (sagas en
``running``): lo llama ``retail-mcp/main.py`` tras cada
``tools/call`` (Fase 9, cierre; ADR-0050).

Todo fail-open (ADR-0049): sin SDK, sin exportador o sin
``prometheus-client``, el servicio sigue sirviendo y la
instrumentación degrada a no-op. También expone
``record_saga_state`` para el enganche de ``retail/saga.py`` en
este proceso.
"""

from __future__ import annotations

import contextlib
import json
import logging
import os
import re
import secrets
import sys
import time
from datetime import datetime, timezone

from fastapi import Request
from fastapi.responses import PlainTextResponse
from starlette.middleware.base import BaseHTTPMiddleware

logger = logging.getLogger(__name__)

APP_NAME = "agentguard-prime-retail-mcp"

# -- Nombres canónicos (idénticos a gateway/observability/metrics.py) ----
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
# tenant/SKU y sagas abiertas por tenant. Los mueve
# refresh_retail_gauges tras cada tools/call; el gateway solo los
# define (a 0 en su scrape).
STOCK_UNITS = "agentguard_stock_units"
SAGA_OPEN = "agentguard_saga_open"

DURATION_BUCKETS = (0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10)

try:
    from prometheus_client import (
        REGISTRY,
        Counter,
        Gauge,
        Histogram,
        generate_latest,
    )

    _PROMETHEUS_AVAILABLE = True
except ImportError:  # pragma: no cover - sin prometheus-client
    REGISTRY = None  # type: ignore[assignment]
    Counter = None  # type: ignore[assignment]
    Gauge = None  # type: ignore[assignment]
    Histogram = None  # type: ignore[assignment]
    generate_latest = None  # type: ignore[assignment]
    _PROMETHEUS_AVAILABLE = False

# -- trace-id W3C (stdlib; sin depender de gateway.tracing) --------------
_TRACEPARENT_RE = re.compile(
    r"^00-([0-9a-f]{32})-([0-9a-f]{16})-([0-9a-f]{2})$"
)


def parse_traceparent(value: str | None) -> str | None:
    """Trace-id de un header traceparent válido, o None."""
    if not value:
        return None
    match = _TRACEPARENT_RE.match(value.strip().lower())
    if not match:
        return None
    trace_id, parent_id = match.group(1), match.group(2)
    if trace_id == "0" * 32 or parent_id == "0" * 16:
        return None
    return trace_id


def new_trace_id() -> str:
    """Trace-id nuevo: 32 caracteres hexadecimales aleatorios."""
    return secrets.token_hex(16)


# -- Logs JSON ---------------------------------------------------------------
class JsonFormatter(logging.Formatter):
    """Una línea JSON por registro, con trace_id/tenant si los hay."""

    def format(self, record: logging.LogRecord) -> str:  # noqa: A003
        entry: dict[str, object] = {
            "timestamp": datetime.fromtimestamp(
                record.created, timezone.utc
            ).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
        }
        trace_id = getattr(record, "trace_id", "")
        tenant = getattr(record, "tenant", "")
        if trace_id:
            entry["trace_id"] = trace_id
        if tenant:
            entry["tenant"] = tenant
        fields = getattr(record, "fields", None)
        if isinstance(fields, dict):
            entry.update(fields)
        if record.exc_info:
            entry["exception"] = self.formatException(record.exc_info)
        return json.dumps(entry, ensure_ascii=False)


class _DynamicStdout:
    """Stream que escribe en el ``sys.stdout`` vigente en cada emisión.

    Igual que en ``gateway/observability/logging.py``: un handler
    con el ``sys.stdout`` de su creación pierde las líneas bajo
    pytest (cada test reemplaza ``sys.stdout``).
    """

    def write(self, text: str) -> int:
        return sys.stdout.write(text)

    def flush(self) -> None:
        sys.stdout.flush()


def setup_logging(level: str | None = None) -> logging.Logger:
    """Logger JSON ``agentguard.retail-mcp`` a stdout (idempotente)."""
    level_name = (level or os.environ.get("AGENTGUARD_LOG_LEVEL", "INFO")).strip().upper()
    logger = logging.getLogger("agentguard.retail-mcp")
    for handler in logger.handlers:
        if isinstance(handler, logging.StreamHandler) and isinstance(
            handler.formatter, JsonFormatter
        ):
            logger.setLevel(level_name)
            return logger
    handler = logging.StreamHandler(_DynamicStdout())
    handler.setFormatter(JsonFormatter())
    logger.addHandler(handler)
    logger.setLevel(level_name)
    logger.propagate = False
    return logger


# -- OpenTelemetry -----------------------------------------------------------
def init_tracing(service_name: str = APP_NAME, *, exporter=None, set_global=True):
    """SDK OTel con exportador OTLP, o None (no-op, ADR-0049)."""
    if os.environ.get("AGENTGUARD_OTEL_ENABLED", "1").strip() == "0":
        return None
    endpoint = None
    if exporter is None:
        endpoint = os.environ.get(
            "OTEL_EXPORTER_OTLP_ENDPOINT", "http://localhost:4317"
        ).strip()
        if not endpoint:
            return None
    try:
        from opentelemetry import trace as otel_trace
        from opentelemetry.sdk.resources import Resource
        from opentelemetry.sdk.trace import TracerProvider
        from opentelemetry.sdk.trace.export import BatchSpanProcessor
    except ImportError:
        logger.warning("opentelemetry-sdk no instalado: trazas no-op")
        return None
    try:
        if exporter is None:
            from opentelemetry.exporter.otlp.proto.grpc.trace_exporter import (
                OTLPSpanExporter,
            )

            exporter = OTLPSpanExporter(endpoint=endpoint)
        provider = TracerProvider(
            resource=Resource.create({"service.name": service_name})
        )
        provider.add_span_processor(BatchSpanProcessor(exporter))
    except Exception as exc:  # noqa: BLE001 - la traza nunca rompe el arranque
        logger.warning("no se pudo inicializar OpenTelemetry: %s", exc)
        return None
    if set_global:
        try:
            otel_trace.set_tracer_provider(provider)
        except Exception as exc:  # noqa: BLE001 - ya hay proveedor global
            logger.warning("no se pudo registrar el TracerProvider global: %s", exc)
    return provider


def _get_tracer(name: str, provider=None):
    from opentelemetry import trace as otel_trace

    if provider is not None:
        return provider.get_tracer(name)
    return otel_trace.get_tracer(name)


# -- Métricas ----------------------------------------------------------------
class RetailMetrics:
    """Las 11 métricas canónicas sobre un registro (ver cabecera)."""

    def __init__(self, registry) -> None:
        self.registry = registry
        self.request_duration = _create_or_get(
            registry, Histogram,
            REQUEST_DURATION_SECONDS,
            "Duración de las peticiones HTTP (segundos).",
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

    Igual que en ``gateway/observability/metrics.py``: en los tests
    gateway y retail-mcp comparten proceso y registro, y el segundo
    que llega reutiliza los colectores del primero.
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

_metrics_cache: dict[int, tuple[object, RetailMetrics]] = {}


def get_metrics(registry=None) -> RetailMetrics | None:
    """Métricas canónicas sobre el registro dado (o el global)."""
    if not _PROMETHEUS_AVAILABLE:
        return None
    registry = registry if registry is not None else REGISTRY
    entry = _metrics_cache.get(id(registry))
    if entry is not None and entry[0] is registry:
        return entry[1]
    metrics = RetailMetrics(registry)
    _metrics_cache[id(registry)] = (registry, metrics)
    return metrics


def record_saga_state(state: str, metrics=None) -> None:
    """Un estado persistido por la saga (lo usa retail/saga.py)."""
    m = metrics if metrics is not None else get_metrics()
    if m is None:
        return
    try:
        m.saga_states.labels(state=state or "unknown").inc()
    except Exception:  # noqa: BLE001 - las métricas nunca rompen la saga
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
    """Stock disponible de un SKU (gauge)."""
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
    """Sagas abiertas (en ``running``) de un tenant (gauge)."""
    m = metrics if metrics is not None else get_metrics()
    if m is None:
        return
    try:
        m.saga_open.labels(tenant=tenant or "unknown").set(count)
    except Exception:  # noqa: BLE001 - ver arriba
        pass


def refresh_retail_gauges(service, tenant: str, metrics=None) -> None:
    """Actualiza los gauges retail desde el servicio del tenant.

    - ``agentguard_stock_units{tenant, sku}``: disponible por SKU
      de la proyección de stock (``retail/projections.py``),
      reconstruida desde el event store (la fuente de verdad).
    - ``agentguard_saga_open{tenant}``: sagas en ``running``
      (estado no terminal; ver ``TERMINAL_STATUSES`` en
      ``retail/saga.py``).

    Lo llama ``retail-mcp/main.py`` tras cada ``tools/call``,
    en el hilo del store (el servicio y su store solo se tocan
    ahí). Nunca lanza: si la proyección o el conteo fallan, los
    gauges quedan con su último valor y el servicio sigue.
    """
    m = metrics if metrics is not None else get_metrics()
    if m is None:
        return
    try:
        from retail.projections import StockProjection

        projection = StockProjection()
        projection.rebuild(service.store)
        for sku, level in projection.as_dict().items():
            set_stock_units(tenant, sku, level["available"], metrics=m)
        open_count = len(service.store.list_sagas(status="running"))
        set_saga_open(tenant, open_count, metrics=m)
    except Exception:  # noqa: BLE001 - las métricas nunca rompen la respuesta
        pass


# -- Middleware ---------------------------------------------------------------
def _tool_from_body(body: bytes) -> tuple[str | None, str | None]:
    """(method, tool) JSON-RPC del cuerpo, o (None, None) si no se lee."""
    try:
        payload = json.loads(body.decode("utf-8"))
    except Exception:  # noqa: BLE001 - cuerpo no JSON: sin herramienta
        return None, None
    if not isinstance(payload, dict):
        return None, None
    method = payload.get("method")
    params = payload.get("params") or {}
    tool = params.get("name") if isinstance(params, dict) else None
    return method, tool


async def _read_response_body(response) -> bytes:
    """Lee el cuerpo de la respuesta sin consumirlo para el cliente.

    Con ``BaseHTTPMiddleware``, ``call_next`` devuelve un
    ``_StreamingResponse`` sin ``.body``: el cuerpo viaja en
    ``body_iterator`` y hay que consumirlo y reponerlo con un
    generador que devuelva los mismos bytes, o el cliente no
    recibiría nada. Sin iterador (respuesta plana), se usa ``.body``.
    """
    raw = getattr(response, "body", b"") or b""
    if raw:
        return bytes(raw)
    iterator = getattr(response, "body_iterator", None)
    if iterator is None:
        return b""
    chunks = []
    async for chunk in iterator:
        chunks.append(chunk)
    body = b"".join(chunks)

    async def _replay():
        yield body

    response.body_iterator = _replay()
    return body


class ObservabilityMiddleware(BaseHTTPMiddleware):
    """Span de servidor OTel nombrado por herramienta + métricas.

    El trace-id es el del traceparent entrante (el que reenvía el
    runner del sandbox desde el gateway) o uno nuevo; es el MISMO
    que lleva ``X-Trace-Id`` en la respuesta.
    """

    def __init__(self, app, *, tracer=None, metrics=None):
        super().__init__(app)
        self._tracer = tracer
        self._metrics = metrics

    async def dispatch(self, request: Request, call_next):
        started = time.monotonic()
        method = request.method
        path = request.url.path
        tenant = request.headers.get("X-Retail-Tenant") or ""
        # El cuerpo se lee aquí y queda cacheado: el endpoint lo
        # vuelve a leer con request.body()/payload sin problema.
        body = b""
        try:
            body = await request.body()
        except Exception:  # noqa: BLE001 - sin cuerpo no hay herramienta
            body = b""
        rpc_method, tool = _tool_from_body(body)
        span_name = f"HTTP {method} {path}"
        if rpc_method == "tools/call" and tool:
            span_name = f"retail-mcp.{tool}"
        elif rpc_method == "tools/list":
            span_name = "retail-mcp.tools_list"
        tracer = self._tracer
        span = None
        span_cm = None
        if tracer is not None:
            try:
                from opentelemetry import propagate

                ctx = propagate.extract(
                    {k.lower(): v for k, v in dict(request.headers).items()}
                )
            except Exception:  # noqa: BLE001 - sin contexto no pasa nada
                ctx = None
            try:
                from opentelemetry.trace import SpanKind

                kind = SpanKind.SERVER
            except Exception:  # noqa: BLE001 - ver arriba
                kind = None
            try:
                span = tracer.start_span(span_name, context=ctx, kind=kind)
            except Exception:  # noqa: BLE001 - ver arriba
                span = None
        if span is not None:
            try:
                from opentelemetry import trace as otel_trace

                span_cm = otel_trace.use_span(span, end_on_exit=True)
            except Exception:  # noqa: BLE001 - ver arriba
                span_cm = None
        if span_cm is None:
            span_cm = contextlib.nullcontext()
        trace_id = ""
        if span is not None:
            try:
                span_ctx = span.get_span_context()
                if span_ctx is not None and span_ctx.is_valid:
                    trace_id = format(span_ctx.trace_id, "032x")
            except Exception:  # noqa: BLE001 - ver arriba
                trace_id = ""
        if not trace_id:
            trace_id = (
                parse_traceparent(request.headers.get("traceparent"))
                or new_trace_id()
            )
        request.state.trace_id = trace_id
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
                        span.set_attribute("agentguard.tenant", tenant or "unknown")
                        if tool:
                            span.set_attribute("rpc.tool", tool)
                    except Exception:  # noqa: BLE001 - ver arriba
                        pass
                if self._metrics is not None:
                    try:
                        self._metrics.request_duration.labels(
                            method=method, route=route, status=str(status_code)
                        ).observe(duration)
                        if status_code >= 400:
                            self._metrics.http_errors.labels(
                                tenant=tenant or "unknown",
                                status=str(status_code),
                            ).inc()
                        # Pedidos: solo crear_pedido por tools/call;
                        # ok si el JSON-RPC trae "result", error si
                        # trae "error" (el HTTP es 200 en ambos).
                        if rpc_method == "tools/call" and tool == "crear_pedido":
                            outcome = None
                            try:
                                resp_body = json.loads(
                                    (await _read_response_body(response)).decode("utf-8")
                                )
                                if isinstance(resp_body, dict):
                                    if "result" in resp_body:
                                        outcome = "ok"
                                    elif "error" in resp_body:
                                        outcome = "error"
                            except Exception:  # noqa: BLE001 - ver arriba
                                outcome = None
                            if outcome is not None:
                                record_retail_order(
                                    tenant, outcome, metrics=self._metrics
                                )
                    except Exception:  # noqa: BLE001 - ver arriba
                        pass
                logging.getLogger("agentguard.retail-mcp").info(
                    "http %s %s -> %s",
                    method, route, status_code,
                    extra={"fields": {
                        "method": method,
                        "route": route,
                        "status": status_code,
                        "duration_ms": round(duration * 1000, 2),
                        "tenant": tenant,
                        "trace_id": trace_id,
                    }},
                )
            response.headers["X-Trace-Id"] = trace_id
            return response

def install(
    app,
    *,
    service_name: str = APP_NAME,
    tracer_provider=None,
    registry=None,
    enable_tracing: bool = True,
):
    """Instala la observabilidad en la app retail-mcp (idempotente).

    Middleware OTel + ``GET /metrics`` + logs JSON. Devuelve las
    métricas canónicas (o None sin prometheus-client). Llamarlo
    dos veces sobre la misma app no duplica nada: el middleware
    ya instalado se REENLAZA (se actualizan su tracer y sus
    métricas en vez de añadir otro, que contaría cada petición
    dos veces) y la ruta ``/metrics`` no se añade dos veces. En
    producción hay una sola instalación (la de ``create_app``).
    """
    setup_logging()
    metrics = get_metrics(registry)
    tracer = None
    if enable_tracing:
        provider = tracer_provider
        if provider is None:
            provider = init_tracing(service_name)
        try:
            tracer = _get_tracer("agentguard.retail-mcp", provider)
        except Exception:  # noqa: BLE001 - sin OTel, trazas no-op
            tracer = None
    if getattr(app, "middleware_stack", None) is not None:
        # Ver gateway/observability/middleware.py: la pila ya
        # construida no deja añadir middleware; se limpia para que
        # se reconstruya en la próxima petición.
        app.middleware_stack = None
    existing_middleware = next(
        (
            m
            for m in getattr(app, "user_middleware", [])
            # Por NOMBRE, no por identidad: este archivo se carga
            # bajo varios nombres en los tests (y en producción
            # como `observability`), así que dos cargas del mismo
            # archivo tienen clases distintas con `is` pero el
            # mismo nombre; la identidad dejaría dos middlewares
            # y cada petición contaría dos veces.
            if getattr(getattr(m, "cls", None), "__name__", None)
            == "ObservabilityMiddleware"
        ),
        None,
    )
    if existing_middleware is not None:
        # Ya instalado (p. ej. create_app instala al crear y el
        # fixture instala de nuevo con otro registro): reenlazar
        # tracer y métricas en el middleware existente, sin
        # duplicarlo, y dejarlo al frente (el más externo).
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
        @app.get("/metrics", include_in_schema=False)
        def _metrics_endpoint() -> PlainTextResponse:
            body, content_type = metrics.exposition()
            return PlainTextResponse(body.decode("utf-8"), media_type=content_type)

    app.state.observability = {
        "service_name": service_name,
        "tracing_enabled": tracer is not None,
        "metrics_enabled": metrics is not None,
    }
    return metrics
