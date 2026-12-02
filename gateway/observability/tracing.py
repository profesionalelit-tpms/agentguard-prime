"""OpenTelemetry: inicialización del SDK y propagación W3C (Fase 9).

Decisión (ADR-0049): si no hay exportador configurado o el SDK no
está instalado, la instrumentación degrada a no-op SIN romper el
gateway: las funciones de este módulo devuelven ``None`` y el
middleware sigue resolviendo el trace-id con ``gateway.tracing``
(como antes de esta fase). El exportador OTLP gRPC no conecta al
construirse (el envío es asíncrono), así que un colector caído no
tumban el arranque: los spans se pierden en silencio y el gateway
sigue sirviendo.

Endpoint por entorno ``OTEL_EXPORTER_OTLP_ENDPOINT`` (por defecto
``http://localhost:4317``); vacío o ``AGENTGUARD_OTEL_ENABLED=0``
desactiva el SDK (no-op). Para los tests, ``init_tracing`` acepta
un ``exporter`` explícito (p. ej. ``InMemorySpanExporter``) y un
``TracerProvider`` propio, sin tocar el proveedor global.
"""

from __future__ import annotations

import logging
import os

logger = logging.getLogger(__name__)

DEFAULT_OTLP_ENDPOINT = "http://localhost:4317"
SERVICE_NAME_ENV = "OTEL_SERVICE_NAME"


def otel_endpoint_from_env() -> str:
    """Endpoint OTLP por entorno ("" = sin exportador, no-op)."""
    return os.environ.get("OTEL_EXPORTER_OTLP_ENDPOINT", DEFAULT_OTLP_ENDPOINT).strip()


def otel_enabled() -> bool:
    """False si AGENTGUARD_OTEL_ENABLED=0 (no-op explícito)."""
    return os.environ.get("AGENTGUARD_OTEL_ENABLED", "1").strip() != "0"


def format_trace_id(trace_id_int: int) -> str:
    """Trace-id entero de OTel como 32 hex (igual que W3C)."""
    return format(trace_id_int, "032x")


def current_trace_id() -> str:
    """Trace-id del span activo, o "" si no hay span válido."""
    try:
        from opentelemetry import trace as otel_trace

        span = otel_trace.get_current_span()
        ctx = span.get_span_context()
        if ctx is not None and ctx.is_valid:
            return format_trace_id(ctx.trace_id)
    except Exception:  # noqa: BLE001 - la traza nunca rompe la petición
        pass
    return ""


def extract_context(headers) -> object:
    """Contexto OTel extraído del header W3C traceparent (o vacío).

    ``headers`` es un mapping (p. ej. ``request.headers``). Sin
    traceparent válido devuelve el contexto actual (vacío): el
    span que se cree generará un trace-id nuevo.
    """
    try:
        from opentelemetry import propagate

        carrier = {k.lower(): v for k, v in dict(headers).items()}
        return propagate.extract(carrier)
    except Exception:  # noqa: BLE001 - ver arriba
        return None


def get_tracer(name: str, provider=None):
    """Tracer del proveedor dado, o del global si no se pasa ninguno."""
    from opentelemetry import trace as otel_trace

    if provider is not None:
        return provider.get_tracer(name)
    return otel_trace.get_tracer(name)


def init_tracing(
    service_name: str,
    *,
    endpoint: str | None = None,
    exporter=None,
    set_global: bool = True,
):
    """Inicializa el SDK de OTel con exportador OTLP; o None (no-op).

    - ``exporter`` explícito (tests): se usa tal cual.
    - Sin exporter: se construye el OTLP gRPC con el endpoint por
      entorno (``OTEL_EXPORTER_OTLP_ENDPOINT``, por defecto
      ``http://localhost:4317``); endpoint vacío o
      ``AGENTGUARD_OTEL_ENABLED=0`` -> None (no-op).
    - Sin SDK instalado (ImportError) -> None con warning.
    - ``set_global=True`` registra el proveedor como global (el
      arranque real); si ya hay uno, se conserva el existente y se
      devuelve el nuevo para uso local.
    """
    if not otel_enabled():
        logger.info("OpenTelemetry desactivado (AGENTGUARD_OTEL_ENABLED=0)")
        return None
    if exporter is None:
        endpoint = endpoint if endpoint is not None else otel_endpoint_from_env()
        if not endpoint:
            logger.info(
                "OpenTelemetry sin exportador "
                "(OTEL_EXPORTER_OTLP_ENDPOINT vacío): trazas no-op"
            )
            return None
    try:
        from opentelemetry import trace as otel_trace
        from opentelemetry.sdk.resources import Resource
        from opentelemetry.sdk.trace import TracerProvider
        from opentelemetry.sdk.trace.export import BatchSpanProcessor
    except ImportError:
        logger.warning(
            "opentelemetry-sdk no instalado: trazas no-op "
            "(instalar opentelemetry-sdk y "
            "opentelemetry-exporter-otlp-proto-grpc)"
        )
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
            logger.warning(
                "no se pudo registrar el TracerProvider global "
                "(se conserva el existente): %s",
                exc,
            )
    return provider
