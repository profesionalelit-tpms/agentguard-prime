"""Propagación de trace-id (AgentGuard Prime).

Lee el header W3C ``traceparent`` si existe y es válido
(``00-<32 hex>-<16 hex>-<2 hex>``) y reutiliza su trace-id; si no,
genera un trace-id nuevo (32 caracteres hexadecimales aleatorios).

El gateway incluye el trace-id en la respuesta como header
``X-Trace-Id``; ese cableado vive en main.py. Este módulo solo
resuelve el trace-id y su formato.

Fase 9 (ADR-0049): el middleware de observabilidad fija el
trace-id de OTel en ``request.state.trace_id`` ANTES de que corra
el resto; ``get_or_create_trace_id`` lo reutiliza si ya está ahí,
así el trace-id de OTel y el ``X-Trace-Id`` de respuesta son el
MISMO (antes cada uno generaba el suyo cuando no venía
traceparent).
"""

from __future__ import annotations

import re
import secrets

from fastapi import Request

# Nombre del header de respuesta donde el gateway expone el trace-id.
TRACE_ID_RESPONSE_HEADER = "X-Trace-Id"

# Formato W3C traceparent: version-traceid-parentid-flags.
# trace-id: 32 hex; parent-id: 16 hex; flags: 2 hex. Ninguno de los dos
# ids puede ser todo ceros (la especificación lo prohíbe).
_TRACEPARENT_RE = re.compile(
    r"^00-([0-9a-f]{32})-([0-9a-f]{16})-([0-9a-f]{2})$"
)


def parse_traceparent(value: str | None) -> str | None:
    """Extrae el trace-id de un header traceparent válido, o None.

    Devuelve None si el header falta, no tiene el formato W3C o el
    trace-id / parent-id son todo ceros.
    """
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
    """Genera un trace-id nuevo: 32 caracteres hexadecimales aleatorios."""
    return secrets.token_hex(16)


def set_trace_id(request: Request, trace_id: str) -> None:
    """Fija el trace-id de la petición en ``request.state``.

    Lo usa el middleware de observabilidad (Fase 9) para que el
    trace-id de OTel sea el que vean el resto de middlewares, los
    endpoints y el header ``X-Trace-Id``.
    """
    request.state.trace_id = trace_id


def traceparent_header(trace_id: str, span_id: str | None = None) -> str:
    """Construye un header W3C traceparent para un trace-id dado.

    El ``span_id`` (16 hex) se genera aleatorio si no se pasa: el
    runner del sandbox lo usa para reenviar el trace-id a
    retail-mcp sin depender de OTel (el runner viaja solo, solo
    librería estándar). Devuelve "" si el trace-id no es válido.
    """
    if not isinstance(trace_id, str):
        return ""
    trace_id = trace_id.strip().lower()
    if not re.fullmatch(r"[0-9a-f]{32}", trace_id) or trace_id == "0" * 32:
        return ""
    if span_id is None:
        span_id = secrets.token_hex(8)
    span_id = str(span_id).strip().lower()
    if not re.fullmatch(r"[0-9a-f]{16}", span_id) or span_id == "0" * 16:
        return ""
    return f"00-{trace_id}-{span_id}-01"


def get_or_create_trace_id(request: Request) -> str:
    """Devuelve el trace-id de la petición: el del header traceparent
    si es válido, o uno nuevo si falta o es inválido.

    Si el middleware de observabilidad ya fijó uno en
    ``request.state`` (el de OTel), ese manda: es el mismo que
    llevan los spans y el header ``X-Trace-Id``.
    """
    stored = getattr(request.state, "trace_id", None)
    if isinstance(stored, str) and re.fullmatch(r"[0-9a-f]{32}", stored):
        return stored
    trace_id = parse_traceparent(request.headers.get("traceparent"))
    return trace_id if trace_id is not None else new_trace_id()
