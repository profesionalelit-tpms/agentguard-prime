"""Logs estructurados JSON (AgentGuard Prime, Fase 9, ADR-0014/ADR-0049).

Un formateador JSON y una función ``setup_logging()`` que AÑADEN un
logger propio (``agentguard.observability``) sin tocar ningún logger
existente: los logs de ``gateway.observe`` (sus líneas JSON de
decisiones) y de uvicorn siguen exactamente igual; este módulo solo
suma líneas JSON de observabilidad (peticiones, decisiones) con
``trace_id``, ``tenant``, ``agent`` y ``decision``.

El contexto (trace-id, tenant, agente, decisión) viaja en
``contextvars``: el middleware de observabilidad lo fija al entrar
cada petición y el envoltorio de ``observe.record_decision`` lo
completa con la decisión; así cada línea JSON de la petición lleva
los campos sin pasarlos por todas las firmas. Cada petición tiene
su propio contexto (una tarea asyncio / hilo no ve el de otra).
"""

from __future__ import annotations

import contextvars
import json
import logging
import os
import sys
from datetime import datetime, timezone

# Contexto de la petición en curso (valores "" = sin fijar).
_trace_id_ctx: contextvars.ContextVar[str] = contextvars.ContextVar(
    "agentguard_log_trace_id", default=""
)
_tenant_ctx: contextvars.ContextVar[str] = contextvars.ContextVar(
    "agentguard_log_tenant", default=""
)
_agent_ctx: contextvars.ContextVar[str] = contextvars.ContextVar(
    "agentguard_log_agent", default=""
)
_decision_ctx: contextvars.ContextVar[str] = contextvars.ContextVar(
    "agentguard_log_decision", default=""
)

LOGGER_NAME = "agentguard.observability"


class _DynamicStdout:
    """Stream que escribe en el ``sys.stdout`` vigente en cada emisión.

    Un ``StreamHandler(sys.stdout)`` guarda el objeto de cuando se
    creó; bajo pytest cada test reemplaza ``sys.stdout`` y el
    handler seguiría escribiendo en el del primer test (las líneas
    JSON se perderían para ``capsys``/``capfd``). Delegando en cada
    escritura, las líneas van siempre a la salida actual (en
    producción, la stdout real; en tests, la captura activa).
    """

    def write(self, text: str) -> int:
        return sys.stdout.write(text)

    def flush(self) -> None:
        sys.stdout.flush()


def set_log_context(
    *,
    trace_id: str | None = None,
    tenant: str | None = None,
    agent: str | None = None,
    decision: str | None = None,
) -> list[contextvars.Token]:
    """Fija campos del contexto de log; devuelve los tokens para resetear.

    Solo se fijan los campos que se pasan (no None). El llamador debe
    resetear con :func:`reset_log_context` al terminar la petición.
    """
    tokens: list[contextvars.Token] = []
    if trace_id is not None:
        tokens.append(_trace_id_ctx.set(trace_id))
    if tenant is not None:
        tokens.append(_tenant_ctx.set(tenant))
    if agent is not None:
        tokens.append(_agent_ctx.set(agent))
    if decision is not None:
        tokens.append(_decision_ctx.set(decision))
    return tokens


def reset_log_context(tokens: list[contextvars.Token]) -> None:
    """Restaura el contexto anterior (fin de la petición)."""
    for token in tokens:
        try:
            token.var.reset(token)
        except (ValueError, RuntimeError):
            pass


def clear_log_context() -> None:
    """Vacía el contexto de log (solo para tests)."""
    _trace_id_ctx.set("")
    _tenant_ctx.set("")
    _agent_ctx.set("")
    _decision_ctx.set("")


class JsonFormatter(logging.Formatter):
    """Formatea cada registro como una línea JSON.

    Campos siempre presentes: ``timestamp``, ``level``, ``logger``,
    ``message``. Campos de contexto (``trace_id``, ``tenant``,
    ``agent``, ``decision``) solo cuando tienen valor. Los campos
    extra que el llamador pase con ``extra={"fields": {...}}`` se
    mezclan tal cual (p. ej. ``method``, ``route``, ``status``,
    ``duration_ms``). Las excepciones van en ``exception``.
    """

    def format(self, record: logging.LogRecord) -> str:  # noqa: A003
        entry: dict[str, object] = {
            "timestamp": datetime.fromtimestamp(
                record.created, timezone.utc
            ).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
        }
        trace_id = _trace_id_ctx.get()
        tenant = _tenant_ctx.get()
        agent = _agent_ctx.get()
        decision = _decision_ctx.get()
        if trace_id:
            entry["trace_id"] = trace_id
        if tenant:
            entry["tenant"] = tenant
        if agent:
            entry["agent"] = agent
        if decision:
            entry["decision"] = decision
        fields = getattr(record, "fields", None)
        if isinstance(fields, dict):
            entry.update(fields)
        if record.exc_info:
            entry["exception"] = self.formatException(record.exc_info)
        return json.dumps(entry, ensure_ascii=False)


def get_json_logger() -> logging.Logger:
    """El logger de observabilidad (creado por :func:`setup_logging`)."""
    return logging.getLogger(LOGGER_NAME)


def setup_logging(level: str | None = None) -> logging.Logger:
    """Configura el logger JSON de observabilidad (idempotente).

    Nivel por entorno ``AGENTGUARD_LOG_LEVEL`` (por defecto INFO) o
    por argumento. Salida a stdout. Solo toca el logger
    ``agentguard.observability`` (con ``propagate=False`` para no
    duplicar sus líneas en el root): ningún handler ni formato
    existente se cambia.
    """
    level_name = (level or os.environ.get("AGENTGUARD_LOG_LEVEL", "INFO")).strip().upper()
    logger = logging.getLogger(LOGGER_NAME)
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
