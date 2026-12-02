"""Contexto de tenant por petición (AgentGuard Prime, Fase 8).

El tenant verificado (del claim ``tenant`` del JWT, nunca del
cuerpo de la petición) viaja en una ``contextvars.ContextVar`` para
que cualquier código que corra durante la petición — endpoints,
middleware, jobs en background lanzados desde ella — pueda leerlo
sin pasarlo como argumento por todas las firmas, y sin que una
petición pueda ver el tenant de otra (cada tarea asyncio / hilo
tiene su propio contexto; la variable se resetea al terminar la
petición).

Relación con las demás capas de aislamiento (ADR-0040/ADR-0041):
  * La defensa real en producción es la RLS FORZADA de Postgres:
    la base de datos no deja ver filas de otro tenant aunque el
    código se equivoque.
  * El guarda del store SQLite (``retail/store.py``) es el espejo
    en Python de esa RLS.
  * Este módulo es la capa del gateway: fija el tenant UNA vez,
    tras autenticar, y lo propaga. El relay del outbox NO lo usa
    para decidir qué publicar: publica con el tenant de la fila
    del outbox (``retail/bus.py``: ``subject_for(row["tenant"])``),
    nunca con un tenant que venga del cuerpo.

Uso:
  * El middleware HTTP (``tenant_context_middleware``) se registra
    en ``gateway/main.py`` ANTES que el middleware de trace-id en
    el archivo (es decir, se ejecuta DESPUÉS que él: FastAPI corre
    los middlewares en orden inverso al registro), así puede leer
    el trace-id que ese middleware dejó en ``request.state``.
  * El middleware intenta autenticar; si la autenticación falla
    (401/403) NO fija contexto y deja que el endpoint devuelva su
    propio error — el middleware nunca decide por sí mismo si una
    petición pasa o no.
  * ``get_current_tenant()`` / ``get_current_context()`` devuelven
    None fuera de una petición autenticada (fail-closed: sin
    contexto no se asume ningún tenant).
  * ``run_with_tenant_context(ctx, func, ...)`` ejecuta ``func``
    con el contexto copiado: es la forma de propagar el tenant a
    un job en background (hilo o tarea) lanzado desde la petición.
"""

from __future__ import annotations

import contextvars
from dataclasses import dataclass
from typing import Callable, TypeVar

from fastapi import Request

T = TypeVar("T")


@dataclass(frozen=True)
class TenantContext:
    """Identidad de la petición autenticada: tenant, agente, trace."""

    tenant: str
    agent_id: str
    trace_id: str | None = None


_current_context: contextvars.ContextVar[TenantContext | None] = (
    contextvars.ContextVar("agentguard_tenant_context", default=None)
)


def set_current_context(ctx: TenantContext) -> contextvars.Token:
    """Fija el contexto de la petición actual; devuelve el token.

    El llamador (el middleware) debe resetearlo con
    :func:`reset_current_context` al terminar la petición.
    """
    return _current_context.set(ctx)


def reset_current_context(token: contextvars.Token) -> None:
    """Restaura el contexto anterior (fin de la petición)."""
    _current_context.reset(token)


def get_current_context() -> TenantContext | None:
    """Contexto de la petición actual, o None si no hay (fail-closed)."""
    return _current_context.get()


def get_current_tenant() -> str | None:
    """Tenant de la petición actual, o None si no hay contexto."""
    ctx = _current_context.get()
    return ctx.tenant if ctx is not None else None


def run_with_tenant_context(
    ctx: TenantContext, func: Callable[..., T], *args, **kwargs
) -> T:
    """Ejecuta ``func`` con el contexto de tenant ``ctx`` propagado.

    Copia el contexto actual (``contextvars.copy_context``) y corre
    ``func`` dentro de él: sirve para jobs en background (hilos,
    ``asyncio.to_thread``, tareas) lanzados desde una petición, que
    de otro modo verían el contexto vacío. El contexto del llamador
    no se toca.
    """
    context = contextvars.copy_context()
    token = context.run(_current_context.set, ctx)
    try:
        return context.run(func, *args, **kwargs)
    finally:
        context.run(_current_context.reset, token)


def body_tenant_mismatch(body: dict, jwt_tenant: str) -> str | None:
    """Tenant del cuerpo que difiere del JWT, o None si no hay conflicto.

    Revisa las claves ``tenant`` y ``tenant_id`` tanto en el nivel
    superior del cuerpo JSON-RPC como dentro de ``params`` (donde
    viajan los argumentos de la herramienta). Si el cuerpo no trae
    tenant, no hay nada que rechazar: el tenant siempre sale del
    JWT. Si lo trae y difiere, devuelve el valor conflictivo para
    que el llamador deniegue con 403.
    """
    if not isinstance(body, dict):
        return None
    candidates: list = []
    for key in ("tenant", "tenant_id"):
        if body.get(key) is not None:
            candidates.append(body.get(key))
    params = body.get("params")
    if isinstance(params, dict):
        for key in ("tenant", "tenant_id"):
            if params.get(key) is not None:
                candidates.append(params.get(key))
    for value in candidates:
        if value != jwt_tenant:
            return str(value)
    return None


async def tenant_context_middleware(request: Request, call_next):
    """Middleware HTTP: fija el TenantContext tras autenticar.

    Intenta ``identity.authenticate(request)``; si tiene éxito, fija
    el contexto (tenant del JWT, agent_id, trace-id del state) para
    toda la petición y añade el header ``X-Tenant`` a la respuesta
    (el llamador ya conoce su tenant: viene de su propio JWT).
    Si la autenticación falla, no fija nada y deja que el endpoint
    devuelva su 401/403: el middleware no autentica, solo propaga
    la identidad ya verificada. El contexto se resetea siempre al
    terminar, aunque la petición falle.

    Fase 9 (ADR-0049): la resolución del tenant abre además un span
    hijo ``tenant.resolve`` (import perezoso y tolerante: sin OTel
    no hay span y nada cambia).
    """
    # Import local para evitar un ciclo: gateway/main.py importa
    # este módulo y identity importa tokens.
    from gateway import identity, tracing

    token = None
    try:
        ctx = identity.authenticate(request)
    except Exception:
        ctx = None
    if ctx is not None:
        trace_id = getattr(request.state, "trace_id", None)
        if trace_id is None:
            trace_id = tracing.get_or_create_trace_id(request)
        tenant_ctx = TenantContext(
            tenant=ctx.tenant,
            agent_id=ctx.agent_id,
            trace_id=trace_id,
        )
        token = set_current_context(tenant_ctx)
    # Span de resolución de tenant (Fase 9): hijo del span de
    # servidor del middleware de observabilidad. Import perezoso y
    # tolerante: si OTel no está, se sigue sin span.
    _span = None
    try:
        from gateway.observability.tracing import get_tracer

        _tracer = get_tracer("agentguard.gateway")
        _span = _tracer.start_span("tenant.resolve")
        _span.set_attribute("agentguard.tenant", ctx.tenant if ctx else "unknown")
        _span.set_attribute("agentguard.agent", ctx.agent_id if ctx else "unknown")
    except Exception:  # noqa: BLE001 - la traza nunca rompe la petición
        _span = None
    try:
        response = await call_next(request)
    finally:
        if token is not None:
            reset_current_context(token)
        if _span is not None:
            try:
                _span.end()
            except Exception:  # noqa: BLE001 - ver arriba
                pass
    if ctx is not None:
        response.headers["X-Tenant"] = ctx.tenant
    return response
