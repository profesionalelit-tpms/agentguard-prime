"""Modo "solo observar" (AgentGuard Prime, Fase 2).

En esta fase el gateway NO bloquea: registra cada decisión y deja pasar
las llamadas a herramientas registradas. El bloqueo por política llega
en la fase de detección.

- ``AGENTGUARD_MODE=observe`` (por defecto): solo observar.
- ``AGENTGUARD_MODE=enforce``: modo de aplicación (futuro).

Cada decisión queda en un registro en memoria (append-only, para los
tests y la inspección) y se escribe como una línea JSON en el log
estándar, con: timestamp, trace_id, tenant, agent_id, tool, decision
y reason.

Fase 5 (ADR-0032): cada decisión se espeja además en el ledger de
auditoría encadenado por hash del tenant (``gateway/audit``), con
``action`` = herramienta o endpoint. El espejo es tolerante y
fail-open: si el módulo de auditoría no es importable o el append
falla, la decisión queda en memoria y en el log y la petición sigue
su curso — la auditoría nunca convierte una llamada permitida en
un 500.
"""

import json
import logging
import os
import sys
from datetime import datetime, timezone

logger = logging.getLogger("agentguard.observe")

# El logger escribe las líneas JSON directamente a stdout: sin esto, el
# nivel WARNING del root logger en uvicorn se tragaría los INFO y las
# decisiones solo existirían en memoria (invisibles en producción).
if not logger.handlers:
    _handler = logging.StreamHandler(sys.stdout)
    _handler.setFormatter(logging.Formatter("%(message)s"))
    logger.addHandler(_handler)
    logger.setLevel(logging.INFO)
    logger.propagate = False

# Decisiones posibles en esta fase.
ALLOWED_OBSERVED = "allowed_observed"
DENIED_OBSERVED = "denied_observed"
REJECTED_UNREGISTERED = "rejected_unregistered"
REJECTED_PIN_MISMATCH = "rejected_pin_mismatch"

# Decisiones de política (Fase 3). En modo "enforce" el gateway
# bloquea (denied_policy) o pide aprobación (pending_approval); en
# modo "observe" esas mismas decisiones solo se registran y la
# llamada se ejecuta igualmente. approval_executed se registra
# cuando una llamada aprobada con X-Approval-Id llega a ejecutarse.
DENIED_POLICY = "denied_policy"
PENDING_APPROVAL = "pending_approval"
APPROVAL_EXECUTED = "approval_executed"

# Decisión de autorización ReBAC (Fase 8, ADR-0043): el enforcer
# (OpenFGA en proceso) denegó la invocación; el gateway no ejecuta.
DENIED_AUTHORIZATION = "denied_authorization"

# Decisiones de modo (Fase 4, ADR-0024): un admin cambia el modo de
# su tenant en tiempo de ejecución con POST /policies/mode; el cambio
# es un override en memoria y queda registrado con el actor.
MODE_CHANGED = "mode_changed"

# Decisiones del sandbox (Fase 4, ADR-0011): la llamada aprobada se
# ejecuta en su sandbox efímero. sandbox_disabled se registra cuando
# AGENTGUARD_SANDBOX=0 y el gateway usa el camino legacy (reenvío
# HTTP al mock, inseguro, solo laboratorio).
SANDBOX_EXECUTED = "sandbox_executed"
SANDBOX_BLOCKED = "sandbox_blocked"
SANDBOX_TIMEOUT = "sandbox_timeout"
SANDBOX_DISABLED = "sandbox_disabled"
# sandbox_failed (Fase 8, ADR-0046): la ejecución en el sandbox falló
# (error interno o salida inválida; p. ej. retail-mcp responde 401
# porque el tenant no coincide con el suyo). Sin esta decisión, una
# llamada denegada en el sandbox solo dejaba auth_ok y
# allowed_observed en el ledger, sin rastro del fallo.
SANDBOX_FAILED = "sandbox_failed"

# Decisiones de detección en capas (Fase 6): la detección corre
# DESPUÉS de la política y ANTES de ejecutar en el sandbox. En modo
# enforce un hallazgo bloqueante se registra como detection_blocked
# y la llamada no se ejecuta; en modo observe (o un hallazgo no
# bloqueante) se registra como detection_flagged y se ejecuta
# igualmente. detection_disabled se registra SOLO en el log de
# observación cuando AGENTGUARD_DETECTION=0: no entra en memoria ni
# en el ledger (ver ``log_event``).
DETECTION_FLAGGED = "detection_flagged"
DETECTION_BLOCKED = "detection_blocked"
DETECTION_DISABLED = "detection_disabled"
# Decisiones del job de facturación (Fase 9, ADR-0044): cada
# pasada de sync + reconcile queda en el ledger de auditoría
# (tenant "system", agente "billing-scheduler") con su resumen.
# Se registran directamente en el ledger con observe.audit_append
# (no pasan por record_decision porque no son decisiones de
# herramientas).
BILLING_SYNC = "billing_sync"
BILLING_RECONCILE = "billing_reconcile"
# auth_failed usa tenant/agent_id "unknown": cuando
# la autenticación falla no hay identidad verificada que registrar.
AUTH_OK = "auth_ok"
AUTH_FAILED = "auth_failed"
TOKEN_ISSUED = "token_issued"
APPROVAL_APPROVED = "approval_approved"
APPROVAL_REJECTED = "approval_rejected"
POLICY_RELOADED = "policy_reloaded"
POLICY_RELOAD_FAILED = "policy_reload_failed"

_DECISIONS: list[dict] = []

# Auditoría encadenada por hash (Fase 5, ADR-0005/ADR-0032): cada
# decisión que se registra aquí se espeja además en el ledger del
# tenant (gateway/audit). El espejo es tolerante: si el módulo no
# es importable o el append falla, la decisión queda en memoria y
# en el log y la petición sigue su curso — la auditoría nunca
# convierte una llamada permitida en un 500.
_AUDIT_DISABLED_WARNED = False


def _mask_reason(reason: str) -> str:
    """Enmascara secretos en un motivo antes de registrarlo (Fase 10, H-A6).

    Defensa en profundidad: los motivos de decisión acaban en
    memoria, en el log y en el ledger de auditoría; un error del
    upstream o del sandbox puede traer un secreto en su texto y
    ningún registro debe guardarlo en claro. Importación perezosa
    y tolerante como la de auditoría: si el paquete de detección
    no está, el motivo pasa tal cual.
    """
    try:
        from gateway.detection.secrets import mask_secrets
    except ImportError:
        try:
            from detection.secrets import mask_secrets  # type: ignore[no-redef]
        except ImportError:
            return reason
    try:
        return mask_secrets(reason)
    except Exception:  # noqa: BLE001 - el enmascarado nunca rompe el registro
        return reason


def _audit_ledger():
    """El ledger de auditoría, o None si no está disponible.

    Importación perezosa y tolerante: en un entorno mínimo sin
    ``gateway/audit`` el gateway sigue funcionando con el registro
    en memoria y el log. Se avisa una sola vez en el log. Se prueba
    también el import como módulo suelto (``audit``), que es como
    corre el gateway dentro de Docker (``uvicorn main:app``).
    """
    global _AUDIT_DISABLED_WARNED
    get_ledger = None
    try:
        from gateway.audit import get_ledger
    except ImportError:
        try:
            from audit import get_ledger  # type: ignore[no-redef]
        except ImportError:
            get_ledger = None
        except Exception as exc:  # noqa: BLE001 - la auditoría nunca rompe la petición
            logger.error("el módulo de auditoría no se pudo importar: %s", exc)
            return None
    except Exception as exc:  # noqa: BLE001 - ver arriba
        logger.error("el módulo de auditoría no se pudo importar: %s", exc)
        return None
    if get_ledger is None:
        if not _AUDIT_DISABLED_WARNED:
            _AUDIT_DISABLED_WARNED = True
            logger.warning(
                "auditoría hash desactivada: gateway/audit no "
                "importable; las decisiones solo quedan en memoria "
                "y en el log"
            )
        return None
    try:
        return get_ledger()
    except Exception as exc:  # noqa: BLE001 - ver arriba
        logger.error("no se pudo obtener el ledger de auditoría: %s", exc)
        return None


def audit_append(
    tenant: str,
    agent_id: str,
    action: str,
    decision: str,
    reason: str = "",
    trace_id: str = "",
) -> dict | None:
    """Añade una entrada al ledger de auditoría del tenant.

    Devuelve la entrada o None si la auditoría está desactivada o
    el append falló. Nunca lanza: un fallo de escritura se registra
    con logger.error y la petición sigue su curso (ADR-0032). El
    motivo se enmascara antes de escribir (Fase 10, H-A6): el
    ledger nunca guarda un secreto en claro.
    """
    ledger = _audit_ledger()
    if ledger is None:
        return None
    try:
        entry = ledger.append(
            tenant, agent_id, action, decision,
            reason=_mask_reason(reason), trace_id=trace_id,
        )
    except Exception as exc:  # noqa: BLE001 - ver docstring
        logger.error(
            "fallo al escribir en el ledger de auditoría "
            "(tenant=%s, action=%s, decision=%s): %s",
            tenant, action, decision, exc,
        )
        return None
    if entry is None:
        logger.error(
            "el ledger de auditoría rechazó la entrada "
            "(tenant=%s, action=%s, decision=%s)",
            tenant, action, decision,
        )
    return entry


def _reset_audit_cache() -> None:
    """Olvida el aviso de auditoría desactivada (solo para tests)."""
    global _AUDIT_DISABLED_WARNED
    _AUDIT_DISABLED_WARNED = False


# Facturación por uso (Fase 8, ADR-0013/ADR-0044): cada llamada
# gobernada ejecutada deja una fila en el ledger de uso del tenant
# (``gateway/billing``). Fail-open, como la auditoría: si el ledger
# falla, se registra el error y la petición sigue — el hueco queda
# visible en la reconciliación ledger ↔ Stripe (ADR-0032). Solo se
# factura lo EJECUTADO: una llamada gobernada (1 tool_call) y sus
# segundos de sandbox (SANDBOX_EXECUTED, duración del reason,
# techo, mín. 1 s). Las denegadas, bloqueadas o rechazadas no se
# facturan: no hubo ejecución que cobrar. La idempotency_key deriva
# de (tenant, trace_id, herramienta, meter): un reintento con el
# mismo trace_id no cobra dos veces. El tenant es el del JWT (el
# que recibe ``record_decision``), nunca del cuerpo.
#
# Dónde se factura cada meter (Fase 9, ADR-0044): ``sandbox_second``
# se factura aquí, en ``record_decision``, porque SANDBOX_EXECUTED
# solo se registra cuando la ejecución en el sandbox ya devolvió
# una respuesta (``gateway/main.py::_execute_in_sandbox``). El
# ``tool_call``, en cambio, NO se factura aquí: ``ALLOWED_OBSERVED``
# se registra ANTES de ejecutar (el orden de decisiones —primero
# allowed_observed, después sandbox_executed— lo exige la Fase 2
# y lo fijan los tests) y una llamada que luego falla en el sandbox
# (p. ej. retail-mcp responde 401 por tenant no autorizado) ya
# habría dejado el cargo aunque no se ejecutó nada. Por eso el
# gateway factura el tool_call explícitamente con
# ``record_usage_for_decision(..., ALLOWED_OBSERVED)`` DESPUÉS de
# que la ejecución devolviera una respuesta (``gateway/main.py``,
# tras el bloque de ejecución): solo lo ejecutado se factura.
_BILLING_DISABLED_WARNED = False

# Meter que factura cada decisión gobernada (cantidad fija o None).
# SANDBOX_EXECUTED lleva cantidad variable (segundos, del reason).
_DECISION_METERS = {
    ALLOWED_OBSERVED: "tool_call",
    SANDBOX_EXECUTED: "sandbox_second",
}

# Decisiones que facturan AL REGISTRARSE (vía ``record_decision``).
# Solo SANDBOX_EXECUTED: se registra únicamente cuando la ejecución
# en el sandbox ya devolvió una respuesta. ALLOWED_OBSERVED se
# registra ANTES de ejecutar (el orden de decisiones —primero
# allowed_observed, después sandbox_executed— lo exige la Fase 2
# y lo fijan los tests) y su tool_call se factura aparte, con
# ``record_usage_for_decision`` explícito, cuando el gateway
# confirma que la ejecución devolvió una respuesta (Fase 9,
# ADR-0044): una llamada denegada en el sandbox no se factura.
_BILLABLE_ON_RECORD = frozenset({SANDBOX_EXECUTED})

_DURATION_RE = None  # compilado perezoso (evita importar re arriba)


def _billing_enabled() -> bool:
    """Facturación activa salvo AGENTGUARD_BILLING=0 (kill-switch)."""
    return os.environ.get("AGENTGUARD_BILLING", "1").strip() != "0"


def _get_billing_ledger():
    """El ledger de uso, o None si no está disponible.

    Importación perezosa y tolerante, como la de auditoría: en un
    entorno mínimo sin ``gateway/billing`` el gateway sigue
    funcionando sin facturación. Se avisa una sola vez en el log.
    """
    global _BILLING_DISABLED_WARNED
    get_ledger = None
    try:
        from gateway.billing.ledger import get_ledger
    except ImportError:
        try:
            from billing.ledger import get_ledger  # type: ignore[no-redef]
        except ImportError:
            get_ledger = None
        except Exception as exc:  # noqa: BLE001 - la facturación nunca rompe la petición
            logger.error("el módulo de facturación no se pudo importar: %s", exc)
            return None
    except Exception as exc:  # noqa: BLE001 - ver arriba
        logger.error("el módulo de facturación no se pudo importar: %s", exc)
        return None
    if get_ledger is None:
        if not _BILLING_DISABLED_WARNED:
            _BILLING_DISABLED_WARNED = True
            logger.warning(
                "facturación desactivada: gateway/billing no "
                "importable; las llamadas no dejan fila de uso"
            )
        return None
    try:
        return get_ledger()
    except Exception as exc:  # noqa: BLE001 - ver arriba
        logger.error("no se pudo obtener el ledger de uso: %s", exc)
        return None


def _sandbox_seconds_from_reason(reason: str) -> int:
    """Segundos facturables del reason de SANDBOX_EXECUTED.

    El reason es ``"sandbox: exit_code=0 duration=<s>s"`` (ver
    ``gateway/main.py``): se parsea la duración y se redondea hacia
    arriba (mín. 1 s). Sin duración legible, 1 s (mínimo facturable
    documentado en ADR-0044).
    """
    global _DURATION_RE
    if _DURATION_RE is None:
        import re

        _DURATION_RE = re.compile(r"duration=([0-9]+(?:\.[0-9]+)?)s")
    try:
        from gateway.billing.pricing import sandbox_seconds
    except ImportError:
        try:
            from billing.pricing import sandbox_seconds  # type: ignore[no-redef]
        except ImportError:
            return 1
    match = _DURATION_RE.search(reason or "")
    if match is None:
        return 1
    try:
        return sandbox_seconds(float(match.group(1)))
    except (ValueError, TypeError):
        return 1


def record_usage_for_decision(
    trace_id: str,
    tenant: str,
    agent_id: str,
    tool: str,
    decision: str,
    reason: str = "",
) -> dict | None:
    """Registra el uso de una decisión gobernada en el ledger.

    Devuelve la fila registrada, o None si la decisión no factura,
    la facturación está desactivada o el registro falló. Nunca
    lanza: un fallo del ledger se registra con ``logger.error`` y
    la petición sigue su curso (facturación fail-open, ADR-0044).
    """
    try:
        return _record_usage_for_decision(trace_id, tenant, agent_id, tool, decision, reason)
    except Exception as exc:  # noqa: BLE001 - ver docstring
        logger.error(
            "fallo al registrar el uso (tenant=%s, tool=%s, decision=%s): %s",
            tenant, tool, decision, exc,
        )
        return None


def _record_usage_for_decision(
    trace_id: str,
    tenant: str,
    agent_id: str,
    tool: str,
    decision: str,
    reason: str = "",
) -> dict | None:
    """Implementación de :func:`record_usage_for_decision` (puede lanzar)."""
    meter = _DECISION_METERS.get(decision)
    if meter is None:
        return None
    if not _billing_enabled():
        return None
    if not tenant or tenant == "unknown" or not trace_id or not tool:
        return None
    ledger = _get_billing_ledger()
    if ledger is None:
        return None
    if meter == "sandbox_second":
        quantity = _sandbox_seconds_from_reason(reason)
    else:
        quantity = 1
    idempotency_key = f"usage:{tenant}:{trace_id}:{tool}:{meter}"
    try:
        return ledger.record_usage(
            tenant, agent_id, meter, quantity, idempotency_key
        )
    except Exception as exc:  # noqa: BLE001 - ver docstring de la pública
        logger.error(
            "fallo al registrar el uso (tenant=%s, tool=%s, decision=%s): %s",
            tenant, tool, decision, exc,
        )
        return None


def _reset_billing_cache() -> None:
    """Olvida el aviso de facturación desactivada (solo para tests)."""
    global _BILLING_DISABLED_WARNED
    _BILLING_DISABLED_WARNED = False
    try:
        from gateway.billing.ledger import _reset_ledger_cache
    except ImportError:
        try:
            from billing.ledger import _reset_ledger_cache  # type: ignore[no-redef]
        except ImportError:
            return
    except Exception:  # noqa: BLE001 - el reseteo en tests nunca rompe nada
        return
    try:
        _reset_ledger_cache()
    except Exception:  # noqa: BLE001 - ver arriba
        pass



def log_event(
    trace_id: str,
    tenant: str,
    agent_id: str,
    tool: str,
    decision: str,
    reason: str = "",
) -> dict:
    """Escribe una línea JSON en el log de observación, sin más.

    A diferencia de ``record_decision``, NO guarda la entrada en
    memoria (``_DECISIONS``) ni la espeja en el ledger de auditoría:
    es solo para eventos informativos que no son decisiones de
    herramientas, como ``detection_disabled`` (Fase 6). Nunca lanza.
    """
    entry = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "trace_id": trace_id,
        "tenant": tenant,
        "agent_id": agent_id,
        "tool": tool,
        "decision": decision,
        "reason": reason,
    }
    logger.info(json.dumps(entry, ensure_ascii=False))
    return entry


def is_observe_mode() -> bool:
    """True salvo que AGENTGUARD_MODE sea "enforce"."""
    return os.environ.get("AGENTGUARD_MODE", "observe").strip().lower() != "enforce"


def record_decision(
    trace_id: str,
    tenant: str,
    agent_id: str,
    tool: str,
    decision: str,
    reason: str = "",
) -> dict:
    """Registra una decisión en memoria y como línea JSON en el log.

    Además espeja la decisión en el ledger de auditoría del tenant
    (``action`` es la herramienta o el nombre del endpoint): el
    espejo es tolerante y nunca lanza (ver ``audit_append``). Y, si
    la decisión factura al registrarse (hoy solo SANDBOX_EXECUTED;
    el tool_call de ALLOWED_OBSERVED se factura aparte, tras la
    ejecución confirmada — ver el comentario del bloque de
    facturación de arriba), registra su uso en el ledger de
    facturación (ver ``record_usage_for_decision``): ese registro
    también es tolerante y nunca lanza. El motivo se enmascara
    antes de guardarlo en memoria y en el log (Fase 10, H-A6).
    """
    entry = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "trace_id": trace_id,
        "tenant": tenant,
        "agent_id": agent_id,
        "tool": tool,
        "decision": decision,
        "reason": _mask_reason(reason),
    }
    _DECISIONS.append(entry)
    logger.info(json.dumps(entry, ensure_ascii=False))
    audit_append(tenant, agent_id, tool, decision, reason, trace_id)
    # Solo las decisiones de _BILLABLE_ON_RECORD facturan al
    # registrarse (hoy solo SANDBOX_EXECUTED): el tool_call de
    # ALLOWED_OBSERVED lo factura el gateway aparte, tras la
    # ejecución confirmada (ver el comentario del bloque de
    # facturación de arriba).
    if decision in _BILLABLE_ON_RECORD:
        record_usage_for_decision(trace_id, tenant, agent_id, tool, decision, reason)
    return entry


def get_decisions() -> list[dict]:
    """Copia del registro de decisiones (append-only)."""
    return list(_DECISIONS)


def clear_decisions() -> None:
    """Vacía el registro (solo para tests)."""
    _DECISIONS.clear()
