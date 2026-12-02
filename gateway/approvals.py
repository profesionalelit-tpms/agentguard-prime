"""Aprobaciones humanas pendientes (AgentGuard Prime, Fase 3).

Cuando una política exige aprobación humana (``require_approval`` en
una regla allow) y el tenant está en modo ``enforce``, el gateway no
ejecuta la llamada: crea una aprobación pendiente y devuelve su id al
cliente. Un humano la aprueba o la rechaza (endpoints
``/approvals/{id}/approve`` y ``/approvals/{id}/reject``) y el cliente
reenvía la MISMA llamada con el header ``X-Approval-Id``. La
aprobación está ligada a los argumentos canónicos aprobados
(Fase 10, H-A3): reenviarla con otros argumentos se rechaza con
-32602, aunque la herramienta, el tenant y el agente coincidan.

Una aprobación es de un solo uso: al ejecutarse la llamada aprobada
pasa a ``executed`` y no puede reutilizarse (salvo el replay por
``Idempotency-Key``, que devuelve la respuesta guardada sin volver a
mirar la aprobación). Los estados posibles:

- ``pending``: creada, esperando decisión humana.
- ``approved``: un humano la aprobó; la llamada puede ejecutarse.
- ``rejected``: un humano la rechazó; la llamada no se ejecuta.
- ``executed``: la llamada aprobada ya se ejecutó.

El store es en memoria y se pierde al reiniciar el gateway: las
aprobaciones pendientes tras un reinicio hay que pedirlas de nuevo
(el cliente vuelve a llamar y se crea otra). Es el comportamiento
seguro para el laboratorio; la persistencia llega con la auditoría
(Fase 5).
"""

from __future__ import annotations

import copy
import json
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone

# Estados posibles de una aprobación.
PENDING = "pending"
APPROVED = "approved"
REJECTED = "rejected"
EXECUTED = "executed"


@dataclass
class Approval:
    """Una petición de aprobación humana para ejecutar una herramienta."""

    id: str
    trace_id: str
    tenant: str
    agent_id: str
    tool: str
    arguments: dict = field(default_factory=dict)
    status: str = PENDING
    created_at: str = ""

    def to_dict(self) -> dict:
        """Representación JSON (copia: los arguments no se aliasan)."""
        return {
            "id": self.id,
            "trace_id": self.trace_id,
            "tenant": self.tenant,
            "agent_id": self.agent_id,
            "tool": self.tool,
            "arguments": copy.deepcopy(self.arguments),
            "status": self.status,
            "created_at": self.created_at,
        }


_STORE: dict[str, Approval] = {}


def create(
    trace_id: str,
    tenant: str,
    agent_id: str,
    tool: str,
    arguments: dict | None = None,
) -> Approval:
    """Crea una aprobación pendiente y la guarda."""
    approval = Approval(
        id=uuid.uuid4().hex,
        trace_id=trace_id,
        tenant=tenant,
        agent_id=agent_id,
        tool=tool,
        arguments=dict(arguments or {}),
        status=PENDING,
        created_at=datetime.now(timezone.utc).isoformat(),
    )
    _STORE[approval.id] = approval
    return approval


def _canonical_arguments(arguments: dict | None) -> str:
    """Argumentos en forma canónica para compararlos (Fase 10, H-A3).

    JSON con claves ordenadas, recursivo: dos diccionarios con los
    mismos pares en distinto orden canónico son iguales. Los
    valores no serializables se convierten con ``str``. Nota: la
    comparación es textual sobre JSON, así que ``2`` y ``2.0`` no
    son el mismo argumento (el reenvío debe ser byte a byte el
    mismo JSON que se aprobó).
    """
    try:
        return json.dumps(
            arguments or {}, sort_keys=True, ensure_ascii=False, default=str
        )
    except (TypeError, ValueError):
        return repr(sorted((arguments or {}).items()))


def arguments_match(approval: Approval, arguments: dict | None) -> bool:
    """True si los argumentos reenviados son los aprobados (Fase 10, H-A3).

    Una aprobación humana aprueba UNA llamada concreta
    (herramienta + argumentos canónicos), no un permiso abierto
    sobre la herramienta: cambiar un solo argumento — p. ej. el
    path de ``read_file`` — invalida la aprobación.
    """
    return _canonical_arguments(approval.arguments) == _canonical_arguments(arguments)


def get(approval_id: str) -> Approval | None:
    """Una aprobación por id, o None si no existe."""
    return _STORE.get(approval_id)


def approve(approval_id: str) -> Approval | None:
    """Marca una aprobación pendiente como aprobada.

    Solo desde ``pending``: si ya no está pendiente devuelve None
    (el endpoint responde 409) y no cambia nada.
    """
    approval = _STORE.get(approval_id)
    if approval is None or approval.status != PENDING:
        return None
    approval.status = APPROVED
    return approval


def reject(approval_id: str) -> Approval | None:
    """Marca una aprobación pendiente como rechazada (solo desde pending)."""
    approval = _STORE.get(approval_id)
    if approval is None or approval.status != PENDING:
        return None
    approval.status = REJECTED
    return approval


def mark_executed(approval_id: str) -> Approval | None:
    """Marca una aprobación aprobada como ejecutada (solo desde approved).

    Es el paso que hace el gateway al reenviar la llamada con
    ``X-Approval-Id``: una aprobación ejecutada no se puede reutilizar.
    """
    approval = _STORE.get(approval_id)
    if approval is None or approval.status != APPROVED:
        return None
    approval.status = EXECUTED
    return approval


def list_pending(tenant: str | None = None) -> list[Approval]:
    """Aprobaciones pendientes, opcionalmente filtradas por tenant."""
    pending = [a for a in _STORE.values() if a.status == PENDING]
    if tenant is not None:
        pending = [a for a in pending if a.tenant == tenant]
    return pending


def clear() -> None:
    """Vacía el store (solo para tests)."""
    _STORE.clear()
