"""Enforcer ReBAC en proceso (Fase 8, ADR-0043).

Espejo en memoria del modelo OpenFGA de ``model.fga``: misma
semántica de tuplas y relaciones, sin el sidecar. El sidecar real
corre en producción (docker-compose.yml); en el laboratorio y en
los tests este enforcer es la fuente de verdad.

Semántica (idéntica a OpenFGA):
- Las tuplas son ``(objeto, relación, usuario)``, p. ej.
  ``("tool:echo", "can_invoke", "agent:acme:agente-ventas")``.
- ``check(agent, action, resource, tenant)`` responde si el agente
  puede hacer la acción sobre el recurso de ese tenant:
  - ``action="invoke"`` sobre una herramienta: tupla
    ``tool:<recurso>#can_invoke@agent:<tenant>:<agente>`` directa,
    o vía supervisor: ``tool:<recurso>#can_invoke`` asignada al
    userset ``agent:<tenant>:<subordinado>#supervisor`` y el agente
    que llama es supervisor de ese subordinado (tupla
    ``agent:<tenant>:<subordinado>#supervisor@agent:<tenant>:<agente>``):
    el supervisor puede invocar las herramientas de su subordinado.
  - ``action="read"/"write"`` sobre un recurso: tuplas
    ``resource:<id>#can_read`` / ``#can_write`` con la misma
    resolución (can_read acepta además ``tenant:<tenant>#member``).
- La identidad del agente incluye el tenant
  (``agent:<tenant>:<agente>``): un agente no puede ser otro tenant
  por construcción.

Auto-seed (solo laboratorio, Fase 9, ADR-0043): si no hay tuplas
explícitas para una herramienta, el enforcer refleja el registro
del gateway (``registry.is_allowed``): lo que el registro
permite, la relación lo permite. Sin auto-seed solo valen las
tuplas escritas. El auto-seed solo está activo en el laboratorio:
``AGENTGUARD_LAB_AUTO_SEED=0`` lo apaga (en producción las tuplas
se escriben en OpenFGA, nunca se derivan del registro; el
despliegue de producción debe fijar la variable a 0). Sin la
variable, el auto-seed está activo: el laboratorio es el entorno
por defecto de este repo.

FAIL-CLOSED: si el enforcer no está disponible (``available=False``,
p. ej. el sidecar caído en producción) ``check`` lanza
``AuthorizationUnavailable`` y el gateway deniega; un fallo
interno del check también lanza ``AuthorizationUnavailable`` (el
enforcer no pudo responder, no es una denegación explícita) y el
gateway lo trata igual: deniega siempre, también en modo observe
(ver ``gateway/main.py::_authorization_check``). ``check`` nunca
devuelve True por error.
"""

from __future__ import annotations

import logging
import os
import threading

logger = logging.getLogger(__name__)

# Acción -> (tipo de objeto, relación) del modelo.
_ACTION_RELATIONS: dict[str, tuple[str, str]] = {
    "invoke": ("tool", "can_invoke"),
    "read": ("resource", "can_read"),
    "write": ("resource", "can_write"),
}


class AuthorizationUnavailable(Exception):
    """El enforcer no está disponible (sidecar caído, store roto)."""


class TupleStore:
    """Store de tuplas en memoria: set de (objeto, relación, usuario)."""

    def __init__(self) -> None:
        self._tuples: set[tuple[str, str, str]] = set()
        self._lock = threading.Lock()

    def write(self, tuples: list[tuple[str, str, str]]) -> None:
        """Añade tuplas al store."""
        with self._lock:
            self._tuples.update(tuples)

    def delete(self, tuples: list[tuple[str, str, str]]) -> None:
        """Elimina tuplas del store."""
        with self._lock:
            self._tuples.difference_update(tuples)

    def clear(self) -> None:
        """Vacía el store (útil en tests)."""
        with self._lock:
            self._tuples.clear()

    def has(self, obj: str, relation: str, user: str) -> bool:
        """True si la tupla exacta existe."""
        with self._lock:
            return (obj, relation, user) in self._tuples

    def usersets(self, obj: str, relation: str) -> list[str]:
        """Usuarios del tipo ``<objeto>#<relación>`` en esa relación."""
        with self._lock:
            return [
                user
                for (o, r, user) in self._tuples
                if o == obj and r == relation and "#" in user
            ]


class InProcessEnforcer:
    """Enforcer ReBAC en proceso con la semántica del modelo OpenFGA."""

    def __init__(self, auto_seed: bool | None = None) -> None:
        # Sin valor explícito, el auto-seed lo decide el entorno
        # (Fase 9, ADR-0043): activo salvo AGENTGUARD_LAB_AUTO_SEED=0.
        # En producción la variable debe ser 0: las tuplas se
        # escriben en OpenFGA, no se derivan del registro.
        self.store = TupleStore()
        self.auto_seed = (
            _lab_auto_seed_enabled() if auto_seed is None else auto_seed
        )
        self.available = True

    def reset(self) -> None:
        """Vacía el store y vuelve a disponible (útil en tests)."""
        self.store.clear()
        self.available = True

    def set_available(self, available: bool) -> None:
        """Simula la caída / recuperación del enforcer (tests)."""
        self.available = available

    def write_tuples(self, tuples: list[tuple[str, str, str]]) -> None:
        """Escribe tuplas de relación (API espejo de OpenFGA Write)."""
        self.store.write(tuples)

    def delete_tuples(self, tuples: list[tuple[str, str, str]]) -> None:
        """Borra tuplas de relación (API espejo de OpenFGA Delete)."""
        self.store.delete(tuples)

    def _agent_object(self, agent_id: str, tenant: str) -> str:
        return f"agent:{tenant}:{agent_id}"

    def _has_relation(self, obj: str, relation: str, user: str) -> bool:
        """¿Tiene ``user`` la relación ``relation`` sobre ``obj``?

        Resolución OpenFGA: tupla directa, o tupla a un userset
        ``<objeto>#<relación>`` donde ese objeto tiene a su vez la
        relación con el usuario (p. ej. ``agent#supervisor`` o
        ``tenant#member``).
        """
        if self.store.has(obj, relation, user):
            return True
        for userset in self.store.usersets(obj, relation):
            ref_obj, _, ref_rel = userset.partition("#")
            if self.store.has(ref_obj, ref_rel, user):
                return True
        return False

    def check(self, agent: str, action: str, resource: str, tenant: str) -> bool:
        """¿Puede ``agent`` hacer ``action`` sobre ``resource`` de ``tenant``?

        FAIL-CLOSED: si el enforcer no está disponible lanza
        ``AuthorizationUnavailable``; un fallo interno también
        lanza ``AuthorizationUnavailable`` (no pudo responder, no
        es una denegación explícita: quien llama debe tratarlo
        como indisponibilidad y denegar siempre, también en modo
        observe). Una acción desconocida devuelve False
        (denegación explícita, no fallo). Nunca True por error.
        """
        if not self.available:
            raise AuthorizationUnavailable(
                "enforcer de autorización no disponible (fail-closed)"
            )
        try:
            if action not in _ACTION_RELATIONS:
                logger.warning("acción de autorización desconocida: %r", action)
                return False
            obj_type, relation = _ACTION_RELATIONS[action]
            obj = resource if ":" in resource else f"{obj_type}:{resource}"
            user = self._agent_object(agent, tenant)
            if self._has_relation(obj, relation, user):
                return True
            # Auto-seed: el registro del gateway es la fuente de las
            # relaciones por defecto (sin tuplas explícitas, lo que el
            # registro permite, la relación lo permite).
            if self.auto_seed and action == "invoke":
                from gateway import registry

                return registry.is_allowed(tenant, agent, resource)
            return False
        except AuthorizationUnavailable:
            raise
        except Exception as exc:  # noqa: BLE001 - fail-closed deliberado.
            logger.exception(
                "Fallo interno del enforcer (agent=%r, action=%r, "
                "resource=%r, tenant=%r); denegando por fail-closed",
                agent,
                action,
                resource,
                tenant,
            )
            raise AuthorizationUnavailable(
                f"enforcer de autorización falló (fail-closed): {exc}"
            ) from exc


def _lab_auto_seed_enabled() -> bool:
    """Auto-seed activo salvo AGENTGUARD_LAB_AUTO_SEED=0 (kill-switch).

    Solo laboratorio: en producción las tuplas se escriben en
    OpenFGA y el despliegue debe fijar la variable a 0. Se lee en
    cada construcción del enforcer, para que los tests puedan
    cambiarla con el entorno.
    """
    return os.environ.get("AGENTGUARD_LAB_AUTO_SEED", "1").strip() != "0"


# Instancia por defecto del gateway (auto-seed desde el registro,
# solo en laboratorio: ver _lab_auto_seed_enabled).
default_enforcer = InProcessEnforcer()


def check(agent: str, action: str, resource: str, tenant: str) -> bool:
    """Check con el enforcer por defecto del gateway."""
    return default_enforcer.check(agent, action, resource, tenant)
