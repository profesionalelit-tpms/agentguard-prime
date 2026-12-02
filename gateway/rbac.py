"""RBAC por roles (Fase 8, ADR-0042).

Roles (jerarquía owner > admin > member), siempre dentro del tenant
del token: un rol nunca da permisos sobre otro tenant.

- ``owner``: lo puede todo en su tenant, incluidas las acciones que
  el admin NO puede: cambiar cuotas de facturación y expulsar owners.
  Es el único rol que toca la facturación y la membresía de owners.
- ``admin``: administra el tenant (aprobar/rechazar decisiones
  humanas, cambiar el modo de políticas, gestionar políticas). No
  puede cambiar cuotas de facturación ni expulsar owners: esas dos
  acciones son exclusivas del owner.
- ``member``: solo ejecuta herramientas permitidas por la política
  (OPA) y por la relación concreta (OpenFGA). No administra nada.

Alias de transición: el scope ``admin`` del token (Fase 3) se sigue
aceptando como equivalente al rol ``admin`` — ``is_admin`` lo
reconoce — hasta que el IdP real emita roles en todos los tokens.
El scope nunca equivale a ``owner``.
"""

from __future__ import annotations

from fastapi import HTTPException

from gateway.tokens import ROLES

# Acciones que entiende ``can(ctx, action, resource)``.
ACTION_EXECUTE = "execute"  # invocar una herramienta permitida
ACTION_APPROVE = "approve"  # decidir aprobaciones humanas
ACTION_REJECT = "reject"  # rechazar aprobaciones humanas
ACTION_CHANGE_MODE = "change_mode"  # cambiar modo observe/enforce
ACTION_MANAGE_POLICIES = "manage_policies"  # gestionar políticas
ACTION_MANAGE_BILLING = "manage_billing"  # cambiar cuotas de facturación
ACTION_REMOVE_OWNER = "remove_owner"  # expulsar a un owner

# Acciones de administración (admin y owner); las dos últimas de la
# lista siguiente son exclusivas del owner.
_ADMIN_ACTIONS = frozenset(
    {
        ACTION_APPROVE,
        ACTION_REJECT,
        ACTION_CHANGE_MODE,
        ACTION_MANAGE_POLICIES,
    }
)
_OWNER_ONLY_ACTIONS = frozenset({ACTION_MANAGE_BILLING, ACTION_REMOVE_OWNER})


def _field(ctx, name: str):
    """Lee un campo del contexto de identidad (dict u objeto)."""
    if isinstance(ctx, dict):
        return ctx.get(name)
    return getattr(ctx, name, None)


def role_of(ctx) -> str:
    """Rol RBAC del contexto; ``member`` si no trae rol."""
    role = _field(ctx, "role")
    return role if role in ROLES else "member"


def is_owner(ctx) -> bool:
    """True si el contexto trae el rol ``owner``."""
    return role_of(ctx) == "owner"


def is_admin(ctx) -> bool:
    """True si el contexto es admin u owner.

    El rol ``admin`` o ``owner`` lo es; además se acepta el scope
    ``admin`` heredado de la Fase 3 como alias de transición (el
    scope nunca equivale a ``owner``).
    """
    if role_of(ctx) in ("admin", "owner"):
        return True
    return "admin" in (_field(ctx, "scopes") or [])


def has_role(ctx, *roles: str) -> bool:
    """True si el rol del contexto es uno de los dados."""
    return role_of(ctx) in roles


def can(ctx, action: str, resource: str | None = None) -> bool:
    """¿Puede este contexto hacer ``action`` (sobre ``resource``)?

    El recurso hoy no restringe más allá del tenant: la pertenencia
    al tenant ya la garantiza ``identity.authenticate`` y el grano
    fino por recurso concreto lo decide OpenFGA (ADR-0043), no el
    RBAC. El parámetro existe para que la firma no cambie cuando el
    RBAC gane restricciones por recurso.
    """
    role = role_of(ctx)
    if role == "owner":
        return True
    if action in _OWNER_ONLY_ACTIONS:
        return False
    if role == "admin":
        return action in _ADMIN_ACTIONS
    # member: solo ejecutar herramientas (la política y OpenFGA
    # deciden si esa ejecución concreta está permitida).
    return action == ACTION_EXECUTE


def can_manage_billing(ctx) -> bool:
    """Solo el owner cambia cuotas de facturación (ADR-0042)."""
    return is_owner(ctx)


def can_remove_owner(ctx) -> bool:
    """Solo un owner puede expulsar a otro owner (ADR-0042)."""
    return is_owner(ctx)


def require_role(ctx, *roles: str) -> None:
    """Guarda de endpoint: exige uno de los roles dados (403 si no).

    Uso: ``require_role(ctx, "admin", "owner")`` al inicio del
    handler, después de ``identity.authenticate``. Si entre los
    roles pedidos está ``admin``, el scope ``admin`` heredado de la
    Fase 3 también vale (alias de transición); el scope nunca vale
    como ``owner``.
    """
    if has_role(ctx, *roles):
        return
    if "admin" in roles and "admin" in (_field(ctx, "scopes") or []):
        return
    raise HTTPException(
        status_code=403,
        detail=f"se requiere uno de los roles: {', '.join(roles)}",
    )


def require_admin(ctx) -> None:
    """Exige admin u owner (403 si no); acepta el scope admin heredado."""
    if not is_admin(ctx):
        raise HTTPException(
            status_code=403, detail="se requiere el rol admin u owner"
        )
