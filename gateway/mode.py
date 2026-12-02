"""Overrides en memoria del modo observe/enforce por tenant (Fase 4).

El YAML sigue siendo la fuente de verdad en el arranque (ADR-0024):
el modo de un tenant se lee de su archivo, o de ``AGENTGUARD_MODE``
si no tiene. Un cambio por ``POST /policies/mode`` es un override en
memoria que manda sobre el YAML hasta que se borra o se reinicia el
gateway; no toca ningún archivo, así que no sobrevive a un reinicio
y cada réplica tiene sus propios overrides (como la caché de
políticas, es estado local del proceso).

Solo un admin del mismo tenant puede poner un override (lo comprueba
el endpoint); este módulo no autentica a nadie, solo guarda el modo.
"""

from __future__ import annotations

VALID_MODES = ("observe", "enforce")

_OVERRIDES: dict[str, str] = {}


def set_mode(tenant: str, mode: str) -> str:
    """Guarda el override de modo de un tenant (valida el valor).

    Lanza ValueError si el modo no es "observe" ni "enforce".
    Devuelve el modo guardado.
    """
    if mode not in VALID_MODES:
        raise ValueError(f"mode debe ser 'observe' o 'enforce', no {mode!r}")
    _OVERRIDES[tenant] = mode
    return mode


def get_override(tenant: str) -> str | None:
    """El override en memoria de un tenant, o None si no hay."""
    return _OVERRIDES.get(tenant)


def clear(tenant: str | None = None) -> None:
    """Borra el override de un tenant, o todos si no se pasa tenant.

    Solo para tests (y para volver al modo del YAML sin reiniciar).
    """
    if tenant is None:
        _OVERRIDES.clear()
    else:
        _OVERRIDES.pop(tenant, None)
