"""Inyección y redacción de credenciales del sandbox (Fase 4).

Regla: las credenciales del spec (de corta duración) se pasan SOLO
como variables de entorno dentro del sandbox. Nunca se escriben en
logs, en el resultado ni en el comando: el comando nunca debe
contener el valor (los runtimes pasan ``-e NOMBRE`` sin valor y el
valor viaja en el entorno del proceso hijo; ver ``docker_runtime``
y ``fake``).

:func:`redact` limpia cualquier texto antes de loguearlo o de
devolverlo: sustituye cada valor secreto por ``[REDACTED]``. Se
aplica a stdout/stderr del sandbox y a cualquier línea de log que
pueda contenerlos. Los secretos se ordenan por longitud
descendente para que un secreto que contenga a otro se redacte
entero antes que su parte.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping

REDACTED = "[REDACTED]"


def secret_values(secrets: object) -> list[str]:
    """Valores secretos no vacíos, ordenados por longitud descendente."""
    if secrets is None:
        return []
    if isinstance(secrets, str):
        raw = [secrets]
    elif isinstance(secrets, Mapping):
        raw = list(secrets.values())
    elif isinstance(secrets, Iterable):
        raw = list(secrets)
    else:
        return []
    values = [value for value in raw if isinstance(value, str) and value]
    values.sort(key=len, reverse=True)
    return values


def redact(text: str | bytes | None, secrets: object) -> str:
    """Devuelve ``text`` con cada valor secreto sustituido por ``[REDACTED]``.

    ``secrets`` puede ser un dict (se usan sus valores), un iterable
    de textos o un único texto. Sin secretos, devuelve el texto tal
    cual. ``None`` -> ``""``.
    """
    if text is None:
        return ""
    if isinstance(text, bytes):
        text = text.decode("utf-8", errors="replace")
    cleaned = text
    for secret in secret_values(secrets):
        cleaned = cleaned.replace(secret, REDACTED)
    return cleaned
