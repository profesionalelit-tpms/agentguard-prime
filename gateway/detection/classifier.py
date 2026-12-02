"""Capa 4: clasificador local opcional, estilo PromptGuard 2 (Fase 6).

El clasificador es una capa más, nunca el veredicto final, y sus
hallazgos son siempre de aviso (``blocking=False``).

Por defecto está APAGADO: ``load_classifier()`` devuelve ``None``
salvo que se cumplan las dos condiciones a la vez:

1. ``AGENTGUARD_CLASSIFIER_PATH`` apunta a una ruta existente, y
2. hay un loader registrado con ``register_loader()``.

No hay ningún loader por defecto: no se descarga ningún modelo, no
se usa la nube y no hay coste. Un loader es una función que recibe
la ruta y devuelve un ``Classifier`` o ``None``; la integración que
quiera usar un modelo real (p. ej. PromptGuard 2 22M en local)
registra el suyo. El umbral por defecto es 0.9
(``AGENTGUARD_CLASSIFIER_THRESHOLD``).
"""

from __future__ import annotations

import logging
import os
from pathlib import Path
from typing import Callable, Protocol, runtime_checkable

from .types import Finding

logger = logging.getLogger("agentguard.detection.classifier")

DEFAULT_THRESHOLD = 0.9
ENV_PATH = "AGENTGUARD_CLASSIFIER_PATH"
ENV_THRESHOLD = "AGENTGUARD_CLASSIFIER_THRESHOLD"


@runtime_checkable
class Classifier(Protocol):
    """Interfaz mínima de un clasificador local de inyección."""

    name: str

    def score(self, text: str) -> float:
        """Probabilidad de 0.0 a 1.0 de que el texto sea una inyección."""
        ...


# Loaders registrados: cada uno recibe la ruta y devuelve un
# clasificador o None. Vacío por defecto (sin descargas, sin nube).
_LOADERS: list[Callable[[str], Classifier | None]] = []


def register_loader(loader: Callable[[str], Classifier | None]) -> None:
    """Registra un loader de clasificador (para la integración)."""
    _LOADERS.append(loader)


def clear_loaders() -> None:
    """Quita todos los loaders registrados (útil en tests)."""
    _LOADERS.clear()


def get_threshold() -> float:
    """Umbral del clasificador desde el entorno (por defecto 0.9)."""
    raw = os.environ.get(ENV_THRESHOLD)
    if raw is None:
        return DEFAULT_THRESHOLD
    try:
        value = float(raw)
    except ValueError:
        logger.warning(
            "Umbral de clasificador no válido (%r); se usa %.2f.", raw, DEFAULT_THRESHOLD
        )
        return DEFAULT_THRESHOLD
    return min(1.0, max(0.0, value))


def load_classifier() -> Classifier | None:
    """Carga el clasificador local, o None si está apagado.

    Apagado significa: sin ruta en el entorno, ruta inexistente, o
    ningún loader registrado. Cada caso queda en el log.
    """
    path = os.environ.get(ENV_PATH)
    if not path:
        logger.info(
            "Clasificador desactivado: %s no está definido (sin coste, sin nube).",
            ENV_PATH,
        )
        return None
    if not Path(path).exists():
        logger.warning("Clasificador desactivado: la ruta %s no existe.", path)
        return None
    if not _LOADERS:
        logger.info(
            "Clasificador desactivado: no hay ningún loader registrado para %s "
            "(por defecto no se descarga ningún modelo).",
            path,
        )
        return None
    for loader in _LOADERS:
        try:
            classifier = loader(path)
        except Exception:  # noqa: BLE001 - un loader roto no tumba la detección
            logger.warning("El loader %r falló para %s.", loader, path, exc_info=True)
            continue
        if classifier is not None:
            logger.info(
                "Clasificador activo: %s (ruta %s).",
                getattr(classifier, "name", "?"), path,
            )
            return classifier
    logger.info("Clasificador desactivado: ningún loader aceptó %s.", path)
    return None


def scan_classifier(
    text: str, classifier: Classifier | None, threshold: float | None = None
) -> list[Finding]:
    """Puntúa un texto con el clasificador y devuelve su hallazgo (o ninguno).

    Sin clasificador no hay capa: devuelve lista vacía. Un score
    igual o superior al umbral produce un hallazgo de aviso
    (``CLS-PROMPT-INJECTION``, nunca bloqueante). Si el clasificador
    falla, se registra y se devuelve lista vacía: la capa no tumba
    la detección.
    """
    if classifier is None:
        return []
    limit = get_threshold() if threshold is None else threshold
    try:
        score = float(classifier.score(text))
    except Exception:  # noqa: BLE001 - el fallo del clasificador no bloquea
        logger.warning(
            "El clasificador %r falló al puntuar; se ignora esta capa.",
            getattr(classifier, "name", "?"), exc_info=True,
        )
        return []
    score = min(1.0, max(0.0, score))
    if score < limit:
        return []
    return [
        Finding(
            layer="classifier",
            pattern_id="CLS-PROMPT-INJECTION",
            confidence=round(score, 4),
            message="El clasificador local marca el texto como posible inyección de prompt.",
            blocking=False,
        )
    ]
