"""Tipos públicos del paquete de detección (Fase 6).

Se definen aquí (y se reexportan desde ``gateway.detection``) para
evitar importaciones circulares: los módulos de cada capa
(``patterns``, ``schema``, ``secrets``, ``classifier``) construyen
``Finding`` sin importar el ``__init__`` del paquete.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Finding:
    """Un hallazgo de una capa de detección.

    ``layer`` es una de "regex", "schema", "secrets", "classifier" o
    "pin" (el pinning lo verifica el registro; esta fase no emite
    hallazgos de pin, pero el valor queda reservado para la
    integración). ``message`` y ``matched_text`` nunca llevan
    secretos en claro: el motor los pasa por ``mask_secrets`` antes
    de devolverlos.
    """

    layer: str
    pattern_id: str
    confidence: float  # 0.0..1.0
    message: str
    blocking: bool  # bloquea en modo enforce
    matched_text: str = ""  # fragmento ENMASCARADO que disparó el patrón


@dataclass(frozen=True)
class ScanResult:
    """Resultado de escanear una llamada o un texto."""

    findings: tuple[Finding, ...]
    blocked: bool  # True si algún finding es blocking
    layers_run: tuple[str, ...]
    classifier_active: bool
