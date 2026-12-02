"""Detección en capas de AgentGuard Prime (Fase 6, ADR-0018).

Cadena de capas, en orden: regex -> schema -> secrets ->
classifier (opcional). ``scan_call`` escanea una llamada a
herramienta; ``scan_text`` escanea un texto suelto (resultado de
herramienta); ``mask_secrets`` enmascara secretos como
``[REDACTED:<TIPO>]``.

Los tipos ``Finding`` y ``ScanResult`` viven en
``gateway.detection.types`` y se reexportan aquí para que la API
pública sea exactamente esta.
"""

from .classifier import Classifier, clear_loaders, get_threshold, load_classifier, register_loader, scan_classifier
from .engine import scan_call, scan_text
from .secrets import mask_secrets
from .types import Finding, ScanResult

__all__ = [
    "Classifier",
    "Finding",
    "ScanResult",
    "clear_loaders",
    "get_threshold",
    "load_classifier",
    "mask_secrets",
    "register_loader",
    "scan_call",
    "scan_classifier",
    "scan_text",
]
