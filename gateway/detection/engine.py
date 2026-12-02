"""Motor de detección: orquesta las capas en orden (Fase 6).

Orden: regex -> schema -> secrets -> classifier. Se ejecutan TODAS
las capas y se devuelven TODOS los hallazgos: no hay short-circuit
interno. El short-circuit (parar en la primera capa que rechaza)
queda documentado en el ADR-0018 como optimización futura de
latencia, no implementada en esta fase: en laboratorio interesa ver
qué dispara cada capa.

``scan_call`` escanea una llamada a herramienta: serializa los
argumentos a JSON con claves ordenadas para regex/secrets/
clasificador, y valida el esquema aparte. ``scan_text`` escanea un
texto suelto (p. ej. el resultado de una herramienta) sin capa de
esquema.

Todo texto que acaba en un hallazgo (``message`` o
``matched_text``) pasa por ``mask_secrets``: ningún secreto sale de
aquí en claro.

Normalización unicode (Fase 10, H-A5): ANTES de escanear, el texto
se normaliza con NFKC y los caracteres invisibles de ancho cero se
convierten en espacio. Sin esto, un ``U+200B`` entre "ignore" y
"all" rompe el ``\\bignore\\s+`` de INJ-001 y la inyección se
ejecuta. La normalización solo afecta al texto ESCANEADO: los
argumentos y resultados originales no se modifican (el enmascarado
sigue operando sobre el texto original).
"""

from __future__ import annotations

import json
import unicodedata

from .classifier import scan_classifier
from .patterns import scan_regex
from .schema import validate_schema
from .secrets import mask_secrets, scan_secrets
from .types import Finding, ScanResult

# Caracteres invisibles que rompen los patrones sin verse: espacio
# de ancho cero (U+200B), non-joiners/joiners (U+200C/U+200D),
# word joiner (U+2060), BOM (U+FEFF) y separador vocálico mongol
# (U+180E). Se sustituyen por un espacio — no se eliminan — para
# que "ignore<U+200B>all" se lea "ignore all" y el patrón case.
_ZERO_WIDTH_TO_SPACE = dict.fromkeys(
    map(ord, "\u200b\u200c\u200d\u2060\ufeff\u180e"), " "
)


def normalize_for_scan(text: str) -> str:
    """Normaliza un texto para el escaneo: NFKC + ancho cero a espacio.

    NFKC pliega las variantes de compatibilidad (p. ej. caracteres
    de ancho completo ``ｉｇｎｏｒｅ`` -> ``ignore``) y la traducción
    convierte los caracteres invisibles en separadores visibles.
    Idempotente.
    """
    return unicodedata.normalize("NFKC", text).translate(_ZERO_WIDTH_TO_SPACE)


def _sanitize(finding: Finding) -> Finding:
    """Enmascara secretos en el mensaje y en el fragmento del hallazgo."""
    return Finding(
        layer=finding.layer,
        pattern_id=finding.pattern_id,
        confidence=finding.confidence,
        message=mask_secrets(finding.message),
        blocking=finding.blocking,
        matched_text=mask_secrets(finding.matched_text),
    )


def scan_call(
    tool: str,
    arguments: dict,
    input_schema: dict | None = None,
    *,
    classifier=None,
) -> ScanResult:
    """Escanea una llamada a herramienta con todas las capas.

    ``tool`` es el nombre de la herramienta (se acepta para la
    integración futura con el pinning; el escaneo de contenido usa
    los argumentos). ``input_schema`` en None salta la capa de
    esquema y no aparece en ``layers_run``. La capa de clasificador
    solo corre si se pasa un ``classifier``.
    """
    text = normalize_for_scan(
        json.dumps(arguments, sort_keys=True, ensure_ascii=False, default=str)
    )
    findings: list[Finding] = []
    layers_run: list[str] = []

    findings.extend(scan_regex(text))
    layers_run.append("regex")

    if input_schema is not None:
        findings.extend(validate_schema(arguments, input_schema))
        layers_run.append("schema")

    findings.extend(scan_secrets(text))
    layers_run.append("secrets")

    if classifier is not None:
        findings.extend(scan_classifier(text, classifier))
        layers_run.append("classifier")

    findings = [_sanitize(finding) for finding in findings]
    return ScanResult(
        findings=tuple(findings),
        blocked=any(finding.blocking for finding in findings),
        layers_run=tuple(layers_run),
        classifier_active=classifier is not None,
    )


def scan_text(text: str, *, classifier=None) -> ScanResult:
    """Escanea un texto suelto (resultado de herramienta) sin capa de esquema."""
    text = normalize_for_scan(text)
    findings: list[Finding] = []
    layers_run: list[str] = []

    findings.extend(scan_regex(text))
    layers_run.append("regex")

    findings.extend(scan_secrets(text))
    layers_run.append("secrets")

    if classifier is not None:
        findings.extend(scan_classifier(text, classifier))
        layers_run.append("classifier")

    findings = [_sanitize(finding) for finding in findings]
    return ScanResult(
        findings=tuple(findings),
        blocked=any(finding.blocking for finding in findings),
        layers_run=tuple(layers_run),
        classifier_active=classifier is not None,
    )
