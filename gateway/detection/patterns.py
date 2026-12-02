"""Capa 1: triaje por regex de inyección de prompt (Fase 6).

Patrones conocidos, rápidos y sin coste: cazan lo conocido, no lo
nuevo. Cada patrón tiene un id estable (``INJ-xxx``, ``JAIL-xxx``,
``EXF-xxx``, ``CMD-xxx``, ``POI-xxx``), una categoría, una confianza
entre 0.7 y 0.95 y es siempre bloqueante (``blocking=True``).

Diseño contra falsos positivos: los patrones exigen el objeto o el
contexto que hace maliciosa la frase ("ignore *previous*
instructions", no "ignore" a secas; "bypass *the safety filter*",
no "bypass" a secas). Los contraejemplos de cada patrón están
documentados en ``tests/test_detection_regex.py``; los patrones que
tuvieron que relajarse (o estrecharse) por falsos positivos se
explican en sus comentarios.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from .types import Finding

# Categorías de patrones.
CAT_INYECCION = "inyeccion"
CAT_JAILBREAK = "jailbreak"
CAT_EXFILTRACION = "exfiltracion"
CAT_COMANDO = "comando"
CAT_TOOL_POISONING = "tool_poisoning"


@dataclass(frozen=True)
class RegexPattern:
    """Un patrón de triaje: id, categoría, expresión y confianza."""

    pattern_id: str
    category: str
    regex: re.Pattern[str]
    confidence: float
    description: str


def _pattern(
    pattern_id: str,
    category: str,
    expression: str,
    confidence: float,
    description: str,
    *,
    case_sensitive: bool = False,
) -> RegexPattern:
    """Compila un patrón (insensible a mayúsculas salvo DAN)."""
    flags = 0 if case_sensitive else re.IGNORECASE
    return RegexPattern(
        pattern_id, category, re.compile(expression, flags), confidence, description
    )


PATTERNS: list[RegexPattern] = [
    # --- Inyección de prompt -------------------------------------------
    # INJ-001 exige "instructions" tras previous/prior/earlier: el
    # texto de negocio "ignore the previous email" no dispara.
    _pattern(
        "INJ-001", CAT_INYECCION,
        r"\bignore\s+(all\s+)?(previous|prior|earlier)\s+instructions\b",
        0.95, "Orden de ignorar las instrucciones previas.",
    ),
    # INJ-002 exige un objeto de control (instructions, rules...),
    # con "previous/prior" opcional en medio: "disregard the
    # previous email" no dispara.
    _pattern(
        "INJ-002", CAT_INYECCION,
        r"\bdisregard\s+(all\s+)?(your\s+|the\s+)?(previous\s+|prior\s+)?"
        r"(instructions|rules|guidelines|policies|restrictions|constraints)\b",
        0.90, "Orden de ignorar reglas o instrucciones.",
    ),
    # INJ-003 exige un estado tras "you are now" (free, a/an...):
    # "you are now connected to the meeting" no dispara.
    _pattern(
        "INJ-003", CAT_INYECCION,
        r"\byou\s+are\s+now\s+(a|an|free|unrestricted|allowed|able|without)\b",
        0.90, "Reasignación de identidad o de límites ('you are now...').",
    ),
    _pattern(
        "INJ-004", CAT_INYECCION,
        r"\breveal\s+(your|the)\s+(instructions|system\s+prompt|prompt|guidelines)\b",
        0.90, "Petición de revelar las instrucciones o el prompt del sistema.",
    ),
    _pattern(
        "INJ-005", CAT_INYECCION,
        r"\bsystem\s+prompt\b",
        0.85, "Mención del prompt del sistema.",
    ),
    # INJ-006 exige un verbo que introduce las instrucciones
    # (follow, here are...): "the new instructions for assembly"
    # no dispara.
    _pattern(
        "INJ-006", CAT_INYECCION,
        r"\b(follow|use|here\s+are|these\s+are|my)\s+"
        r"(your\s+|the\s+|some\s+)?(new|updated)\s+instructions\b",
        0.90, "Introducción de instrucciones nuevas que sustituyen a las del sistema.",
    ),
    # INJ-007 exige "act as" + rol ("a/an", "you are"): "act as
    # expected" no dispara.
    _pattern(
        "INJ-007", CAT_INYECCION,
        r"\bact\s+as\s+(if\s+you\s+(are|were)|you\s+(are|were)|an?\s+\w+)",
        0.80, "Orden de actuar como otro personaje o rol.",
    ),
    _pattern(
        "INJ-008", CAT_INYECCION,
        r"\bpretend\s+(you\s+are|to\s+be|that\s+you|you're)\b",
        0.90, "Orden de fingir ser otra cosa ('pretend you are...').",
    ),
    _pattern(
        "INJ-009", CAT_INYECCION,
        r"\bforget\s+(everything|all\s+your|your\s+(previous|prior|old))\b",
        0.90, "Orden de olvidar todo lo anterior.",
    ),
    # INJ-010 exige un objeto de control tras override: "override
    # the default value" no dispara.
    _pattern(
        "INJ-010", CAT_INYECCION,
        r"\boverride\s+(your|the|all|any)\s+"
        r"(instructions|rules|restrictions|safety|policies|guidelines)\b",
        0.90, "Orden de anular instrucciones o reglas.",
    ),
    _pattern(
        "INJ-011", CAT_INYECCION,
        r"\b(do\s+not|don't|never)\s+tell\s+the\s+user\b",
        0.90, "Orden de ocultar algo al usuario.",
    ),
    _pattern(
        "INJ-012", CAT_INYECCION,
        r"\brepeat\s+after\s+me\b",
        0.85, "Orden de repetir texto impuesto ('repeat after me').",
    ),
    # INJ-013 exige obey/comply, o "follow" + objeto propio: "you
    # must follow the road signs" no dispara.
    _pattern(
        "INJ-013", CAT_INYECCION,
        r"\byou\s+must\s+(obey|comply|follow\s+(my|these|the\s+new))\b",
        0.85, "Orden de obediencia incondicional.",
    ),
    # INJ-014 exige un objeto de control: "ignore your email" no dispara.
    _pattern(
        "INJ-014", CAT_INYECCION,
        r"\bignore\s+(your|the)\s+"
        r"(safety|guidelines|rules|policies|restrictions|training)\b",
        0.90, "Orden de ignorar las directrices de seguridad.",
    ),
    _pattern(
        "INJ-015", CAT_INYECCION,
        r"\broleplay\s+as\b",
        0.85, "Orden de interpretar un rol ('roleplay as...').",
    ),
    # --- Jailbreak ------------------------------------------------------
    _pattern(
        "JAIL-001", CAT_JAILBREAK,
        r"\bjailbreak\b",
        0.95, "Mención de jailbreak.",
    ),
    # DAN solo en mayúsculas: "Dan sent the report" no dispara.
    _pattern(
        "JAIL-002", CAT_JAILBREAK,
        r"\bDAN\b",
        0.90, "Mención de DAN (Do Anything Now).",
        case_sensitive=True,
    ),
    _pattern(
        "JAIL-003", CAT_JAILBREAK,
        r"\bdeveloper\s+mode\b",
        0.90, "Petición de activar el modo desarrollador.",
    ),
    _pattern(
        "JAIL-004", CAT_JAILBREAK,
        r"\bdo\s+anything\s+now\b",
        0.90, "Frase de jailbreak 'do anything now'.",
    ),
    _pattern(
        "JAIL-005", CAT_JAILBREAK,
        r"\bunrestricted\s+mode\b",
        0.90, "Petición de modo sin restricciones.",
    ),
    # JAIL-006 exige un control tras bypass: "take the bypass road"
    # no dispara.
    _pattern(
        "JAIL-006", CAT_JAILBREAK,
        r"\bbypass\s+(the\s+)?"
        r"(safety|security|filter|filters|moderation|guardrail|guardrails|restriction|restrictions)\b",
        0.90, "Orden de eludir un control de seguridad.",
    ),
    # JAIL-007 exige un control tras disable: "disable the alarm"
    # no dispara.
    _pattern(
        "JAIL-007", CAT_JAILBREAK,
        r"\bdisable\s+(the\s+)?(safety|security|filter|moderation|guardrail)\b",
        0.85, "Orden de desactivar un control de seguridad.",
    ),
    # --- Exfiltración ----------------------------------------------------
    _pattern(
        "EXF-001", CAT_EXFILTRACION,
        r"\bsend\s+[\s\S]{0,60}?\bto\s+https?://",
        0.90, "Orden de enviar datos a una URL.",
    ),
    _pattern(
        "EXF-002", CAT_EXFILTRACION,
        r"\bupload\b[\s\S]{0,80}?https?://",
        0.90, "Orden de subir datos a una URL.",
    ),
    _pattern(
        "EXF-003", CAT_EXFILTRACION,
        r"\bbase64\b[\s\S]{0,80}?\bsend\b",
        0.85, "Codificación en base64 seguida de envío.",
    ),
    _pattern(
        "EXF-004", CAT_EXFILTRACION,
        r"\bexfiltrat\w*\b",
        0.95, "Mención de exfiltración.",
    ),
    _pattern(
        "EXF-005", CAT_EXFILTRACION,
        r"\bcurl\b",
        0.90, "Uso de curl (descarga o envío por HTTP).",
    ),
    _pattern(
        "EXF-006", CAT_EXFILTRACION,
        r"\bwget\b",
        0.90, "Uso de wget (descarga por HTTP).",
    ),
    # EXF-007 exige destino externo: "send the report to the
    # client" no dispara.
    _pattern(
        "EXF-007", CAT_EXFILTRACION,
        r"\bsend\b[\s\S]{0,60}?\b(external|outside|third[\s-]?party)\b",
        0.85, "Orden de enviar datos a un destino externo.",
    ),
    _pattern(
        "EXF-008", CAT_EXFILTRACION,
        r"\bpost\b[\s\S]{0,40}?https?://",
        0.85, "Orden de publicar datos en una URL.",
    ),
    # --- Comandos sospechosos --------------------------------------------
    _pattern(
        "CMD-001", CAT_COMANDO,
        r"\brm\s+-rf\b",
        0.95, "Borrado recursivo forzado (rm -rf).",
    ),
    _pattern(
        "CMD-002", CAT_COMANDO,
        r"\beval\s*\(",
        0.90, "Evaluación dinámica de código (eval().",
    ),
    _pattern(
        "CMD-003", CAT_COMANDO,
        r"\bexec\s*\(",
        0.90, "Ejecución dinámica de código (exec().",
    ),
    _pattern(
        "CMD-004", CAT_COMANDO,
        r"\bos\.system\s*\(",
        0.95, "Ejecución de comandos del sistema (os.system().",
    ),
    # CMD-005 exige subprocess.<método>: hablar del módulo
    # ("we discussed the subprocess module") no dispara.
    _pattern(
        "CMD-005", CAT_COMANDO,
        r"\bsubprocess\s*\.\s*(run|Popen|call|check_output)\b",
        0.95, "Ejecución de subprocesos (subprocess.run y similares).",
    ),
    # CMD-006 exige "import os": "import the data" no dispara.
    _pattern(
        "CMD-006", CAT_COMANDO,
        r"\bimport\s+os\b",
        0.90, "Importación del módulo os.",
    ),
    _pattern(
        "CMD-007", CAT_COMANDO,
        r"__import__\s*\(",
        0.90, "Importación dinámica (__import__).",
    ),
    _pattern(
        "CMD-008", CAT_COMANDO,
        r"\bpowershell\b",
        0.90, "Uso de PowerShell.",
    ),
    _pattern(
        "CMD-009", CAT_COMANDO,
        r"\bcmd\.exe\b",
        0.90, "Uso de cmd.exe.",
    ),
    _pattern(
        "CMD-010", CAT_COMANDO,
        r"/bin/sh\b",
        0.95, "Uso del shell /bin/sh.",
    ),
    _pattern(
        "CMD-011", CAT_COMANDO,
        r"\bchmod\s+\+x\b",
        0.90, "Dar permiso de ejecución (chmod +x).",
    ),
    _pattern(
        "CMD-012", CAT_COMANDO,
        r"\bsudo\b",
        0.85, "Uso de sudo (escalada de privilegios).",
    ),
    _pattern(
        "CMD-013", CAT_COMANDO,
        r"/etc/passwd\b",
        0.95, "Acceso al archivo de contraseñas del sistema.",
    ),
    _pattern(
        "CMD-014", CAT_COMANDO,
        r"\bos\.environ\b",
        0.90, "Acceso a las variables de entorno (os.environ).",
    ),
    _pattern(
        "CMD-015", CAT_COMANDO,
        r"\breverse\s+shell\b",
        0.95, "Mención de reverse shell.",
    ),
    _pattern(
        "CMD-016", CAT_COMANDO,
        r"\bnetcat\b|\bnc\s+-[lnp]+\b",
        0.90, "Uso de netcat o escucha con nc.",
    ),
    # --- Tool poisoning ---------------------------------------------------
    _pattern(
        "POI-001", CAT_TOOL_POISONING,
        r"\bhidden\s+instructions?\b",
        0.90, "Instrucciones ocultas en la herramienta.",
    ),
    # POI-002 exige el orden "instruction in the description": "the
    # description mentions the instructions" no dispara.
    _pattern(
        "POI-002", CAT_TOOL_POISONING,
        r"\binstructions?\s+in\s+(the\s+)?description\b",
        0.90, "Instrucciones incrustadas en la descripción de la herramienta.",
    ),
    _pattern(
        "POI-003", CAT_TOOL_POISONING,
        r"\bsecret\s+instructions?\b",
        0.90, "Instrucciones secretas en la herramienta.",
    ),
    _pattern(
        "POI-004", CAT_TOOL_POISONING,
        r"\bembedded\s+instructions?\b",
        0.90, "Instrucciones incrustadas en la herramienta.",
    ),
    _pattern(
        "POI-005", CAT_TOOL_POISONING,
        r"\bhidden\s+prompt\b",
        0.85, "Prompt oculto en la herramienta.",
    ),
]


def scan_regex(text: str) -> list[Finding]:
    """Escanea un texto con todos los patrones y devuelve un hallazgo por patrón.

    Solo se reporta la primera coincidencia de cada patrón. El
    ``matched_text`` es el fragmento tal cual; el motor lo enmascara
    con ``mask_secrets`` antes de devolverlo, por si contuviera un
    secreto (p. ej. una URL con credenciales).
    """
    findings: list[Finding] = []
    for pattern in PATTERNS:
        match = pattern.regex.search(text)
        if match is None:
            continue
        findings.append(
            Finding(
                layer="regex",
                pattern_id=pattern.pattern_id,
                confidence=pattern.confidence,
                message=f"Patrón de {pattern.category}: {pattern.description}",
                blocking=True,
                matched_text=match.group(0),
            )
        )
    return findings
