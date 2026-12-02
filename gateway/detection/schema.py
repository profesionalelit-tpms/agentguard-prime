"""Capa 2: validación de la llamada contra el inputSchema (Fase 6).

La llamada debe ajustarse al esquema de la herramienta (tipos,
rangos, valores permitidos, longitud máxima); lo que no encaja se
rechaza antes de evaluar nada más. Todos los hallazgos son
bloqueantes (``blocking=True``).

Reglas aplicadas por propiedad declarada:

- tipo (string, integer, number, boolean, array, object, null);
- ``maxLength`` si existe, con tope por defecto de 10000
  caracteres para strings sin ``maxLength``;
- ``minimum`` / ``maximum`` (y sus variantes exclusivas);
- ``enum`` (comparación con tipo estricto: ``True`` no es ``1``);
- ``minLength``, ``minItems`` / ``maxItems``;
- objetos y arrays anidados se validan recursivamente.

Los mensajes nunca incluyen el valor infractor (podría ser un
secreto): solo la ruta del argumento y la restricción violada.
"""

from __future__ import annotations

from .types import Finding

# Tope por defecto para strings sin maxLength declarado.
DEFAULT_MAX_LENGTH = 10000


def _is_integer(value: object) -> bool:
    """Entero JSON: ``bool`` es subclase de ``int`` en Python y no vale."""
    return isinstance(value, int) and not isinstance(value, bool)


def _is_number(value: object) -> bool:
    """Número JSON: int o float, nunca bool."""
    return (isinstance(value, (int, float)) and not isinstance(value, bool))


def _check_type(value: object, expected: str) -> bool:
    """True si el valor cumple el tipo JSON Schema indicado."""
    if expected == "string":
        return isinstance(value, str)
    if expected == "integer":
        return _is_integer(value)
    if expected == "number":
        return _is_number(value)
    if expected == "boolean":
        return isinstance(value, bool)
    if expected == "array":
        return isinstance(value, list)
    if expected == "object":
        return isinstance(value, dict)
    if expected == "null":
        return value is None
    # Tipo desconocido en el esquema: sin restricción.
    return True


def _enum_contains(value: object, enum: list) -> bool:
    """Pertenencia al enum con tipo estricto (True no es 1)."""
    return any(type(candidate) is type(value) and candidate == value for candidate in enum)


def _finding(pattern_id: str, confidence: float, message: str) -> Finding:
    return Finding(
        layer="schema",
        pattern_id=pattern_id,
        confidence=confidence,
        message=message,
        blocking=True,
    )


def _validate_value(value: object, subschema: dict, path: str, findings: list[Finding]) -> None:
    """Valida un valor contra su subesquema y añade hallazgos."""
    expected_type = subschema.get("type")
    if isinstance(expected_type, str) and not _check_type(value, expected_type):
        findings.append(
            _finding(
                "SCHEMA-TYPE", 0.95,
                f"El argumento '{path}' debe ser de tipo {expected_type}.",
            )
        )
        return

    if isinstance(value, str):
        min_length = subschema.get("minLength")
        if isinstance(min_length, int) and len(value) < min_length:
            findings.append(
                _finding(
                    "SCHEMA-LENGTH", 0.90,
                    f"El argumento '{path}' es más corto que el mínimo permitido.",
                )
            )
        max_length = subschema.get("maxLength", DEFAULT_MAX_LENGTH)
        if isinstance(max_length, int) and len(value) > max_length:
            findings.append(
                _finding(
                    "SCHEMA-LENGTH", 0.90,
                    f"El argumento '{path}' supera la longitud máxima permitida.",
                )
            )
    elif _is_number(value):
        minimum = subschema.get("minimum")
        if _is_number(minimum) and value < minimum:  # type: ignore[operator]
            findings.append(
                _finding(
                    "SCHEMA-RANGE", 0.90,
                    f"El argumento '{path}' está por debajo del mínimo permitido.",
                )
            )
        maximum = subschema.get("maximum")
        if _is_number(maximum) and value > maximum:  # type: ignore[operator]
            findings.append(
                _finding(
                    "SCHEMA-RANGE", 0.90,
                    f"El argumento '{path}' supera el máximo permitido.",
                )
            )
        exclusive_minimum = subschema.get("exclusiveMinimum")
        if _is_number(exclusive_minimum) and value <= exclusive_minimum:  # type: ignore[operator]
            findings.append(
                _finding(
                    "SCHEMA-RANGE", 0.90,
                    f"El argumento '{path}' debe ser mayor que el mínimo exclusivo.",
                )
            )
        exclusive_maximum = subschema.get("exclusiveMaximum")
        if _is_number(exclusive_maximum) and value >= exclusive_maximum:  # type: ignore[operator]
            findings.append(
                _finding(
                    "SCHEMA-RANGE", 0.90,
                    f"El argumento '{path}' debe ser menor que el máximo exclusivo.",
                )
            )
    elif isinstance(value, list):
        min_items = subschema.get("minItems")
        if isinstance(min_items, int) and len(value) < min_items:
            findings.append(
                _finding(
                    "SCHEMA-LENGTH", 0.90,
                    f"El argumento '{path}' tiene menos elementos que el mínimo permitido.",
                )
            )
        max_items = subschema.get("maxItems")
        if isinstance(max_items, int) and len(value) > max_items:
            findings.append(
                _finding(
                    "SCHEMA-LENGTH", 0.90,
                    f"El argumento '{path}' tiene más elementos que el máximo permitido.",
                )
            )
        items_schema = subschema.get("items")
        if isinstance(items_schema, dict):
            for index, item in enumerate(value):
                _validate_value(item, items_schema, f"{path}[{index}]", findings)
    elif isinstance(value, dict):
        properties = subschema.get("properties")
        if isinstance(properties, dict):
            _validate_object(value, subschema, path, findings)

    enum = subschema.get("enum")
    if isinstance(enum, list) and not _enum_contains(value, enum):
        findings.append(
            _finding(
                "SCHEMA-ENUM", 0.90,
                f"El argumento '{path}' no es uno de los valores permitidos.",
            )
        )


def _validate_object(
    arguments: dict, schema: dict, path: str, findings: list[Finding]
) -> None:
    """Valida un objeto: required, desconocidos y cada propiedad."""
    properties = schema.get("properties") or {}
    required = schema.get("required") or []
    for name in required:
        if name not in arguments:
            missing_path = f"{path}.{name}" if path != "$" else f"$.{name}"
            findings.append(
                _finding(
                    "SCHEMA-REQUIRED", 0.95,
                    f"Falta el argumento obligatorio '{missing_path}'.",
                )
            )
    for name, value in arguments.items():
        child_path = f"{path}.{name}" if path != "$" else f"$.{name}"
        subschema = properties.get(name)
        if subschema is None:
            findings.append(
                _finding(
                    "SCHEMA-UNKNOWN-ARG", 0.95,
                    f"El argumento '{child_path}' no está declarado en el esquema.",
                )
            )
            continue
        if isinstance(subschema, dict):
            _validate_value(value, subschema, child_path, findings)


def validate_schema(arguments: object, input_schema: dict) -> list[Finding]:
    """Valida los argumentos de una llamada contra su inputSchema.

    Devuelve la lista de hallazgos (vacía si la llamada es válida).
    Si ``arguments`` no es un dict, se reporta un único hallazgo
    SCHEMA-TYPE.
    """
    findings: list[Finding] = []
    if not isinstance(arguments, dict):
        findings.append(
            _finding(
                "SCHEMA-TYPE", 0.95,
                "Los argumentos deben ser un objeto JSON.",
            )
        )
        return findings
    _validate_object(arguments, input_schema, "$", findings)
    return findings
