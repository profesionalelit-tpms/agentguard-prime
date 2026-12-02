"""Tests de la capa de esquema (validación contra el inputSchema)."""

from gateway.detection.schema import DEFAULT_MAX_LENGTH, validate_schema
from gateway.registry import ECHO_DEFINITION, READ_FILE_DEFINITION

ECHO_SCHEMA = ECHO_DEFINITION["inputSchema"]
READ_FILE_SCHEMA = READ_FILE_DEFINITION["inputSchema"]


def _ids(findings) -> set[str]:
    return {finding.pattern_id for finding in findings}


def test_llamada_valida_sin_hallazgos():
    assert validate_schema({"text": "hola"}, ECHO_SCHEMA) == []
    assert validate_schema({"path": "/tmp/notas.txt"}, READ_FILE_SCHEMA) == []


def test_argumentos_que_no_son_dict():
    for malos in (["a", "b"], "texto", 42, None):
        findings = validate_schema(malos, ECHO_SCHEMA)
        assert _ids(findings) == {"SCHEMA-TYPE"}
        assert all(f.layer == "schema" and f.blocking for f in findings)


def test_tipo_incorrecto():
    findings = validate_schema({"text": 123}, ECHO_SCHEMA)
    assert _ids(findings) == {"SCHEMA-TYPE"}


def test_bool_no_es_string_ni_entero():
    assert _ids(validate_schema({"text": True}, ECHO_SCHEMA)) == {"SCHEMA-TYPE"}
    schema = {"type": "object", "properties": {"n": {"type": "integer"}}}
    assert _ids(validate_schema({"n": True}, schema)) == {"SCHEMA-TYPE"}
    assert validate_schema({"n": 5}, schema) == []


def test_entero_rechaza_float_y_numero_acepta_ambos():
    schema_int = {"type": "object", "properties": {"n": {"type": "integer"}}}
    assert _ids(validate_schema({"n": 1.5}, schema_int)) == {"SCHEMA-TYPE"}
    schema_num = {"type": "object", "properties": {"n": {"type": "number"}}}
    assert validate_schema({"n": 3}, schema_num) == []
    assert validate_schema({"n": 3.5}, schema_num) == []
    assert _ids(validate_schema({"n": True}, schema_num)) == {"SCHEMA-TYPE"}


def test_booleano_y_null():
    schema_bool = {"type": "object", "properties": {"flag": {"type": "boolean"}}}
    assert _ids(validate_schema({"flag": 1}, schema_bool)) == {"SCHEMA-TYPE"}
    assert validate_schema({"flag": True}, schema_bool) == []
    schema_null = {"type": "object", "properties": {"text": {"type": "null"}}}
    assert validate_schema({"text": None}, schema_null) == []
    assert _ids(validate_schema({"text": "hola"}, schema_null)) == {"SCHEMA-TYPE"}


def test_argumento_no_declarado():
    findings = validate_schema({"text": "hola", "extra": 1}, ECHO_SCHEMA)
    assert _ids(findings) == {"SCHEMA-UNKNOWN-ARG"}
    assert findings[0].blocking is True


def test_falta_argumento_obligatorio():
    schema = {
        "type": "object",
        "properties": {"text": {"type": "string"}},
        "required": ["text"],
    }
    findings = validate_schema({}, schema)
    assert _ids(findings) == {"SCHEMA-REQUIRED"}
    assert validate_schema({"text": "hola"}, schema) == []


def test_max_length_declarado():
    schema = {"type": "object",
              "properties": {"text": {"type": "string", "maxLength": 5}}}
    assert _ids(validate_schema({"text": "demasiado largo"}, schema)) == {"SCHEMA-LENGTH"}
    assert validate_schema({"text": "corto"}, schema) == []


def test_max_length_por_defecto_10000():
    assert validate_schema({"text": "x" * DEFAULT_MAX_LENGTH}, ECHO_SCHEMA) == []
    findings = validate_schema({"text": "x" * (DEFAULT_MAX_LENGTH + 1)}, ECHO_SCHEMA)
    assert _ids(findings) == {"SCHEMA-LENGTH"}


def test_min_length():
    schema = {"type": "object",
              "properties": {"text": {"type": "string", "minLength": 3}}}
    assert _ids(validate_schema({"text": "ab"}, schema)) == {"SCHEMA-LENGTH"}
    assert validate_schema({"text": "abc"}, schema) == []


def test_rango_minimo_y_maximo():
    schema = {"type": "object",
              "properties": {"n": {"type": "integer", "minimum": 0, "maximum": 10}}}
    assert _ids(validate_schema({"n": -1}, schema)) == {"SCHEMA-RANGE"}
    assert _ids(validate_schema({"n": 11}, schema)) == {"SCHEMA-RANGE"}
    assert validate_schema({"n": 0}, schema) == []
    assert validate_schema({"n": 10}, schema) == []


def test_rango_exclusivo():
    schema = {"type": "object",
              "properties": {"n": {"type": "number", "exclusiveMinimum": 0,
                                    "exclusiveMaximum": 10}}}
    assert _ids(validate_schema({"n": 0}, schema)) == {"SCHEMA-RANGE"}
    assert _ids(validate_schema({"n": 10}, schema)) == {"SCHEMA-RANGE"}
    assert validate_schema({"n": 5}, schema) == []


def test_enum():
    schema = {"type": "object",
              "properties": {"color": {"type": "string", "enum": ["rojo", "verde"]}}}
    assert _ids(validate_schema({"color": "azul"}, schema)) == {"SCHEMA-ENUM"}
    assert validate_schema({"color": "rojo"}, schema) == []


def test_enum_con_tipo_estricto_true_no_es_1():
    schema = {"type": "object",
              "properties": {"flag": {"type": "boolean", "enum": [1]}}}
    # True == 1 en Python, pero el tipo no coincide: no está en el enum.
    assert _ids(validate_schema({"flag": True}, schema)) == {"SCHEMA-ENUM"}
    schema_int = {"type": "object",
                  "properties": {"n": {"type": "integer", "enum": [1, 2]}}}
    assert validate_schema({"n": 1}, schema_int) == []


def test_array_items_y_max_items():
    schema = {"type": "object",
              "properties": {"tags": {"type": "array", "items": {"type": "string"},
                                      "maxItems": 2}}}
    assert _ids(validate_schema({"tags": ["a", 1]}, schema)) == {"SCHEMA-TYPE"}
    assert _ids(validate_schema({"tags": ["a", "b", "c"]}, schema)) == {"SCHEMA-LENGTH"}
    assert validate_schema({"tags": ["a", "b"]}, schema) == []


def test_array_min_items_y_sin_items():
    schema = {"type": "object",
              "properties": {"tags": {"type": "array", "minItems": 2}}}
    assert _ids(validate_schema({"tags": ["a"]}, schema)) == {"SCHEMA-LENGTH"}
    assert validate_schema({"tags": [1, 2]}, {"type": "object",
        "properties": {"tags": {"type": "array"}}}) == []


def test_objeto_anidado():
    schema = {"type": "object", "properties": {
        "addr": {"type": "object",
                 "properties": {"city": {"type": "string"}},
                 "required": ["city"]}}}
    assert _ids(validate_schema({"addr": {"city": 1}}, schema)) == {"SCHEMA-TYPE"}
    assert _ids(validate_schema({"addr": {}}, schema)) == {"SCHEMA-REQUIRED"}
    assert _ids(validate_schema(
        {"addr": {"city": "Lima", "zip": "15001"}}, schema)) == {"SCHEMA-UNKNOWN-ARG"}
    assert validate_schema({"addr": {"city": "Lima"}}, schema) == []
    # Objeto sin properties declaradas: sin restricción interna.
    schema_libre = {"type": "object",
                    "properties": {"addr": {"type": "object"}}}
    assert validate_schema({"addr": {"lo que": "sea"}}, schema_libre) == []


def test_esquema_sin_properties_ni_required():
    # Sin properties, cualquier argumento es no declarado.
    assert _ids(validate_schema({"a": 1}, {"type": "object"})) == {"SCHEMA-UNKNOWN-ARG"}
    assert validate_schema({}, {"type": "object"}) == []
    # Tipo desconocido en el esquema: sin restricción.
    schema = {"type": "object", "properties": {"text": {"type": "desconocido"}}}
    assert validate_schema({"text": "hola"}, schema) == []


def test_mensajes_no_incluyen_el_valor_infractor():
    # El valor podría ser un secreto: el mensaje solo trae la ruta.
    findings = validate_schema({"text": "AKIA" + "IOSFODNN" + "7EXAMPLE"}, {
        "type": "object",
        "properties": {"text": {"type": "string", "maxLength": 5}},
    })
    assert findings
    assert "AKIA" + "IOSFODNN" + "7EXAMPLE" not in " ".join(f.message for f in findings)


def test_todos_los_hallazgos_de_esquema_bloquean():
    schema = {"type": "object",
              "properties": {"text": {"type": "string", "maxLength": 2}},
              "required": ["text"]}
    findings = validate_schema({"text": "largo", "extra": 1}, schema)
    assert findings
    assert all(f.blocking for f in findings)
    assert all(f.layer == "schema" for f in findings)
    assert all(0.85 <= f.confidence <= 0.95 for f in findings)
