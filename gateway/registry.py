"""Registro de herramientas MCP con pinning (AgentGuard Prime, Fase 2).

El registro es la fuente de verdad de qué herramientas puede usar cada
agente de cada tenant. Cada herramienta permitida tiene:

- ``definition``: la definición completa (name, description, inputSchema).
- ``pin``: SHA-256 del JSON canónico de la definición. Si un servidor MCP
  anuncia una definición distinta (por ejemplo, tras un rug-pull que
  cambia la descripción para exfiltrar datos), el hash no coincide y el
  gateway rechaza la llamada.
- ``sensitive``: marca herramientas que tocan datos o recursos sensibles
  (en esta fase solo se registra; el bloqueo por política llega en la
  fase de detección).

Una herramienta no registrada no está permitida, sin excepciones.
"""

import copy
import hashlib
import json

# ---------------------------------------------------------------------------
# Definiciones semilla (deben coincidir con las que anuncia el mock-mcp)
# ---------------------------------------------------------------------------

ECHO_DEFINITION: dict = {
    "name": "echo",
    "description": "Devuelve el texto recibido. Solo para pruebas.",
    "inputSchema": {
        "type": "object",
        "properties": {"text": {"type": "string"}},
    },
}

READ_FILE_DEFINITION: dict = {
    "name": "read_file",
    "description": "Lee un archivo (simulado). Herramienta sensible.",
    "inputSchema": {
        "type": "object",
        "properties": {"path": {"type": "string"}},
    },
}

# ---------------------------------------------------------------------------
# Definiciones retail (deben coincidir byte a byte con las que anuncia
# retail-mcp en retail-mcp/main.py; el pin se calcula sobre ellas y el
# pin-check del gateway las verifica en cada llamada; ver el test de
# sincronía en tests/test_retail_gateway.py).
# ---------------------------------------------------------------------------

CREAR_PEDIDO_DEFINITION: dict = {
    "name": "crear_pedido",
    "description": "Crea un pedido y ejecuta el checkout (reserva, cobro, confirmación, envío, notificación).",
    "inputSchema": {
        "type": "object",
        "properties": {
            "items": {
                "type": "array",
                "items": {
                    "type": "object",
                    "properties": {
                        "sku": {"type": "string"},
                        "qty": {"type": "integer"},
                    },
                    "required": ["sku", "qty"],
                },
            },
            "customer": {"type": "string"},
            "idempotency_key": {"type": "string"},
            "fail_payment": {"type": "boolean"},
        },
        "required": ["items"],
    },
}

CONSULTAR_STOCK_DEFINITION: dict = {
    "name": "consultar_stock",
    "description": "Consulta el stock disponible y reservado.",
    "inputSchema": {
        "type": "object",
        "properties": {"sku": {"type": "string"}},
    },
}

CONSULTAR_PEDIDO_DEFINITION: dict = {
    "name": "consultar_pedido",
    "description": "Consulta el estado de un pedido.",
    "inputSchema": {
        "type": "object",
        "properties": {"order_id": {"type": "string"}},
        "required": ["order_id"],
    },
}

ENVIAR_PEDIDO_DEFINITION: dict = {
    "name": "enviar_pedido",
    "description": "Envía un pedido confirmado (herramienta sensible).",
    "inputSchema": {
        "type": "object",
        "properties": {"order_id": {"type": "string"}},
        "required": ["order_id"],
    },
}


def compute_pin(definition: dict) -> str:
    """SHA-256 del JSON canónico de una definición de herramienta.

    Canónico = claves ordenadas, separadores compactos, sin espacios.
    Dos definiciones iguales producen el mismo pin; cambiar una sola
    letra produce un pin distinto.
    """
    canonical = json.dumps(
        definition, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _entry(definition: dict, sensitive: bool = False) -> dict:
    """Entrada del registro: definición + pin calculado + marca sensible."""
    return {
        "definition": copy.deepcopy(definition),
        "pin": compute_pin(definition),
        "sensitive": sensitive,
    }


# tenant -> agente -> herramienta -> entrada
REGISTRY: dict[str, dict[str, dict[str, dict]]] = {
    "acme": {
        "agente-ventas": {
            "echo": _entry(ECHO_DEFINITION),
            "read_file": _entry(READ_FILE_DEFINITION, sensitive=True),
            "crear_pedido": _entry(CREAR_PEDIDO_DEFINITION, sensitive=True),
            "consultar_stock": _entry(CONSULTAR_STOCK_DEFINITION),
            "consultar_pedido": _entry(CONSULTAR_PEDIDO_DEFINITION),
            "enviar_pedido": _entry(ENVIAR_PEDIDO_DEFINITION, sensitive=True),
        },
    },
}


# ---------------------------------------------------------------------------
# Consultas
# ---------------------------------------------------------------------------

def list_tools(tenant: str, agent_id: str) -> list[dict]:
    """Definiciones permitidas para un tenant y un agente (copias)."""
    tools = REGISTRY.get(tenant, {}).get(agent_id, {})
    return [copy.deepcopy(entry["definition"]) for entry in tools.values()]


def get_tool(tenant: str, agent_id: str, name: str) -> dict | None:
    """Definición de una herramienta permitida, o None si no lo está."""
    entry = REGISTRY.get(tenant, {}).get(agent_id, {}).get(name)
    if entry is None:
        return None
    return copy.deepcopy(entry["definition"])


def is_allowed(tenant: str, agent_id: str, tool_name: str) -> bool:
    """True solo si la herramienta está registrada para ese tenant+agente."""
    return tool_name in REGISTRY.get(tenant, {}).get(agent_id, {})


def is_sensitive(tenant: str, agent_id: str, tool_name: str) -> bool:
    """True si la herramienta está marcada como sensible en el registro."""
    entry = REGISTRY.get(tenant, {}).get(agent_id, {}).get(tool_name)
    return bool(entry and entry["sensitive"])


def verify_pin(name: str, definition: dict) -> bool:
    """True si el hash de la definición coincide con el pin registrado.

    Compara contra todas las entradas registradas con ese nombre: si el
    hash difiere, la definición fue manipulada (posible rug-pull) y la
    herramienta no debe usarse. Una herramienta sin entrada registrada
    nunca verifica.
    """
    expected = compute_pin(definition)
    for tenant_tools in REGISTRY.values():
        for agent_tools in tenant_tools.values():
            entry = agent_tools.get(name)
            if entry is not None and entry["pin"] == expected:
                return True
    return False
