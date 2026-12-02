"""Tests directos de retail-mcp (Fase 7).

El servicio se levanta en proceso con TestClient (como el mock en
tests/test_gateway.py) y con una base sqlite temporal por test. La
app de módulo (``main:app``) se carga una sola vez con la base en
tmp; los tests con estado usan ``create_app`` fresca por test.

El orquestador real (``retail/saga.py``) ya existe: los tests usan
ese.
"""

import importlib.util
import os
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from retail import OrderAggregate

RETAIL_MCP_PATH = Path(__file__).resolve().parent.parent / "retail-mcp" / "main.py"

INTERNAL_TOKEN = "test-internal-token"

# Definiciones esperadas (las del brief, byte a byte con registry.py).
EXPECTED_TOOLS = [
    {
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
    },
    {
        "name": "consultar_stock",
        "description": "Consulta el stock disponible y reservado.",
        "inputSchema": {
            "type": "object",
            "properties": {"sku": {"type": "string"}},
        },
    },
    {
        "name": "consultar_pedido",
        "description": "Consulta el estado de un pedido.",
        "inputSchema": {
            "type": "object",
            "properties": {"order_id": {"type": "string"}},
            "required": ["order_id"],
        },
    },
    {
        "name": "enviar_pedido",
        "description": "Envía un pedido confirmado (herramienta sensible).",
        "inputSchema": {
            "type": "object",
            "properties": {"order_id": {"type": "string"}},
            "required": ["order_id"],
        },
    },
]


@pytest.fixture(scope="module")
def retail_mcp(tmp_path_factory):
    """Carga retail-mcp/main.py una vez (app de módulo con tmp db).

    La variable RETAIL_DB_PATH tiene que estar puesta ANTES de
    importar el módulo: la app de módulo se crea al importar y si
    no, crearía ./retail-data.db en la raíz del repo.
    """
    db = tmp_path_factory.mktemp("retail-mcp-module") / "retail.db"
    old = {
        key: os.environ.get(key)
        for key in ("RETAIL_DB_PATH", "RETAIL_INTERNAL_TOKEN")
    }
    os.environ["RETAIL_DB_PATH"] = str(db)
    os.environ["RETAIL_INTERNAL_TOKEN"] = INTERNAL_TOKEN
    try:
        spec = importlib.util.spec_from_file_location(
            "agentguard_retail_mcp", RETAIL_MCP_PATH
        )
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        yield module
    finally:
        for key, value in old.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value


@pytest.fixture()
def retail_app(tmp_path, monkeypatch, retail_mcp):
    """App fresca por test (tmp db) con su TestClient.

    Devuelve (client, app): el cliente va con el token interno en
    cada llamada salvo que el test lo quite a propósito.
    """
    monkeypatch.setenv("RETAIL_INTERNAL_TOKEN", INTERNAL_TOKEN)
    app = retail_mcp.create_app(store_path=str(tmp_path / "retail.db"))
    with TestClient(app) as client:
        yield client, app


def _headers(token=INTERNAL_TOKEN, extra=None):
    headers = dict(extra or {})
    if token is not None:
        headers["X-Retail-Internal-Token"] = token
        # Tenant de la instancia (Fase 8, ADR-0046; multi-tenant
        # en Fase 9, ADR-0048): sin él, o con otro tenant, retail-mcp
        # responde 401. El extra manda si trae su propio tenant.
        headers.setdefault("X-Retail-Tenant", "acme")
    return headers


def _call(client, name, arguments, request_id=1, token=INTERNAL_TOKEN, headers=None):
    return client.post(
        "/mcp",
        json={
            "jsonrpc": "2.0",
            "id": request_id,
            "method": "tools/call",
            "params": {"name": name, "arguments": arguments},
        },
        headers=_headers(token, headers),
    )


def _list(client, token=INTERNAL_TOKEN):
    return client.post(
        "/mcp",
        json={"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}},
        headers=_headers(token),
    )


def _seed_order(service, order_id, items, total_cents, *, confirmed=True):
    """Siembra un pedido directamente en el store (sin saga).

    Con confirmed=True queda en 'confirmed' (reserva hecha y
    pagado); con False queda en 'created'. Corre en el hilo del
    store: se llama vía ``app.state.runner.call``.
    """
    store = service.store
    agg = OrderAggregate.replay(
        [
            store.append(
                order_id, "OrderPlaced",
                {
                    "order_id": order_id,
                    "tenant": "acme",
                    "items": items,
                    "total_cents": total_cents,
                    "currency": "PEN",
                },
                version=2,
            )
        ]
    )
    if not confirmed:
        return order_id
    event = agg.reserve_stock()
    agg.apply(store.append(event.aggregate_id, event.type, event.data))
    agg.apply(
        store.append(
            order_id, "PaymentReceived",
            {"order_id": order_id, "payment_ref": "pay-test"},
        )
    )
    agg.apply(
        store.append(order_id, "OrderConfirmed", {"order_id": order_id})
    )
    return order_id


ITEMS_ARROZ_2 = [{"sku": "ARROZ-5KG", "qty": 2}]


# --- App de módulo y autenticación ------------------------------------------

def test_health_ok(retail_mcp):
    with TestClient(retail_mcp.app) as client:
        response = client.get("/health")
    assert response.status_code == 200
    assert response.json() == {"status": "ok"}


def test_modulo_siembra_al_arrancar(retail_mcp):
    stock = retail_mcp.app.state.runner.call(
        lambda service: service.get_stock()
    )
    assert sorted(stock) == [
        "ACEITE-1L", "ARROZ-5KG", "ATUN-170G",
        "AZUCAR-1KG", "CAFE-200G", "HUEVO-12UD",
    ]
    assert stock["ARROZ-5KG"]["available"] == 40


def test_tools_list_definiciones_exactas(retail_mcp):
    with TestClient(retail_mcp.app) as client:
        response = _list(client)
    assert response.status_code == 200
    assert response.json()["result"]["tools"] == EXPECTED_TOOLS


def test_mcp_sin_token_401(retail_app):
    client, _app = retail_app
    assert _list(client, token=None).status_code == 401
    assert _call(client, "consultar_stock", {}, token=None).status_code == 401


def test_mcp_token_incorrecto_401(retail_app):
    client, _app = retail_app
    response = _list(client, token="token-equivocado")
    assert response.status_code == 401


def test_mcp_sin_token_configurado_401(retail_app, monkeypatch):
    client, _app = retail_app
    monkeypatch.delenv("RETAIL_INTERNAL_TOKEN")
    # Fail-closed: sin token configurado, ni siquiera el token
    # "correcto" sirve: no hay nada contra lo que autenticar.
    assert _list(client, token=INTERNAL_TOKEN).status_code == 401
    assert _call(client, "consultar_stock", {}).status_code == 401


def test_metodo_desconocido_32601(retail_app):
    client, _app = retail_app
    response = client.post(
        "/mcp",
        json={"jsonrpc": "2.0", "id": 1, "method": "nope", "params": {}},
        headers=_headers(),
    )
    assert response.json()["error"]["code"] == -32601


def test_herramienta_desconocida_32602(retail_app):
    client, _app = retail_app
    response = _call(client, "borrar_todo", {})
    assert response.json()["error"]["code"] == -32602


# --- Checkout ---------------------------------------------------------------

def test_crear_pedido_feliz(retail_app):
    client, _app = retail_app
    response = _call(
        client, "crear_pedido",
        {"items": ITEMS_ARROZ_2, "customer": "Ana"},
    )
    assert response.status_code == 200, response.text
    result = response.json()["result"]
    assert result["order_id"].startswith("ORD-")
    assert result["saga_id"]
    assert result["status"] == "notified"
    assert result["total_cents"] == 2 * 2850


def test_crear_pedido_precio_lo_fija_el_servidor(retail_app):
    client, _app = retail_app
    # El cliente intenta pagar 1 céntimo por el arroz: el total
    # usa el precio del catálogo, no el que manda el cliente.
    response = _call(
        client, "crear_pedido",
        {"items": [{"sku": "ARROZ-5KG", "qty": 2, "price_cents": 1}]},
    )
    assert response.json()["result"]["total_cents"] == 2 * 2850


def test_crear_pedido_sku_desconocido_32603(retail_app):
    client, _app = retail_app
    response = _call(
        client, "crear_pedido", {"items": [{"sku": "NOPE", "qty": 1}]}
    )
    error = response.json()["error"]
    assert error["code"] == -32603
    assert "NOPE" in error["message"]


def test_crear_pedido_sin_items_32602(retail_app):
    client, _app = retail_app
    assert _call(client, "crear_pedido", {}) .json()["error"]["code"] == -32602
    assert (
        _call(client, "crear_pedido", {"items": "arroz"})
        .json()["error"]["code"]
        == -32602
    )


def test_crear_pedido_fail_payment(retail_app):
    client, _app = retail_app
    response = _call(
        client, "crear_pedido",
        {"items": [{"sku": "CAFE-200G", "qty": 1}], "fail_payment": True},
    )
    result = response.json()["result"]
    assert result["status"] == "payment_failed"
    stock = _call(
        client, "consultar_stock", {"sku": "CAFE-200G"}
    ).json()["result"]["stock"]
    # El cobro falló y la saga liberó la reserva.
    assert stock["CAFE-200G"] == {
        "available": 25, "reserved": 0,
        "price_cents": 1890, "name": "Café molido 200 g",
    }


def test_crear_pedido_idempotente_mismo_key(retail_app):
    client, app = retail_app
    arguments = {
        "items": [{"sku": "AZUCAR-1KG", "qty": 1}],
        "idempotency_key": "pedido-1",
    }
    first = _call(client, "crear_pedido", arguments).json()["result"]
    second = _call(client, "crear_pedido", arguments).json()["result"]
    assert second["order_id"] == first["order_id"]
    assert second["saga_id"] == first["saga_id"]
    stock = _call(
        client, "consultar_stock", {"sku": "AZUCAR-1KG"}
    ).json()["result"]["stock"]
    assert stock["AZUCAR-1KG"]["available"] == 49
    assert stock["AZUCAR-1KG"]["reserved"] == 0
    orders = app.state.runner.call(
        lambda service: service.get_order(first["order_id"])
    )
    assert orders["status"] == "notified"


# --- Stock y pedidos ---------------------------------------------------------

def test_stock_reserva_en_pedido_confirmado(retail_app):
    client, app = retail_app
    app.state.runner.call(
        _seed_order, "ORD-CONFIRMADO", ITEMS_ARROZ_2, 2 * 2850
    )
    stock = _call(
        client, "consultar_stock", {"sku": "ARROZ-5KG"}
    ).json()["result"]["stock"]
    assert stock["ARROZ-5KG"]["available"] == 38
    assert stock["ARROZ-5KG"]["reserved"] == 2


def test_stock_tras_checkout_completo(retail_app):
    client, _app = retail_app
    _call(client, "crear_pedido", {"items": ITEMS_ARROZ_2})
    stock = _call(
        client, "consultar_stock", {"sku": "ARROZ-5KG"}
    ).json()["result"]["stock"]
    # La saga envía en el paso 4 y confirma el stock: disponible
    # descontado y nada reservado.
    assert stock["ARROZ-5KG"]["available"] == 38
    assert stock["ARROZ-5KG"]["reserved"] == 0


def test_consultar_stock_todos(retail_app):
    client, _app = retail_app
    stock = _call(client, "consultar_stock", {}).json()["result"]["stock"]
    assert sorted(stock) == [
        "ACEITE-1L", "ARROZ-5KG", "ATUN-170G",
        "AZUCAR-1KG", "CAFE-200G", "HUEVO-12UD",
    ]


def test_consultar_stock_sku_desconocido_vacio(retail_app):
    client, _app = retail_app
    stock = _call(
        client, "consultar_stock", {"sku": "NOPE"}
    ).json()["result"]["stock"]
    assert stock == {}


def test_consultar_pedido(retail_app):
    client, _app = retail_app
    created = _call(
        client, "crear_pedido", {"items": ITEMS_ARROZ_2, "customer": "Ana"}
    ).json()["result"]
    order = _call(
        client, "consultar_pedido", {"order_id": created["order_id"]}
    ).json()["result"]["order"]
    assert order["status"] == "notified"
    assert order["total_cents"] == 2 * 2850
    assert order["items"] == [
        {"sku": "ARROZ-5KG", "qty": 2, "price_cents": 2850}
    ]
    assert order["tracking"].startswith("TRK-")


def test_consultar_pedido_inexistente_32603(retail_app):
    client, _app = retail_app
    response = _call(client, "consultar_pedido", {"order_id": "ORD-NOPE"})
    error = response.json()["error"]
    assert error["code"] == -32603
    assert "ORD-NOPE" in error["message"]


# --- Envío manual ------------------------------------------------------------

def test_enviar_pedido_en_confirmed(retail_app):
    client, app = retail_app
    app.state.runner.call(
        _seed_order, "ORD-CONFIRMADO", ITEMS_ARROZ_2, 2 * 2850
    )
    response = _call(
        client, "enviar_pedido", {"order_id": "ORD-CONFIRMADO"}
    )
    result = response.json()["result"]
    assert result == {
        "order_id": "ORD-CONFIRMADO",
        "status": "shipped",
        "tracking": result["tracking"],
    }
    assert result["tracking"].startswith("TRK-")
    stock = _call(
        client, "consultar_stock", {"sku": "ARROZ-5KG"}
    ).json()["result"]["stock"]
    # El envío manual confirma la reserva: disponible igual,
    # reservado a cero.
    assert stock["ARROZ-5KG"] == {
        "available": 38, "reserved": 0,
        "price_cents": 2850, "name": "Arroz extra 5 kg",
    }
    order = _call(
        client, "consultar_pedido", {"order_id": "ORD-CONFIRMADO"}
    ).json()["result"]["order"]
    assert order["status"] == "shipped"
    assert order["tracking"] == result["tracking"]


def test_enviar_pedido_no_confirmado_32603(retail_app):
    client, app = retail_app
    # Pedido solo creado (sin reserva ni pago).
    app.state.runner.call(
        _seed_order, "ORD-CREADO", ITEMS_ARROZ_2, 2 * 2850,
        confirmed=False,
    )
    response = _call(client, "enviar_pedido", {"order_id": "ORD-CREADO"})
    error = response.json()["error"]
    assert error["code"] == -32603
    assert "created" in error["message"]
    # Un pedido ya notificado tampoco se vuelve a enviar.
    created = _call(
        client, "crear_pedido", {"items": ITEMS_ARROZ_2}
    ).json()["result"]
    response = _call(
        client, "enviar_pedido", {"order_id": created["order_id"]}
    )
    assert response.json()["error"]["code"] == -32603


def test_enviar_pedido_inexistente_32603(retail_app):
    client, _app = retail_app
    response = _call(client, "enviar_pedido", {"order_id": "ORD-NOPE"})
    assert response.json()["error"]["code"] == -32603


# --- Parámetros inválidos (-32602) -------------------------------------------

def test_parametros_invalidos_32602(retail_app):
    client, _app = retail_app
    cases = [
        ("crear_pedido", {"items": ["arroz"]}),
        ("crear_pedido", {"items": [{"qty": 1}]}),
        ("crear_pedido", {"items": [{"sku": "ARROZ-5KG", "qty": "2"}]}),
        ("crear_pedido", {"items": [{"sku": "ARROZ-5KG", "qty": True}]}),
        ("crear_pedido", {"items": ITEMS_ARROZ_2, "customer": 3}),
        ("crear_pedido", {"items": ITEMS_ARROZ_2, "idempotency_key": 3}),
        ("crear_pedido", {"items": ITEMS_ARROZ_2, "fail_payment": "sí"}),
        ("consultar_stock", {"sku": 3}),
        ("consultar_pedido", {}),
        ("consultar_pedido", {"order_id": 3}),
        ("enviar_pedido", {}),
    ]
    for name, arguments in cases:
        error = _call(client, name, arguments).json()["error"]
        assert error["code"] == -32602, (name, arguments, error)


def test_arguments_no_objeto_32602(retail_app):
    client, _app = retail_app
    response = client.post(
        "/mcp",
        json={
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": "consultar_stock", "arguments": "ARROZ-5KG"},
        },
        headers=_headers(),
    )
    assert response.json()["error"]["code"] == -32602


# --- Servicio directo (sin HTTP) ----------------------------------------------

# --- Multi-tenant: un store por tenant (Fase 9, ADR-0048) ---------------

def test_multitenant_pedido_de_otro_tenant_invisible(retail_app):
    """Un pedido de acme no existe en la tienda de globex (ni fuga)."""
    client, _app = retail_app
    created = _call(
        client, "crear_pedido", {"items": ITEMS_ARROZ_2, "customer": "Ana"}
    ).json()["result"]
    response = _call(
        client, "consultar_pedido", {"order_id": created["order_id"]},
        headers={"X-Retail-Tenant": "globex"},
    )
    error = response.json()["error"]
    assert error["code"] == -32603
    assert "no encontrado" in error["message"]
    assert "result" not in response.json()  # sin datos del pedido
    # Y en la tienda propia sí se ve.
    own = _call(
        client, "consultar_pedido", {"order_id": created["order_id"]}
    ).json()["result"]["order"]
    assert own["status"] == "notified"


def test_multitenant_stock_por_tenant(retail_app):
    """El stock de globex se mueve solo con los pedidos de globex."""
    client, _app = retail_app
    _call(
        client, "crear_pedido", {"items": ITEMS_ARROZ_2},
        headers={"X-Retail-Tenant": "globex"},
    )
    stock_globex = _call(
        client, "consultar_stock", {"sku": "ARROZ-5KG"},
        headers={"X-Retail-Tenant": "globex"},
    ).json()["result"]["stock"]["ARROZ-5KG"]
    stock_acme = _call(
        client, "consultar_stock", {"sku": "ARROZ-5KG"},
    ).json()["result"]["stock"]["ARROZ-5KG"]
    assert stock_globex["available"] == 38
    assert stock_acme["available"] == 40  # la tienda de acme intacta


def test_multitenant_sin_header_401(retail_app):
    """tools/call sin X-Retail-Tenant: 401, fail-closed."""
    client, _app = retail_app
    response = client.post(
        "/mcp",
        json={
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": "consultar_stock", "arguments": {}},
        },
        headers={"X-Retail-Internal-Token": INTERNAL_TOKEN},
    )
    assert response.status_code == 401


def test_multitenant_tenant_invalido_401(retail_app):
    """Un tenant que no puede ser nombre de archivo: 401, sin store."""
    client, app = retail_app
    for bad in ("../etc", "a/b", "a b", "", "a" * 65):
        response = _call(
            client, "consultar_stock", {},
            headers={"X-Retail-Tenant": bad},
        )
        assert response.status_code == 401, bad
    assert app.state.stores.tenants() == ["acme"]


def test_multitenant_archivo_por_tenant(tmp_path, monkeypatch, retail_mcp):
    """Con ruta de archivo, cada tenant tiene su propio .db."""
    monkeypatch.setenv("RETAIL_INTERNAL_TOKEN", INTERNAL_TOKEN)
    db = tmp_path / "retail.db"
    app = retail_mcp.create_app(store_path=str(db))
    with TestClient(app) as client:
        _call(client, "crear_pedido", {"items": ITEMS_ARROZ_2})
        _call(
            client, "crear_pedido", {"items": ITEMS_ARROZ_2},
            headers={"X-Retail-Tenant": "globex"},
        )
    # El tenant por defecto keeps la ruta configurada; globex, la suya.
    assert db.is_file()
    assert (tmp_path / "retail-globex.db").is_file()
    assert app.state.stores.tenants() == ["acme", "globex"]


def test_service_validaciones_y_lecturas_vacias():
    from retail import EventStore, InMemoryBus
    from retail.service import RetailService

    service = RetailService(EventStore(), InMemoryBus())
    with pytest.raises(ValueError):
        service.create_order([], "Ana")
    with pytest.raises(ValueError):
        service.create_order("arroz", "Ana")
    with pytest.raises(ValueError):
        service.create_order(["arroz"], "Ana")
    with pytest.raises(ValueError):
        service.create_order([{"qty": 1}], "Ana")
    with pytest.raises(ValueError):
        service.create_order([{"sku": "ARROZ-5KG", "qty": True}], "Ana")
    with pytest.raises(ValueError):
        service.create_order([{"sku": "ARROZ-5KG", "qty": 0}], "Ana")
    assert service.get_stock("NOPE") == {}
    assert service.get_order("ORD-NOPE") is None
    with pytest.raises(ValueError):
        service.ship_order("ORD-NOPE")
