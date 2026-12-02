"""Servidor MCP retail (AgentGuard Prime, Fase 7).

Expone el checkout de la tienda (Bodega El Sol) como herramientas
MCP para que el gateway las ofrezca a sus agentes. Espejo de
``mock-mcp/main.py`` en forma (FastAPI con ``GET /health`` y
``POST /mcp``), pero con herramientas reales sobre el núcleo de
dominio (``retail/``: event store, saga de checkout, proyecciones).

Endpoints:
- GET  /health     -> {"status": "ok"} (público, para el healthcheck).
- POST /mcp        -> responde a tools/list con las 4 herramientas y
                      a tools/call con el resultado del servicio;
                      método desconocido -> error -32601,
                      herramienta desconocida -> error -32602,
                      error de dominio -> error -32603.

Multi-tenant (Fase 9, ADR-0048): UNA instancia sirve a TODOS los
tenants, con un store por tenant (``_TenantStores``). El tenant
llega en el header ``X-Retail-Tenant`` (lo pone el gateway desde
el tenant verificado del JWT; el sandbox lo reenvía desde el
payload) y retail-mcp resuelve el store de ese tenant: cada
tenant ve solo sus pedidos y su stock, nunca los de otro. Antes
(Fase 8, ADR-0046) la instancia era de un solo tenant
(``RETAIL_TENANT``) y rechazaba con 401 cualquier otro tenant;
ahora ``RETAIL_TENANT`` es solo el tenant por defecto (el de
``app.state.runner`` y ``app.state.tenant``) y la base de ese
tenant sigue siendo la de ``RETAIL_DB_PATH``; los demás tenants
usan ``<stem>-<tenant>.db`` en el mismo directorio (o un store en
memoria propio si no hay ruta). El nombre de tenant se valida
(``_valid_tenant``): sin header, vacío o con caracteres que no
pueden ser nombre de archivo, 401 — un tenant nunca llega a ser
parte de una ruta sin validar (path traversal).

Autenticación interna (fail-closed):
- Cada ``POST /mcp`` exige el header ``X-Retail-Internal-Token``
  igual a la variable de entorno ``RETAIL_INTERNAL_TOKEN``. El
  gateway es el único que conoce el token (se lo pasa al sandbox
  como credencial; ver ``gateway/main.py``).
- Si la variable está vacía o ausente, el servicio rechaza TODO
  con 401: sin token configurado no hay nada contra lo que
  autenticar, así que no se sirve nada. Es deliberado: un
  retail-mcp sin token es un retail-mcp cerrado, no uno abierto.
- Cada ``POST /mcp`` con ``tools/call`` exige además el header
  ``X-Retail-Tenant`` con un nombre de tenant válido (ver
  arriba). ``tools/list`` no exige el header: solo devuelve
  definiciones estáticas (sin datos de ningún tenant) y el
  pin-check del gateway lo usa para verificarlas.
- ``/health`` no pide token (las sondas no lo llevan).

Hilo del store: sqlite3 no deja usar una conexión desde otro hilo
distinto al que la creó, y FastAPI sirve cada petición desde su
propio hilo. Por eso el store y el servicio viven en un único hilo
trabajador (``_ServiceRunner``) POR TENANT: TODAS las llamadas al
servicio de un tenant —las de los endpoints y las directas de los
tests— pasan por ``runner.call(fn, ...)`` y se ejecutan en ese
hilo. El store no se toca nunca desde fuera de él (ni siquiera
``app.state`` expone el servicio: expone el runner del tenant por
defecto y los stores por tenant).

Las definiciones de herramientas de ``TOOLS`` son el contrato con
el gateway: ``gateway/registry.py`` registra copias byte a byte
(ver el test de sincronía en ``tests/test_retail_gateway.py``) y
el pin-check del gateway las verifica en cada llamada. Cambiar
aquí una descripción sin cambiar el registro rompe el pin.
"""

import asyncio
import os
import queue
import re
import secrets
import sys
import threading
from concurrent.futures import Future
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

from retail import EventStore, InMemoryBus
from retail.service import RetailService

APP_NAME = "agentguard-prime-retail-mcp"
APP_VERSION = os.environ.get("AGENTGUARD_VERSION", "0.1.0")

# ---------------------------------------------------------------------------
# Herramientas (definiciones EXACTAS: coinciden byte a byte con el registro
# del gateway en gateway/registry.py; el pin se calcula sobre ellas).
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

TOOLS = [
    CREAR_PEDIDO_DEFINITION,
    CONSULTAR_STOCK_DEFINITION,
    CONSULTAR_PEDIDO_DEFINITION,
    ENVIAR_PEDIDO_DEFINITION,
]

INTERNAL_TOKEN_HEADER = "X-Retail-Internal-Token"
INTERNAL_TOKEN_ENV = "RETAIL_INTERNAL_TOKEN"
TENANT_HEADER = "X-Retail-Tenant"
TENANT_ENV = "RETAIL_TENANT"
DEFAULT_TENANT = "acme"

RPC_UNAUTHORIZED = -32001


def _internal_token_configured() -> str:
    """Token interno configurado ("" si no hay: fail-closed)."""
    return os.environ.get(INTERNAL_TOKEN_ENV) or ""


def _retail_tenant_configured() -> str:
    """Tenant que sirve esta instancia (RETAIL_TENANT, por defecto acme)."""
    return os.environ.get(TENANT_ENV, "").strip() or DEFAULT_TENANT


def _is_authorized(request: Request) -> bool:
    """True solo si el token configurado existe y el header coincide.

    Comparación en tiempo constante. Sin token configurado no hay
    nada válido: todo se rechaza (fail-closed).
    """
    configured = _internal_token_configured()
    if not configured:
        return False
    presented = request.headers.get(INTERNAL_TOKEN_HEADER) or ""
    return secrets.compare_digest(presented, configured)


def _tenant_matches(request: Request) -> str | None:
    """Tenant del header X-Retail-Tenant, o None si no es válido.

    El gateway pone aquí el tenant verificado del JWT (Fase 8,
    ADR-0046; multi-tenant en Fase 9, ADR-0048). Sin header, vacío
    o con caracteres que no pueden ser nombre de archivo, None:
    retail-mcp no sirve la llamada (401 en ``tools/call``). El
    nombre se valida con el mismo criterio que un nombre de
    archivo seguro, porque el tenant forma parte de la ruta del
    store de ese tenant (ver ``_TenantStores._path_for``).
    """
    presented = request.headers.get(TENANT_HEADER) or ""
    return presented if _valid_tenant(presented) else None


# Nombre de tenant válido: empieza por alfanumérico, sigue con
# alfanuméricos, punto, guion o guion bajo, hasta 64 caracteres.
# Es el criterio de nombre de archivo seguro (sin "/", sin "..",
# sin espacios): el tenant forma parte de la ruta de su store.
_TENANT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")


def _valid_tenant(tenant: str) -> bool:
    """True si el tenant puede ser nombre de archivo de su store."""
    return bool(tenant) and _TENANT_RE.match(tenant) is not None


class _TenantStores:
    """Un runner (store + servicio) por tenant, creados bajo demanda.

    La instancia sirve a todos los tenants (Fase 9, ADR-0048):
    cada tenant tiene su propio ``_ServiceRunner`` (su propio hilo
    y su propio store SQLite), así que los datos de un tenant
    nunca se mezclan con los de otro. La creación es perezosa y
    está bajo lock: dos peticiones concurrentes del mismo tenant
    nuevo crean un solo runner.

    Ruta del store: si no hay ruta (memoria, tests), cada tenant
    tiene su propio store en memoria. Con ruta de archivo, el
    tenant por defecto usa la ruta configurada tal cual
    (``RETAIL_DB_PATH``, la base que ya existía); los demás usan
    ``<stem>-<tenant>.db`` en el mismo directorio. El nombre de
    tenant ya está validado (``_valid_tenant``) antes de llegar
    aquí, así que no puede escapar del directorio.
    """

    def __init__(self, store_path: str | None, default_tenant: str) -> None:
        self._store_path = store_path
        self._default_tenant = default_tenant
        self._runners: dict[str, _ServiceRunner] = {}
        self._lock = threading.Lock()

    def _path_for(self, tenant: str) -> str | None:
        if self._store_path is None:
            return None
        if tenant == self._default_tenant:
            return self._store_path
        path = Path(self._store_path)
        return str(path.with_name(f"{path.stem}-{tenant}{path.suffix}"))

    def get(self, tenant: str) -> "_ServiceRunner":
        """Runner del tenant (lo crea y siembra si no existe)."""
        with self._lock:
            runner = self._runners.get(tenant)
            if runner is None:
                runner = _ServiceRunner(
                    self._path_for(tenant), tenant
                ).start()
                self._runners[tenant] = runner
            return runner

    def tenants(self) -> list[str]:
        """Tenants con runner creado (inspección y tests)."""
        with self._lock:
            return sorted(self._runners)


class _ServiceRunner:
    """Hilo único dueño del store y del servicio retail.

    El hilo crea el ``EventStore`` y el ``RetailService`` (y
    siembra el catálogo) y ejecuta cada función que se le pide con
    el servicio como primer argumento. Quien llama —endpoint o
    test— usa :meth:`call` desde su propio hilo y espera el
    resultado; el acceso a sqlite ocurre siempre aquí dentro.
    El hilo es daemon: muere con el proceso, no bloquea la salida.
    """

    def __init__(self, store_path: str | None = None, tenant: str = "acme") -> None:
        self._store_path = store_path
        self._tenant = tenant
        self._requests: queue.SimpleQueue = queue.SimpleQueue()
        self.service: RetailService | None = None
        self._ready = threading.Event()
        self._thread = threading.Thread(
            target=self._loop, name="retail-mcp-store", daemon=True
        )

    def start(self) -> "_ServiceRunner":
        """Arranca el hilo y espera a que el servicio esté listo."""
        self._thread.start()
        self._ready.wait()
        return self

    def call(self, fn, *args, **kwargs):
        """Ejecuta ``fn(service, *args, **kwargs)`` en el hilo del store."""
        future: Future = Future()
        self._requests.put((fn, args, kwargs, future))
        return future.result()

    def _loop(self) -> None:
        store = EventStore(self._store_path, tenant=self._tenant)
        service = RetailService(store, InMemoryBus(), tenant=self._tenant)
        service.seed_if_empty()
        self.service = service
        self._ready.set()
        while True:
            fn, args, kwargs, future = self._requests.get()
            try:
                future.set_result(fn(service, *args, **kwargs))
            except BaseException as exc:  # noqa: BLE001 - el error vuelve al llamador
                future.set_exception(exc)


def _rpc_error(request_id, code: int, message: str, status: int = 200) -> JSONResponse:
    return JSONResponse(
        {
            "jsonrpc": "2.0",
            "id": request_id,
            "error": {"code": code, "message": message},
        },
        status_code=status,
    )


# -- Observabilidad: resolución del módulo y gauges retail ---------------

_observability_module = None


def _retail_observability():
    """El módulo observability junto a este main.py, o None.

    En Docker es el import directo (``observability`` vive junto
    a main.py y ``uvicorn main:app`` lo tiene en sys.path). En
    los tests este archivo se carga con otro nombre y el módulo
    de observabilidad también (``agentguard_retail_obs*``): se
    busca en sys.modules el módulo cuyo archivo es el
    observability.py de este directorio, SIN cargarlo dos veces
    (cargarlo dos veces duplicaría handlers de log y cachés de
    métricas). Si no está cargado, None: el servicio sigue
    sirviendo sin observabilidad y los fixtures instalan
    explícitamente el módulo. El módulo encontrado se cachea
    (solo se cachea un hallazgo, no un None: si aún no está
    cargado, el siguiente intento vuelve a buscar).
    """
    global _observability_module
    if _observability_module is not None:
        return _observability_module
    try:
        import observability as module
    except ImportError:
        module = None
        wanted = Path(__file__).resolve().parent / "observability.py"
        for candidate in list(sys.modules.values()):
            path = getattr(candidate, "__file__", None)
            if path is None:
                continue
            try:
                if Path(path).resolve() == wanted and hasattr(
                    candidate, "install"
                ):
                    module = candidate
                    break
            except Exception:  # noqa: BLE001 - un módulo roto no es el buscado
                continue
    if module is not None:
        _observability_module = module
    return module


def _refresh_gauges_for_service(service, tenant) -> None:
    """Actualiza los gauges retail desde el servicio (hilo del store).

    Delega en ``observability.refresh_retail_gauges`` si el módulo
    está disponible (ver ``_retail_observability``); si no, no
    hace nada. Nunca lanza: las métricas nunca rompen la respuesta.
    """
    module = _retail_observability()
    if module is None:
        return
    refresh = getattr(module, "refresh_retail_gauges", None)
    if refresh is None:
        return
    try:
        refresh(service, tenant)
    except Exception:  # noqa: BLE001 - ver arriba
        pass


def _refresh_retail_gauges(runner, tenant) -> None:
    """Gauges de stock y sagas abiertas tras una tools/call.

    Ejecuta ``_refresh_gauges_for_service`` en el hilo del store
    del tenant (el servicio y su store solo se tocan ahí). Nunca
    lanza.
    """
    try:
        runner.call(_refresh_gauges_for_service, tenant)
    except Exception:  # noqa: BLE001 - ver arriba
        pass


def _rpc_result(request_id, result: dict) -> JSONResponse:
    return JSONResponse(
        {"jsonrpc": "2.0", "id": request_id, "result": result},
    )


def _invalid_params(request_id, message: str) -> JSONResponse:
    return _rpc_error(request_id, -32602, f"Invalid params: {message}")


def _require_str(arguments: dict, field: str, *, required: bool):
    """Lee un campo de texto de los argumentos (o None si no viene).

    Devuelve (valor, error): error es el mensaje si el campo viene
    con el tipo mal o falta siendo obligatorio.
    """
    value = arguments.get(field)
    if value is None:
        if required:
            return None, f"falta {field!r}"
        return None, None
    if not isinstance(value, str):
        return None, f"{field!r} debe ser un texto"
    return value, None


def create_app(store_path: str | None = None, tenant: str | None = None) -> FastAPI:
    """App retail-mcp multi-tenant (Fase 9, ADR-0048).

    Una sola instancia sirve a todos los tenants, con un store
    por tenant (``_TenantStores``). El runner del tenant por
    defecto (``RETAIL_TENANT``, o ``acme``) se crea al arrancar
    (siembra el catálogo, idempotente) y queda en
    ``app.state.runner`` para que los tests llamen al servicio
    desde cualquier hilo; ``app.state.stores`` guarda el registro
    por tenant y ``app.state.tenant`` el tenant por defecto. Un
    ``tenant`` explícito manda sobre la variable de entorno. El
    endpoint ``tools/call`` resuelve el runner del tenant del
    header ``X-Retail-Tenant`` en cada llamada.
    """
    tenant = tenant or _retail_tenant_configured()
    stores = _TenantStores(store_path, tenant)
    runner = stores.get(tenant)

    app = FastAPI(title=APP_NAME, version=APP_VERSION)
    app.state.runner = runner
    app.state.stores = stores
    app.state.store_path = store_path
    app.state.tenant = tenant

    # Observabilidad (Fase 9, ADR-0014/ADR-0049): middleware OTel +
    # GET /metrics + logs JSON (ver _retail_observability()).
    _obs = _retail_observability()
    if _obs is not None:
        _obs.install(app)

    @app.get("/health")
    def health() -> dict:
        return {"status": "ok"}

    @app.post("/mcp")
    async def mcp(request: Request, payload: dict) -> JSONResponse:
        """Mini endpoint JSON-RPC: tools/list y tools/call."""
        method = payload.get("method")
        request_id = payload.get("id")

        if not _is_authorized(request):
            return _rpc_error(
                request_id, RPC_UNAUTHORIZED,
                "unauthorized: falta el token interno o no está configurado",
                status=401,
            )

        if method == "tools/call":
            # El control de tenant solo se aplica a tools/call:
            # tools/list devuelve definiciones estáticas (sin datos
            # de ningún tenant) y el pin-check del gateway lo usa
            # para verificarlas antes de ejecutar nada. La llamada
            # que toca datos es tools/call, y ahí el tenant es
            # obligatorio: sin header válido, 401 (Fase 8,
            # ADR-0046; multi-tenant en Fase 9, ADR-0048: cualquier
            # tenant válido tiene su propio store).
            call_tenant = _tenant_matches(request)
            if call_tenant is None:
                return _rpc_error(
                    request_id, RPC_UNAUTHORIZED,
                    "unauthorized: X-Retail-Tenant falta o no es un "
                    "nombre de tenant válido",
                    status=401,
                )
            call_runner = stores.get(call_tenant)

        if method == "tools/list":
            # Se lee el global en cada llamada (no una copia al
            # arrancar): los tests pueden anunciar una definición
            # distinta para comprobar el pin-check del gateway.
            return _rpc_result(request_id, {"tools": TOOLS})

        if method == "tools/call":
            params = payload.get("params") or {}
            name = params.get("name") if isinstance(params, dict) else None
            arguments = params.get("arguments") or {}
            if not isinstance(arguments, dict):
                return _invalid_params(request_id, "arguments debe ser un objeto")

            handlers = {
                "crear_pedido": _crear_pedido,
                "consultar_stock": _consultar_stock,
                "consultar_pedido": _consultar_pedido,
                "enviar_pedido": _enviar_pedido,
            }
            handler = handlers.get(name)
            if handler is None:
                return _rpc_error(
                    request_id, -32602, f"Unknown tool: {name}"
                )
            # El servicio corre en el hilo del store: la llamada
            # bloqueante va por asyncio.to_thread para no parar el
            # loop del servidor.
            response = await asyncio.to_thread(
                call_runner.call, handler, request_id, arguments
            )
            # Gauges retail (Fase 9, cierre; ADR-0050): stock
            # disponible y sagas abiertas, desde el servicio del
            # tenant. También en el hilo del store (el servicio y
            # su store solo se tocan ahí) y nunca rompe la
            # respuesta: si el refresco falla, la respuesta ya
            # está construida y se sirve igual.
            await asyncio.to_thread(
                _refresh_retail_gauges, call_runner, call_tenant
            )
            return response

        return _rpc_error(request_id, -32601, "Method not found")

    return app


def _crear_pedido(
    service: RetailService, request_id, arguments: dict
) -> JSONResponse:
    """crear_pedido: valida la forma y delega en el servicio."""
    items = arguments.get("items")
    if not isinstance(items, list):
        return _invalid_params(request_id, "items debe ser una lista")
    for item in items:
        if not isinstance(item, dict):
            return _invalid_params(request_id, "cada item debe ser un objeto")
        if not isinstance(item.get("sku"), str):
            return _invalid_params(request_id, "cada item necesita sku (texto)")
        qty = item.get("qty")
        if isinstance(qty, bool) or not isinstance(qty, int):
            return _invalid_params(request_id, "cada item necesita qty (entero)")
    customer, error = _require_str(arguments, "customer", required=False)
    if error:
        return _invalid_params(request_id, error)
    idempotency_key, error = _require_str(
        arguments, "idempotency_key", required=False
    )
    if error:
        return _invalid_params(request_id, error)
    fail_payment = arguments.get("fail_payment", False)
    if not isinstance(fail_payment, bool):
        return _invalid_params(request_id, "fail_payment debe ser booleano")
    try:
        result = service.create_order(
            items, customer or "",
            idempotency_key=idempotency_key, fail_payment=fail_payment,
        )
    except ValueError as exc:
        return _rpc_error(request_id, -32603, str(exc))
    return _rpc_result(request_id, result)


def _consultar_stock(
    service: RetailService, request_id, arguments: dict
) -> JSONResponse:
    """consultar_stock: stock de un SKU o de todos."""
    sku, error = _require_str(arguments, "sku", required=False)
    if error:
        return _invalid_params(request_id, error)
    return _rpc_result(request_id, {"stock": service.get_stock(sku)})


def _consultar_pedido(
    service: RetailService, request_id, arguments: dict
) -> JSONResponse:
    """consultar_pedido: estado de un pedido o -32603 si no existe."""
    order_id, error = _require_str(arguments, "order_id", required=True)
    if error:
        return _invalid_params(request_id, error)
    order = service.get_order(order_id)
    if order is None:
        return _rpc_error(
            request_id, -32603, f"pedido no encontrado: {order_id!r}"
        )
    return _rpc_result(request_id, {"order": order})


def _enviar_pedido(
    service: RetailService, request_id, arguments: dict
) -> JSONResponse:
    """enviar_pedido: envía un pedido confirmado o -32603 si no se puede."""
    order_id, error = _require_str(arguments, "order_id", required=True)
    if error:
        return _invalid_params(request_id, error)
    try:
        result = service.ship_order(order_id)
    except ValueError as exc:
        return _rpc_error(request_id, -32603, str(exc))
    return _rpc_result(request_id, result)


# App de módulo: la que arranca uvicorn (`uvicorn main:app`) y la
# que usa el compose. La base sale de RETAIL_DB_PATH (por defecto
# ./retail-data.db) y se siembra al crear la app.
app = create_app(
    store_path=os.environ.get("RETAIL_DB_PATH") or "./retail-data.db"
)
