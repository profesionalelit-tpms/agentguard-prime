"""AgentGuard Prime — Gateway de control de seguridad para agentes MCP.

Fase 2: el gateway es el punto de entrada único. Cada llamada de un
agente a una herramienta MCP pasa por aquí antes de ejecutarse.

Flujo de POST /mcp (JSON-RPC):
  1. trace-id (header X-Trace-Id, creado si no viene).
  2. Autenticación (identity.authenticate; 401/403).
  3. Rate limit por agente y por tenant (rate_limit.check y
     check_tenant; 429 si se supera, fail-closed).
  4. Solo tools/call: idempotencia (header Idempotency-Key; si la
     respuesta ya existe se devuelve con X-Idempotent-Replay: true).
  5. tools/list -> herramientas permitidas según el registro.
     tools/call -> la herramienta debe estar registrada; el gateway pide
     al mock su tools/list y verifica el pin de la definición que el
     mock anuncia (anti rug-pull); luego registra la decisión en modo
     observe y reenvía la llamada al mock-mcp.

Fase 8: tras la evaluación de políticas, el gateway consulta además
el enforcer ReBAC en proceso (espejo de OpenFGA, ADR-0043): OPA y
OpenFGA deben permitir; si el enforcer no responde, fail-closed
(-32006, denied_authorization). Fase 9: en modo observe del tenant
una denegación ReBAC explícita solo se registra en el ledger (con
su motivo) y la llamada continúa; la indisponibilidad del enforcer
sigue siendo fail-closed siempre, también en observe. El rol RBAC del token (owner /
admin / member, ADR-0042) decide quién administra: solo un admin u
owner del mismo tenant aprueba decisiones humanas o cambia el modo.

Contrato con los módulos de identidad (reales, en gateway/):
  - tokens.issue_token(agent_id, tenant, resource, scopes,
      ttl_seconds=None) -> str (el JWT EdDSA; TTL desde
      AGENTGUARD_TOKEN_TTL_SECONDS, por defecto 900 s).
  - identity.authenticate(request) -> AgentIdentity (dataclass con
    agent_id, tenant, resource, scopes); lanza HTTPException 401/403.
  - rate_limit.check(tenant, agent_id) -> (allowed, remaining,
    reset_seconds). No lanza: ante un fallo interno devuelve
    allowed=False (fail-closed).
  - idempotency.make_key(tenant, agent_id, key) -> tupla clave;
    idempotency.lookup(key) -> (status_code, body) | None;
    idempotency.store(key, status_code, body) -> None.
  - tracing.get_or_create_trace_id(request) -> str (del header W3C
    traceparent si es válido, o uno nuevo de 32 hex).

POST /auth/token es un emisor SOLO de laboratorio: en producción los
tokens los emite un IdP real. Se desactiva con AGENTGUARD_LAB_ISSUER=0.

Fase 3: motor de políticas. Después del pin-check y antes de reenviar
al mock, el gateway evalúa la llamada con el evaluador Python espejo
de Rego (``gateway.policies``) sobre el bundle YAML de
``AGENTGUARD_POLICIES_DIR`` (por defecto ``policies``). El modo es por
tenant (``PolicyFile.mode``; si el tenant no tiene archivo, manda
``AGENTGUARD_MODE``, por defecto "observe"); un admin del tenant
puede cambiarlo en tiempo de ejecución con ``POST /policies/mode``
(override en memoria, ``gateway.mode``; ADR-0024):
  - deny + enforce -> error JSON-RPC -32004, no se reenvía.
  - deny + observe -> se registra DENIED_OBSERVED y se ejecuta.
  - approval_required + enforce -> se crea una aprobación pendiente
    (``gateway.approvals``) y se devuelve {"status":
    "approval_required", "approval_id": ...} sin ejecutar.
  - approval_required + observe -> se registra PENDING_APPROVAL y se
    ejecuta (en observe se habría pedido aprobación).
  - allow -> se ejecuta como en Fase 2.
El cliente reenvía la llamada aprobada con el header X-Approval-Id.
Si la carga de políticas falla, fail-closed: se deniega la llamada
con "policy load failed" (ADR-0016, ADR-0024).

Fase 4: la llamada aprobada ya no se reenvía por HTTP al mock: se
ejecuta en un sandbox efímero (``gateway.sandbox``, ADR-0011) con
``SandboxSpec`` (herramienta, argumentos, tenant, agente, trace-id;
límites de timeout/CPU/memoria y egress por entorno; credentials
solo para herramientas retail: el token interno de retail-mcp).
El runtime es síncrono y corre en ``asyncio.to_thread``. Si
``AGENTGUARD_SANDBOX=0`` se usa el camino legacy de Fase 2/3
(reenvío HTTP al mock), registrado como ``sandbox_disabled``: camino
inseguro, solo laboratorio. El pin-check (``tools/list``) sigue por
HTTP como siempre, pero ya no solo contra el mock: primero el mock
y luego retail-mcp (``_fetch_tool_definition``).

Fase 5: auditoría encadenada por hash (ADR-0005, ADR-0032). Cada
decisión de ``observe.record_decision`` se espeja en el ledger del
tenant (``gateway/audit``) con ``action`` = herramienta o endpoint;
además el gateway registra directamente en el ledger la
autenticación (``auth_ok`` / ``auth_failed`` en ``POST /mcp``),
la emisión de tokens de laboratorio (``token_issued`` en
``POST /auth/token``, nunca el token), las decisiones humanas sobre
aprobaciones (``approval_approved`` / ``approval_rejected``) y las
recargas de políticas (``policy_reloaded`` /
``policy_reload_failed``). El espejo es tolerante y fail-open: si
el módulo de auditoría no es importable o el append falla, la
decisión queda en memoria y en el log y la petición sigue — la
auditoría nunca convierte una llamada permitida en un 500.
Al arrancar con FakeRuntime (sin Docker real) el gateway avisa en
el log de que NO hay aislamiento real (evento startup).

Fase 6: detección en capas (``gateway/detection``). Después de la
política y antes de ejecutar, cada ``tools/call`` se escanea con
``scan_call`` (inyección, secretos, esquema, clasificador opcional):
en enforce un hallazgo bloqueante devuelve -32005 sin ejecutar; en
observe se registra y se ejecuta igualmente. El resultado también
se escanea con ``scan_text`` y se enmascara con ``mask_secrets``
(nunca bloquea). La detección se salta con AGENTGUARD_DETECTION=0
(kill-switch, queda ``detection_disabled`` solo en el log) y NO se
salta con X-Approval-Id. El pin-check es la capa 0 de la cadena:
una definición cambiada se rechaza antes de llegar a la detección.
"""

import asyncio
import json
import logging
import os
import threading
from contextlib import asynccontextmanager
from pathlib import Path
from urllib.parse import urlparse

import httpx
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel

try:  # como paquete: `uvicorn gateway.main:app` / tests
    from gateway import (
        approvals,
        identity,
        idempotency,
        mode,
        observe,
        rate_limit,
        rbac,
        registry,
        tenant_context,
        tokens,
        tracing,
    )
    from gateway.policies import PolicyBundle, PolicyError, evaluate, load_policies
except ImportError:  # como módulo suelto: `uvicorn main:app` (Docker)
    import approvals  # type: ignore[no-redef]
    import identity  # type: ignore[no-redef]
    import idempotency  # type: ignore[no-redef]
    import mode  # type: ignore[no-redef]
    import observe  # type: ignore[no-redef]
    import rate_limit  # type: ignore[no-redef]
    import rbac  # type: ignore[no-redef]
    import registry  # type: ignore[no-redef]
    import tenant_context  # type: ignore[no-redef]
    import tokens  # type: ignore[no-redef]
    import tracing  # type: ignore[no-redef]
    # La integración de políticas necesita el modo paquete: el núcleo
    # (gateway/policies/*) usa imports absolutos `gateway.policies.*`.
    from policies import PolicyBundle, PolicyError, evaluate, load_policies  # type: ignore[no-redef]

# Detección en capas (Fase 6): el paquete ``gateway/detection`` lo
# construye otro equipo en paralelo con la API exacta de
# ``scan_call`` / ``scan_text`` / ``mask_secrets`` /
# ``load_classifier``. La importación es tolerante: si el paquete
# aún no está instalado, el gateway arranca igual y la detección
# queda desactivada con un aviso en el log (solo laboratorio; en
# producción el paquete es obligatorio). El clasificador ML es
# opcional: si su carga falla se sigue con la detección
# determinista.
try:  # como paquete
    from gateway.detection import load_classifier, mask_secrets, scan_call, scan_text
except ImportError:
    try:  # como módulo suelto (Docker)
        from detection import load_classifier, mask_secrets, scan_call, scan_text  # type: ignore[no-redef]
    except ImportError:
        load_classifier = None  # type: ignore[assignment]
        mask_secrets = None  # type: ignore[assignment]
        scan_call = None  # type: ignore[assignment]
        scan_text = None  # type: ignore[assignment]

# Autorización ReBAC (Fase 8, ADR-0043): enforcer en proceso, espejo
# del sidecar OpenFGA. Importación tolerante como la detección: si el
# paquete no está, el gateway arranca igual y el check de
# autorización deniega fail-closed (nunca deja pasar sin enforcer).
try:  # como paquete
    from gateway.authorization import default_enforcer as _auth_enforcer
except ImportError:
    try:  # como módulo suelto (Docker)
        from authorization import default_enforcer as _auth_enforcer  # type: ignore[no-redef]
    except ImportError:
        _auth_enforcer = None  # type: ignore[assignment]

logger = logging.getLogger("agentguard.gateway")

APP_NAME = "agentguard-prime-gateway"
APP_VERSION = os.environ.get("AGENTGUARD_VERSION", "0.1.0")

@asynccontextmanager
async def _lifespan(_app: FastAPI):
    """Ciclo de vida del gateway.

    Al arrancar avisa si el sandbox no tiene aislamiento real
    (FakeRuntime) y arranca el job de facturación en background
    (sync + reconcile cada hora, Fase 9, ADR-0044; kill-switch
    AGENTGUARD_BILLING_SCHEDULER=0); al parar cancela el job. El
    arranque del job es tolerante: si el módulo de facturación no
    está disponible, el gateway arranca igual sin él.
    """
    try:
        from gateway.banner import print_banner
    except ImportError:  # pragma: no cover - ruta alternativa (uvicorn main:app)
        from banner import print_banner  # type: ignore[no-redef]
    print_banner(APP_VERSION)
    _warn_fake_sandbox_on_startup()
    _start_billing_scheduler()
    try:
        yield
    finally:
        _stop_billing_scheduler()
        await _close_upstream_client()


def _start_billing_scheduler() -> None:
    """Arranca el job de facturación, si el módulo está disponible.

    Importación tolerante como la de auditoría: sin
    ``gateway/billing`` el gateway arranca igual y solo se avisa
    en el log (la facturación manual sigue disponible).
    """
    try:
        from gateway.billing.scheduler import start_billing_scheduler
    except ImportError:
        try:
            from billing.scheduler import start_billing_scheduler  # type: ignore[no-redef]
        except ImportError:
            logger.warning(
                "job de facturación no disponible: gateway/billing no "
                "importable; sync y reconciliación solo manuales"
            )
            return
    try:
        start_billing_scheduler()
    except Exception as exc:  # noqa: BLE001 - el arranque nunca rompe por el job
        logger.warning("no se pudo arrancar el job de facturación: %s", exc)


def _stop_billing_scheduler() -> None:
    """Cancela el job de facturación, si llegó a arrancar."""
    try:
        from gateway.billing.scheduler import stop_billing_scheduler
    except ImportError:
        try:
            from billing.scheduler import stop_billing_scheduler  # type: ignore[no-redef]
        except ImportError:
            return
    try:
        stop_billing_scheduler()
    except Exception as exc:  # noqa: BLE001 - la parada nunca rompe nada
        logger.warning("no se pudo parar el job de facturación: %s", exc)


app = FastAPI(title=APP_NAME, version=APP_VERSION, lifespan=_lifespan)


def _warn_fake_sandbox_on_startup() -> None:
    """Avisa en el arranque si el sandbox no tiene aislamiento real.

    Decisión de la Fase 4 (ADR-0011/ADR-0026), implementada en la
    Fase 5: con FakeRuntime (``AGENTGUARD_SANDBOX_RUNTIME=fake`` o
    ``auto`` sin docker en PATH) el gateway arranca igualmente — el
    laboratorio tiene que poder correr sin Docker — pero deja
    constancia clara en el log de que NO hay aislamiento real.
    Nunca falla el arranque: si resolver el runtime da error se
    registra el aviso y se sigue (el primer tools/call fallará
    fail-closed como siempre). Con el sandbox desactivado
    (``AGENTGUARD_SANDBOX=0``) no hay nada que avisar aquí: cada
    llamada por el camino legacy ya queda como ``sandbox_disabled``.
    """
    if not _sandbox_enabled():
        return
    try:
        runtime = _sandbox_module().get_runtime()
    except Exception as exc:  # noqa: BLE001 - el arranque nunca debe fallar por esto
        logger.warning("no se pudo resolver el runtime del sandbox: %s", exc)
        return
    if str(getattr(runtime, "name", "")).startswith("fake"):
        logger.warning(
            "AVISO: el gateway arranca con FakeRuntime (%s): NO hay "
            "aislamiento real (sin contenedor, sin seccomp, sin "
            "límites de cgroups, hereda la red del host); solo "
            "laboratorio/tests, nunca como aislamiento de seguridad",
            getattr(runtime, "name", "fake"),
        )

# Códigos JSON-RPC propios (fuera del rango reservado -32768..-32000).
RPC_UNAUTHORIZED = -32001
RPC_FORBIDDEN = -32003
RPC_RATE_LIMITED = -32029
RPC_UPSTREAM_ERROR = -32603
RPC_POLICY_DENIED = -32004
RPC_DETECTION_BLOCKED = -32005
RPC_AUTHORIZATION_DENIED = -32006

MOCK_TIMEOUT_SECONDS = 10.0


# ---------------------------------------------------------------------------
# Utilidades
# ---------------------------------------------------------------------------

def _mock_mcp_url() -> str:
    """URL base del mock-mcp (se lee en cada llamada, para los tests)."""
    return os.environ.get("MOCK_MCP_URL", "http://mock-mcp:8081").rstrip("/")


def _retail_mcp_url() -> str:
    """URL base del retail-mcp (se lee en cada llamada, para los tests)."""
    return os.environ.get("RETAIL_MCP_URL", "http://retail-mcp:8082").rstrip("/")


def _retail_internal_token() -> str:
    """Token interno de retail-mcp (solo lo conoce el gateway).

    Si está vacío, retail-mcp rechaza todo con 401 (fail-closed):
    el gateway lo pasa tal cual al sandbox y la llamada falla
    arriba sin ejecutar nada.
    """
    return os.environ.get("RETAIL_INTERNAL_TOKEN", "")


def _retail_mcp_host() -> str:
    """Host de RETAIL_MCP_URL, para la egress_allowlist del sandbox."""
    try:
        return urlparse(_retail_mcp_url()).hostname or ""
    except ValueError:
        return ""


# Herramientas retail: las únicas que salen del sandbox hacia
# retail-mcp (con el token interno) en vez de ejecutarse en local.
RETAIL_TOOLS = frozenset(
    {"crear_pedido", "consultar_stock", "consultar_pedido", "enviar_pedido"}
)


def _ctx_field(ctx, name: str):
    """Lee un campo del contexto de identidad (dict u objeto)."""
    if isinstance(ctx, dict):
        return ctx.get(name)
    return getattr(ctx, name, None)


def _trace_id(request: Request) -> str:
    """Trace-id de la petición: el que dejó el middleware en state.

    tracing.get_or_create_trace_id genera uno nuevo en cada llamada si
    no hay traceparent, así que el middleware lo calcula una sola vez
    y lo guarda en request.state; aquí se reutiliza.
    """
    stored = getattr(request.state, "trace_id", None)
    if stored:
        return stored
    return tracing.get_or_create_trace_id(request)


def _token_ttl_seconds() -> int:
    """TTL de los tokens de laboratorio (mismo default que tokens)."""
    try:
        return int(os.environ.get("AGENTGUARD_TOKEN_TTL_SECONDS", "900"))
    except ValueError:
        return 900


def _rpc_error(
    request_id, code: int, message: str, status: int = 200, trace_id: str = ""
) -> JSONResponse:
    """Respuesta de error JSON-RPC (con el estado HTTP que corresponde).

    El mensaje se enmascara antes de salir (Fase 10, H-A6): un error
    del upstream o del sandbox puede arrastrar un secreto en su
    texto (p. ej. "fallo interno, clave sk_live_... expuesta") y
    ningún error del gateway debe filtrarlo en claro.
    """
    return JSONResponse(
        {
            "jsonrpc": "2.0",
            "id": request_id,
            "error": {"code": code, "message": _mask_text(message)},
        },
        status_code=status,
        headers={"X-Trace-Id": trace_id} if trace_id else {},
    )


def _rpc_result(request_id, result: dict, trace_id: str = "", extra_headers: dict | None = None) -> JSONResponse:
    """Respuesta de éxito JSON-RPC."""
    headers = {"X-Trace-Id": trace_id} if trace_id else {}
    if extra_headers:
        headers.update(extra_headers)
    return JSONResponse(
        {"jsonrpc": "2.0", "id": request_id, "result": result},
        headers=headers,
    )


async def _post_to_mcp(
    url: str, payload: dict, headers: dict | None = None
) -> dict:
    """POST JSON-RPC a un servidor MCP y devuelve su JSON (lanza si falla).

    Usa el cliente HTTP compartido (:func:`_upstream_client`), con
    keep-alive: antes cada llamada construía un ``AsyncClient`` nuevo
    y eso cargaba el contexto SSL (~26 ms de CPU síncrona en el bucle
    de eventos por cliente) y abría una conexión nueva; con 2 llamadas
    upstream por petición (pin-check + ejecución) el bucle se
    bloqueaba ~50 ms por petición y el gateway se serializaba a
    ~13 rps (Fase 9/10, ADR-0051). Sin cambio de seguridad: mismo
    timeout, mismo pin-check por petición, mismas cabeceras.

    trust_env=False: la llamada es interna (gateway -> MCP en la misma
    red de Compose), así que nunca debe pasar por un proxy ni leer
    variables de entorno de proxy del host. Sin esto, un NO_PROXY con
    entradas IPv6 entre corchetes hace fallar al cliente httpx antes
    de enviar nada.
    """
    client = _upstream_client()
    response = await client.post(
        f"{url}/mcp", json=payload, headers=headers or {}
    )
    response.raise_for_status()
    return response.json()


# Cliente HTTP compartido hacia los MCP upstream (Fase 10, ADR-0051).
# Ver _upstream_client(): un solo AsyncClient con keep-alive en vez de
# uno nuevo por llamada (el coste de construirlo serializaba el
# gateway). Se recrea si cambia el bucle de eventos: los tests
# levantan un bucle por TestClient y un pool atado a otro bucle no
# sirve; en producción el bucle no cambia nunca.
_shared_upstream_client: httpx.AsyncClient | None = None
_shared_upstream_client_loop: asyncio.AbstractEventLoop | None = None
_upstream_client_lock = threading.Lock()


def _upstream_client() -> httpx.AsyncClient:
    """Cliente HTTP compartido para gateway -> mock/retail-mcp.

    Creación perezosa bajo lock; si el bucle de eventos cambió desde
    la creación (tests con varios bucles), se crea uno nuevo y el
    viejo se deja al recolector (solo ocurre en tests; en producción
    el bucle es siempre el mismo). El cliente nunca se comparte entre
    hilos: solo lo usa el bucle de eventos del gateway.
    """
    global _shared_upstream_client, _shared_upstream_client_loop
    loop = asyncio.get_running_loop()
    if (
        _shared_upstream_client is None
        or _shared_upstream_client_loop is not loop
    ):
        with _upstream_client_lock:
            if (
                _shared_upstream_client is None
                or _shared_upstream_client_loop is not loop
            ):
                _shared_upstream_client = httpx.AsyncClient(
                    timeout=MOCK_TIMEOUT_SECONDS, trust_env=False
                )
                _shared_upstream_client_loop = loop
    return _shared_upstream_client


async def _close_upstream_client() -> None:
    """Cierra el cliente HTTP compartido (al parar el gateway)."""
    global _shared_upstream_client, _shared_upstream_client_loop
    client, _shared_upstream_client, _shared_upstream_client_loop = (
        _shared_upstream_client,
        None,
        None,
    )
    if client is not None:
        await client.aclose()


async def _post_to_mock(payload: dict) -> dict:
    """POST JSON-RPC al mock-mcp (sin autenticación: es el stub de pruebas)."""
    return await _post_to_mcp(_mock_mcp_url(), payload)


async def _post_to_retail_mcp(payload: dict) -> dict:
    """POST JSON-RPC al retail-mcp con el token interno del gateway.

    retail-mcp exige el header en cada llamada (también en
    tools/list); sin token configurado responde 401 y aquí se
    traduce en _UpstreamUnavailable (fail-closed).
    """
    return await _post_to_mcp(
        _retail_mcp_url(), payload,
        headers={"X-Retail-Internal-Token": _retail_internal_token()},
    )


class _UpstreamUnavailable(Exception):
    """Ningún servidor MCP respondió o anunció la herramienta."""


async def _fetch_tool_definition(tool_name: str) -> dict | None:
    """Definición que anuncia el mock o retail-mcp para una herramienta (o None).

    Prueba primero el mock y luego retail-mcp: cada servidor anuncia
    sus propias herramientas. Si un servidor responde pero no lista
    la herramienta, se prueba con el siguiente. Si ninguno de los
    dos la lista, None (pin mismatch). Si al menos uno falló y
    ninguno la anunció, lanza _UpstreamUnavailable: sin poder
    verificar el pin, el gateway no reenvía (fail-closed).
    """
    errors: list[Exception] = []
    for post in (_post_to_mock, _post_to_retail_mcp):
        try:
            body = await post(
                {"jsonrpc": "2.0", "id": "pin-check", "method": "tools/list", "params": {}}
            )
        except (httpx.HTTPError, ValueError) as exc:
            errors.append(exc)
            continue
        tools = (body.get("result") or {}).get("tools") or []
        for definition in tools:
            if isinstance(definition, dict) and definition.get("name") == tool_name:
                return definition
    if errors:
        raise _UpstreamUnavailable(
            "ningún MCP anunció la herramienta y al menos un servidor "
            "falló: " + "; ".join(str(exc) for exc in errors)
        )
    return None


# ---------------------------------------------------------------------------
# Políticas (Fase 3): carga perezosa con caché en app.state
# ---------------------------------------------------------------------------

def _policies_dir() -> Path:
    """Directorio de políticas YAML.

    ``AGENTGUARD_POLICIES_DIR`` (por defecto "policies"). Si es
    relativo se resuelve contra la raíz del repo (el padre del
    paquete ``gateway``); si ahí no existe, contra el directorio de
    trabajo. Un valor absoluto se usa tal cual (es el caso de Docker,
    donde el compose monta ./policies en /policies).
    """
    raw = (os.environ.get("AGENTGUARD_POLICIES_DIR") or "policies").strip() or "policies"
    path = Path(raw)
    if path.is_absolute():
        return path
    repo_root = Path(__file__).resolve().parent.parent
    candidate = repo_root / path
    if candidate.is_dir():
        return candidate
    cwd_candidate = Path.cwd() / path
    if cwd_candidate.is_dir():
        return cwd_candidate
    return candidate


def _policies_mtime(directory: Path) -> float:
    """mtime más reciente del directorio y de sus YAML.

    Se usa el máximo entre el mtime del directorio (cambia al añadir
    o quitar archivos) y el de cada ``*.yaml``/``*.yml`` (cambia al
    editar un archivo en su sitio). Si el directorio no existe, 0.
    """
    try:
        newest = directory.stat().st_mtime
    except OSError:
        return 0.0
    for pattern in ("*.yaml", "*.yml"):
        for item in directory.glob(pattern):
            try:
                newest = max(newest, item.stat().st_mtime)
            except OSError:
                pass
    return newest


def _load_and_cache_policies(directory: Path) -> PolicyBundle:
    """Carga las políticas y las guarda en la caché (app.state).

    En caso de éxito reemplaza el bundle. Si la carga falla
    (PolicyError) y había un bundle válido en caché, el bundle se
    conserva y solo se actualiza el mtime guardado: el estado roto
    queda marcado como visto para que la siguiente evaluación use el
    bundle viejo válido en vez de quedarse sin políticas (ver
    ADR-0024). Si no había bundle, no se toca la caché. En ambos
    casos se relanza la excepción: quien llama decide (el endpoint
    /mcp deniega esa llamada fail-closed; /policies/reload responde
    500).
    """
    try:
        bundle = load_policies(directory)
    except PolicyError:
        if getattr(app.state, "policy_bundle", None) is not None:
            app.state.policy_dir = str(directory)
            app.state.policy_mtime = _policies_mtime(directory)
        raise
    app.state.policy_bundle = bundle
    app.state.policy_dir = str(directory)
    app.state.policy_mtime = _policies_mtime(directory)
    return bundle


def _get_policy_bundle() -> PolicyBundle:
    """Bundle en caché; recarga si cambia el directorio o su mtime.

    Lanza PolicyError si la carga falla (el llamador aplica
    fail-closed). La clave de caché es el directorio resuelto: si
    cambia AGENTGUARD_POLICIES_DIR se recarga aunque el mtime
    coincida.
    """
    directory = _policies_dir()
    cached = getattr(app.state, "policy_bundle", None)
    if (
        cached is not None
        and getattr(app.state, "policy_dir", None) == str(directory)
        and getattr(app.state, "policy_mtime", None) == _policies_mtime(directory)
    ):
        return cached
    return _load_and_cache_policies(directory)


def _reset_policy_cache() -> None:
    """Vacía la caché de políticas (solo para tests)."""
    for attr in ("policy_bundle", "policy_dir", "policy_mtime"):
        if hasattr(app.state, attr):
            delattr(app.state, attr)


def _tenant_mode(bundle: PolicyBundle, tenant: str) -> str:
    """Modo de un tenant: override en memoria, o el de su archivo, o AGENTGUARD_MODE.

    El override de ``POST /policies/mode`` (``gateway.mode``) manda
    sobre el YAML; el YAML sigue siendo la fuente de verdad en el
    arranque. El evaluador no ramifica por modo (ADR-0024): es el
    gateway quien decide si la decisión se aplica o solo se observa.
    Cualquier valor distinto de "enforce" se trata como "observe".
    """
    override = mode.get_override(tenant)
    if override is not None:
        return override
    policy = bundle.files.get(tenant)
    if policy is not None:
        return policy.mode
    return (
        "enforce"
        if os.environ.get("AGENTGUARD_MODE", "observe").strip().lower() == "enforce"
        else "observe"
    )


def _policy_resource(tool_name: str, params: dict) -> str:
    """Recurso que se evalúa: el path de read_file, "*" en lo demás."""
    if tool_name != "read_file":
        return "*"
    arguments = params.get("arguments") if isinstance(params, dict) else None
    if not isinstance(arguments, dict):
        return "*"
    path = arguments.get("path", "*")
    return path if isinstance(path, str) else "*"


def _authorization_check(agent_id: str, action: str, resource: str, tenant: str) -> bool | None:
    """Check ReBAC contra el enforcer en proceso (espejo de OpenFGA).

    Devuelve True si permite, False si deniega (denegación
    explícita del enforcer) y None si el enforcer no responde o no
    existe (indisponibilidad). FAIL-CLOSED: el None lo trata el
    llamador denegando siempre, también en modo observe (Fase 9,
    ADR-0043); solo el False explícito se observa en modo observe.
    """
    if _auth_enforcer is None:
        logger.warning(
            "enforcer de autorización no disponible; denegando (fail-closed)"
        )
        return None
    try:
        return bool(_auth_enforcer.check(agent_id, action, resource, tenant))
    except Exception as exc:  # noqa: BLE001 - fail-closed a propósito
        logger.warning(
            "check de autorización falló, denegando (fail-closed): %s", exc
        )
        return None


# ---------------------------------------------------------------------------
# Detección en capas (Fase 6)
# ---------------------------------------------------------------------------

def _detection_enabled() -> bool:
    """Detección activa salvo AGENTGUARD_DETECTION=0 (kill-switch).

    Con el kill-switch la detección se salta entera y se deja
    constancia con ``detection_disabled`` solo en el log de
    observación (no en el ledger).
    """
    return os.environ.get("AGENTGUARD_DETECTION", "1").strip() != "0"


def _detection_available() -> bool:
    """True si el paquete de detección está importado."""
    return (
        scan_call is not None
        and scan_text is not None
        and mask_secrets is not None
    )


_CLASSIFIER_UNSET = object()
_classifier = _CLASSIFIER_UNSET


def _get_classifier():
    """Clasificador ML de la detección, cargado una sola vez.

    Si la carga falla (sin modelo, sin dependencias), se devuelve
    None y se sigue: la detección determinista (regex, secretos,
    esquema) no depende de él.
    """
    global _classifier
    if _classifier is _CLASSIFIER_UNSET:
        try:
            _classifier = (
                load_classifier() if load_classifier is not None else None
            )
        except Exception as exc:  # noqa: BLE001 - el clasificador es opcional
            logger.warning(
                "no se pudo cargar el clasificador de detección: %s; "
                "se sigue con la detección determinista",
                exc,
            )
            _classifier = None
    return _classifier


def _reset_classifier() -> None:
    """Olvida el clasificador cargado (solo para tests)."""
    global _classifier
    _classifier = _CLASSIFIER_UNSET


def _mask_text(text: str) -> str:
    """Enmascara secretos en un texto libre (Fase 10, H-A6).

    Devuelve el texto tal cual si la detección no está disponible
    o el enmascarado falla: nunca rompe la respuesta por enmascarar.
    """
    if mask_secrets is None:
        return text
    try:
        return mask_secrets(text)
    except Exception:  # noqa: BLE001 - ver docstring
        return text


def _finding_reason(finding) -> str:
    """Razón legible y ENMASCARADA de un hallazgo, para log y ledger.

    Formato: ``"<capa> <patrón> conf=<confianza>: <mensaje>"``. El
    mensaje del hallazgo ya viene enmascarado por el paquete de
    detección (sin secretos); aquí nunca se vuelcan los argumentos
    de la llamada.
    """
    return (
        f"{finding.layer} {finding.pattern_id} "
        f"conf={finding.confidence}: {finding.message}"
    )


def _detection_summary(scan_result) -> str:
    """Resumen enmascarado de los hallazgos, para el error -32005."""
    return "; ".join(_finding_reason(f) for f in scan_result.findings)


def _scan_tool_call(tool_name: str, arguments: dict, tenant: str, agent_id: str):
    """Escanea una llamada con la detección en capas.

    Pasa el inputSchema registrado de la herramienta para que la
    capa de esquema valide los tipos de los argumentos. Devuelve el
    ScanResult, o None si la detección no está disponible (paquete
    sin instalar) o el escaneo falló: en ambos casos se avisa en el
    log y el llamador sigue sin escanear (fail-open; el bloqueo
    fail-closed queda para pin, política y sandbox).
    """
    if not _detection_available():
        logger.warning(
            "paquete gateway/detection no disponible: la llamada a %s "
            "se ejecuta sin escanear (solo laboratorio)",
            tool_name,
        )
        return None
    definition = registry.get_tool(tenant, agent_id, tool_name)
    input_schema = definition.get("inputSchema") if definition else None
    try:
        return scan_call(
            tool_name, arguments, input_schema=input_schema,
            classifier=_get_classifier(),
        )
    except Exception as exc:  # noqa: BLE001 - ver docstring
        logger.warning("el escaneo de %s falló: %s", tool_name, exc)
        return None


class _ResultDetectionBlocked(Exception):
    """El resultado trae un hallazgo bloqueante en modo enforce (Fase 10, H-A1)."""


def _scan_tool_result(
    response: dict, trace_id: str, tenant: str, agent_id: str, tool_name: str,
    mode: str = "observe",
) -> dict:
    """Escanea el resultado de la herramienta y enmascara secretos.

    Se escanean el ``result`` Y el mensaje de ``error`` (Fase 10,
    H-A6): antes solo se escaneaba ``result`` y un error del
    upstream con un secreto pasaba en claro. TODOS los hallazgos
    se registran como DETECTION_FLAGGED (Fase 10, H-A1): antes
    solo se registraban los de la capa ``secrets`` y los de
    ``regex`` — p. ej. una inyección indirecta en el contenido
    devuelto — se descartaban en silencio.

    En modo observe el resultado (enmascarado) se devuelve igual:
    solo se registra. En modo enforce, un hallazgo bloqueante en
    el resultado — inyección o secreto — lanza
    ``_ResultDetectionBlocked`` y el llamador devuelve -32005 sin
    entregar el contenido envenenado, igual que en los argumentos.
    La respuesta devuelta — y la guardada en idempotencia — es la
    versión enmascarada. Si la detección está desactivada o no
    disponible, o el escaneo falla, devuelve la respuesta tal cual.
    """
    if not _detection_enabled() or not _detection_available():
        return response
    texts: list[tuple[str, str]] = []
    result = response.get("result")
    if result is not None:
        try:
            texts.append(("result", json.dumps(result, ensure_ascii=False)))
        except (TypeError, ValueError):
            pass
    error = response.get("error")
    if isinstance(error, dict) and isinstance(error.get("message"), str):
        texts.append(("error", error["message"]))
    if not texts:
        return response
    findings = []
    for _key, text in texts:
        try:
            scan_result = scan_text(text, classifier=_get_classifier())
        except Exception as exc:  # noqa: BLE001 - el escaneo nunca rompe la respuesta
            logger.warning(
                "el escaneo del resultado de %s falló: %s", tool_name, exc
            )
            continue
        findings.extend(scan_result.findings)
    for finding in findings:
        observe.record_decision(
            trace_id, tenant, agent_id, tool_name,
            observe.DETECTION_FLAGGED, _finding_reason(finding),
        )
    blocking = [f for f in findings if f.blocking]
    if mode == "enforce" and blocking:
        raise _ResultDetectionBlocked(
            "; ".join(_finding_reason(f) for f in blocking)
        )
    masked_response = dict(response)
    for key, text in texts:
        try:
            masked_text = mask_secrets(text)
        except Exception as exc:  # noqa: BLE001 - ver arriba
            logger.warning(
                "el enmascarado del resultado de %s falló: %s", tool_name, exc
            )
            return response
        if masked_text == text:
            continue
        if key == "result":
            try:
                masked_response["result"] = json.loads(masked_text)
            except ValueError:
                logger.warning(
                    "el resultado enmascarado de %s no es JSON válido", tool_name
                )
                return response
        else:  # error: solo el mensaje, el código se conserva
            masked_error = dict(response["error"])
            masked_error["message"] = masked_text
            masked_response["error"] = masked_error
    return masked_response


# ---------------------------------------------------------------------------
# Sandbox (Fase 4): ejecución efímera de la llamada aprobada
# ---------------------------------------------------------------------------

class _SandboxBlocked(Exception):
    """El sandbox bloqueó la llamada (p. ej. path fuera del perímetro)."""


class _SandboxTimeout(Exception):
    """La ejecución en el sandbox superó su timeout."""


class _SandboxFailed(Exception):
    """El sandbox falló (error interno o salida que no es el contrato)."""


class _SandboxForbidden(Exception):
    """retail-mcp denegó el acceso (401): tenant no autorizado.

    Es la denegación cross-tenant de retail (Fase 9): el gateway
    la devuelve como 403 limpio, no como -32603.
    """


def _is_retail_unauthorized(exc: Exception) -> bool:
    """True si el error del sandbox es un 401 de retail-mcp.

    El runner reenvía tal cual el error JSON-RPC de retail-mcp
    (código -32001) y ``result_dict()`` lo convierte en
    ``SandboxError("sandbox error -32001: unauthorized:
    X-Retail-Tenant ...")``. Solo ese caso —denegación de acceso
    por tenant— es un 403 limpio; cualquier otro error del sandbox
    sigue siendo ``_SandboxFailed`` (-32603). El 401 por falta de
    token interno no trae ``X-Retail-Tenant`` y no entra aquí: es
    un error de configuración del gateway, no una denegación
    cross-tenant.
    """
    message = str(exc)
    return "sandbox error -32001:" in message and "X-Retail-Tenant" in message


def _sandbox_module():
    """Módulo del sandbox: ``gateway.sandbox`` como paquete, o ``sandbox`` suelto.

    La importación es perezosa para que el gateway arranque aunque el
    paquete aún no esté instalado: si no existe, ``_sandbox_enabled``
    cae al entorno y ``_execute_in_sandbox`` falla fail-closed con
    -32603. Los tests inyectan un doble en ``sys.modules`` con el
    mismo nombre (ver ``tests/sandbox_fake.py``).
    """
    try:
        import gateway.sandbox as sandbox_module
    except ImportError:
        import sandbox as sandbox_module  # type: ignore[no-redef]
    return sandbox_module


def _sandbox_enabled() -> bool:
    """Sandbox activo salvo AGENTGUARD_SANDBOX=0.

    Si el paquete expone ``sandbox_enabled()``, manda su lectura; si
    no, se lee la variable de entorno directamente (mismo default: 1).
    """
    try:
        sandbox_module = _sandbox_module()
    except ImportError:
        return os.environ.get("AGENTGUARD_SANDBOX", "1").strip() != "0"
    enabled = getattr(sandbox_module, "sandbox_enabled", None)
    if enabled is None:
        return os.environ.get("AGENTGUARD_SANDBOX", "1").strip() != "0"
    if callable(enabled):
        return bool(enabled())
    return bool(enabled)


def _sandbox_timeout_seconds() -> float:
    """Timeout de ejecución en el sandbox (AGENTGUARD_SANDBOX_TIMEOUT_SECONDS, 10 s)."""
    try:
        return float(os.environ.get("AGENTGUARD_SANDBOX_TIMEOUT_SECONDS", "10"))
    except ValueError:
        return 10.0


def _sandbox_cpu() -> float:
    """Límite de CPU del sandbox (AGENTGUARD_SANDBOX_CPUS, 0.5)."""
    try:
        return float(os.environ.get("AGENTGUARD_SANDBOX_CPUS", "0.5"))
    except ValueError:
        return 0.5


def _sandbox_memory_mb() -> int:
    """Límite de memoria del sandbox en MB (AGENTGUARD_SANDBOX_MEMORY_MB, 256)."""
    try:
        return int(os.environ.get("AGENTGUARD_SANDBOX_MEMORY_MB", "256"))
    except ValueError:
        return 256


def _sandbox_egress_allowlist() -> list[str]:
    """Hosts a los que el sandbox puede salir (AGENTGUARD_SANDBOX_EGRESS_ALLOWLIST, coma).

    Vacío por defecto: el sandbox no tiene salida de red.
    """
    raw = os.environ.get("AGENTGUARD_SANDBOX_EGRESS_ALLOWLIST", "")
    return [host.strip() for host in raw.split(",") if host.strip()]


async def _execute_in_sandbox(
    tool_name: str,
    arguments: dict,
    tenant: str,
    agent_id: str,
    trace_id: str,
    request_id,
) -> dict:
    """Ejecuta una llamada aprobada en su sandbox efímero.

    Construye el ``SandboxSpec`` (herramienta, argumentos, tenant,
    agente, trace-id; límites y egress por entorno; credenciales
    solo para herramientas retail: el token interno de retail-mcp
    viaja como variable de entorno dentro del sandbox y el host de
    retail-mcp se añade a la egress_allowlist del spec) y lo corre
    con el runtime síncrono en ``asyncio.to_thread``. Devuelve la respuesta
    JSON-RPC completa (``{"jsonrpc": "2.0", "id": ..., "result": ...}``)
    con el ``result`` que el sandbox imprimió en stdout (el
    ``result_dict()`` del ``SandboxResult`` ya devuelve el ``result``
    en sí, no el ``{"result": ...}`` entero).

    Errores (el llamador los traduce a JSON-RPC):
    - ``SandboxBlocked`` -> ``_SandboxBlocked`` (-32602).
    - ``SandboxTimeout`` o ``result.timed_out`` -> ``_SandboxTimeout`` (-32603).
    - ``SandboxError``, exit code != 0 o stdout que no es
      ``{"result": ...}`` -> ``_SandboxFailed`` (-32603).
    ``result_dict()`` ya lanza ``SandboxBlocked``/``SandboxTimeout``/
    ``SandboxError`` por sí mismo; aquí se recogen para registrar la
    decisión correspondiente antes de traducir.
    """
    sandbox_module = _sandbox_module()
    credentials: dict[str, str] = {}
    egress_allowlist = _sandbox_egress_allowlist()
    if tool_name in RETAIL_TOOLS:
        # Solo las herramientas retail salen del sandbox: el runner
        # llama a retail-mcp por HTTP con el token interno (que
        # viaja SOLO como variable de entorno dentro del sandbox,
        # nunca en el comando ni en los logs) y el host de
        # retail-mcp entra en la egress_allowlist del spec. El
        # resto de herramientas sigue con credentials vacío.
        credentials = {"RETAIL_INTERNAL_TOKEN": _retail_internal_token()}
        retail_host = _retail_mcp_host()
        if retail_host and retail_host not in egress_allowlist:
            egress_allowlist = [*egress_allowlist, retail_host]
    spec = sandbox_module.SandboxSpec(
        tool=tool_name,
        arguments=dict(arguments),
        tenant=tenant,
        agent_id=agent_id,
        trace_id=trace_id,
        timeout_seconds=_sandbox_timeout_seconds(),
        cpu=_sandbox_cpu(),
        memory_mb=_sandbox_memory_mb(),
        egress_allowlist=egress_allowlist,
        credentials=credentials,
    )
    try:
        result = await asyncio.to_thread(sandbox_module.get_runtime().run, spec)
    except sandbox_module.SandboxBlocked as exc:
        reason = (
            getattr(exc, "blocked_reason", None) or str(exc) or "bloqueado por el sandbox"
        )
        observe.record_decision(
            trace_id, tenant, agent_id, tool_name,
            observe.SANDBOX_BLOCKED, reason,
        )
        raise _SandboxBlocked(reason) from exc
    except sandbox_module.SandboxTimeout as exc:
        observe.record_decision(
            trace_id, tenant, agent_id, tool_name,
            observe.SANDBOX_TIMEOUT, str(exc) or "sandbox timeout",
        )
        raise _SandboxTimeout("sandbox timeout") from exc
    except sandbox_module.SandboxError as exc:
        logger.warning("error del sandbox en %s: %s", tool_name, exc)
        if _is_retail_unauthorized(exc):
            raise _SandboxForbidden(str(exc) or "sandbox error") from exc
        raise _SandboxFailed(str(exc) or "sandbox error") from exc
    if getattr(result, "timed_out", False):
        observe.record_decision(
            trace_id, tenant, agent_id, tool_name,
            observe.SANDBOX_TIMEOUT, "sandbox timeout",
        )
        raise _SandboxTimeout("sandbox timeout")
    if getattr(result, "exit_code", 0) != 0:
        stderr = (getattr(result, "stderr", "") or "").strip()
        raise _SandboxFailed(
            f"exit code {result.exit_code}" + (f": {stderr}" if stderr else "")
        )
    try:
        tool_result = result.result_dict()
    except sandbox_module.SandboxBlocked as exc:
        reason = (
            getattr(exc, "blocked_reason", None) or str(exc) or "bloqueado por el sandbox"
        )
        observe.record_decision(
            trace_id, tenant, agent_id, tool_name,
            observe.SANDBOX_BLOCKED, reason,
        )
        raise _SandboxBlocked(reason) from exc
    except sandbox_module.SandboxTimeout as exc:
        observe.record_decision(
            trace_id, tenant, agent_id, tool_name,
            observe.SANDBOX_TIMEOUT, str(exc) or "sandbox timeout",
        )
        raise _SandboxTimeout("sandbox timeout") from exc
    except sandbox_module.SandboxError as exc:
        logger.warning("error del sandbox en %s: %s", tool_name, exc)
        if _is_retail_unauthorized(exc):
            raise _SandboxForbidden(str(exc) or "sandbox error") from exc
        raise _SandboxFailed(str(exc) or "sandbox error") from exc
    if not isinstance(tool_result, dict):
        raise _SandboxFailed("el sandbox no devolvió un 'result' objeto")
    observe.record_decision(
        trace_id, tenant, agent_id, tool_name,
        observe.SANDBOX_EXECUTED,
        f"sandbox: exit_code={result.exit_code} "
        f"duration={getattr(result, 'duration_seconds', 0)}s",
    )
    return {"jsonrpc": "2.0", "id": request_id, "result": tool_result}


# ---------------------------------------------------------------------------
# Middleware: contexto de tenant por petición (Fase 8, ADR-0041)
# ---------------------------------------------------------------------------
# Se registra ANTES que trace_id_middleware en el archivo, así que
# FastAPI lo ejecuta DESPUÉS que él (orden inverso al registro) y
# puede leer el trace-id que dejó en request.state. Fija el
# TenantContext (tenant del JWT verificado) para toda la petición;
# si la petición no autentica, no fija nada y el endpoint devuelve
# su propio 401/403.

@app.middleware("http")
async def tenant_context_middleware(request: Request, call_next):
    return await tenant_context.tenant_context_middleware(request, call_next)


# ---------------------------------------------------------------------------
# Middleware: trace-id en cada respuesta
# ---------------------------------------------------------------------------

@app.middleware("http")
async def trace_id_middleware(request: Request, call_next):
    trace_id = tracing.get_or_create_trace_id(request)
    request.state.trace_id = trace_id
    response = await call_next(request)
    response.headers["X-Trace-Id"] = trace_id
    return response


# ---------------------------------------------------------------------------
# Observabilidad (Fase 9, ADR-0014/ADR-0049): logs JSON, middleware
# OTel + GET /metrics y envoltorio de observe (decisiones y
# facturación). Va AQUÍ, tras registrar los middlewares de arriba,
# y no junto a `app = FastAPI(...)`: Starlette ejecuta primero el
# ÚLTIMO middleware registrado, así que install() debe ser la
# última llamada de registro para que el middleware de
# observabilidad sea el MÁS externo — si quedara por dentro, el
# span de servidor no sería el padre de ``tenant.resolve`` ni de
# las etapas, y ``X-Trace-Id`` no coincidiría con el span cuando
# no viene traceparent. install() es idempotente y reenlazable:
# si los tests instalan de nuevo con otro registro, el middleware
# y el envoltorio se reenlazan sin duplicar nada (ver
# gateway/observability/middleware.py). La importación es
# tolerante como las demás de este archivo: sin el paquete, el
# gateway arranca igual sin observabilidad (solo laboratorio).
# ---------------------------------------------------------------------------

try:  # como paquete: `uvicorn gateway.main:app` / tests
    from gateway.observability import install, setup_logging
except ImportError:  # como módulo suelto: `uvicorn main:app` (Docker)
    try:
        from observability import install, setup_logging  # type: ignore[no-redef]
    except ImportError:
        install = None  # type: ignore[assignment]
        setup_logging = None  # type: ignore[assignment]

if setup_logging is not None:
    setup_logging()
if install is not None:
    install(app)
else:  # pragma: no cover - sin paquete de observabilidad
    logger.warning(
        "observabilidad no disponible: gateway/observability no "
        "importable; el gateway arranca sin /metrics ni trazas"
    )


# ---------------------------------------------------------------------------
# Endpoints básicos (Fase 1)
# ---------------------------------------------------------------------------

@app.get("/health")
def health() -> dict:
    """Liveness probe: el servicio está arriba y responde."""
    return {"status": "ok"}


@app.get("/version")
def version() -> dict:
    """Versión del gateway y del proyecto."""
    return {"service": APP_NAME, "version": APP_VERSION}


# ---------------------------------------------------------------------------
# Emisor de tokens de laboratorio (SOLO laboratorio, no producción)
# ---------------------------------------------------------------------------

class TokenRequest(BaseModel):
    agent_id: str
    tenant: str
    resource: str | None = None
    scopes: list[str] | None = None
    role: str | None = None


@app.post("/auth/token")
def issue_lab_token(request: Request, body: TokenRequest) -> dict:
    """Emite un token de laboratorio para un agente.

    Solo activo si AGENTGUARD_LAB_ISSUER=1 (por defecto). En producción
    esto lo hace un IdP real; este endpoint no debe desplegarse así.
    Sin resource explícito el token va dirigido al propio gateway.
    El rol RBAC (owner/admin/member, ADR-0042) va en ``role``; sin
    él el token es de ``member``. Un rol desconocido es 400.
    La emisión queda en el ledger como ``token_issued`` (con el
    agent_id y el tenant del body, nunca el token).
    """
    if os.environ.get("AGENTGUARD_LAB_ISSUER", "1") != "1":
        raise HTTPException(status_code=404, detail="Emisor de laboratorio desactivado")
    ttl = _token_ttl_seconds()
    try:
        token = tokens.issue_token(
            agent_id=body.agent_id,
            tenant=body.tenant,
            resource=body.resource or "agentguard-gateway",
            scopes=body.scopes or [],
            ttl_seconds=ttl,
            role=body.role or tokens.DEFAULT_ROLE,
        )
    except tokens.TokenError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    observe.audit_append(
        body.tenant, body.agent_id, "auth/token",
        observe.TOKEN_ISSUED, trace_id=_trace_id(request),
    )
    return {"access_token": token, "token_type": "Bearer", "expires_in": ttl}


# ---------------------------------------------------------------------------
# Listado de herramientas permitidas
# ---------------------------------------------------------------------------

@app.get("/tools")
def list_allowed_tools(request: Request) -> dict:
    """Herramientas permitidas para el tenant+agente del token."""
    ctx = identity.authenticate(request)
    tenant = _ctx_field(ctx, "tenant")
    agent_id = _ctx_field(ctx, "agent_id")
    return {"tools": registry.list_tools(tenant, agent_id)}


# ---------------------------------------------------------------------------
# Aprobaciones humanas y políticas (Fase 3)
# ---------------------------------------------------------------------------

def _is_admin(ctx) -> bool:
    """True si la identidad trae el rol admin u owner (ADR-0042).

    Delega en ``rbac.is_admin``: vale el rol ``admin``/``owner`` del
    token y, como alias de transición, el scope ``admin`` heredado
    de la Fase 3 (el scope nunca equivale a ``owner``).
    """
    return rbac.is_admin(ctx)


def _require_approver(ctx, approval_tenant: str) -> None:
    """Solo un admin del mismo tenant de la aprobación puede decidir.

    403 si quien llama no tiene el rol admin o su tenant difiere del
    de la aprobación (ADR-0023). Honestidad del laboratorio: el
    emisor de laboratorio acepta scopes arbitrarios, así que el rol
    admin solo es fuerte con un IdP real en producción.
    """
    if not _is_admin(ctx) or _ctx_field(ctx, "tenant") != approval_tenant:
        raise HTTPException(
            status_code=403,
            detail="solo un admin del mismo tenant puede decidir sobre esta aprobación",
        )


@app.post("/approvals/{approval_id}/approve")
def approve_approval(request: Request, approval_id: str) -> dict:
    """Aprueba una aprobación pendiente (200) o 404/403/409.

    404 si no existe; 403 si quien llama no es admin del mismo
    tenant de la aprobación; 409 si ya no está pendiente (ya
    aprobada, rechazada o ejecutada).
    """
    ctx = identity.authenticate(request)
    approval = approvals.get(approval_id)
    if approval is None:
        raise HTTPException(status_code=404, detail="aprobación no encontrada")
    _require_approver(ctx, approval.tenant)
    updated = approvals.approve(approval_id)
    if updated is None:
        raise HTTPException(
            status_code=409, detail="la aprobación ya no está pendiente"
        )
    observe.audit_append(
        approval.tenant, _ctx_field(ctx, "agent_id"),
        f"approvals/{approval_id}", observe.APPROVAL_APPROVED,
        reason=f"aprobada por {_ctx_field(ctx, 'agent_id')}",
        trace_id=_trace_id(request),
    )
    return updated.to_dict()


@app.post("/approvals/{approval_id}/reject")
def reject_approval(request: Request, approval_id: str) -> dict:
    """Rechaza una aprobación pendiente (200) o 404/403/409.

    Mismas reglas que approve: admin del mismo tenant; 404 si no
    existe; 409 si ya no está pendiente.
    """
    ctx = identity.authenticate(request)
    approval = approvals.get(approval_id)
    if approval is None:
        raise HTTPException(status_code=404, detail="aprobación no encontrada")
    _require_approver(ctx, approval.tenant)
    updated = approvals.reject(approval_id)
    if updated is None:
        raise HTTPException(
            status_code=409, detail="la aprobación ya no está pendiente"
        )
    observe.audit_append(
        approval.tenant, _ctx_field(ctx, "agent_id"),
        f"approvals/{approval_id}", observe.APPROVAL_REJECTED,
        reason=f"rechazada por {_ctx_field(ctx, 'agent_id')}",
        trace_id=_trace_id(request),
    )
    return updated.to_dict()


@app.get("/approvals")
def list_approvals(request: Request, tenant: str | None = None) -> dict:
    """Aprobaciones pendientes del tenant del llamador.

    Siempre filtradas al tenant del JWT: un admin de A no ve las
    aprobaciones de B ni siquiera pasando ``?tenant=B`` (antes lo
    hacía: el parámetro se pasaba tal cual a ``list_pending`` y un
    admin veía todos los tenants; hueco de aislamiento, Fase 8,
    ADR-0046). Si ``?tenant=`` difiere del tenant del llamador, la
    lista sale vacía; sin parámetro, solo las del propio tenant.
    """
    ctx = identity.authenticate(request)
    caller_tenant = _ctx_field(ctx, "tenant")
    if tenant is not None and tenant != caller_tenant:
        return {"approvals": []}
    return {"approvals": [a.to_dict() for a in approvals.list_pending(caller_tenant)]}


@app.get("/approvals/{approval_id}")
def get_approval(request: Request, approval_id: str) -> dict:
    """Una aprobación por id, o 404; 403 si es de otro tenant.

    El tenant de la aprobación debe coincidir con el del llamador;
    un admin del mismo tenant la ve igual que cualquier identidad de
    ese tenant. El rol admin no abre tenants ajenos.
    """
    ctx = identity.authenticate(request)
    approval = approvals.get(approval_id)
    if approval is None:
        raise HTTPException(status_code=404, detail="aprobación no encontrada")
    if approval.tenant != _ctx_field(ctx, "tenant"):
        raise HTTPException(
            status_code=403, detail="la aprobación pertenece a otro tenant"
        )
    return approval.to_dict()


@app.post("/policies/simulate")
async def simulate_policy(request: Request) -> dict:
    """Simula una decisión de política sin ejecutar nada.

    Body: tenant, agent_id, roles (opcional, []), tool,
    resource (opcional, "*"). 400 si falta tenant, agent_id o tool;
    500 si las políticas no se pueden cargar. El tenant del JWT
    manda siempre (Fase 9, ADR-0046): un tenant distinto en el
    cuerpo es 403, aunque solo devuelva un veredicto simulado.
    """
    ctx = identity.authenticate(request)
    caller_tenant = _ctx_field(ctx, "tenant")
    try:
        body = await request.json()
    except Exception:
        raise HTTPException(status_code=400, detail="cuerpo JSON inválido") from None
    if not isinstance(body, dict):
        raise HTTPException(status_code=400, detail="el cuerpo debe ser un objeto JSON")
    tenant = body.get("tenant")
    agent_id = body.get("agent_id")
    tool = body.get("tool")
    roles = body.get("roles", [])
    resource = body.get("resource", "*")
    if not tenant or not agent_id or not tool:
        raise HTTPException(
            status_code=400,
            detail="faltan campos: tenant, agent_id y tool son obligatorios",
        )
    if tenant != caller_tenant:
        raise HTTPException(
            status_code=403,
            detail="el tenant del JWT manda: no se puede simular para otro tenant",
        )
    if not isinstance(roles, list) or not isinstance(resource, str):
        raise HTTPException(
            status_code=400, detail="roles debe ser una lista y resource un texto"
        )
    try:
        bundle = _get_policy_bundle()
    except PolicyError as exc:
        raise HTTPException(
            status_code=500, detail=f"policy load failed: {exc}"
        ) from exc
    decision = evaluate(bundle, tenant, agent_id, roles, tool, resource)
    return {
        "verdict": decision.verdict,
        "rule_id": decision.rule_id,
        "reason": decision.reason,
        "mode": _tenant_mode(bundle, tenant),
    }


@app.post("/policies/reload")
def reload_policies(request: Request) -> dict:
    """Fuerza la recarga del bundle de políticas.

    Solo un admin u owner del tenant puede recargarla (Fase 10,
    H-1): recargar es una acción administrativa GLOBAL — afecta a
    todos los tenants y enumera sus nombres —, así que un member
    recibe 403. 200 {"reloaded": true, "tenants": [...]} si la
    carga funciona. 500 si falla: el bundle en caché se conserva
    y la siguiente evaluación usa el bundle viejo válido (ADR-0024).
    Ambos casos quedan en el ledger (``policy_reloaded`` /
    ``policy_reload_failed``).
    """
    ctx = identity.authenticate(request)
    if not _is_admin(ctx):
        raise HTTPException(
            status_code=403,
            detail="solo un admin u owner puede recargar las políticas",
        )
    try:
        bundle = _load_and_cache_policies(_policies_dir())
    except PolicyError as exc:
        observe.audit_append(
            _ctx_field(ctx, "tenant"), _ctx_field(ctx, "agent_id"),
            "policies/reload", observe.POLICY_RELOAD_FAILED,
            reason=str(exc), trace_id=_trace_id(request),
        )
        raise HTTPException(
            status_code=500, detail=f"policy reload failed: {exc}"
        ) from exc
    observe.audit_append(
        _ctx_field(ctx, "tenant"), _ctx_field(ctx, "agent_id"),
        "policies/reload", observe.POLICY_RELOADED,
        reason=f"tenants: {', '.join(sorted(bundle.files))}",
        trace_id=_trace_id(request),
    )
    return {"reloaded": True, "tenants": sorted(bundle.files)}


@app.post("/policies/mode")
async def set_policy_mode(request: Request) -> dict:
    """Cambia el modo de un tenant en tiempo de ejecución (override en memoria).

    Body: ``{"tenant": str, "mode": "observe"|"enforce"}``. El YAML
    sigue siendo la fuente de verdad en el arranque; el cambio por
    endpoint no toca archivos y se pierde al reiniciar (ADR-0024).
    Solo un admin del mismo tenant puede cambiarlo (403 si no).
    400 si falta tenant o el modo no es observe/enforce. El cambio
    queda registrado en el log de observación como ``mode_changed``
    con el actor.
    """
    ctx = identity.authenticate(request)
    try:
        body = await request.json()
    except Exception:
        raise HTTPException(status_code=400, detail="cuerpo JSON inválido") from None
    if not isinstance(body, dict):
        raise HTTPException(status_code=400, detail="el cuerpo debe ser un objeto JSON")
    tenant = body.get("tenant")
    new_mode = body.get("mode")
    if not tenant or not isinstance(tenant, str):
        raise HTTPException(status_code=400, detail="falta tenant")
    if new_mode not in mode.VALID_MODES:
        raise HTTPException(
            status_code=400, detail="mode debe ser 'observe' o 'enforce'"
        )
    if not _is_admin(ctx) or _ctx_field(ctx, "tenant") != tenant:
        raise HTTPException(
            status_code=403,
            detail="solo un admin del mismo tenant puede cambiar el modo",
        )
    mode.set_mode(tenant, new_mode)
    observe.record_decision(
        _trace_id(request), tenant, _ctx_field(ctx, "agent_id"),
        "policies/mode", observe.MODE_CHANGED,
        f"modo cambiado a {new_mode} por {_ctx_field(ctx, 'agent_id')}",
    )
    return {"tenant": tenant, "mode": new_mode, "source": "override"}


@app.get("/policies/mode")
def get_policy_mode(request: Request, tenant: str | None = None) -> dict:
    """Modo efectivo de un tenant: override si existe, si no el del YAML, si no AGENTGUARD_MODE.

    400 si falta ``?tenant=``; 403 si ``?tenant=`` difiere del
    tenant del JWT (Fase 9, ADR-0046): el tenant del JWT manda
    siempre, aunque solo se devuelva el modo; 500 si las políticas
    no se pueden cargar y no hay override (el override no necesita
    el bundle).
    """
    ctx = identity.authenticate(request)
    caller_tenant = _ctx_field(ctx, "tenant")
    if not tenant:
        raise HTTPException(status_code=400, detail="falta ?tenant=")
    if tenant != caller_tenant:
        raise HTTPException(
            status_code=403,
            detail="el tenant del JWT manda: no se puede consultar el modo de otro tenant",
        )
    override = mode.get_override(tenant)
    if override is not None:
        return {"tenant": tenant, "mode": override, "source": "override"}
    try:
        bundle = _get_policy_bundle()
    except PolicyError as exc:
        raise HTTPException(
            status_code=500, detail=f"policy load failed: {exc}"
        ) from exc
    return {
        "tenant": tenant,
        "mode": _tenant_mode(bundle, tenant),
        "source": "yaml" if tenant in bundle.files else "default",
    }


# ---------------------------------------------------------------------------
# Endpoint JSON-RPC del gateway
# ---------------------------------------------------------------------------

@app.post("/mcp")
async def mcp_gateway(request: Request) -> JSONResponse:
    """Punto de entrada único a las herramientas MCP (JSON-RPC 2.0)."""
    trace_id = _trace_id(request)

    try:
        body = await request.json()
    except Exception:
        return _rpc_error(None, -32700, "Parse error", status=400, trace_id=trace_id)
    if not isinstance(body, dict) or "method" not in body:
        request_id = body.get("id") if isinstance(body, dict) else None
        return _rpc_error(request_id, -32600, "Invalid Request", status=400, trace_id=trace_id)

    request_id = body.get("id")
    method = body.get("method")

    # (b) Autenticación. Cada decisión queda en el ledger: auth_ok
    # con la identidad verificada, auth_failed con el motivo
    # (401/403) y tenant/agent_id "unknown" — cuando falla no hay
    # identidad verificada que registrar — sin incluir el token ni
    # secretos (el detail de identity nunca trae el token).
    try:
        ctx = identity.authenticate(request)
    except HTTPException as exc:
        code = RPC_UNAUTHORIZED if exc.status_code == 401 else RPC_FORBIDDEN
        observe.audit_append(
            "unknown", "unknown", "auth", observe.AUTH_FAILED,
            reason=f"HTTP {exc.status_code}: {exc.detail}",
            trace_id=trace_id,
        )
        return _rpc_error(request_id, code, str(exc.detail), status=exc.status_code, trace_id=trace_id)
    tenant = _ctx_field(ctx, "tenant")
    agent_id = _ctx_field(ctx, "agent_id")
    observe.audit_append(
        tenant, agent_id, "auth", observe.AUTH_OK, trace_id=trace_id,
    )

    # (b2) Tenant del cuerpo (Fase 8, ADR-0041): el tenant nunca se
    # toma del cuerpo de la petición. Si el cuerpo trae `tenant` /
    # `tenant_id` (arriba o en params) y difiere del tenant del JWT
    # verificado -> 403. Un cuerpo sin tenant pasa: el tenant es el
    # del JWT.
    body_tenant = tenant_context.body_tenant_mismatch(body, tenant)
    if body_tenant is not None:
        observe.audit_append(
            tenant, agent_id, "auth", observe.AUTH_FAILED,
            reason=(
                f"tenant del cuerpo ({body_tenant!r}) distinto al "
                f"del JWT ({tenant!r})"
            ),
            trace_id=trace_id,
        )
        return _rpc_error(
            request_id, RPC_FORBIDDEN,
            f"tenant del cuerpo ({body_tenant!r}) distinto al del JWT",
            status=403, trace_id=trace_id,
        )

    # (c) Rate limit (fail-closed: el limitador ya deniega ante un
    # fallo interno; cualquier excepción inesperada también deniega).
    try:
        allowed, _remaining, _reset = rate_limit.check(tenant, agent_id)
    except Exception as exc:  # noqa: BLE001 - fail-closed a propósito
        logger.warning("rate_limit falló, denegando (fail-closed): %s", exc)
        allowed = False
    if allowed:
        # (c2) Cuota por tenant (Fase 8): además del límite por
        # agente, el tenant entero tiene su propio techo (600/min
        # por defecto); mismo fail-closed. Un tenant que agota su
        # cuota no afecta a los demás.
        try:
            allowed, _t_remaining, _t_reset = rate_limit.check_tenant(tenant)
        except Exception as exc:  # noqa: BLE001 - fail-closed a propósito
            logger.warning(
                "rate_limit por tenant falló, denegando (fail-closed): %s", exc
            )
            allowed = False
    if not allowed:
        return _rpc_error(
            request_id, RPC_RATE_LIMITED, "Rate limit exceeded",
            status=429, trace_id=trace_id,
        )

    # (e) Resolver el método.
    if method == "tools/list":
        return _rpc_result(
            request_id,
            {"tools": registry.list_tools(tenant, agent_id)},
            trace_id=trace_id,
        )

    if method == "tools/call":
        params = body.get("params") or {}
        tool_name = params.get("name") if isinstance(params, dict) else None
        if not tool_name or not isinstance(tool_name, str):
            return _rpc_error(
                request_id, -32602, "Invalid params: falta params.name",
                trace_id=trace_id,
            )

        if not registry.is_allowed(tenant, agent_id, tool_name):
            observe.record_decision(
                trace_id, tenant, agent_id, tool_name,
                observe.REJECTED_UNREGISTERED,
                "herramienta no registrada para este tenant/agente",
            )
            return _rpc_error(
                request_id, -32602,
                f"Tool not registered for this tenant/agent: {tool_name}",
                trace_id=trace_id,
            )

        # (d) Idempotencia: devolver la respuesta guardada si existe.
        idempotency_key = request.headers.get("Idempotency-Key")
        idem_key = None
        if idempotency_key:
            idem_key = idempotency.make_key(tenant, agent_id, idempotency_key)
            saved = idempotency.lookup(idem_key)
            if saved is not None:
                _saved_status, saved_body = saved
                return JSONResponse(
                    saved_body,
                    status_code=_saved_status,
                    headers={
                        "X-Trace-Id": trace_id,
                        "X-Idempotent-Replay": "true",
                    },
                )

        # (e) Anti rug-pull: el mock o retail-mcp debe anunciar la misma
        # definición que el registro (mismo pin). Si no, se rechaza sin
        # reenviar. Es la capa 0 de la cadena de detección (Fase 6): una
        # definición cambiada se rechaza aquí como
        # REJECTED_PIN_MISMATCH y nunca llega a la detección.
        try:
            upstream_definition = await _fetch_tool_definition(tool_name)
        except _UpstreamUnavailable as exc:
            logger.warning("no se pudo verificar el pin: %s", exc)
            return _rpc_error(
                request_id, RPC_UPSTREAM_ERROR,
                "Upstream MCP unavailable (fail-closed)",
                status=502, trace_id=trace_id,
            )
        if upstream_definition is None or not registry.verify_pin(tool_name, upstream_definition):
            observe.record_decision(
                trace_id, tenant, agent_id, tool_name,
                observe.REJECTED_PIN_MISMATCH,
                "el mock anuncia una definición distinta al pin registrado (posible rug-pull)",
            )
            return _rpc_error(
                request_id, -32602,
                f"Tool definition pin mismatch (possible rug-pull): {tool_name}",
                trace_id=trace_id,
            )

        # (g) Políticas (Fase 3): DESPUÉS del pin-check, ANTES de
        # reenviar al mock. Los scopes del token hacen de roles.
        arguments = params.get("arguments") if isinstance(params, dict) else None
        if not isinstance(arguments, dict):
            arguments = {}
        roles = list(_ctx_field(ctx, "scopes") or [])
        resource = _policy_resource(tool_name, params)
        approval_id = request.headers.get("X-Approval-Id")
        policy_decision = None  # Decision, solo si se evaluó y se ejecuta
        mode = None  # "observe" | "enforce"; lo fija la detección (abajo)
        approval = None  # Approval, solo en el camino con X-Approval-Id
        if approval_id:
            # Reenvío con aprobación concedida: la aprobación debe
            # existir, estar aprobada y coincidir en tenant, agente
            # y herramienta. Se marca como ejecutada aquí (un solo
            # uso, como antes) y se salta la evaluación de
            # aprobación, pero NO el resto: registro, pin e
            # idempotencia ya pasaron o pasan igual. Los ARGUMENTOS
            # se comprueban DESPUÉS de la detección (g1b, Fase 10,
            # H-A3): una aprobación cubre la llamada concreta
            # aprobada, no un permiso abierto sobre la herramienta,
            # pero el contenido se escanea primero — una llamada
            # aprobada con una inyección en los argumentos se
            # bloquea por detección (-32005) en vez de quedar
            # enmascarada por el -32602 del ligue.
            approval = approvals.get(approval_id)
            if (
                approval is None
                or approval.status != approvals.APPROVED
                or approval.tenant != tenant
                or approval.agent_id != agent_id
                or approval.tool != tool_name
            ):
                return _rpc_error(
                    request_id, -32602,
                    "Invalid or not approved approval id",
                    trace_id=trace_id,
                )
            approvals.mark_executed(approval_id)
            observe.record_decision(
                trace_id, tenant, agent_id, tool_name,
                observe.APPROVAL_EXECUTED,
                f"aprobación humana {approval_id} ejecutada",
            )
        else:
            try:
                bundle = _get_policy_bundle()
            except PolicyError as exc:
                # Fail-closed: sin políticas válidas no se ejecuta nada.
                observe.record_decision(
                    trace_id, tenant, agent_id, tool_name,
                    observe.DENIED_POLICY,
                    f"policy load failed: {exc}",
                )
                return _rpc_error(
                    request_id, RPC_POLICY_DENIED,
                    f"Policy denied: policy load failed ({exc})",
                    trace_id=trace_id,
                )
            policy_decision = evaluate(
                bundle, tenant, agent_id, roles, tool_name, resource
            )
            mode = _tenant_mode(bundle, tenant)
            if policy_decision.verdict == "deny" and mode == "enforce":
                observe.record_decision(
                    trace_id, tenant, agent_id, tool_name,
                    observe.DENIED_POLICY,
                    policy_decision.reason,
                )
                return _rpc_error(
                    request_id, RPC_POLICY_DENIED,
                    f"Policy denied: {policy_decision.reason}",
                    trace_id=trace_id,
                )
            if policy_decision.verdict == "approval_required" and mode == "enforce":
                approval = approvals.create(
                    trace_id, tenant, agent_id, tool_name, arguments
                )
                observe.record_decision(
                    trace_id, tenant, agent_id, tool_name,
                    observe.PENDING_APPROVAL,
                    policy_decision.reason,
                )
                return _rpc_result(
                    request_id,
                    {
                        "status": "approval_required",
                        "approval_id": approval.id,
                        "tool": tool_name,
                        "reason": policy_decision.reason,
                    },
                    trace_id=trace_id,
                )

        # Modo efectivo para la detección y para ReBAC: en el camino
        # con X-Approval-Id no se evaluó la política, así que se
        # relee el bundle (en caché); si la carga falla, fail-closed
        # a enforce: sin saber el modo, la detección bloquea y la
        # denegación ReBAC también.
        if mode is None:
            try:
                mode = _tenant_mode(_get_policy_bundle(), tenant)
            except PolicyError:
                mode = "enforce"

        # (g0) Autorización ReBAC (Fase 8, ADR-0043; observe en
        # Fase 9): DESPUÉS de la evaluación de políticas y ANTES
        # de la detección. OPA (política general) y OpenFGA
        # (relación concreta) deben permitir. Una denegación
        # explícita en modo observe solo se registra en el ledger
        # (con su motivo) y la llamada continúa; en enforce
        # bloquea (-32006). Si el enforcer no responde o no existe,
        # fail-closed siempre (-32006), también en observe.
        authz = _authorization_check(agent_id, "invoke", tool_name, tenant)
        if authz is None:
            observe.record_decision(
                trace_id, tenant, agent_id, tool_name,
                observe.DENIED_AUTHORIZATION,
                "enforcer de autorización no disponible (fail-closed)",
            )
            return _rpc_error(
                request_id, RPC_AUTHORIZATION_DENIED,
                "Authorization unavailable (fail-closed)",
                trace_id=trace_id,
            )
        if authz is False:
            reason = (
                "OpenFGA denegó: el agente no puede invocar esta "
                "herramienta sobre este recurso de este tenant"
            )
            if mode == "observe":
                observe.record_decision(
                    trace_id, tenant, agent_id, tool_name,
                    observe.DENIED_AUTHORIZATION,
                    reason + " (modo observe: se registra, no se bloquea)",
                )
            else:
                observe.record_decision(
                    trace_id, tenant, agent_id, tool_name,
                    observe.DENIED_AUTHORIZATION,
                    reason,
                )
                return _rpc_error(
                    request_id, RPC_AUTHORIZATION_DENIED,
                    f"Authorization denied (OpenFGA): {agent_id} cannot "
                    f"invoke {tool_name}",
                    trace_id=trace_id,
                )

        # (g1) Detección en capas (Fase 6): DESPUÉS de la política
        # (deny/approval ya resueltos) y ANTES de ejecutar en el
        # sandbox; ambos caminos de ejecución (sandbox y legacy)
        # pasan por aquí. La aprobación humana (X-Approval-Id) NO
        # salta la detección: la aprobación es de política, la
        # detección es de contenido. En enforce un hallazgo
        # bloqueante devuelve -32005 sin ejecutar nada; en observe
        # se registra y se ejecuta igualmente. Sin hallazgos no se
        # registra nada extra.
        if _detection_enabled():
            scan_result = _scan_tool_call(tool_name, arguments, tenant, agent_id)
            if scan_result is not None and scan_result.findings:
                blocked = mode == "enforce" and scan_result.blocked
                for finding in scan_result.findings:
                    observe.record_decision(
                        trace_id, tenant, agent_id, tool_name,
                        observe.DETECTION_BLOCKED
                        if blocked else observe.DETECTION_FLAGGED,
                        _finding_reason(finding),
                    )
                if blocked:
                    return _rpc_error(
                        request_id, RPC_DETECTION_BLOCKED,
                        f"Detection blocked: {_detection_summary(scan_result)}",
                        trace_id=trace_id,
                    )
        else:
            observe.log_event(
                trace_id, tenant, agent_id, tool_name,
                observe.DETECTION_DISABLED,
                "detección desactivada (AGENTGUARD_DETECTION=0)",
            )

        # (g1b) Ligue de la aprobación a sus argumentos (Fase 10,
        # H-A3): DESPUÉS de la detección y ANTES de ejecutar. La
        # aprobación cubre los argumentos canónicos aprobados; un
        # solo argumento distinto — p. ej. otro path de read_file —
        # la invalida con -32602 y no se ejecuta nada. Va aquí y no
        # en la rama X-Approval-Id para que la detección tenga la
        # palabra primero: una llamada aprobada con contenido
        # malicioso se reporta como -32005 y no queda enmascarada
        # por el -32602 del ligue. (La aprobación ya quedó marcada
        # como ejecutada en la rama: un solo uso, se ejecute o no.)
        if approval is not None:
            if not approvals.arguments_match(approval, arguments):
                return _rpc_error(
                    request_id, -32602,
                    "Invalid or not approved approval id",
                    trace_id=trace_id,
                )

        # (g2) La llamada se ejecuta: primero el registro de ejecución
        # de Fase 2 (toda llamada ejecutada deja allowed_observed como
        # primera decisión; los tests de Fase 2 lo exigen) y después,
        # si la política habría hecho otra cosa en modo observe, la
        # nota de lo que habría pasado.
        observe.record_decision(
            trace_id, tenant, agent_id, tool_name,
            observe.ALLOWED_OBSERVED,
            "modo observe: se registra, no se bloquea",
        )
        if policy_decision is not None and policy_decision.verdict == "deny":
            observe.record_decision(
                trace_id, tenant, agent_id, tool_name,
                observe.DENIED_OBSERVED,
                f"{policy_decision.reason} "
                "(modo observe: se ejecuta igualmente)",
            )
        elif (
            policy_decision is not None
            and policy_decision.verdict == "approval_required"
        ):
            observe.record_decision(
                trace_id, tenant, agent_id, tool_name,
                observe.PENDING_APPROVAL,
                f"{policy_decision.reason} "
                "(modo observe: se habría pedido aprobación; "
                "se ejecuta igualmente)",
            )

        # (f) Ejecutar la llamada aprobada. Con el sandbox activo
        # (por defecto) se ejecuta en su sandbox efímero; con
        # AGENTGUARD_SANDBOX=0 se usa el camino legacy de Fase 2/3
        # (reenvío HTTP al mock), registrado como sandbox_disabled:
        # camino inseguro, solo laboratorio.
        if _sandbox_enabled():
            try:
                mock_response = await _execute_in_sandbox(
                    tool_name, arguments, tenant, agent_id, trace_id, request_id
                )
            except _SandboxBlocked as exc:
                # El mensaje del sandbox puede arrastrar datos de
                # la llamada (p. ej. un path con un secreto): se
                # enmascara antes de registrarlo y de devolverlo
                # (Fase 10, H-A6).
                return _rpc_error(
                    request_id, -32602, f"Sandbox blocked: {_mask_text(str(exc))}",
                    trace_id=trace_id,
                )
            except _SandboxTimeout:
                return _rpc_error(
                    request_id, RPC_UPSTREAM_ERROR, "sandbox timeout",
                    trace_id=trace_id,
                )
            except _SandboxForbidden as exc:
                # Denegación cross-tenant de retail (Fase 9): 403
                # limpio en vez de -32603, con mensaje claro y
                # rastro en auditoría (sandbox_failed en el ledger
                # del llamante, con el 401 de retail-mcp en el
                # motivo). No se factura: no hubo ejecución.
                observe.record_decision(
                    trace_id, tenant, agent_id, tool_name,
                    observe.SANDBOX_FAILED,
                    _mask_text(
                        "retail-mcp denegó el acceso cross-tenant "
                        f"(HTTP 401): {exc}"
                    ),
                )
                return _rpc_error(
                    request_id, RPC_FORBIDDEN,
                    "Cross-tenant retail access denied: retail-mcp "
                    "rechazó el tenant de esta llamada; los pedidos "
                    "y el stock de otro tenant no son visibles "
                    "desde aquí",
                    status=403, trace_id=trace_id,
                )
            except _SandboxFailed as exc:
                # H-A6: el error del sandbox puede traer un secreto
                # en su mensaje (el upstream lo imprimió); se
                # enmascara antes de que llegue al ledger y al
                # cliente. _rpc_error también enmascara, pero el
                # motivo del ledger pasa por record_decision.
                observe.record_decision(
                    trace_id, tenant, agent_id, tool_name,
                    observe.SANDBOX_FAILED,
                    _mask_text(f"sandbox error: {exc}"),
                )
                return _rpc_error(
                    request_id, RPC_UPSTREAM_ERROR,
                    f"Sandbox error: {_mask_text(str(exc))}",
                    trace_id=trace_id,
                )
        else:
            observe.record_decision(
                trace_id, tenant, agent_id, tool_name,
                observe.SANDBOX_DISABLED,
                "sandbox desactivado (AGENTGUARD_SANDBOX=0): reenvío HTTP "
                "al mock; camino inseguro, solo laboratorio",
            )
            try:
                mock_response = await _post_to_mock(body)
            except (httpx.HTTPError, ValueError) as exc:
                logger.warning("error al reenviar al mock-mcp: %s", exc)
                return _rpc_error(
                    request_id, RPC_UPSTREAM_ERROR,
                    "Upstream MCP unavailable",
                    status=502, trace_id=trace_id,
                )

        # (g2b) Facturación del tool_call (Fase 9, ADR-0044): solo
        # lo EJECUTADO se factura. La decisión allowed_observed se
        # registró ANTES de ejecutar (el orden de decisiones lo
        # exige la Fase 2), así que su enganche en record_decision
        # NO factura: el cargo se registra aquí, cuando la
        # ejecución ya devolvió una respuesta. Una llamada que
        # falla en el sandbox (p. ej. retail-mcp 401) o en el
        # reenvío legacy no llega aquí y no se factura.
        observe.record_usage_for_decision(
            trace_id, tenant, agent_id, tool_name, observe.ALLOWED_OBSERVED
        )

        # (g3) Escaneo del resultado (Fase 6): antes de guardar en
        # idempotencia y de devolver. En observe solo enmascara
        # secretos y registra DETECTION_FLAGGED; en enforce un
        # hallazgo bloqueante en el resultado (inyección indirecta
        # o secreto) devuelve -32005 sin entregar el contenido
        # (Fase 10, H-A1). La respuesta guardada en idempotencia
        # es la versión enmascarada.
        try:
            mock_response = _scan_tool_result(
                mock_response, trace_id, tenant, agent_id, tool_name, mode=mode
            )
        except _ResultDetectionBlocked as exc:
            return _rpc_error(
                request_id, RPC_DETECTION_BLOCKED,
                f"Detection blocked: {exc}",
                trace_id=trace_id,
            )

        if idem_key is not None:
            idempotency.store(idem_key, 200, mock_response)
        return JSONResponse(mock_response, headers={"X-Trace-Id": trace_id})

    return _rpc_error(request_id, -32601, "Method not found", trace_id=trace_id)
