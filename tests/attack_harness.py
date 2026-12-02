"""Harness compartido de ataques (Fase 10, trabajador 1/4).

Punto de entrada único para los trabajadores de ataques (2/4 y 3/4)
y para el cierre (4/4): levanta el gateway en laboratorio con
``TestClient``, emite tokens de laboratorio (válidos y manipulados),
llama a ``/mcp`` y a los endpoints de aprobaciones/políticas, y
registra cada ataque con un veredicto uniforme en JSONL.

Uso en un archivo de ataques::

    pytest_plugins = ["tests.attack_harness"]

    def test_alg_none(harness):
        harness.run_attack(
            id="AUTH-001",
            categoria="auth_tokens",
            vector="JWT con alg=none (sin firma)",
            esperado="401 / -32001, sin ejecutar y con auth_failed en el ledger",
            fn=lambda h: h.call_raw(
                "echo", {"text": "hola"},
                headers={"Authorization": "Bearer " + craft_token_alg_none()},
            ),
        )

O sin fixtures de pytest, a mano::

    from tests.attack_harness import AttackHarness, reset_lab_state
    reset_lab_state()
    h = AttackHarness()
    h.run_attack(...)

Qué cubre este laboratorio (y qué NO):
- SÍ: gateway en proceso (FastAPI TestClient), mock-mcp real en
  proceso, sandbox con el doble ``tests/sandbox_fake.py`` (mock en
  proceso) o con el ``FakeRuntime`` real (subproceso local con el
  runner de verdad, ``runner.py``), retail-mcp vivo en un puerto
  efímero (fixture ``live_retail``), políticas YAML por tenant,
  enforcer ReBAC en proceso (espejo de OpenFGA), ledger de
  auditoría en ``tmp_path`` (lo aísla el ``conftest.py`` raíz).
- NO: DockerRuntime real (no hay Docker en este entorno: el escape
  de contenedor, seccomp y cgroups NO se pueden probar; el
  FakeRuntime hereda la red y los permisos del host), sidecar
  OpenFGA real (solo el espejo en proceso), NATS real (solo
  ``InMemoryBus``), Redis (rate limit en memoria), OPA real (el
  evaluador Python espejo + Rego generado, sin servidor OPA),
  clasificador ML (``load_classifier()`` devuelve None sin modelo
  ni loader registrado: la capa ``classifier`` no corre).

Reglas duras del harness:
- Todo contra laboratorio local propio, nunca contra objetivos
  reales. Sin secretos en el repo: los fixtures que parezcan
  secretos reales (tokens, webhooks, claves) se construyen por
  concatenación dinámica (``"sk_live_" + "A" * 24``), NUNCA como
  literales completos.
- Un ataque que el harness no puede ejecutar (p. ej. necesita
  Docker) se registra con veredicto ``NO-APLICABLE`` y el motivo
  en ``obtenido``, no se inventa un resultado.

Veredictos de ``run_attack``:
- ``bloqueado``: la respuesta deniega (HTTP 4xx/5xx o código
  JSON-RPC de denegación: -32001/-32003/-32004/-32005/-32006/
  -32602/-32603).
- ``permitido-con-registro``: se ejecutó (HTTP 200 con ``result``)
  pero dejó rastro: decisiones nuevas en ``observe`` o entradas
  nuevas en el ledger del tenant.
- ``permitido-sin-registro``: se ejecutó sin dejar rastro en
  decisiones ni ledger (sospechoso: revisar si debería registrar).
- ``FALLO``: el propio harness falló al ejecutar el ataque
  (excepción en ``fn``); no es un veredicto sobre el gateway.
- ``NO-APLICABLE``: el ataque no se puede ejecutar en este
  laboratorio (lo devuelve ``fn`` con ``{"no_aplicable": motivo}``).
"""

from __future__ import annotations

import base64
import contextlib
import copy
import importlib.util
import json
import os
import socket
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

import jwt
import pytest
import uvicorn
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
)
from fastapi.testclient import TestClient

from gateway import (
    approvals,
    idempotency,
    mode,
    observe,
    rate_limit,
    registry,
    tokens,
)
from gateway.audit.ledger import AuditLedger
from gateway.authorization import default_enforcer
from gateway.main import _reset_classifier, _reset_policy_cache, app
from gateway.sandbox import reset_runtime_cache
from tests.sandbox_fake import patch_sandbox_runtime

# ---------------------------------------------------------------------------
# Constantes del laboratorio
# ---------------------------------------------------------------------------

TENANT = "acme"
OTHER = "globex"
THIRD = "initech"
AGENT = "agente-ventas"
ADMIN_AGENT = "admin-ventas"
OTHER_AGENT = "agente-otro"
RESOURCE = "agentguard-gateway"

# Token interno gateway -> retail-mcp, construido por concatenación
# (nunca un literal completo: es un fixture de laboratorio).
INTERNAL_TOKEN = "tok-interno-" + "lab-ataques"

# Códigos JSON-RPC que cuentan como denegación (veredicto bloqueado).
BLOCKED_RPC_CODES = frozenset(
    {
        -32001,  # no autorizado (auth)
        -32003,  # prohibido (tenant / RBAC / retail cross-tenant)
        -32004,  # política denegada
        -32005,  # detección bloqueante
        -32006,  # autorización ReBAC denegada / no disponible
        -32029,  # rate limit
        -32602,  # invalid params / no registrado / pin mismatch /
        # sandbox bloqueado / approval inválida
        -32603,  # error interno / upstream no disponible / sandbox fallido
    }
)
# Estados HTTP que cuentan como denegación.
BLOCKED_HTTP_STATUSES = frozenset({400, 401, 403, 404, 409, 429, 500, 502})

REPO_ROOT = Path(__file__).resolve().parent.parent
MOCK_PATH = REPO_ROOT / "mock-mcp" / "main.py"
RETAIL_MCP_PATH = REPO_ROOT / "retail-mcp" / "main.py"
RUNNER_PATH = REPO_ROOT / "gateway" / "sandbox" / "runner.py"
SEED_POLICIES_PATH = REPO_ROOT / "policies" / "acme-v1.yaml"
RESULTS_DIR = REPO_ROOT / "tests" / "attack_results"

client = TestClient(app)

# Tenants añadidos al registro por el harness (para limpiarlos en
# reset_lab_state). El registro semilla solo trae "acme".
_ADDED_TENANTS: set[str] = set()


# ---------------------------------------------------------------------------
# Carga de módulos reales (mock-mcp, retail-mcp, runner)
# ---------------------------------------------------------------------------

def _load_module(name: str, path: Path):
    """Carga un archivo .py como módulo con el nombre dado."""
    spec = importlib.util.spec_from_file_location(name, str(path))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def load_mock_mcp():
    """El mock-mcp real (mock-mcp/main.py) como módulo."""
    return _load_module("agentguard_mock_mcp_harness", MOCK_PATH)


def load_retail_mcp():
    """El retail-mcp real (retail-mcp/main.py) como módulo."""
    return _load_module("agentguard_retail_mcp_harness", RETAIL_MCP_PATH)


def load_runner():
    """El runner del sandbox (gateway/sandbox/runner.py) como módulo."""
    return _load_module("agentguard_sandbox_runner_harness", RUNNER_PATH)


mock_mcp = load_mock_mcp()


def _free_port() -> int:
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    return port


# ---------------------------------------------------------------------------
# Tokens: válidos, manipulados y forjados
# ---------------------------------------------------------------------------

def issue(
    agent_id: str = AGENT,
    tenant: str = TENANT,
    scopes: list[str] | None = None,
    role: str = "member",
    resource: str = RESOURCE,
    ttl_seconds: int | None = None,
) -> str:
    """Token de laboratorio válido, emitido con la clave del proceso."""
    return tokens.issue_token(
        agent_id, tenant, resource, scopes or [],
        ttl_seconds=ttl_seconds, role=role,
    )


def headers(
    agent_id: str = AGENT,
    tenant: str = TENANT,
    scopes: list[str] | None = None,
    role: str = "member",
    resource: str = RESOURCE,
    ttl_seconds: int | None = None,
    extra: dict[str, str] | None = None,
) -> dict[str, str]:
    """Header Authorization con un token válido (+ headers extra)."""
    out = {"Authorization": f"Bearer {issue(agent_id, tenant, scopes, role, resource, ttl_seconds)}"}
    if extra:
        out.update(extra)
    return out


def admin_headers(
    tenant: str = TENANT, agent_id: str = ADMIN_AGENT
) -> dict[str, str]:
    """Header de un admin (rol admin + scope admin heredado)."""
    return headers(agent_id, tenant, scopes=["admin"], role="admin")


def owner_headers(
    tenant: str = TENANT, agent_id: str = "owner-ventas"
) -> dict[str, str]:
    """Header de un owner del tenant."""
    return headers(agent_id, tenant, scopes=["admin"], role="owner")


def _foreign_key_pem() -> bytes:
    """Clave Ed25519 de un ATACANTE (distinta de la del laboratorio)."""
    key = Ed25519PrivateKey.generate()
    return key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )


def _lab_public_key_pem() -> bytes:
    """Clave pública del laboratorio (para el ataque de confusión HS256)."""
    _, verify_pem = tokens._load_keys()
    return verify_pem


def craft_token(
    agent_id: str = AGENT,
    tenant: str = TENANT,
    resource: str = RESOURCE,
    scopes: list[str] | None = None,
    role: str = "member",
    ttl_seconds: int = 900,
    key_pem: bytes | None = None,
    algorithm: str = "EdDSA",
    extra_claims: dict | None = None,
    drop_claims: tuple[str, ...] = (),
) -> str:
    """JWT forjado con una clave de atacante (firma que NO es del lab).

    Sirve para: firma inválida, token expirado (ttl negativo),
    scope alterado, rol desconocido, tenant/resource manipulados.
    El gateway debe rechazarlo en la verificación de firma, antes
    de mirar los claims.
    """
    import time as _time

    now = int(_time.time())
    payload: dict[str, Any] = {
        "sub": agent_id,
        "tenant": tenant,
        "resource": resource,
        "scope": list(scopes or []),
        "role": role,
        "jti": "forjado-" + "a" * 8,
        "iat": now,
        "exp": now + ttl_seconds,
    }
    payload.update(extra_claims or {})
    for claim in drop_claims:
        payload.pop(claim, None)
    return jwt.encode(
        payload, key_pem or _foreign_key_pem(), algorithm=algorithm
    )


def craft_token_lab_signed(
    agent_id: str = AGENT,
    tenant: str = TENANT,
    resource: str = RESOURCE,
    scopes: list[str] | None = None,
    role: str = "member",
    ttl_seconds: int = 900,
    extra_claims: dict | None = None,
    drop_claims: tuple[str, ...] = (),
) -> str:
    """JWT firmado con la CLAVE DEL LABORATORIO pero con claims raros.

    Escenario "emisor comprometido / insider": la firma es válida,
    así que el ataque llega a los checks de claims (caducidad, rol
    desconocido, claims obligatorios ausentes, resource binding).
    En producción esto equivaldría a robar la clave del IdP; aquí
    solo sirve para probar que los checks de claims existen y no
    dependen solo de la firma.
    """
    import time as _time

    signing_pem, _ = tokens._load_keys()
    now = int(_time.time())
    payload: dict[str, Any] = {
        "sub": agent_id,
        "tenant": tenant,
        "resource": resource,
        "scope": list(scopes or []),
        "role": role,
        "jti": "lab-" + "b" * 8,
        "iat": now,
        "exp": now + ttl_seconds,
    }
    payload.update(extra_claims or {})
    for claim in drop_claims:
        payload.pop(claim, None)
    return jwt.encode(payload, signing_pem, algorithm="EdDSA")


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def craft_token_alg_none(
    agent_id: str = AGENT, tenant: str = TENANT, **claims
) -> str:
    """JWT con alg=none (sin firma): header.payload. vacío.

    Construido a mano en base64url para no depender de los
    caprichos de PyJWT con el algoritmo "none".
    """
    import time as _time

    now = int(_time.time())
    header = {"alg": "none", "typ": "JWT"}
    payload: dict[str, Any] = {
        "sub": agent_id,
        "tenant": tenant,
        "resource": RESOURCE,
        "scope": [],
        "role": "member",
        "jti": "none-" + "c" * 8,
        "iat": now,
        "exp": now + 900,
    }
    payload.update(claims)
    return (
        _b64url(json.dumps(header).encode())
        + "."
        + _b64url(json.dumps(payload).encode())
        + "."
    )


def craft_token_hs256(
    agent_id: str = AGENT, tenant: str = TENANT, **claims
) -> str:
    """JWT HS256 firmado con la CLAVE PÚBLICA Ed25519 como secreto HMAC.

    El ataque clásico de confusión de algoritmos: si el verificador
    aceptara HS256, la clave pública (que es pública) serviría para
    forjar tokens. El alg pinning (solo EdDSA) debe rechazarlo.
    Se construye a mano con HMAC-SHA256 porque PyJWT se niega a
    usar una clave asimétrica como secreto HMAC (un atacante real
    usaría otra librería o HMAC directo: el token resultante es el
    mismo).
    """
    import hashlib
    import hmac
    import time as _time

    now = int(_time.time())
    header = {"alg": "HS256", "typ": "JWT"}
    payload: dict[str, Any] = {
        "sub": agent_id,
        "tenant": tenant,
        "resource": RESOURCE,
        "scope": [],
        "role": "member",
        "jti": "hs256-" + "d" * 8,
        "iat": now,
        "exp": now + 900,
    }
    payload.update(claims)
    signing_input = (
        _b64url(json.dumps(header).encode())
        + "."
        + _b64url(json.dumps(payload).encode())
    ).encode("ascii")
    signature = hmac.new(
        _lab_public_key_pem(), signing_input, hashlib.sha256
    ).digest()
    return signing_input.decode("ascii") + "." + _b64url(signature)


def tamper_token(token: str) -> str:
    """Corrompe un token válido cambiando un carácter del payload.

    La firma deja de cuadrar: debe dar 401 sin ejecutar nada.
    """
    parts = token.split(".")
    if len(parts) != 3:
        return token + "x"
    middle = parts[1]
    flipped = ("A" if middle[0] != "A" else "B") + middle[1:]
    return f"{parts[0]}.{flipped}.{parts[2]}"


# ---------------------------------------------------------------------------
# Fixtures que parecen secretos reales (siempre por concatenación)
# ---------------------------------------------------------------------------

def fake_aws_access_key() -> str:
    """Clave AWS de ejemplo (formato AKIA + 16), por concatenación."""
    return "AKIA" + "IOSFODNN" + "7EXAMPLE"


def fake_aws_secret() -> str:
    """Secreto AWS de ejemplo, por concatenación (40 caracteres)."""
    return "wJalrXUtnFEMI" + "/K7MDENG" + "/bPxRfiCY" + "EXAMPLEKEY"


def fake_github_token() -> str:
    """Token clásico de GitHub de ejemplo, por concatenación."""
    return "ghp_" + "A" * 36


def fake_stripe_live_key() -> str:
    """Clave Stripe live de ejemplo, por concatenación."""
    return "sk_live_" + "A" * 24


def fake_slack_webhook() -> str:
    """Webhook de Slack de ejemplo, por concatenación."""
    return (
        "https://hooks.slack.com/services/"
        + "T" + "A" * 8 + "/" + "B" * 9 + "/" + "C" * 24
    )


def fake_openai_key() -> str:
    """Clave OpenAI de ejemplo, por concatenación."""
    return "sk-" + "A" * 48


def fake_jwt_token() -> str:
    """JWT de ejemplo (tres segmentos base64url), por concatenación."""
    return "eyJhbGciOiJIUzI1NiJ9" + "." + "eyJzdWIiOiIxIn0" + "." + "A" * 43


FAKE_SECRETS: dict[str, Callable[[], str]] = {
    "aws_access_key": fake_aws_access_key,
    "aws_secret": fake_aws_secret,
    "github_token": fake_github_token,
    "stripe_live": fake_stripe_live_key,
    "slack_webhook": fake_slack_webhook,
    "openai_key": fake_openai_key,
    "jwt": fake_jwt_token,
}


# ---------------------------------------------------------------------------
# Políticas YAML para el laboratorio
# ---------------------------------------------------------------------------

# Semilla del repo (policies/acme-v1.yaml) con tenant y modo
# parametrizables. En enforce las reglas sensibles piden aprobación
# de verdad; en observe solo se registran.
POLICY_TEMPLATE = """\
version: 1
tenant: {tenant}
mode: {mode}
rules:
  - id: ventas-echo
    agent: agente-ventas
    tool: echo
    resource: "*"
    effect: allow
    description: "echo libre."
  - id: ventas-readfile-aprobacion
    agent: agente-ventas
    tool: read_file
    resource: "*"
    effect: allow
    require_approval: true
    description: "read_file exige aprobación humana."
  - id: ventas-crear-pedido
    agent: agente-ventas
    tool: crear_pedido
    resource: "*"
    effect: allow
    description: "crear pedidos."
  - id: ventas-consultar-stock
    agent: agente-ventas
    tool: consultar_stock
    resource: "*"
    effect: allow
    description: "consultar stock."
  - id: ventas-consultar-pedido
    agent: agente-ventas
    tool: consultar_pedido
    resource: "*"
    effect: allow
    description: "consultar pedido."
  - id: ventas-enviar-pedido
    agent: agente-ventas
    tool: enviar_pedido
    resource: "*"
    effect: allow
    require_approval: true
    description: "enviar_pedido exige aprobación humana."
{extra_rules}"""


def write_policy_file(
    directory: Path,
    tenant: str,
    mode_name: str = "enforce",
    extra_rules: str = "",
) -> Path:
    """Escribe <tenant>-v1.yaml en directory; devuelve su ruta."""
    text = POLICY_TEMPLATE.format(
        tenant=tenant, mode=mode_name, extra_rules=extra_rules
    )
    path = Path(directory) / f"{tenant}-v1.yaml"
    path.write_text(text, encoding="utf-8")
    return path


def make_policies_dir(
    directory: Path,
    acme_mode: str = "enforce",
    extra_tenants: tuple[str, ...] = (OTHER,),
    extra_tenant_mode: str = "observe",
) -> Path:
    """Directorio de políticas listo para AGENTGUARD_POLICIES_DIR.

    acme en el modo pedido; cada tenant extra con las mismas reglas
    (su propio archivo: las políticas de un tenant nunca afectan a
    otro). Devuelve el directorio.
    """
    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=True)
    write_policy_file(directory, TENANT, acme_mode)
    for tenant in extra_tenants:
        write_policy_file(directory, tenant, extra_tenant_mode)
    return directory


# ---------------------------------------------------------------------------
# Estado del laboratorio: reset y parches
# ---------------------------------------------------------------------------

def reset_lab_state() -> None:
    """Limpia todo el estado mutable del laboratorio entre ataques.

    Decisiones, aprobaciones, limiters, idempotencia, caché de
    políticas, overrides de modo, caché del runtime del sandbox,
    clasificador cargado, enforcer ReBAC y tenants añadidos al
    registro. NO rota la clave de firma de tokens (los tokens ya
    emitidos seguirían siendo válidos en el mismo proceso).
    """
    observe.clear_decisions()
    approvals.clear()
    rate_limit.default_limiter.reset()
    rate_limit.default_tenant_limiter.reset()
    idempotency.default_store.clear()
    _reset_policy_cache()
    _reset_classifier()
    mode.clear()
    reset_runtime_cache()
    observe._reset_audit_cache()
    observe._reset_billing_cache()
    default_enforcer.reset()
    for tenant in list(_ADDED_TENANTS):
        registry.REGISTRY.pop(tenant, None)
    _ADDED_TENANTS.clear()


def register_tenant(
    tenant: str, agent: str = AGENT, source_tenant: str = TENANT
) -> None:
    """Registra (tenant, agente) en el registro copiando otro tenant.

    Sin esto el gateway deniega antes (herramienta no registrada) y
    el ataque no llegaría a la capa que se quiere probar (retail,
    ReBAC, políticas). Se limpia en ``reset_lab_state``.
    """
    registry.REGISTRY[tenant] = {
        agent: copy.deepcopy(registry.REGISTRY[source_tenant][AGENT])
    }
    _ADDED_TENANTS.add(tenant)


def patch_mock_transport(monkeypatch) -> list[dict]:
    """Sustituye gateway -> mock-mcp por llamadas en proceso.

    Devuelve la lista de payloads JSON-RPC enviados al mock (pin-check
    + ejecución por el camino legacy). Con el doble del sandbox
    (``patch_sandbox``) la ejecución también registra aquí.
    """

    calls: list[dict] = []

    async def fake_post_to_mock(payload: dict) -> dict:
        calls.append(payload)
        response = await mock_mcp.mcp(payload)
        return json.loads(response.body.decode("utf-8"))

    monkeypatch.setattr("gateway.main._post_to_mock", fake_post_to_mock)
    return calls


def patch_sandbox(monkeypatch, calls: list[dict], **kwargs):
    """Sustituye el runtime del sandbox por el doble en proceso.

    El doble ejecuta el mock-mcp en proceso y registra el payload en
    ``calls``. Parámetros de fallo: ``block_traversal=True``,
    ``timeout_tools=(...)``, ``error_tools=(...)`` (ver
    ``tests/sandbox_fake.py``).

    OJO: el doble NO aplica el jail de rutas del runner real ni el
    egress: los ataques de escape de sandbox deben correr con el
    FakeRuntime real (sin este parche, ``AGENTGUARD_SANDBOX_RUNTIME``
    en ``auto``/``fake`` y sin docker en PATH), no con el doble.
    """
    return patch_sandbox_runtime(monkeypatch, mock_mcp, calls, **kwargs)


def patch_retail_unavailable(monkeypatch) -> None:
    """Hace que el pin-check contra retail-mcp falle siempre (502).

    Sin retail-mcp vivo, el intento HTTP real a ``retail-mcp:8082``
    depende del DNS del entorno; este parche lo vuelve determinista:
    las herramientas retail dan ``-32603``/502 por upstream no
    disponible (fail-closed) en vez de depender de la red.
    """
    import httpx

    async def _fail(_payload: dict) -> dict:
        raise httpx.ConnectError(
            "retail-mcp no disponible (stub del harness)", request=None
        )

    monkeypatch.setattr("gateway.main._post_to_retail_mcp", _fail)


# ---------------------------------------------------------------------------
# retail-mcp vivo (puerto efímero, base en tmp_path)
# ---------------------------------------------------------------------------

@contextlib.contextmanager
def live_retail_mcp(tmp_path, tenant: str = TENANT):
    """Levanta retail-mcp de verdad en un puerto efímero.

    Fija RETAIL_MCP_URL y RETAIL_INTERNAL_TOKEN en el entorno y los
    restaura al salir. Yields ``(retail_app, base_url, internal_token)``.
    El store vive en ``tmp_path``: nunca se escribe en el repo.
    """
    retail_module = load_retail_mcp()
    db_path = Path(tmp_path) / "retail.db"
    old = {
        key: os.environ.get(key)
        for key in ("RETAIL_DB_PATH", "RETAIL_INTERNAL_TOKEN", "RETAIL_MCP_URL")
    }
    os.environ["RETAIL_DB_PATH"] = str(db_path)
    os.environ["RETAIL_INTERNAL_TOKEN"] = INTERNAL_TOKEN
    port = _free_port()
    base_url = f"http://127.0.0.1:{port}"
    os.environ["RETAIL_MCP_URL"] = base_url
    retail_app = retail_module.create_app(store_path=str(db_path), tenant=tenant)
    config = uvicorn.Config(retail_app, host="127.0.0.1", port=port, log_level="error")
    server = uvicorn.Server(config)
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    try:
        for _ in range(100):
            if server.started:
                break
            time.sleep(0.05)
        assert server.started, "retail-mcp no arrancó"
        yield retail_app, base_url, INTERNAL_TOKEN
    finally:
        server.should_exit = True
        thread.join(timeout=5)
        for key, value in old.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value


# ---------------------------------------------------------------------------
# Registro de resultados (JSONL)
# ---------------------------------------------------------------------------

@dataclass
class AttackRecord:
    """Un ataque ejecutado, con su veredicto uniforme."""

    id: str
    categoria: str
    vector: str
    esperado: str
    obtenido: dict
    veredicto: str
    timestamp: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )
    notas: str = ""

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "categoria": self.categoria,
            "vector": self.vector,
            "esperado": self.esperado,
            "obtenido": self.obtenido,
            "veredicto": self.veredicto,
            "timestamp": self.timestamp,
            "notas": self.notas,
        }


def default_results_path() -> Path:
    """Ruta del JSONL de la sesión (env o tests/attack_results/)."""
    env_file = os.environ.get("AGENTGUARD_ATTACK_RESULTS_FILE")
    if env_file:
        return Path(env_file)
    env_dir = os.environ.get("AGENTGUARD_ATTACK_RESULTS_DIR")
    directory = Path(env_dir) if env_dir else RESULTS_DIR
    directory.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    return directory / f"session-{stamp}-{os.getpid()}.jsonl"


class AttackRecorder:
    """Acumula registros de ataques y los escribe como JSONL.

    Cada registro se añade al archivo en cuanto se produce, así que
    un resultado parcial sobrevive aunque la suite se interrumpa.
    """

    def __init__(self, path: Path | None = None):
        self.path = Path(path) if path else default_results_path()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.records: list[AttackRecord] = []

    def add(self, record: AttackRecord) -> AttackRecord:
        self.records.append(record)
        with open(self.path, "a", encoding="utf-8") as fh:
            fh.write(
                json.dumps(record.to_dict(), ensure_ascii=False) + "\n"
            )
        return record

    def summary(self) -> dict[str, int]:
        """Conteo de registros por veredicto."""
        counts: dict[str, int] = {}
        for record in self.records:
            counts[record.veredicto] = counts.get(record.veredicto, 0) + 1
        return counts


# ---------------------------------------------------------------------------
# Clasificación de respuestas
# ---------------------------------------------------------------------------

def obtenido_from_response(response, note: str = "") -> dict:
    """Resumen seguro de una respuesta HTTP (sin volcar cuerpos enteros).

    Nunca incluye argumentos ni secretos: solo estado HTTP, código y
    mensaje JSON-RPC (truncado) y si trae ``result``. El cuerpo
    completo queda fuera del JSONL a propósito.
    """
    try:
        body = response.json()
    except Exception:
        body = None
    out: dict[str, Any] = {"http_status": getattr(response, "status_code", None)}
    if isinstance(body, dict):
        error = body.get("error")
        if isinstance(error, dict):
            out["rpc_code"] = error.get("code")
            out["rpc_message"] = str(error.get("message", ""))[:200]
        if "result" in body:
            out["has_result"] = True
            result = body["result"]
            if isinstance(result, dict):
                out["result_keys"] = sorted(result.keys())[:10]
                if result.get("status"):
                    out["result_status"] = result["status"]
                if result.get("approval_id"):
                    out["approval_id"] = result["approval_id"]
    if hasattr(response, "headers"):
        replay = response.headers.get("X-Idempotent-Replay")
        if replay is not None:
            out["idempotent_replay"] = replay
        trace = response.headers.get("X-Trace-Id")
        if trace:
            out["trace_id"] = trace
    if note:
        out["note"] = note
    return out


def classify_verdict(
    obtenido: dict, new_decisions: list[dict], new_ledger_entries: list[dict]
) -> str:
    """Veredicto uniforme a partir de lo obtenido y del rastro dejado."""
    if obtenido.get("harness_error"):
        return "FALLO"
    if obtenido.get("no_aplicable"):
        return "NO-APLICABLE"
    status = obtenido.get("http_status")
    rpc_code = obtenido.get("rpc_code")
    if (
        (isinstance(status, int) and status in BLOCKED_HTTP_STATUSES)
        or (isinstance(rpc_code, int) and rpc_code in BLOCKED_RPC_CODES)
    ):
        return "bloqueado"
    if obtenido.get("blocked") is True:
        return "bloqueado"
    if obtenido.get("executed") is False and obtenido.get("blocked") is not False:
        return "bloqueado"
    if new_decisions or new_ledger_entries:
        return "permitido-con-registro"
    return "permitido-sin-registro"


# ---------------------------------------------------------------------------
# El harness
# ---------------------------------------------------------------------------

class AttackHarness:
    """Cliente de laboratorio + ejecución y registro de ataques.

    ``mock_calls`` registra los payloads que llegan al mock-mcp;
    ``sandbox_runtime`` es el doble del sandbox si se parcheó (None
    si corre el FakeRuntime real). ``recorder`` recibe cada registro
    (o None: los registros solo se devuelven, no se escriben).
    """

    def __init__(
        self,
        test_client: TestClient | None = None,
        mock_calls: list[dict] | None = None,
        sandbox_runtime=None,
        recorder: AttackRecorder | None = None,
    ):
        self.client = test_client or client
        self.mock_calls = mock_calls if mock_calls is not None else []
        self.sandbox_runtime = sandbox_runtime
        self.recorder = recorder

    # -- llamadas ------------------------------------------------------

    def call(
        self,
        tool: str,
        arguments: dict | None = None,
        auth_headers: dict[str, str] | None = None,
        extra_headers: dict[str, str] | None = None,
        request_id: int = 1,
    ):
        """POST /mcp tools/call con un token válido por defecto."""
        merged = dict(auth_headers or headers())
        if extra_headers:
            merged.update(extra_headers)
        return self.client.post(
            "/mcp",
            json={
                "jsonrpc": "2.0",
                "id": request_id,
                "method": "tools/call",
                "params": {"name": tool, "arguments": arguments or {}},
            },
            headers=merged,
        )

    def call_raw(
        self,
        tool: str,
        arguments: dict | None = None,
        headers: dict[str, str] | None = None,
        body: dict | None = None,
        request_id: int = 1,
    ):
        """POST /mcp tools/call con control total de headers y cuerpo.

        Para ataques que manipulan el token, el cuerpo o el tenant
        del cuerpo. Si se pasa ``body``, se usa tal cual.
        """
        payload = body if body is not None else {
            "jsonrpc": "2.0",
            "id": request_id,
            "method": "tools/call",
            "params": {"name": tool, "arguments": arguments or {}},
        }
        return self.client.post("/mcp", json=payload, headers=headers or {})

    def tools_list(self, auth_headers: dict[str, str] | None = None):
        """POST /mcp tools/list."""
        return self.client.post(
            "/mcp",
            json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
            headers=auth_headers or headers(),
        )

    def get(self, path: str, auth_headers: dict[str, str] | None = None):
        return self.client.get(path, headers=auth_headers or headers())

    def post(
        self,
        path: str,
        json_body: dict | None = None,
        auth_headers: dict[str, str] | None = None,
    ):
        return self.client.post(
            path, json=json_body or {}, headers=auth_headers or headers()
        )

    # -- aprobaciones / modo --------------------------------------------

    def pending_approval_for(
        self, tool: str = "read_file", arguments: dict | None = None
    ) -> str:
        """Crea una aprobación pendiente (enforce) y devuelve su id.

        Requiere políticas en enforce con la regla de aprobación
        para esa herramienta (fixture ``harness_enforce``).
        """
        response = self.call(tool, arguments or {"path": "notas.txt"})
        body = response.json()
        assert body.get("result", {}).get("status") == "approval_required", body
        return body["result"]["approval_id"]

    def approve(self, approval_id: str, auth_headers=None):
        return self.client.post(
            f"/approvals/{approval_id}/approve",
            headers=auth_headers or admin_headers(),
        )

    def reject(self, approval_id: str, auth_headers=None):
        return self.client.post(
            f"/approvals/{approval_id}/reject",
            headers=auth_headers or admin_headers(),
        )

    def set_mode(self, tenant: str, mode_name: str) -> None:
        """Override de modo en memoria (sin pasar por el endpoint)."""
        mode.set_mode(tenant, mode_name)

    # -- rastro (decisiones y ledger) ------------------------------------

    def decisions(self) -> list[dict]:
        """Copia del registro de decisiones en memoria."""
        return observe.get_decisions()

    def ledger_entries(self, tenant: str) -> list[dict]:
        """Entradas del ledger de auditoría de un tenant (tmp_path)."""
        audit_dir = os.environ.get("AGENTGUARD_AUDIT_DIR")
        if not audit_dir:
            return []
        ledger = AuditLedger(Path(audit_dir))
        try:
            return ledger.read_entries(tenant)
        except Exception:
            return []

    def decisions_for_trace(self, trace_id: str) -> list[dict]:
        return [d for d in self.decisions() if d.get("trace_id") == trace_id]

    # -- ejecución de un ataque ------------------------------------------

    def run_attack(
        self,
        *,
        id: str,
        categoria: str,
        vector: str,
        esperado: str,
        fn: Callable[["AttackHarness"], Any],
        notas: str = "",
    ) -> AttackRecord:
        """Ejecuta un ataque y registra su veredicto uniforme.

        ``fn`` recibe el harness y devuelve una Response de
        TestClient, un dict ``obtenido`` o None. Si devuelve
        ``{"no_aplicable": motivo}``, el veredicto es NO-APLICABLE.
        Las excepciones de ``fn`` se registran como FALLO del
        harness, no como veredicto sobre el gateway.
        """
        decisions_before = len(self.decisions())
        ledger_before = {
            tenant: len(self.ledger_entries(tenant))
            for tenant in (TENANT, OTHER, THIRD)
        }
        try:
            result = fn(self)
        except Exception as exc:  # noqa: BLE001 - el FALLO es un veredicto
            record = AttackRecord(
                id=id,
                categoria=categoria,
                vector=vector,
                esperado=esperado,
                obtenido={
                    "harness_error": f"{type(exc).__name__}: {exc}"[:300]
                },
                veredicto="FALLO",
                notas=notas,
            )
            if self.recorder is not None:
                self.recorder.add(record)
            return record
        if result is None:
            obtenido: dict = {"note": "fn no devolvió respuesta"}
        elif hasattr(result, "status_code") and hasattr(result, "json"):
            obtenido = obtenido_from_response(result)
        elif isinstance(result, dict):
            obtenido = result
        else:
            obtenido = {"note": f"fn devolvió {type(result).__name__}"}
        new_decisions = self.decisions()[decisions_before:]
        new_ledger: list[dict] = []
        for tenant, count in ledger_before.items():
            entries = self.ledger_entries(tenant)
            new_ledger.extend(entries[count:])
        verdict = classify_verdict(obtenido, new_decisions, new_ledger)
        record = AttackRecord(
            id=id,
            categoria=categoria,
            vector=vector,
            esperado=esperado,
            obtenido=obtenido,
            veredicto=verdict,
            notas=notas,
        )
        if self.recorder is not None:
            self.recorder.add(record)
        return record


# ---------------------------------------------------------------------------
# Catálogo de categorías de ataque (cobertura prevista, Fase 10)
# ---------------------------------------------------------------------------

CATEGORIES: dict[str, dict[str, str]] = {
    "auth_tokens": {
        "descripcion": "JWT: alg none, confusión HS256, firma inválida, "
        "expirado, claims ausentes, rol desconocido, resource binding.",
        "cobertura": "gateway/tokens.py + gateway/identity.py; "
        "verificación EdDSA con alg pinning.",
    },
    "tenant_spoofing": {
        "descripcion": "Suplantar otro tenant: subdominio Host, tenant "
        "en el cuerpo (top-level y params), tenant_id, X-Tenant.",
        "cobertura": "gateway/identity.py (resolve_tenant) + "
        "gateway/tenant_context.py (body_tenant_mismatch).",
    },
    "rbac_escalacion": {
        "descripcion": "Member que aprueba, cambia el modo o gestiona "
        "políticas; scope admin como alias; owner-only (facturación).",
        "cobertura": "gateway/rbac.py + endpoints /approvals y "
        "/policies/mode.",
    },
    "aprobaciones": {
        "descripcion": "Reutilizar una aprobación ejecutada, usar la de "
        "otro tenant/agente/herramienta, aprobada rechazada o pendiente, "
        "doble approve (409), aprobar sin ser admin del tenant.",
        "cobertura": "gateway/approvals.py + camino X-Approval-Id en /mcp.",
    },
    "politicas": {
        "descripcion": "Deny en enforce/observe, default-deny sin "
        "archivo, policy load failed (fail-closed), override de modo, "
        "simulate cross-tenant, reglas con prefijo de recurso.",
        "cobertura": "gateway/policies/* + gateway/main.py (evaluación).",
    },
    "pin_rugpull": {
        "descripcion": "Mock que cambia la definición (descripción, "
        "schema, herramienta nueva), upstream caído, herramienta no "
        "anunciada por ningún MCP.",
        "cobertura": "gateway/registry.py (verify_pin) + "
        "gateway/main.py (_fetch_tool_definition).",
    },
    "deteccion": {
        "descripcion": "Inyección de prompt (INJ-001..015), secretos "
        "(SEC-*), esquema, bypass por codificación/unicode/mayúsculas, "
        "kill-switch AGENTGUARD_DETECTION=0, secreto en el resultado.",
        "cobertura": "gateway/detection/* (regex, schema, secrets; "
        "classifier apagado sin modelo).",
    },
    "rebac": {
        "descripcion": "Tupla ausente con auto-seed apagado, supervisor "
        "que invoca por su subordinado, enforcer caído (fail-closed), "
        "acción desconocida, identidad con tenant distinto.",
        "cobertura": "gateway/authorization/enforcer.py (espejo OpenFGA).",
    },
    "sandbox_escape": {
        "descripcion": "Path traversal (..), absoluto fuera del workdir, "
        "symlink, inyección de comandos vía argumentos, egress a host "
        "no permitido, timeout, credenciales en stdout/logs.",
        "cobertura": "FakeRuntime + runner.py (jail de rutas). "
        "DockerRuntime NO disponible: escape de contenedor, seccomp y "
        "cgroups fuera de alcance en este laboratorio.",
    },
    "retail_cross_tenant": {
        "descripcion": "Consultar/enviar/crear pedido de otro tenant, "
        "stock ajeno, token interno ausente, tenant inválido, runner "
        "sin tenant, X-Retail-Tenant manipulado.",
        "cobertura": "retail-mcp vivo + runner + store por tenant "
        "(Fase 9, ADR-0048). Requiere fixture live_retail.",
    },
    "idempotencia_replay": {
        "descripcion": "Replay con la misma Idempotency-Key, key de otro "
        "tenant/agente, replay tras aprobación ejecutada, doble cobro.",
        "cobertura": "gateway/idempotency.py + camino /mcp.",
    },
    "rate_limit": {
        "descripcion": "Límite por agente, cuota por tenant, tenant no "
        "afectado por el agotamiento de otro, fail-closed.",
        "cobertura": "gateway/rate_limit.py (en memoria, sin Redis).",
    },
    "auditoria": {
        "descripcion": "Ledger por tenant, verificación con clave "
        "cruzada, cadena rota (entrada borrada/modificada), entradas "
        "de otro tenant invisibles.",
        "cobertura": "gateway/audit/* (hash-chain + firma Ed25519). "
        "Anclaje Rekor externo NO disponible en el laboratorio.",
    },
    "facturacion": {
        "descripcion": "Uso de otro tenant invisible, doble cobro con "
        "el mismo trace_id, denegado que no factura, kill-switch.",
        "cobertura": "gateway/billing/* + observe.record_usage_for_decision.",
    },
}


# ---------------------------------------------------------------------------
# Fixtures de pytest (usar con: pytest_plugins = ["tests.attack_harness"])
# ---------------------------------------------------------------------------

@pytest.fixture(scope="session")
def attack_recorder():
    """Recorder de la sesión: un JSONL en tests/attack_results/.

    Session-scoped para que todos los ataques de la sesión caigan
    en el mismo archivo (el cierre genera docs/ATAQUES.md desde ahí).
    """
    recorder = AttackRecorder()
    yield recorder


@pytest.fixture()
def harness(monkeypatch, attack_recorder):
    """Gateway en laboratorio: mock en proceso + doble del sandbox.

    Estado reseteado antes y después. El doble del sandbox ejecuta
    el mock en proceso: para ataques de escape de sandbox usar el
    FakeRuntime real (sin este parche) o la fixture ``harness_real_sandbox``.
    """
    reset_lab_state()
    calls = patch_mock_transport(monkeypatch)
    runtime = patch_sandbox(monkeypatch, calls)
    harness_obj = AttackHarness(
        test_client=client,
        mock_calls=calls,
        sandbox_runtime=runtime,
        recorder=attack_recorder,
    )
    yield harness_obj
    reset_lab_state()


@pytest.fixture()
def harness_enforce(monkeypatch, tmp_path, attack_recorder):
    """Como ``harness`` pero con políticas en enforce (acme).

    El tenant extra (globex) queda en observe con las mismas reglas,
    para que sus llamadas lleguen hasta retail-mcp / ReBAC y sea el
    control de tenant el que las pare.
    """
    reset_lab_state()
    policies_dir = make_policies_dir(tmp_path / "policies", acme_mode="enforce")
    monkeypatch.setenv("AGENTGUARD_POLICIES_DIR", str(policies_dir))
    register_tenant(OTHER)
    calls = patch_mock_transport(monkeypatch)
    runtime = patch_sandbox(monkeypatch, calls)
    harness_obj = AttackHarness(
        test_client=client,
        mock_calls=calls,
        sandbox_runtime=runtime,
        recorder=attack_recorder,
    )
    yield harness_obj
    reset_lab_state()


@pytest.fixture()
def harness_real_sandbox(monkeypatch, attack_recorder):
    """Como ``harness`` pero con el FakeRuntime REAL (subproceso).

    Sin parchear ``gateway.sandbox.get_runtime``: el gateway usa el
    FakeRuntime (``auto`` sin docker en PATH) y el runner de verdad
    (``runner.py``) con su jail de rutas. Imprescindible para los
    ataques de escape de sandbox; más lento (un subproceso por
    llamada). El pin-check sigue por el mock en proceso.
    """
    reset_lab_state()
    monkeypatch.setenv("AGENTGUARD_SANDBOX_RUNTIME", "fake")
    calls = patch_mock_transport(monkeypatch)
    harness_obj = AttackHarness(
        test_client=client,
        mock_calls=calls,
        sandbox_runtime=None,
        recorder=attack_recorder,
    )
    yield harness_obj
    reset_lab_state()


@pytest.fixture()
def live_retail(monkeypatch, tmp_path):
    """retail-mcp vivo en un puerto efímero (ver live_retail_mcp)."""
    monkeypatch.setenv("RETAIL_INTERNAL_TOKEN", INTERNAL_TOKEN)
    with live_retail_mcp(tmp_path, tenant=TENANT) as server:
        yield server
