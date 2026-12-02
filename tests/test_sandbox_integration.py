"""Tests de integración: sandbox en POST /mcp (Fase 4).

La llamada aprobada se ejecuta en su sandbox efímero, no por
reenvío HTTP al mock. El pin-check (tools/list) sigue por HTTP.

Dos niveles de doble:
- El doble de ``tests/sandbox_fake.py`` sustituye
  ``gateway.sandbox.get_runtime`` y ejecuta el mock en proceso
  (mismo formato de resultado que el runner real). Sirve para los
  casos deterministas: ejecución, SandboxBlocked (-32602),
  SandboxTimeout (-32603) y sandbox desactivado (reenvío HTTP).
- El ``FakeRuntime`` real (``AGENTGUARD_SANDBOX_RUNTIME=fake``)
  ejecuta el runner de verdad como subproceso en un tempdir: ahí se
  verifica el bloqueo de ``read_file`` con ``..`` de extremo a
  extremo. El runner devuelve ese escape como error JSON-RPC -32602
  en stdout, que ``result_dict()`` traduce a ``SandboxError``: el
  gateway responde -32603 (la llamada no se ejecutó ni filtró
  nada); el camino ``SandboxBlocked`` -> -32602 se cubre con el
  doble, que es como lo señalan los runtimes reales (egress o
  escape de path en ``command``).
"""

import importlib.util
import json
from pathlib import Path
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

from gateway import approvals, idempotency, mode, observe, rate_limit, registry
from gateway.main import _reset_policy_cache, app
from gateway.sandbox import reset_runtime_cache
from tests.sandbox_fake import patch_sandbox_runtime
from tests.test_policy_enforcement import ACME_ENFORCE_YAML

# --- Carga del mock-mcp real (mock-mcp/main.py) ---------------------------

MOCK_PATH = Path(__file__).resolve().parent.parent / "mock-mcp" / "main.py"


def _load_mock_module():
    spec = importlib.util.spec_from_file_location("agentguard_mock_mcp", MOCK_PATH)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


mock_mcp = _load_mock_module()

client = TestClient(app)

TENANT = "acme"
AGENT = "agente-ventas"
OTRO_AGENTE = "agente-otro"


# --- Fixtures ---------------------------------------------------------------

@pytest.fixture(autouse=True)
def _reset_state():
    """Limpia decisiones, aprobaciones, rate limiter, idempotencia, caché y overrides."""
    observe.clear_decisions()
    approvals.clear()
    rate_limit.default_limiter.reset()
    idempotency.default_store.clear()
    _reset_policy_cache()
    mode.clear()
    reset_runtime_cache()
    yield
    observe.clear_decisions()
    approvals.clear()
    rate_limit.default_limiter.reset()
    idempotency.default_store.clear()
    _reset_policy_cache()
    mode.clear()
    reset_runtime_cache()


@pytest.fixture()
def sandbox_env(monkeypatch):
    """Transporte HTTP falso + doble del runtime del sandbox.

    Devuelve un namespace con ``calls`` (payloads JSON-RPC: pin-check
    por HTTP falso + ejecución por el doble, en la misma lista) y
    ``runtime`` (el doble; ``.specs`` guarda los SandboxSpec que
    recibió el gateway). ``repatch(**kwargs)`` sustituye el doble
    por otro con comportamiento de fallo (block_traversal,
    timeout_tools, error_tools).
    """
    calls: list[dict] = []

    async def fake_post_to_mock(payload: dict) -> dict:
        calls.append(payload)
        response = await mock_mcp.mcp(payload)
        return json.loads(response.body.decode("utf-8"))

    monkeypatch.setattr("gateway.main._post_to_mock", fake_post_to_mock)
    runtime = patch_sandbox_runtime(monkeypatch, mock_mcp, calls)
    env = SimpleNamespace(calls=calls, runtime=runtime)
    env.repatch = lambda **kwargs: patch_sandbox_runtime(
        monkeypatch, mock_mcp, calls, **kwargs
    )
    return env


@pytest.fixture()
def live_sandbox_env(monkeypatch):
    """Transporte HTTP falso + FakeRuntime REAL (sin doble).

    Solo se sustituye el pin-check (tools/list); la ejecución va al
    FakeRuntime de verdad (runner como subproceso en un tempdir).
    No se toca ``gateway.sandbox.get_runtime``: se fija
    ``AGENTGUARD_SANDBOX_RUNTIME=fake`` y se vacía la caché del
    runtime para que ``get_runtime()`` cree el FakeRuntime.
    """
    calls: list[dict] = []

    async def fake_post_to_mock(payload: dict) -> dict:
        calls.append(payload)
        response = await mock_mcp.mcp(payload)
        return json.loads(response.body.decode("utf-8"))

    monkeypatch.setattr("gateway.main._post_to_mock", fake_post_to_mock)
    monkeypatch.setenv("AGENTGUARD_SANDBOX_RUNTIME", "fake")
    reset_runtime_cache()
    return SimpleNamespace(calls=calls, runtime=None)


@pytest.fixture()
def enforce_dir(monkeypatch, tmp_path):
    """Dir temporal con la semilla acme en modo enforce."""
    monkeypatch.setenv("AGENTGUARD_POLICIES_DIR", str(tmp_path))
    (tmp_path / "acme-v1.yaml").write_text(ACME_ENFORCE_YAML, encoding="utf-8")
    return tmp_path


@pytest.fixture()
def otro_agente(monkeypatch):
    """Registra un segundo agente (mismas herramientas que ventas)."""
    monkeypatch.setitem(
        registry.REGISTRY["acme"],
        OTRO_AGENTE,
        registry.REGISTRY["acme"][AGENT],
    )
    return OTRO_AGENTE


# --- Utilidades -------------------------------------------------------------

def _token(agent_id: str = AGENT, tenant: str = TENANT,
            scopes: list[str] | None = None) -> str:
    response = client.post(
        "/auth/token",
        json={"agent_id": agent_id, "tenant": tenant, "scopes": scopes or []},
    )
    assert response.status_code == 200, response.text
    return response.json()["access_token"]


def _headers(agent_id: str = AGENT, tenant: str = TENANT,
             scopes: list[str] | None = None) -> dict:
    return {"Authorization": f"Bearer {_token(agent_id, tenant, scopes)}"}


def _admin_headers(tenant: str = TENANT) -> dict:
    return _headers(tenant=tenant, scopes=["admin"])


def _rpc_call(tool_name: str, arguments: dict, headers: dict | None = None,
              extra_headers: dict | None = None, request_id: int = 1):
    merged = dict(headers or _headers())
    if extra_headers:
        merged.update(extra_headers)
    return client.post(
        "/mcp",
        json={
            "jsonrpc": "2.0",
            "id": request_id,
            "method": "tools/call",
            "params": {"name": tool_name, "arguments": arguments},
        },
        headers=merged,
    )


def _decisions_named(name: str) -> list[dict]:
    return [d for d in observe.get_decisions() if d["decision"] == name]


def _tool_calls(calls: list[dict]) -> list[dict]:
    return [p for p in calls if p.get("method") == "tools/call"]


# --- Ejecución en sandbox (doble) -------------------------------------------

def test_llamada_permitida_se_ejecuta_en_sandbox(sandbox_env):
    call = _rpc_call("echo", {"text": "hola"})
    assert call.status_code == 200, call.text
    assert call.json()["result"] == {"text": "hola"}
    # Pin-check por HTTP + ejecución en sandbox: 2 llamadas contadas.
    assert len(sandbox_env.calls) == 2
    assert len(_tool_calls(sandbox_env.calls)) == 1
    assert _decisions_named("sandbox_executed")
    assert _decisions_named("allowed_observed")

    # El spec que recibió el runtime lleva el contexto y sin credenciales.
    assert len(sandbox_env.runtime.specs) == 1
    spec = sandbox_env.runtime.specs[0]
    assert spec.tool == "echo"
    assert spec.arguments == {"text": "hola"}
    assert spec.tenant == TENANT
    assert spec.agent_id == AGENT
    assert spec.trace_id == call.headers["X-Trace-Id"]
    assert spec.credentials == {}
    # Límites por entorno (defaults del paquete sandbox).
    assert spec.timeout_seconds == 10.0
    assert spec.cpu == 0.5
    assert spec.memory_mb == 256
    assert spec.egress_allowlist == []


def test_read_file_traversal_bloqueado_sandbox_blocked(sandbox_env):
    sandbox_env.repatch(block_traversal=True)
    call = _rpc_call("read_file", {"path": "../../etc/passwd"})
    assert call.status_code == 200, call.text
    error = call.json()["error"]
    assert error["code"] == -32602
    assert "sandbox" in error["message"].lower() or "workdir" in error["message"]
    # Bloqueado: no hay resultado ni ejecución registrada.
    assert "result" not in call.json()
    assert not _decisions_named("sandbox_executed")
    blocked = _decisions_named("sandbox_blocked")
    assert len(blocked) == 1
    assert blocked[0]["tool"] == "read_file"


def test_timeout_devuelve_32603(sandbox_env):
    sandbox_env.repatch(timeout_tools=("echo",))
    call = _rpc_call("echo", {"text": "hola"})
    assert call.status_code == 200, call.text
    error = call.json()["error"]
    assert error["code"] == -32603
    assert error["message"] == "sandbox timeout"
    assert _decisions_named("sandbox_timeout")
    assert not _decisions_named("sandbox_executed")


def test_sandbox_error_devuelve_32603(sandbox_env):
    sandbox_env.repatch(error_tools=("echo",))
    call = _rpc_call("echo", {"text": "hola"})
    assert call.status_code == 200, call.text
    error = call.json()["error"]
    assert error["code"] == -32603
    assert "Sandbox error" in error["message"]
    assert not _decisions_named("sandbox_executed")


def test_idempotencia_cachea_respuesta_del_sandbox(sandbox_env):
    headers = {"Idempotency-Key": "sandbox-001"}
    first = _rpc_call("echo", {"text": "hola"}, extra_headers=headers)
    assert first.status_code == 200
    assert "X-Idempotent-Replay" not in first.headers
    assert len(sandbox_env.runtime.specs) == 1

    second = _rpc_call("echo", {"text": "hola"}, extra_headers=headers)
    assert second.status_code == 200
    assert second.headers["X-Idempotent-Replay"] == "true"
    assert second.json() == first.json()
    # El replay no volvió a ejecutar en el sandbox.
    assert len(sandbox_env.runtime.specs) == 1


# --- Sandbox desactivado: camino legacy -------------------------------------

def test_sandbox_desactivado_usa_reenvio_http(sandbox_env, monkeypatch):
    monkeypatch.setenv("AGENTGUARD_SANDBOX", "0")
    call = _rpc_call("echo", {"text": "hola socket"})
    assert call.status_code == 200, call.text
    assert call.json()["result"] == {"text": "hola socket"}
    # El doble del runtime nunca se invocó: todo fue por HTTP falso.
    assert sandbox_env.runtime.specs == []
    assert len(sandbox_env.calls) == 2  # pin-check + reenvío
    disabled = _decisions_named("sandbox_disabled")
    assert len(disabled) == 1
    assert "inseguro" in disabled[0]["reason"]
    assert not _decisions_named("sandbox_executed")


# --- FakeRuntime real: bloqueo de traversal de extremo a extremo ------------

def test_fake_runtime_real_bloquea_traversal(live_sandbox_env):
    call = _rpc_call("read_file", {"path": "../../etc/passwd"})
    assert call.status_code == 200, call.text
    body = call.json()
    assert "error" in body
    # El runner devuelve el escape como error -32602 en stdout y
    # result_dict() lo traduce a SandboxError: el gateway responde
    # -32603. Lo que importa: no se ejecutó ni filtró nada.
    assert body["error"]["code"] == -32603
    assert "result" not in body
    assert not _decisions_named("sandbox_executed")


def test_fake_runtime_real_ejecuta_echo(live_sandbox_env):
    call = _rpc_call("echo", {"text": "hola real"})
    assert call.status_code == 200, call.text
    assert call.json()["result"] == {"text": "hola real"}
    assert _decisions_named("sandbox_executed")


def test_fake_runtime_real_read_file_simulado(live_sandbox_env):
    call = _rpc_call("read_file", {"path": "/tmp/notas.txt"})
    assert call.status_code == 200, call.text
    assert call.json()["result"] == {
        "path": "/tmp/notas.txt",
        "content": "contenido simulado de /tmp/notas.txt (mock)",
    }
    assert _decisions_named("sandbox_executed")


# --- Modo por endpoint + sandbox --------------------------------------------

def test_modo_cambiado_por_endpoint_afecta_siguiente_llamada(
    sandbox_env, enforce_dir, otro_agente
):
    # En enforce, agente-otro cae en default-deny y se bloquea.
    denied = _rpc_call(
        "echo", {"text": "hola"}, headers=_headers(agent_id=OTRO_AGENTE)
    )
    assert denied.json()["error"]["code"] == -32004
    assert _tool_calls(sandbox_env.calls) == []
    assert sandbox_env.runtime.specs == []

    # El admin pasa el tenant a observe: la misma llamada se ejecuta
    # en el sandbox (deny observado) sin tocar el YAML.
    assert client.post(
        "/policies/mode",
        json={"tenant": TENANT, "mode": "observe"}, headers=_admin_headers(),
    ).status_code == 200
    observed = _rpc_call(
        "echo", {"text": "hola"}, headers=_headers(agent_id=OTRO_AGENTE)
    )
    assert observed.status_code == 200
    assert observed.json()["result"] == {"text": "hola"}
    assert len(_tool_calls(sandbox_env.calls)) == 1
    assert len(sandbox_env.runtime.specs) == 1
    assert _decisions_named("denied_observed")
    assert _decisions_named("sandbox_executed")

    # Volver a enforce: vuelve a bloquear sin ejecutar.
    assert client.post(
        "/policies/mode",
        json={"tenant": TENANT, "mode": "enforce"}, headers=_admin_headers(),
    ).status_code == 200
    denied_again = _rpc_call(
        "echo", {"text": "hola"}, headers=_headers(agent_id=OTRO_AGENTE)
    )
    assert denied_again.json()["error"]["code"] == -32004
    assert len(sandbox_env.runtime.specs) == 1
