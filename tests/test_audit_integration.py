"""Tests de integración: auditoría encadenada por hash en el gateway (Fase 5).

Cada decisión del gateway se espeja en el ledger del tenant
(``gateway/audit``): el espejo vive en ``observe.record_decision``
y los eventos de autenticación, emisión de tokens, aprobaciones y
recarga de políticas se registran directamente con
``observe.audit_append`` (ADR-0032).

El ledger se apunta a un directorio temporal con
``AGENTGUARD_AUDIT_DIR`` y lotes de 3
(``AGENTGUARD_AUDIT_BATCH_SIZE=3``): ``get_ledger()`` relee el
entorno en cada llamada, así que cambiar las variables con
monkeypatch basta, sin reiniciar el proceso. Se lee de vuelta con
``read_entries`` y se comprueba la cadena con ``verify_chain``.

El mock-mcp se ejecuta en proceso, como en
tests/test_policy_enforcement.py.
"""

import importlib.util
import json
import logging
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from gateway import approvals, idempotency, mode, observe, rate_limit, registry
from gateway.audit import get_ledger
from gateway.main import _reset_policy_cache, app
from gateway.sandbox import reset_runtime_cache
from tests.sandbox_fake import patch_sandbox_runtime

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
OTRO_TENANT = "otro-tenant"
AGENT = "agente-ventas"
OTRO_AGENTE = "agente-otro"

# Semilla acme con el modo cambiado a enforce (mismas reglas).
ACME_ENFORCE_YAML = """\
version: 1
tenant: acme
mode: enforce
rules:
  - id: ventas-echo
    agent: agente-ventas
    tool: echo
    resource: "*"
    effect: allow
    description: "El agente de ventas puede usar echo libremente."
  - id: ventas-readfile-aprobacion
    agent: agente-ventas
    tool: read_file
    resource: "*"
    effect: allow
    require_approval: true
    description: "read_file es sensible: exige aprobación humana."
"""


# --- Fixtures ---------------------------------------------------------------

@pytest.fixture(autouse=True)
def _reset_state():
    """Limpia decisiones, aprobaciones, rate limiter, idempotencia, caché y overrides de modo."""
    observe.clear_decisions()
    approvals.clear()
    rate_limit.default_limiter.reset()
    idempotency.default_store.clear()
    _reset_policy_cache()
    mode.clear()
    observe._reset_audit_cache()
    yield
    observe.clear_decisions()
    approvals.clear()
    rate_limit.default_limiter.reset()
    idempotency.default_store.clear()
    _reset_policy_cache()
    mode.clear()
    observe._reset_audit_cache()


@pytest.fixture()
def audit_dir(monkeypatch, tmp_path):
    """Ledger temporal: dir y lote de 3 (firma de lote en cada 3ª entrada)."""
    monkeypatch.setenv("AGENTGUARD_AUDIT_DIR", str(tmp_path))
    monkeypatch.setenv("AGENTGUARD_AUDIT_BATCH_SIZE", "3")
    return tmp_path


@pytest.fixture()
def mock_calls(monkeypatch):
    """Sustituye el transporte al mock por llamadas directas a su ruta.

    El pin-check (tools/list) sigue por el transporte HTTP falso y
    la ejecución (tools/call) por el doble del runtime del sandbox.
    """
    calls: list[dict] = []

    async def fake_post_to_mock(payload: dict) -> dict:
        calls.append(payload)
        response = await mock_mcp.mcp(payload)
        return json.loads(response.body.decode("utf-8"))

    monkeypatch.setattr("gateway.main._post_to_mock", fake_post_to_mock)
    patch_sandbox_runtime(monkeypatch, mock_mcp, calls)
    return calls


@pytest.fixture()
def policies_dir(monkeypatch, tmp_path):
    """Dir temporal de políticas; el gateway lo usa vía env."""
    monkeypatch.setenv("AGENTGUARD_POLICIES_DIR", str(tmp_path))
    return tmp_path


@pytest.fixture()
def enforce_dir(policies_dir):
    """Dir temporal con la semilla acme en modo enforce."""
    (policies_dir / "acme-v1.yaml").write_text(ACME_ENFORCE_YAML, encoding="utf-8")
    return policies_dir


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


def _admin_headers(agent_id: str = AGENT, tenant: str = TENANT) -> dict:
    """Headers de un admin del tenant (scope ``admin`` del token)."""
    return _headers(agent_id=agent_id, tenant=tenant, scopes=["admin"])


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


def _tool_calls(calls: list[dict]) -> list[dict]:
    """Solo las llamadas tools/call que llegaron al mock (no el pin-check)."""
    return [p for p in calls if p.get("method") == "tools/call"]


def _entries(tenant: str = TENANT) -> list[dict]:
    """Entradas del ledger del tenant, en orden (sin firmas de lote)."""
    return get_ledger().read_entries(tenant)


def _decisions(tenant: str = TENANT) -> list[str]:
    return [e["decision"] for e in _entries(tenant)]


def _entries_named(decision: str, tenant: str = TENANT) -> list[dict]:
    return [e for e in _entries(tenant) if e["decision"] == decision]


def _pedir_aprobacion_read_file() -> str:
    """Llama a read_file en enforce y devuelve el approval_id."""
    call = _rpc_call("read_file", {"path": "/tmp/notas.txt"})
    assert call.status_code == 200, call.text
    result = call.json()["result"]
    assert result["status"] == "approval_required"
    assert result["approval_id"]
    return result["approval_id"]


# --- Llamada permitida --------------------------------------------------------

def test_llamada_permitida_deja_entradas_en_ledger(mock_calls, audit_dir):
    call = _rpc_call("echo", {"text": "hola"})
    assert call.status_code == 200
    assert call.json()["result"] == {"text": "hola"}
    assert len(_tool_calls(mock_calls)) == 1

    decisions = _decisions()
    # token_issued (emisión del token del header), auth_ok (la
    # autenticación del /mcp), allowed_observed y sandbox_executed.
    assert "token_issued" in decisions
    assert "auth_ok" in decisions
    assert "allowed_observed" in decisions
    assert "sandbox_executed" in decisions

    # La entrada auth_ok lleva la identidad verificada y el trace-id.
    auth_ok = _entries_named("auth_ok")
    assert len(auth_ok) == 1
    assert auth_ok[0]["tenant"] == TENANT
    assert auth_ok[0]["agent_id"] == AGENT
    assert auth_ok[0]["action"] == "auth"
    assert auth_ok[0]["trace_id"]

    # allowed_observed lleva la herramienta como acción.
    allowed = _entries_named("allowed_observed")
    assert len(allowed) == 1
    assert allowed[0]["action"] == "echo"

    # La cadena está íntegra (hashes y prev_hash encadenados, seq 1..n).
    assert get_ledger().verify_chain(TENANT) == []


def test_token_emitido_queda_registrado_sin_el_token(mock_calls, audit_dir):
    token = _token()
    issued = _entries_named("token_issued")
    assert len(issued) == 1
    assert issued[0]["tenant"] == TENANT
    assert issued[0]["agent_id"] == AGENT
    assert issued[0]["action"] == "auth/token"
    # El token nunca queda en el ledger: ni en reason ni en ningún campo.
    assert token not in json.dumps(issued, ensure_ascii=False)
    assert issued[0]["reason"] == ""


# --- Autenticación fallida --------------------------------------------------

def test_token_invalido_deja_auth_failed_y_no_ejecuta(mock_calls, audit_dir):
    call = client.post(
        "/mcp",
        json={
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": "echo", "arguments": {"text": "hola"}},
        },
        headers={"Authorization": "Bearer token-invalido"},
    )
    assert call.status_code == 401
    assert call.json()["error"]["code"] == -32001
    assert _tool_calls(mock_calls) == []

    # Sin identidad verificada, la entrada va al tenant "unknown".
    failed = _entries_named("auth_failed", tenant="unknown")
    assert len(failed) == 1
    assert failed[0]["action"] == "auth"
    assert failed[0]["agent_id"] == "unknown"
    assert "401" in failed[0]["reason"]
    # El token inválido no queda registrado en ningún campo.
    assert "token-invalido" not in json.dumps(failed, ensure_ascii=False)

    # Y en el tenant acme no hay nada de esta llamada.
    assert _entries(TENANT) == []


def test_sin_token_tambien_deja_auth_failed(mock_calls, audit_dir):
    call = client.post(
        "/mcp",
        json={
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": "echo", "arguments": {"text": "hola"}},
        },
    )
    assert call.status_code == 401
    assert _entries_named("auth_failed", tenant="unknown")


# --- Denegación por política ------------------------------------------------

def test_herramienta_denegada_en_enforce_deja_denied_policy(
    mock_calls, enforce_dir, otro_agente, audit_dir
):
    # agente-otro está registrado pero no tiene reglas: default-deny.
    call = _rpc_call("echo", {"text": "hola"}, headers=_headers(agent_id=OTRO_AGENTE))
    assert call.status_code == 200
    assert call.json()["error"]["code"] == -32004
    assert _tool_calls(mock_calls) == []

    denied = _entries_named("denied_policy")
    assert len(denied) == 1
    assert denied[0]["action"] == "echo"
    assert denied[0]["agent_id"] == OTRO_AGENTE
    assert "denegación por defecto" in denied[0]["reason"]
    # La llamada denegada también dejó su auth_ok previo.
    assert "auth_ok" in _decisions()
    assert get_ledger().verify_chain(TENANT) == []


# --- Aprobación aprobada y ejecutada ----------------------------------------

def test_aprobacion_aprobada_y_ejecutada_deja_entradas(
    mock_calls, enforce_dir, audit_dir
):
    approval_id = _pedir_aprobacion_read_file()
    assert _entries_named("pending_approval")

    approved = client.post(
        f"/approvals/{approval_id}/approve", headers=_admin_headers()
    )
    assert approved.status_code == 200, approved.text
    assert approved.json()["status"] == "approved"

    granted = _entries_named("approval_approved")
    assert len(granted) == 1
    assert granted[0]["action"] == f"approvals/{approval_id}"
    assert granted[0]["agent_id"] == AGENT
    assert AGENT in granted[0]["reason"]

    call = _rpc_call(
        "read_file", {"path": "/tmp/notas.txt"},
        extra_headers={"X-Approval-Id": approval_id},
    )
    assert call.status_code == 200, call.text
    assert call.json()["result"] == {
        "path": "/tmp/notas.txt",
        "content": "contenido simulado de /tmp/notas.txt (mock)",
    }
    assert len(_tool_calls(mock_calls)) == 1

    executed = _entries_named("approval_executed")
    assert len(executed) == 1
    assert executed[0]["action"] == "read_file"
    # approval_approved se registra una sola vez (mark_executed ya
    # va por observe, sin duplicar).
    assert len(_entries_named("approval_approved")) == 1
    assert get_ledger().verify_chain(TENANT) == []


def test_aprobacion_rechazada_deja_approval_rejected(
    mock_calls, enforce_dir, audit_dir
):
    approval_id = _pedir_aprobacion_read_file()
    rejected = client.post(
        f"/approvals/{approval_id}/reject", headers=_admin_headers()
    )
    assert rejected.status_code == 200
    assert rejected.json()["status"] == "rejected"

    entries = _entries_named("approval_rejected")
    assert len(entries) == 1
    assert entries[0]["action"] == f"approvals/{approval_id}"
    assert "approval_approved" not in _decisions()


# --- Cambio de modo y recarga de políticas ----------------------------------

def test_cambio_de_modo_por_admin_deja_mode_changed(
    mock_calls, enforce_dir, audit_dir
):
    response = client.post(
        "/policies/mode",
        json={"tenant": TENANT, "mode": "observe"}, headers=_admin_headers(),
    )
    assert response.status_code == 200, response.text

    changed = _entries_named("mode_changed")
    assert len(changed) == 1
    assert changed[0]["action"] == "policies/mode"
    assert changed[0]["agent_id"] == AGENT
    assert "observe" in changed[0]["reason"]
    # El cambio de modo se registra una sola vez (sin duplicar).
    assert len(changed) == 1


def test_recarga_de_politicas_deja_policy_reloaded(enforce_dir, audit_dir):
    response = client.post("/policies/reload", headers=_admin_headers())
    assert response.status_code == 200, response.text

    reloaded = _entries_named("policy_reloaded")
    assert len(reloaded) == 1
    assert reloaded[0]["action"] == "policies/reload"
    assert "acme" in reloaded[0]["reason"]


def test_recarga_fallida_deja_policy_reload_failed(
    mock_calls, enforce_dir, audit_dir
):
    (enforce_dir / "roto.yaml").write_text("version: [1,\ntenant: {",
                                            encoding="utf-8")
    response = client.post("/policies/reload", headers=_admin_headers())
    assert response.status_code == 500, response.text

    failed = _entries_named("policy_reload_failed")
    assert len(failed) == 1
    assert failed[0]["action"] == "policies/reload"
    assert "policy_reloaded" not in _decisions()


# --- Aislamiento por tenant -------------------------------------------------

def test_ledger_de_tenant_a_no_contiene_entradas_de_tenant_b(
    mock_calls, audit_dir
):
    # Una llamada como tenant B (sin registro: se rechaza, pero la
    # autenticación y el rechazo quedan en SU ledger).
    call = _rpc_call(
        "echo", {"text": "hola"},
        headers=_headers(agent_id="agente-b", tenant=OTRO_TENANT),
    )
    assert call.status_code == 200
    assert call.json()["error"]["code"] == -32602  # herramienta no registrada

    entries_b = _entries(OTRO_TENANT)
    assert entries_b
    assert all(e["tenant"] == OTRO_TENANT for e in entries_b)
    assert "auth_ok" in [e["decision"] for e in entries_b]
    assert "rejected_unregistered" in [e["decision"] for e in entries_b]

    # Y una llamada como tenant A no contamina el ledger de B ni viceversa.
    call_a = _rpc_call("echo", {"text": "hola"})
    assert call_a.status_code == 200
    assert all(e["tenant"] == TENANT for e in _entries(TENANT))
    assert all(e["tenant"] == OTRO_TENANT for e in _entries(OTRO_TENANT))
    assert not any(e["agent_id"] == "agente-b" for e in _entries(TENANT))
    assert not any(e["agent_id"] == AGENT for e in _entries(OTRO_TENANT))
    assert get_ledger().verify_chain(TENANT) == []
    assert get_ledger().verify_chain(OTRO_TENANT) == []


# --- Aviso FakeRuntime en el arranque ---------------------------------------

def test_arranque_con_fake_runtime_avisa_sin_aislamiento_real(
    monkeypatch, caplog
):
    """El gateway avisa en el arranque cuando no hay Docker real.

    Sin docker en PATH, `auto` resuelve FakeRuntime: el evento
    startup deja constancia clara en el log de que NO hay
    aislamiento real, y el arranque no falla.
    """
    monkeypatch.delenv("AGENTGUARD_SANDBOX_RUNTIME", raising=False)
    reset_runtime_cache()
    try:
        with caplog.at_level(logging.WARNING, logger="agentguard.gateway"):
            with caplog.at_level(logging.WARNING, logger="agentguard.sandbox"):
                with TestClient(app) as _client:
                    response = _client.get("/health")
                assert response.status_code == 200
    finally:
        reset_runtime_cache()
    assert "FakeRuntime" in caplog.text
    assert "NO hay aislamiento real" in caplog.text
