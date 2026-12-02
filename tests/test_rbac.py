"""Tests de RBAC por roles + ReBAC con OpenFGA (Fase 8, ADR-0042/ADR-0043).

- Claim ``role`` en los tokens (owner/admin/member), compatibilidad
  con tokens sin rol (member) y rechazo de roles desconocidos.
- ``gateway.rbac``: matriz de permisos y alias del scope admin.
- Endpoints: member -> 403 en aprobar y en POST /policies/mode;
  owner puede; admin de otro tenant -> 403.
- Enforcer ReBAC en proceso: tuplas directas, delegación por
  supervisor, fail-closed sin enforcer; cableado en /mcp (-32006).
"""

import importlib.util
import json
import time
import uuid
from pathlib import Path

import jwt
import pytest
from fastapi.testclient import TestClient

from gateway import approvals, idempotency, mode, observe, rate_limit
from gateway import rbac, tokens
from gateway.authorization import AuthorizationUnavailable, default_enforcer
from gateway.authorization.enforcer import InProcessEnforcer
from gateway.identity import AgentIdentity
from gateway.main import _reset_policy_cache, app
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
OTRO_TENANT = "globex"
AGENT = "agente-ventas"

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
    """Limpia decisiones, aprobaciones, limiters, idempotencia, caché, modo y enforcer."""
    observe.clear_decisions()
    approvals.clear()
    rate_limit.default_limiter.reset()
    rate_limit.default_tenant_limiter.reset()
    idempotency.default_store.clear()
    _reset_policy_cache()
    mode.clear()
    default_enforcer.reset()
    default_enforcer.auto_seed = True
    yield
    observe.clear_decisions()
    approvals.clear()
    rate_limit.default_limiter.reset()
    rate_limit.default_tenant_limiter.reset()
    idempotency.default_store.clear()
    _reset_policy_cache()
    mode.clear()
    default_enforcer.reset()
    default_enforcer.auto_seed = True


@pytest.fixture()
def mock_calls(monkeypatch):
    """Sustituye el transporte al mock por llamadas directas a su ruta."""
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


# --- Utilidades -------------------------------------------------------------

def _token(agent_id: str = AGENT, tenant: str = TENANT,
           scopes: list[str] | None = None,
           role: str | None = None) -> str:
    body: dict = {"agent_id": agent_id, "tenant": tenant, "scopes": scopes or []}
    if role is not None:
        body["role"] = role
    response = client.post("/auth/token", json=body)
    assert response.status_code == 200, response.text
    return response.json()["access_token"]


def _headers(agent_id: str = AGENT, tenant: str = TENANT,
             scopes: list[str] | None = None,
             role: str | None = None) -> dict:
    return {"Authorization": f"Bearer {_token(agent_id, tenant, scopes, role)}"}


def _role_headers(role: str, tenant: str = TENANT) -> dict:
    return _headers(role=role, tenant=tenant)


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


def _pedir_aprobacion_read_file(mock_calls) -> str:
    """Llama a read_file en enforce y devuelve el approval_id."""
    call = _rpc_call("read_file", {"path": "/tmp/notas.txt"})
    assert call.status_code == 200, call.text
    result = call.json()["result"]
    assert result["status"] == "approval_required"
    return result["approval_id"]


def _craft_token_without_role() -> str:
    """Token EdDSA válido firmado con la clave del laboratorio, SIN claim role."""
    signing_pem, _ = tokens._load_keys()
    now = int(time.time())
    payload = {
        "sub": AGENT,
        "tenant": TENANT,
        "resource": "agentguard-gateway",
        "scope": [],
        "jti": uuid.uuid4().hex,
        "iat": now,
        "exp": now + 900,
    }
    return jwt.encode(payload, signing_pem, algorithm="EdDSA")


def _craft_token_with_role(role: str) -> str:
    """Token EdDSA válido con un claim role arbitrario (p. ej. desconocido)."""
    signing_pem, _ = tokens._load_keys()
    now = int(time.time())
    payload = {
        "sub": AGENT,
        "tenant": TENANT,
        "resource": "agentguard-gateway",
        "scope": [],
        "role": role,
        "jti": uuid.uuid4().hex,
        "iat": now,
        "exp": now + 900,
    }
    return jwt.encode(payload, signing_pem, algorithm="EdDSA")


# --- Claim de rol en los tokens ---------------------------------------------

def test_issue_token_con_rol_y_verify_lo_devuelve():
    for role in ("owner", "admin", "member"):
        token = tokens.issue_token(AGENT, TENANT, "agentguard-gateway", [], role=role)
        assert tokens.verify_token(token)["role"] == role


def test_issue_token_sin_rol_es_member():
    token = tokens.issue_token(AGENT, TENANT, "agentguard-gateway", [])
    assert tokens.verify_token(token)["role"] == "member"


def test_issue_token_rol_invalido_lanza_token_error():
    with pytest.raises(tokens.TokenError):
        tokens.issue_token(AGENT, TENANT, "agentguard-gateway", [], role="superuser")


def test_verify_token_sin_claim_role_es_member():
    claims = tokens.verify_token(_craft_token_without_role())
    assert claims["role"] == "member"


def test_verify_token_rol_desconocido_se_rechaza():
    with pytest.raises(tokens.TokenInvalid):
        tokens.verify_token(_craft_token_with_role("root"))


def test_emisor_lab_acepta_rol_y_rechaza_rol_invalido():
    response = client.post(
        "/auth/token",
        json={"agent_id": AGENT, "tenant": TENANT, "role": "owner"},
    )
    assert response.status_code == 200
    assert tokens.verify_token(response.json()["access_token"])["role"] == "owner"

    bad = client.post(
        "/auth/token",
        json={"agent_id": AGENT, "tenant": TENANT, "role": "superuser"},
    )
    assert bad.status_code == 400


def test_emisor_lab_sin_rol_emite_member():
    response = client.post(
        "/auth/token", json={"agent_id": AGENT, "tenant": TENANT}
    )
    assert response.status_code == 200
    assert tokens.verify_token(response.json()["access_token"])["role"] == "member"


def test_identity_rellena_rol_desde_claim():
    identity = AgentIdentity(
        agent_id=AGENT, tenant=TENANT, resource="agentguard-gateway",
        scopes=[], role="admin",
    )
    assert identity.role == "admin"
    # El default del dataclass es member (tokens sin rol).
    legacy = AgentIdentity(
        agent_id=AGENT, tenant=TENANT, resource="agentguard-gateway",
        scopes=[],
    )
    assert legacy.role == "member"


# --- Módulo gateway.rbac ----------------------------------------------------

def test_rbac_matriz_can():
    owner = AgentIdentity(AGENT, TENANT, "agentguard-gateway", [], role="owner")
    admin = AgentIdentity(AGENT, TENANT, "agentguard-gateway", [], role="admin")
    member = AgentIdentity(AGENT, TENANT, "agentguard-gateway", [], role="member")
    for action in (
        rbac.ACTION_EXECUTE, rbac.ACTION_APPROVE, rbac.ACTION_REJECT,
        rbac.ACTION_CHANGE_MODE, rbac.ACTION_MANAGE_POLICIES,
        rbac.ACTION_MANAGE_BILLING, rbac.ACTION_REMOVE_OWNER,
    ):
        assert rbac.can(owner, action) is True
    for action in (
        rbac.ACTION_APPROVE, rbac.ACTION_REJECT,
        rbac.ACTION_CHANGE_MODE, rbac.ACTION_MANAGE_POLICIES,
    ):
        assert rbac.can(admin, action) is True
    # El admin NO puede tocar facturación ni expulsar owners.
    assert rbac.can(admin, rbac.ACTION_MANAGE_BILLING) is False
    assert rbac.can(admin, rbac.ACTION_REMOVE_OWNER) is False
    assert rbac.can(member, rbac.ACTION_EXECUTE) is True
    assert rbac.can(member, rbac.ACTION_APPROVE) is False
    assert rbac.can(member, rbac.ACTION_CHANGE_MODE) is False
    assert rbac.can(member, rbac.ACTION_MANAGE_BILLING) is False


def test_rbac_is_admin_acepta_rol_y_scope_heredado():
    admin = AgentIdentity(AGENT, TENANT, "agentguard-gateway", [], role="admin")
    owner = AgentIdentity(AGENT, TENANT, "agentguard-gateway", [], role="owner")
    member = AgentIdentity(AGENT, TENANT, "agentguard-gateway", [], role="member")
    legacy = AgentIdentity(AGENT, TENANT, "agentguard-gateway", ["admin"])
    assert rbac.is_admin(admin) is True
    assert rbac.is_admin(owner) is True
    assert rbac.is_admin(member) is False
    # Scope admin heredado (Fase 3) sigue valiendo como admin...
    assert rbac.is_admin(legacy) is True
    # ...pero nunca como owner.
    assert rbac.is_owner(legacy) is False
    assert rbac.can_manage_billing(legacy) is False


def test_rbac_require_role_403_sin_rol():
    from fastapi import HTTPException

    member = AgentIdentity(AGENT, TENANT, "agentguard-gateway", [], role="member")
    with pytest.raises(HTTPException) as excinfo:
        rbac.require_role(member, "admin", "owner")
    assert excinfo.value.status_code == 403
    # Con el rol pedido no lanza.
    rbac.require_role(member, "member")
    admin = AgentIdentity(AGENT, TENANT, "agentguard-gateway", [], role="admin")
    rbac.require_role(admin, "admin", "owner")


# --- Endpoints: aprobaciones y modo -----------------------------------------

def test_member_no_puede_aprobar(mock_calls, enforce_dir):
    approval_id = _pedir_aprobacion_read_file(mock_calls)
    response = client.post(
        f"/approvals/{approval_id}/approve", headers=_role_headers("member")
    )
    assert response.status_code == 403, response.text


def test_member_no_puede_rechazar(mock_calls, enforce_dir):
    approval_id = _pedir_aprobacion_read_file(mock_calls)
    response = client.post(
        f"/approvals/{approval_id}/reject", headers=_role_headers("member")
    )
    assert response.status_code == 403, response.text


def test_owner_puede_aprobar(mock_calls, enforce_dir):
    approval_id = _pedir_aprobacion_read_file(mock_calls)
    response = client.post(
        f"/approvals/{approval_id}/approve", headers=_role_headers("owner")
    )
    assert response.status_code == 200, response.text
    assert response.json()["status"] == "approved"


def test_admin_por_rol_puede_aprobar(mock_calls, enforce_dir):
    approval_id = _pedir_aprobacion_read_file(mock_calls)
    response = client.post(
        f"/approvals/{approval_id}/approve", headers=_role_headers("admin")
    )
    assert response.status_code == 200, response.text
    assert response.json()["status"] == "approved"


def test_scope_admin_heredado_sigue_pudiendo_aprobar(mock_calls, enforce_dir):
    approval_id = _pedir_aprobacion_read_file(mock_calls)
    response = client.post(
        f"/approvals/{approval_id}/approve",
        headers=_headers(scopes=["admin"]),
    )
    assert response.status_code == 200, response.text


def test_admin_de_otro_tenant_no_puede_aprobar(mock_calls, enforce_dir):
    approval_id = _pedir_aprobacion_read_file(mock_calls)
    response = client.post(
        f"/approvals/{approval_id}/approve",
        headers=_role_headers("admin", tenant=OTRO_TENANT),
    )
    assert response.status_code == 403, response.text


def test_owner_de_otro_tenant_no_puede_aprobar(mock_calls, enforce_dir):
    approval_id = _pedir_aprobacion_read_file(mock_calls)
    response = client.post(
        f"/approvals/{approval_id}/approve",
        headers=_role_headers("owner", tenant=OTRO_TENANT),
    )
    assert response.status_code == 403, response.text


def test_token_sin_rol_es_member_y_no_puede_aprobar(mock_calls, enforce_dir):
    approval_id = _pedir_aprobacion_read_file(mock_calls)
    # Token emitido sin rol (compatibilidad): es member -> 403.
    response = client.post(
        f"/approvals/{approval_id}/approve", headers=_headers()
    )
    assert response.status_code == 403, response.text


def test_member_no_puede_cambiar_modo():
    response = client.post(
        "/policies/mode",
        json={"tenant": TENANT, "mode": "enforce"},
        headers=_role_headers("member"),
    )
    assert response.status_code == 403, response.text


def test_owner_puede_cambiar_modo():
    response = client.post(
        "/policies/mode",
        json={"tenant": TENANT, "mode": "enforce"},
        headers=_role_headers("owner"),
    )
    assert response.status_code == 200, response.text
    assert response.json()["mode"] == "enforce"


def test_admin_por_rol_puede_cambiar_modo():
    response = client.post(
        "/policies/mode",
        json={"tenant": TENANT, "mode": "observe"},
        headers=_role_headers("admin"),
    )
    assert response.status_code == 200, response.text


def test_admin_de_otro_tenant_no_puede_cambiar_modo():
    response = client.post(
        "/policies/mode",
        json={"tenant": TENANT, "mode": "enforce"},
        headers=_role_headers("admin", tenant=OTRO_TENANT),
    )
    assert response.status_code == 403, response.text


# --- Enforcer ReBAC en proceso ----------------------------------------------

def test_enforcer_tupla_directa_permite():
    enforcer = InProcessEnforcer(auto_seed=False)
    assert enforcer.check(AGENT, "invoke", "echo", TENANT) is False
    enforcer.write_tuples([("tool:echo", "can_invoke", f"agent:{TENANT}:{AGENT}")])
    assert enforcer.check(AGENT, "invoke", "echo", TENANT) is True
    # Otra herramienta sigue denegada; otro agente también.
    assert enforcer.check(AGENT, "invoke", "read_file", TENANT) is False
    assert enforcer.check("agente-otro", "invoke", "echo", TENANT) is False


def test_enforcer_borrar_tupla_vuelve_a_denegar():
    enforcer = InProcessEnforcer(auto_seed=False)
    tup = ("tool:echo", "can_invoke", f"agent:{TENANT}:{AGENT}")
    enforcer.write_tuples([tup])
    assert enforcer.check(AGENT, "invoke", "echo", TENANT) is True
    enforcer.delete_tuples([tup])
    assert enforcer.check(AGENT, "invoke", "echo", TENANT) is False


def test_enforcer_supervisor_hereda_invocacion():
    enforcer = InProcessEnforcer(auto_seed=False)
    jefe = "agente-jefe"
    # El subordinado puede invocar echo; su supervisor hereda.
    enforcer.write_tuples([
        ("tool:echo", "can_invoke", f"agent:{TENANT}:{AGENT}#supervisor"),
        (f"agent:{TENANT}:{AGENT}", "supervisor", f"agent:{TENANT}:{jefe}"),
    ])
    assert enforcer.check(jefe, "invoke", "echo", TENANT) is True
    # El subordinado directo NO tiene la tupla directa: denegado.
    assert enforcer.check(AGENT, "invoke", "echo", TENANT) is False
    # Otro agente que no es supervisor: denegado.
    assert enforcer.check("agente-otro", "invoke", "echo", TENANT) is False


def test_enforcer_miembro_del_tenant_puede_leer_recurso():
    enforcer = InProcessEnforcer(auto_seed=False)
    enforcer.write_tuples([
        ("resource:pedido-123", "can_read", f"tenant:{TENANT}#member"),
        (f"tenant:{TENANT}", "member", f"agent:{TENANT}:{AGENT}"),
    ])
    assert enforcer.check(AGENT, "read", "pedido-123", TENANT) is True
    assert enforcer.check(AGENT, "write", "pedido-123", TENANT) is False
    assert enforcer.check("agente-otro", "read", "pedido-123", TENANT) is False


def test_enforcer_tenant_en_la_identidad_impide_cruce():
    enforcer = InProcessEnforcer(auto_seed=False)
    enforcer.write_tuples([("tool:echo", "can_invoke", f"agent:{TENANT}:{AGENT}")])
    # La misma tupla no vale para otro tenant.
    assert enforcer.check(AGENT, "invoke", "echo", OTRO_TENANT) is False


def test_enforcer_auto_seed_refleja_el_registro():
    enforcer = InProcessEnforcer(auto_seed=True)
    # agente-ventas está registrado para echo en acme.
    assert enforcer.check(AGENT, "invoke", "echo", TENANT) is True
    # ...pero no para una herramienta no registrada.
    assert enforcer.check(AGENT, "invoke", "no_existe", TENANT) is False


def test_enforcer_accion_desconocida_deniega():
    enforcer = InProcessEnforcer(auto_seed=False)
    assert enforcer.check(AGENT, "borrar", "echo", TENANT) is False


def test_enforcer_no_disponible_lanza_y_es_fail_closed():
    enforcer = InProcessEnforcer(auto_seed=False)
    enforcer.set_available(False)
    with pytest.raises(AuthorizationUnavailable):
        enforcer.check(AGENT, "invoke", "echo", TENANT)


def test_enforcer_fallo_interno_lanza_y_es_fail_closed(monkeypatch):
    """Un fallo interno no es una denegación: el enforcer no responde.

    Fase 9: ``check`` lanza ``AuthorizationUnavailable`` y el
    gateway lo trata como indisponibilidad (deniega siempre,
    también en modo observe), en vez de devolver False y que el
    gateway lo confunda con una denegación explícita.
    """
    enforcer = InProcessEnforcer(auto_seed=False)

    def _roto(*args, **kwargs):
        raise RuntimeError("store roto")

    monkeypatch.setattr(enforcer.store, "has", _roto)
    with pytest.raises(AuthorizationUnavailable):
        enforcer.check(AGENT, "invoke", "echo", TENANT)


# --- Cableado ReBAC en /mcp -------------------------------------------------

def test_mcp_sin_tupla_y_sin_autoseed_deniega_32006(mock_calls, enforce_dir):
    default_enforcer.auto_seed = False
    call = _rpc_call("echo", {"text": "hola"})
    assert call.status_code == 200
    error = call.json()["error"]
    assert error["code"] == -32006
    assert "Authorization denied" in error["message"]
    assert not [c for c in mock_calls if c.get("method") == "tools/call"]
    decisions = [d for d in observe.get_decisions()
                 if d["decision"] == "denied_authorization"]
    assert len(decisions) == 1


def test_mcp_con_tupla_explicita_pasa(mock_calls, enforce_dir):
    default_enforcer.auto_seed = False
    default_enforcer.write_tuples(
        [("tool:echo", "can_invoke", f"agent:{TENANT}:{AGENT}")]
    )
    call = _rpc_call("echo", {"text": "hola"})
    assert call.status_code == 200, call.text
    assert call.json()["result"] == {"text": "hola"}


def test_mcp_enforcer_caido_deniega_fail_closed(mock_calls, enforce_dir):
    default_enforcer.set_available(False)
    call = _rpc_call("echo", {"text": "hola"})
    assert call.status_code == 200
    assert call.json()["error"]["code"] == -32006
    assert not [c for c in mock_calls if c.get("method") == "tools/call"]


# --- ReBAC en modo observe (Fase 9, ADR-0043) -------------------------------

ACME_OBSERVE_YAML = ACME_ENFORCE_YAML.replace(
    "mode: enforce", "mode: observe", 1
)


@pytest.fixture()
def observe_dir(policies_dir):
    """Dir temporal con la semilla acme en modo observe."""
    (policies_dir / "acme-v1.yaml").write_text(ACME_OBSERVE_YAML, encoding="utf-8")
    return policies_dir


def test_mcp_rebac_denegado_en_observe_registra_y_ejecuta(
    mock_calls, observe_dir
):
    """Denegación ReBAC explícita en observe: se registra y se ejecuta.

    Sin tupla y sin auto-seed el enforcer deniega, pero el tenant
    está en observe: la llamada continúa y queda
    ``denied_authorization`` en el ledger con su motivo, seguida
    de ``allowed_observed`` y ``sandbox_executed``.
    """
    default_enforcer.auto_seed = False
    call = _rpc_call("echo", {"text": "hola"})
    assert call.status_code == 200, call.text
    assert call.json()["result"] == {"text": "hola"}
    assert [c for c in mock_calls if c.get("method") == "tools/call"]
    denied = [d for d in observe.get_decisions()
              if d["decision"] == "denied_authorization"]
    assert len(denied) == 1
    assert "modo observe" in denied[0]["reason"]
    decisions = [d["decision"] for d in observe.get_decisions()]
    assert decisions.index("denied_authorization") < decisions.index(
        "allowed_observed"
    )


def test_mcp_enforcer_caido_en_observe_deniega_fail_closed(
    mock_calls, observe_dir
):
    """Enforcer caído en observe: fail-closed, también en observe.

    La indisponibilidad no es una denegación explícita: no se
    observa, se deniega con -32006 y no se ejecuta nada.
    """
    default_enforcer.set_available(False)
    call = _rpc_call("echo", {"text": "hola"})
    assert call.status_code == 200
    assert call.json()["error"]["code"] == -32006
    assert not [c for c in mock_calls if c.get("method") == "tools/call"]
    denied = [d for d in observe.get_decisions()
              if d["decision"] == "denied_authorization"]
    assert len(denied) == 1
    assert "no disponible" in denied[0]["reason"]


# --- Auto-seed solo en laboratorio (Fase 9, ADR-0043) -----------------------

def test_autoseed_lo_decide_el_entorno(monkeypatch):
    """AGENTGUARD_LAB_AUTO_SEED=0 apaga el auto-seed al construir.

    Sin la variable (laboratorio) el auto-seed está activo; en
    producción la variable debe ser 0 y solo valen las tuplas
    escritas en OpenFGA.
    """
    monkeypatch.setenv("AGENTGUARD_LAB_AUTO_SEED", "0")
    assert InProcessEnforcer().auto_seed is False
    monkeypatch.setenv("AGENTGUARD_LAB_AUTO_SEED", "1")
    assert InProcessEnforcer().auto_seed is True
    monkeypatch.delenv("AGENTGUARD_LAB_AUTO_SEED")
    assert InProcessEnforcer().auto_seed is True
    # Un valor explícito en el constructor manda sobre el entorno.
    monkeypatch.setenv("AGENTGUARD_LAB_AUTO_SEED", "0")
    assert InProcessEnforcer(auto_seed=True).auto_seed is True
    assert InProcessEnforcer(auto_seed=False).auto_seed is False


def test_sin_autoseed_solo_valen_las_tuplas(monkeypatch):
    """Con auto-seed apagado, el registro no autoriza por sí solo."""
    monkeypatch.setenv("AGENTGUARD_LAB_AUTO_SEED", "0")
    enforcer = InProcessEnforcer()
    assert enforcer.check(AGENT, "invoke", "echo", TENANT) is False
    enforcer.write_tuples(
        [("tool:echo", "can_invoke", f"agent:{TENANT}:{AGENT}")]
    )
    assert enforcer.check(AGENT, "invoke", "echo", TENANT) is True
