"""Tests de integración: motor de políticas en el gateway (Fase 3).

El mock-mcp se ejecuta en proceso, como en tests/test_gateway.py.
El bundle de políticas se controla con AGENTGUARD_POLICIES_DIR
apuntando a un directorio temporal: la semilla real del repo
(policies/acme-v1.yaml, modo observe) se usa tal cual cuando la
variable no está puesta, y un YAML enforce de pruebas cuando sí.

Reglas del seed (acme, observe): agente-ventas puede usar echo
libremente; read_file exige aprobación humana; lo demás se deniega
por defecto (sin regla catch-all, ver la nota en acme-v1.yaml).
"""

import importlib.util
import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from gateway import approvals, idempotency, mode, observe, rate_limit, registry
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

# Acme en observe pero SIN regla para echo: echo cae en default-deny.
ACME_OBSERVE_SIN_ECHO_YAML = """\
version: 1
tenant: acme
mode: observe
rules:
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
    yield
    observe.clear_decisions()
    approvals.clear()
    rate_limit.default_limiter.reset()
    idempotency.default_store.clear()
    _reset_policy_cache()
    mode.clear()


@pytest.fixture()
def mock_calls(monkeypatch):
    """Sustituye el transporte al mock por llamadas directas a su ruta.

    El pin-check (tools/list) sigue por el transporte HTTP falso y
    la ejecución (tools/call) por el doble del runtime del sandbox,
    que ejecuta el mock en proceso y registra el payload en esta
    misma lista: los conteos no cambian.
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

def _write(directory: Path, name: str, text: str) -> Path:
    path = directory / name
    path.write_text(text, encoding="utf-8")
    return path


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


def _decisions_named(name: str) -> list[dict]:
    return [d for d in observe.get_decisions() if d["decision"] == name]


def _pedir_aprobacion_read_file(mock_calls) -> str:
    """Llama a read_file en enforce y devuelve el approval_id."""
    call = _rpc_call("read_file", {"path": "/tmp/notas.txt"})
    assert call.status_code == 200, call.text
    result = call.json()["result"]
    assert result["status"] == "approval_required"
    assert result["tool"] == "read_file"
    assert result["approval_id"]
    return result["approval_id"]


# --- Semilla acme en modo observe -------------------------------------------

def test_observe_semilla_echo_pasa(mock_calls):
    call = _rpc_call("echo", {"text": "hola"})
    assert call.status_code == 200
    assert call.json()["result"] == {"text": "hola"}
    assert len(_tool_calls(mock_calls)) == 1
    decisions = observe.get_decisions()
    # allowed_observed (Fase 2) + sandbox_executed (Fase 4).
    assert len(decisions) == 2
    assert decisions[0]["decision"] == "allowed_observed"
    assert decisions[1]["decision"] == "sandbox_executed"


def test_observe_semilla_read_file_registra_aprobacion(mock_calls):
    call = _rpc_call("read_file", {"path": "/tmp/notas.txt"})
    assert call.status_code == 200
    assert call.json()["result"] == {
        "path": "/tmp/notas.txt",
        "content": "contenido simulado de /tmp/notas.txt (mock)",
    }
    # En observe se ejecuta, pero queda constancia de que la política
    # habría pedido aprobación humana.
    assert len(_tool_calls(mock_calls)) == 1
    assert _decisions_named("pending_approval")
    assert _decisions_named("allowed_observed")
    assert observe.get_decisions()[0]["decision"] == "allowed_observed"


def test_observe_deny_no_bloquea(mock_calls, policies_dir):
    # Acme en observe sin regla para echo: default-deny observado.
    _write(policies_dir, "acme-v1.yaml", ACME_OBSERVE_SIN_ECHO_YAML)
    call = _rpc_call("echo", {"text": "hola"})
    assert call.status_code == 200
    assert call.json()["result"] == {"text": "hola"}
    # Observe no bloquea: la llamada llegó al mock igualmente.
    assert len(_tool_calls(mock_calls)) == 1
    denied = _decisions_named("denied_observed")
    assert len(denied) == 1
    assert "denegación por defecto" in denied[0]["reason"]


# --- Modo enforce -----------------------------------------------------------

def test_enforce_echo_pasa(mock_calls, enforce_dir):
    call = _rpc_call("echo", {"text": "hola"})
    assert call.status_code == 200
    assert call.json()["result"] == {"text": "hola"}
    assert len(_tool_calls(mock_calls)) == 1
    assert _decisions_named("allowed_observed")


def test_enforce_read_file_pide_aprobacion(mock_calls, enforce_dir):
    call = _rpc_call("read_file", {"path": "/tmp/notas.txt"})
    assert call.status_code == 200
    result = call.json()["result"]
    assert result["status"] == "approval_required"
    assert result["approval_id"]
    assert result["tool"] == "read_file"
    assert "aprobación humana" in result["reason"]
    # El mock no se tocó: ni siquiera llegó un tools/call.
    assert _tool_calls(mock_calls) == []
    assert _decisions_named("pending_approval")

    # La aprobación aparece en el listado de pendientes.
    listing = client.get("/approvals", headers=_headers())
    assert listing.status_code == 200
    pending = listing.json()["approvals"]
    assert len(pending) == 1
    assert pending[0]["id"] == result["approval_id"]
    assert pending[0]["status"] == "pending"
    assert pending[0]["tool"] == "read_file"
    assert pending[0]["arguments"] == {"path": "/tmp/notas.txt"}


def test_enforce_aprobar_y_reenviar_ejecuta(mock_calls, enforce_dir):
    approval_id = _pedir_aprobacion_read_file(mock_calls)
    assert _tool_calls(mock_calls) == []

    approved = client.post(
        f"/approvals/{approval_id}/approve", headers=_admin_headers()
    )
    assert approved.status_code == 200, approved.text
    assert approved.json()["status"] == "approved"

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
    assert _decisions_named("approval_executed")

    # La aprobación quedó como ejecutada: un solo uso.
    fetched = client.get(f"/approvals/{approval_id}", headers=_headers())
    assert fetched.status_code == 200
    assert fetched.json()["status"] == "executed"


def test_enforce_rechazar_y_reenviar_da_error(mock_calls, enforce_dir):
    approval_id = _pedir_aprobacion_read_file(mock_calls)

    rejected = client.post(
        f"/approvals/{approval_id}/reject", headers=_admin_headers()
    )
    assert rejected.status_code == 200
    assert rejected.json()["status"] == "rejected"

    call = _rpc_call(
        "read_file", {"path": "/tmp/notas.txt"},
        extra_headers={"X-Approval-Id": approval_id},
    )
    assert call.status_code == 200
    assert call.json()["error"]["code"] == -32602
    assert "not approved" in call.json()["error"]["message"]
    assert _tool_calls(mock_calls) == []


def test_aprobacion_de_otro_agente_da_error(mock_calls, enforce_dir, otro_agente):
    approval_id = _pedir_aprobacion_read_file(mock_calls)
    assert client.post(
        f"/approvals/{approval_id}/approve", headers=_admin_headers()
    ).status_code == 200

    # Otro agente intenta usar la aprobación de agente-ventas.
    call = _rpc_call(
        "read_file", {"path": "/tmp/notas.txt"},
        headers=_headers(agent_id=OTRO_AGENTE),
        extra_headers={"X-Approval-Id": approval_id},
    )
    assert call.status_code == 200
    assert call.json()["error"]["code"] == -32602
    assert _tool_calls(mock_calls) == []


def test_aprobacion_de_otra_herramienta_da_error(mock_calls, enforce_dir):
    approval_id = _pedir_aprobacion_read_file(mock_calls)
    assert client.post(
        f"/approvals/{approval_id}/approve", headers=_admin_headers()
    ).status_code == 200

    # La aprobación era para read_file; usarla para echo no vale.
    call = _rpc_call(
        "echo", {"text": "hola"}, extra_headers={"X-Approval-Id": approval_id}
    )
    assert call.status_code == 200
    assert call.json()["error"]["code"] == -32602
    assert _tool_calls(mock_calls) == []


def test_enforce_deny_agente_sin_reglas(mock_calls, enforce_dir, otro_agente):
    # agente-otro está registrado pero no tiene reglas: default-deny.
    call = _rpc_call("echo", {"text": "hola"}, headers=_headers(agent_id=OTRO_AGENTE))
    assert call.status_code == 200
    error = call.json()["error"]
    assert error["code"] == -32004
    assert error["message"].startswith("Policy denied:")
    assert _tool_calls(mock_calls) == []
    denied = _decisions_named("denied_policy")
    assert len(denied) == 1
    assert "denegación por defecto" in denied[0]["reason"]


def test_enforce_idempotencia_con_aprobacion(mock_calls, enforce_dir):
    approval_id = _pedir_aprobacion_read_file(mock_calls)
    assert client.post(
        f"/approvals/{approval_id}/approve", headers=_admin_headers()
    ).status_code == 200

    headers = {"Idempotency-Key": "aprobada-001"}
    first = _rpc_call(
        "read_file", {"path": "/tmp/notas.txt"},
        extra_headers={**headers, "X-Approval-Id": approval_id},
    )
    assert first.status_code == 200
    assert "result" in first.json()
    assert "X-Idempotent-Replay" not in first.headers
    assert len(_tool_calls(mock_calls)) == 1

    # Repetir con la misma clave devuelve el replay sin reejecutar
    # (la aprobación ya está en "executed" y no haría falta).
    second = _rpc_call(
        "read_file", {"path": "/tmp/notas.txt"},
        extra_headers={**headers, "X-Approval-Id": approval_id},
    )
    assert second.status_code == 200
    assert second.headers["X-Idempotent-Replay"] == "true"
    assert second.json() == first.json()
    assert len(_tool_calls(mock_calls)) == 1


# --- Fallo de carga fail-closed ---------------------------------------------

def test_policy_load_failed_deniega(mock_calls, policies_dir):
    # Solo hay un YAML roto: no hay bundle válido en caché.
    _write(policies_dir, "roto.yaml", "version: [1,\ntenant: {")
    call = _rpc_call("echo", {"text": "hola"})
    assert call.status_code == 200
    error = call.json()["error"]
    assert error["code"] == -32004
    assert "policy load failed" in error["message"]
    assert _tool_calls(mock_calls) == []
    assert _decisions_named("denied_policy")


# --- Simulación y recarga ---------------------------------------------------

def test_simulate_devuelve_veredicto_sin_ejecutar(mock_calls):
    body = {"tenant": TENANT, "agent_id": AGENT, "roles": [], "tool": "echo"}
    response = client.post("/policies/simulate", json=body, headers=_headers())
    assert response.status_code == 200, response.text
    assert response.json() == {
        "verdict": "allow",
        "rule_id": "ventas-echo",
        "reason": "permitido por la regla 'ventas-echo'",
        "mode": "observe",
    }

    body["tool"] = "read_file"
    body["resource"] = "/tmp/notas.txt"
    response = client.post("/policies/simulate", json=body, headers=_headers())
    assert response.json()["verdict"] == "approval_required"
    assert response.json()["rule_id"] == "ventas-readfile-aprobacion"

    body["tool"] = "delete_all"
    response = client.post("/policies/simulate", json=body, headers=_headers())
    assert response.json()["verdict"] == "deny"
    assert response.json()["rule_id"] is None

    # Simular no ejecuta nada ni toca el mock.
    assert mock_calls == []
    assert observe.get_decisions() == []


def test_simulate_campos_faltantes_400():
    for body in ({}, {"tenant": TENANT}, {"tenant": TENANT, "agent_id": AGENT}):
        response = client.post(
            "/policies/simulate", json=body, headers=_headers()
        )
        assert response.status_code == 400, response.text


def test_reload_yaml_roto_conserva_bundle(mock_calls, enforce_dir):
    # Primero el gateway carga el bundle bueno (queda en caché).
    first = _rpc_call("echo", {"text": "antes"})
    assert first.json()["result"] == {"text": "antes"}

    _write(enforce_dir, "roto.yaml", "version: [1,\ntenant: {")
    response = client.post("/policies/reload", headers=_admin_headers())
    assert response.status_code == 500, response.text

    # El gateway sigue con el bundle anterior: echo se ejecuta.
    call = _rpc_call("echo", {"text": "hola"})
    assert call.status_code == 200
    assert call.json()["result"] == {"text": "hola"}
    # Dos tools/call en total: el "antes" y este (el reload fallido
    # no ejecutó nada).
    assert len(_tool_calls(mock_calls)) == 2

    # Al quitar el YAML roto, la recarga vuelve a funcionar.
    (enforce_dir / "roto.yaml").unlink()
    response = client.post("/policies/reload", headers=_admin_headers())
    assert response.status_code == 200, response.text
    assert response.json() == {"reloaded": True, "tenants": ["acme"]}


def test_reload_ok_devuelve_tenants(enforce_dir):
    response = client.post("/policies/reload", headers=_admin_headers())
    assert response.status_code == 200
    assert response.json() == {"reloaded": True, "tenants": ["acme"]}


# --- Endpoints de aprobaciones: casos límite --------------------------------

def test_aprobar_dos_veces_segunda_409(mock_calls, enforce_dir):
    approval_id = _pedir_aprobacion_read_file(mock_calls)
    first = client.post(f"/approvals/{approval_id}/approve", headers=_admin_headers())
    assert first.status_code == 200
    second = client.post(f"/approvals/{approval_id}/approve", headers=_admin_headers())
    assert second.status_code == 409


def test_rechazar_despues_de_aprobar_409(mock_calls, enforce_dir):
    approval_id = _pedir_aprobacion_read_file(mock_calls)
    assert client.post(
        f"/approvals/{approval_id}/approve", headers=_admin_headers()
    ).status_code == 200
    assert client.post(
        f"/approvals/{approval_id}/reject", headers=_admin_headers()
    ).status_code == 409


def test_aprobacion_inexistente_404():
    assert client.post(
        "/approvals/no-existe/approve", headers=_admin_headers()
    ).status_code == 404
    assert client.post(
        "/approvals/no-existe/reject", headers=_admin_headers()
    ).status_code == 404
    assert client.get("/approvals/no-existe", headers=_headers()).status_code == 404


def test_listado_pendientes_filtra_por_tenant(mock_calls, enforce_dir):
    approval_id = _pedir_aprobacion_read_file(mock_calls)
    all_pending = client.get("/approvals", headers=_headers())
    assert [a["id"] for a in all_pending.json()["approvals"]] == [approval_id]

    same_tenant = client.get(
        "/approvals", params={"tenant": TENANT}, headers=_headers()
    )
    assert [a["id"] for a in same_tenant.json()["approvals"]] == [approval_id]

    other_tenant = client.get(
        "/approvals", params={"tenant": "otro-tenant"}, headers=_headers()
    )
    assert other_tenant.json() == {"approvals": []}


def test_endpoints_politicas_exigen_autenticacion(enforce_dir):
    assert client.get("/approvals").status_code == 401
    assert client.get("/approvals/abc").status_code == 401
    assert client.post("/approvals/abc/approve").status_code == 401
    assert client.post("/approvals/abc/reject").status_code == 401
    assert client.post(
        "/policies/simulate",
        json={"tenant": TENANT, "agent_id": AGENT, "tool": "echo"},
    ).status_code == 401
    assert client.post("/policies/reload").status_code == 401


# --- Aprobaciones: solo admin del mismo tenant (Fase 4, ADR-0023) --------

def test_no_admin_no_puede_aprobar(mock_calls, enforce_dir):
    approval_id = _pedir_aprobacion_read_file(mock_calls)
    # Agente normal del mismo tenant: 403.
    response = client.post(
        f"/approvals/{approval_id}/approve", headers=_headers()
    )
    assert response.status_code == 403, response.text
    # Sigue pendiente: nadie la aprobó.
    fetched = client.get(f"/approvals/{approval_id}", headers=_headers())
    assert fetched.json()["status"] == "pending"


def test_no_admin_no_puede_rechazar(mock_calls, enforce_dir):
    approval_id = _pedir_aprobacion_read_file(mock_calls)
    response = client.post(
        f"/approvals/{approval_id}/reject", headers=_headers()
    )
    assert response.status_code == 403, response.text
    assert client.get(
        f"/approvals/{approval_id}", headers=_headers()
    ).json()["status"] == "pending"


def test_admin_de_otro_tenant_no_puede_aprobar(mock_calls, enforce_dir):
    approval_id = _pedir_aprobacion_read_file(mock_calls)
    response = client.post(
        f"/approvals/{approval_id}/approve",
        headers=_admin_headers(tenant="otro-tenant"),
    )
    assert response.status_code == 403, response.text
    assert client.get(
        f"/approvals/{approval_id}", headers=_headers()
    ).json()["status"] == "pending"


def test_admin_de_otro_tenant_no_puede_rechazar(mock_calls, enforce_dir):
    approval_id = _pedir_aprobacion_read_file(mock_calls)
    response = client.post(
        f"/approvals/{approval_id}/reject",
        headers=_admin_headers(tenant="otro-tenant"),
    )
    assert response.status_code == 403, response.text


def test_admin_mismo_tenant_aprueba_y_rechaza(mock_calls, enforce_dir):
    first = _pedir_aprobacion_read_file(mock_calls)
    assert client.post(
        f"/approvals/{first}/approve", headers=_admin_headers()
    ).status_code == 200

    second = _pedir_aprobacion_read_file(mock_calls)
    assert client.post(
        f"/approvals/{second}/reject", headers=_admin_headers()
    ).status_code == 200
    assert client.get(
        f"/approvals/{second}", headers=_headers()
    ).json()["status"] == "rejected"


def test_get_aprobacion_otro_tenant_403(mock_calls, enforce_dir):
    approval_id = _pedir_aprobacion_read_file(mock_calls)
    # Ni siquiera un admin de otro tenant puede leerla.
    assert client.get(
        f"/approvals/{approval_id}", headers=_admin_headers(tenant="otro-tenant")
    ).status_code == 403
    assert client.get(
        f"/approvals/{approval_id}", headers=_headers(tenant="otro-tenant")
    ).status_code == 403
    # Mismo tenant: admin y no-admin la ven.
    assert client.get(
        f"/approvals/{approval_id}", headers=_admin_headers()
    ).status_code == 200
    assert client.get(
        f"/approvals/{approval_id}", headers=_headers()
    ).status_code == 200


def test_listado_admin_ve_tenant_pedido_y_todo(mock_calls, enforce_dir):
    approval_id = _pedir_aprobacion_read_file(mock_calls)
    # Admin sin ?tenant=: todo.
    all_pending = client.get("/approvals", headers=_admin_headers())
    assert [a["id"] for a in all_pending.json()["approvals"]] == [approval_id]
    # Admin con ?tenant= del tenant: la ve.
    same = client.get(
        "/approvals", params={"tenant": TENANT}, headers=_admin_headers()
    )
    assert [a["id"] for a in same.json()["approvals"]] == [approval_id]
    # Admin con ?tenant= de otro: vacía (no hay pendientes ahí).
    other = client.get(
        "/approvals", params={"tenant": "otro-tenant"},
        headers=_admin_headers(),
    )
    assert other.json() == {"approvals": []}


# --- Modo por endpoint (Fase 4, ADR-0024) ---------------------------------

def test_get_mode_devuelve_modo_del_yaml(mock_calls):
    # Semilla acme: observe en el YAML, sin override.
    response = client.get(
        "/policies/mode", params={"tenant": TENANT}, headers=_headers()
    )
    assert response.status_code == 200, response.text
    assert response.json() == {
        "tenant": TENANT, "mode": "observe", "source": "yaml",
    }


def test_get_mode_tenant_sin_archivo_devuelve_default(mock_calls):
    """Un tenant sin archivo YAML ve el modo por defecto (el suyo)."""
    response = client.get(
        "/policies/mode",
        params={"tenant": "sin-archivo"},
        headers=_headers(tenant="sin-archivo"),
    )
    assert response.status_code == 200, response.text
    assert response.json() == {
        "tenant": "sin-archivo", "mode": "observe", "source": "default",
    }


def test_get_mode_otro_tenant_403(mock_calls):
    """Fase 9 (ADR-0046): el tenant del JWT manda; otro tenant es 403."""
    response = client.get(
        "/policies/mode", params={"tenant": "otro-tenant"}, headers=_headers()
    )
    assert response.status_code == 403, response.text
    assert "JWT" in response.json()["detail"]


def test_simulate_otro_tenant_403():
    """Fase 9 (ADR-0046): simular para otro tenant es 403."""
    body = {
        "tenant": "otro-tenant", "agent_id": AGENT,
        "roles": [], "tool": "echo",
    }
    response = client.post(
        "/policies/simulate", json=body, headers=_headers()
    )
    assert response.status_code == 403, response.text
    assert "JWT" in response.json()["detail"]


def test_get_mode_sin_tenant_400():
    assert client.get("/policies/mode", headers=_headers()).status_code == 400


def test_get_mode_exige_autenticacion():
    assert client.get("/policies/mode", params={"tenant": TENANT}).status_code == 401


def test_set_mode_solo_admin_mismo_tenant(mock_calls, enforce_dir):
    # No-admin del mismo tenant: 403.
    assert client.post(
        "/policies/mode",
        json={"tenant": TENANT, "mode": "observe"}, headers=_headers(),
    ).status_code == 403
    # Admin de otro tenant: 403.
    assert client.post(
        "/policies/mode",
        json={"tenant": TENANT, "mode": "observe"},
        headers=_admin_headers(tenant="otro-tenant"),
    ).status_code == 403
    # El modo no cambió: el YAML enforce sigue mandando.
    assert client.get(
        "/policies/mode", params={"tenant": TENANT}, headers=_headers()
    ).json()["mode"] == "enforce"


def test_set_mode_400_si_modo_invalido_o_falta_tenant():
    for body in (
        {"tenant": TENANT, "mode": "bloquear"},
        {"tenant": TENANT},
        {"mode": "observe"},
        {},
    ):
        response = client.post(
            "/policies/mode", json=body, headers=_admin_headers()
        )
        assert response.status_code == 400, (body, response.text)


def test_set_mode_cambia_modo_efectivo_y_queda_registrado(mock_calls, enforce_dir):
    # El YAML dice enforce.
    assert client.get(
        "/policies/mode", params={"tenant": TENANT}, headers=_headers()
    ).json() == {"tenant": TENANT, "mode": "enforce", "source": "yaml"}

    response = client.post(
        "/policies/mode",
        json={"tenant": TENANT, "mode": "observe"}, headers=_admin_headers(),
    )
    assert response.status_code == 200, response.text
    assert response.json() == {
        "tenant": TENANT, "mode": "observe", "source": "override",
    }
    assert client.get(
        "/policies/mode", params={"tenant": TENANT}, headers=_headers()
    ).json() == {"tenant": TENANT, "mode": "observe", "source": "override"}

    changed = [d for d in observe.get_decisions() if d["decision"] == "mode_changed"]
    assert len(changed) == 1
    assert changed[0]["tenant"] == TENANT
    assert changed[0]["agent_id"] == AGENT
    assert "observe" in changed[0]["reason"]

    # Volver a enforce por endpoint restaura el bloqueo.
    assert client.post(
        "/policies/mode",
        json={"tenant": TENANT, "mode": "enforce"}, headers=_admin_headers(),
    ).status_code == 200
    assert client.get(
        "/policies/mode", params={"tenant": TENANT}, headers=_headers()
    ).json()["mode"] == "enforce"


def test_modo_override_cambia_decision_enforce_a_observe(
    mock_calls, enforce_dir, otro_agente
):
    # En enforce, agente-otro cae en default-deny y se bloquea.
    denied = _rpc_call(
        "echo", {"text": "hola"}, headers=_headers(agent_id=OTRO_AGENTE)
    )
    assert denied.json()["error"]["code"] == -32004
    assert _tool_calls(mock_calls) == []

    # El admin pasa el tenant a observe por endpoint: la misma
    # llamada se ejecuta (deny observado) sin tocar el YAML.
    assert client.post(
        "/policies/mode",
        json={"tenant": TENANT, "mode": "observe"}, headers=_admin_headers(),
    ).status_code == 200
    observed = _rpc_call(
        "echo", {"text": "hola"}, headers=_headers(agent_id=OTRO_AGENTE)
    )
    assert observed.status_code == 200
    assert observed.json()["result"] == {"text": "hola"}
    assert len(_tool_calls(mock_calls)) == 1
    assert _decisions_named("denied_observed")

    # Volver a enforce: vuelve a bloquear.
    assert client.post(
        "/policies/mode",
        json={"tenant": TENANT, "mode": "enforce"}, headers=_admin_headers(),
    ).status_code == 200
    denied_again = _rpc_call(
        "echo", {"text": "hola"}, headers=_headers(agent_id=OTRO_AGENTE)
    )
    assert denied_again.json()["error"]["code"] == -32004
    assert len(_tool_calls(mock_calls)) == 1
