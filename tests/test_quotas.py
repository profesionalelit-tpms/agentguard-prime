"""Tests de cuotas por tenant (Fase 8, ADR-0042/ADR-0043).

- Límite por tenant además del per-agente (default 600/min,
  configurable con AGENTGUARD_TENANT_RATE_LIMIT_PER_MINUTE).
- Un tenant que agota su cuota no afecta a otro tenant.
- Un agente que agota su límite no agota el del resto de su tenant,
  salvo que el tenant entero llegue a su cuota.
- Fail-closed ante fallo interno del limitador.
"""

import pytest
from fastapi.testclient import TestClient

from gateway import rate_limit
from gateway.main import app
from gateway.tokens import issue_token

client = TestClient(app)

TENANT = "acme"
OTRO_TENANT = "globex"
AGENT = "agente-ventas"
OTRO_AGENTE = "agente-compras"


@pytest.fixture(autouse=True)
def _reset_limiters():
    rate_limit.default_limiter.reset()
    rate_limit.default_tenant_limiter.reset()
    yield
    rate_limit.default_limiter.reset()
    rate_limit.default_tenant_limiter.reset()


def _headers(agent_id: str = AGENT, tenant: str = TENANT) -> dict:
    token = issue_token(agent_id, tenant, "agentguard-gateway", [])
    return {"Authorization": f"Bearer {token}"}


def _tools_list(headers: dict):
    return client.post(
        "/mcp",
        json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
        headers=headers,
    )


# --- Límite por tenant (unidad) ---------------------------------------------

def test_tenant_limit_default_600_y_configurable(monkeypatch):
    assert rate_limit.DEFAULT_TENANT_LIMIT_PER_MINUTE == 600
    monkeypatch.setenv("AGENTGUARD_TENANT_RATE_LIMIT_PER_MINUTE", "120")
    assert rate_limit._default_tenant_limit() == 120
    monkeypatch.setenv("AGENTGUARD_TENANT_RATE_LIMIT_PER_MINUTE", "no-numero")
    assert rate_limit._default_tenant_limit() == 600


def test_tenant_que_agota_su_cuota_no_afecta_a_otro():
    limiter = rate_limit.TenantRateLimiter(limit_per_minute=2)
    assert limiter.check(TENANT)[0] is True
    assert limiter.check(TENANT)[0] is True
    assert limiter.check(TENANT)[0] is False
    # Otro tenant tiene su propia ventana.
    assert limiter.check(OTRO_TENANT)[0] is True


def test_limite_por_agente_no_agota_el_tenant():
    per_agent = rate_limit.RateLimiter(limit_per_minute=2)
    per_tenant = rate_limit.TenantRateLimiter(limit_per_minute=10)
    # El agente A agota su propio límite...
    assert per_agent.check(TENANT, AGENT)[0] is True
    assert per_agent.check(TENANT, AGENT)[0] is True
    assert per_agent.check(TENANT, AGENT)[0] is False
    # ...pero el tenant sigue teniendo cuota (solo 2 consumidas de 10).
    assert per_tenant.check(TENANT)[0] is True
    assert per_tenant.check(TENANT)[0] is True
    # Y otro agente del mismo tenant también pasa.
    assert per_agent.check(TENANT, OTRO_AGENTE)[0] is True


def test_tenant_entero_sin_cuota_bloquea_aunque_el_agente_tenga():
    per_agent = rate_limit.RateLimiter(limit_per_minute=5)
    per_tenant = rate_limit.TenantRateLimiter(limit_per_minute=3)
    # Tres llamadas entre dos agentes agotan el tenant.
    assert per_tenant.check(TENANT)[0] is True
    assert per_tenant.check(TENANT)[0] is True
    assert per_tenant.check(TENANT)[0] is True
    # El agente B aún tiene límite propio, pero el tenant no.
    assert per_agent.check(TENANT, OTRO_AGENTE)[0] is True
    assert per_tenant.check(TENANT)[0] is False


def test_tenant_limiter_fail_closed_ante_fallo_interno(monkeypatch):
    limiter = rate_limit.TenantRateLimiter(limit_per_minute=60)

    def _roto(*args, **kwargs):
        raise RuntimeError("fallo simulado del store interno")

    monkeypatch.setattr(limiter, "_prune", _roto)
    allowed, remaining, reset = limiter.check(TENANT)
    assert allowed is False
    assert remaining == 0
    assert reset == limiter.window_seconds


def test_check_tenant_usa_el_limitador_por_defecto():
    allowed, remaining, _ = rate_limit.check_tenant(TENANT)
    assert allowed is True
    assert remaining == rate_limit.default_tenant_limiter.limit - 1


# --- Cableado en /mcp (integración con tools/list) ---------------------------

def test_mcp_tenant_sin_cuota_429_y_otro_tenant_pasa(monkeypatch):
    monkeypatch.setattr(
        rate_limit, "default_tenant_limiter",
        rate_limit.TenantRateLimiter(limit_per_minute=2),
    )
    headers = _headers()
    assert _tools_list(headers).status_code == 200
    assert _tools_list(headers).status_code == 200
    agotado = _tools_list(headers)
    assert agotado.status_code == 429
    assert agotado.json()["error"]["code"] == -32029
    # Otro tenant no se ve afectado.
    assert _tools_list(_headers(tenant=OTRO_TENANT)).status_code == 200


def test_mcp_agente_sin_limite_429_pero_otro_agente_del_tenant_pasa(monkeypatch):
    monkeypatch.setattr(
        rate_limit, "default_limiter",
        rate_limit.RateLimiter(limit_per_minute=2),
    )
    monkeypatch.setattr(
        rate_limit, "default_tenant_limiter",
        rate_limit.TenantRateLimiter(limit_per_minute=10),
    )
    headers_a = _headers(agent_id=AGENT)
    assert _tools_list(headers_a).status_code == 200
    assert _tools_list(headers_a).status_code == 200
    assert _tools_list(headers_a).status_code == 429
    # Otro agente del mismo tenant sigue pasando: el tenant no se agotó.
    assert _tools_list(_headers(agent_id=OTRO_AGENTE)).status_code == 200


def test_mcp_tenant_agotado_bloquea_a_todos_sus_agentes(monkeypatch):
    monkeypatch.setattr(
        rate_limit, "default_limiter",
        rate_limit.RateLimiter(limit_per_minute=10),
    )
    monkeypatch.setattr(
        rate_limit, "default_tenant_limiter",
        rate_limit.TenantRateLimiter(limit_per_minute=2),
    )
    assert _tools_list(_headers(agent_id=AGENT)).status_code == 200
    assert _tools_list(_headers(agent_id=OTRO_AGENTE)).status_code == 200
    # El tenant llegó a su cuota: el tercer agente también recibe 429.
    assert _tools_list(_headers(agent_id="agente-soporte")).status_code == 429
