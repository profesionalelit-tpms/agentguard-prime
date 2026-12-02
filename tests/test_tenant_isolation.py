"""Tests de aislamiento por tenant (Fase 8, ADR-0040/ADR-0041).

Tres capas, tres bloques de tests:

(a) Guarda del store SQLite (``retail/store.py``): espejo en Python
    de la RLS de Postgres. Un archivo compartido entre tenants nunca
    devuelve datos ajenos, y escribir con otro tenant falla.
(b) Middleware de tenant del gateway (``gateway/tenant_context.py``):
    el tenant del cuerpo que difiere del JWT -> 403; el contexto se
    fija tras autenticar y se propaga a jobs en background.
(c) DDL de Postgres (``retail/schema_postgres.sql``): RLS FORZADA en
    las 5 tablas, políticas por tabla, rol sin privilegios y GRANTs
    mínimos (sin DELETE sobre events). Es un test estático sobre el
    texto del DDL: el DDL NO se ha validado contra un Postgres real
    en este entorno (sin Docker); ver la nota al final del SQL.

La base SQLite vive siempre en ``tmp_path``: nunca se escribe en
el repo.
"""

import json
import re
import sqlite3
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from gateway import idempotency, observe, rate_limit, tokens
from gateway.main import app
from gateway.tenant_context import (
    TenantContext,
    get_current_context,
    get_current_tenant,
    reset_current_context,
    run_with_tenant_context,
    set_current_context,
)
from retail import EventStore, TenantMismatchError
from retail.events import ORDER_PLACED, STOCK_RESERVED

REPO = Path(__file__).resolve().parent.parent
DDL_PATH = REPO / "retail" / "schema_postgres.sql"

client = TestClient(app)

TENANT = "acme"
OTHER = "otro-tenant"
AGENT = "agente-ventas"


# --- Fixtures ---------------------------------------------------------------


@pytest.fixture(autouse=True)
def _reset_state():
    """Limpia el decision log, el rate limiter y el store idempotente."""
    observe.clear_decisions()
    rate_limit.default_limiter.reset()
    idempotency.default_store.clear()
    yield
    observe.clear_decisions()
    rate_limit.default_limiter.reset()
    idempotency.default_store.clear()


@pytest.fixture
def store(tmp_path):
    s = EventStore(tmp_path / "test.db")
    yield s
    s.close()


def _headers(tenant: str = TENANT) -> dict:
    token = tokens.issue_token(
        AGENT, tenant, "agentguard-gateway", ["tools:call"]
    )
    return {"Authorization": f"Bearer {token}"}


def _mcp_body(**extra) -> dict:
    body = {"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}
    body.update(extra)
    return body


def _insert_foreign_rows(db_path: Path) -> None:
    """Siembra filas de OTRO tenant directamente en el archivo.

    Simula un archivo compartido entre tenants (lo que en
    producción impide la RLS). OJO: las claves primarias
    (``aggregate_id`` en snapshots, ``saga_id`` en saga_states,
    ``event_id`` en inbox) son de una sola columna, así que dos
    tenants NO pueden tener la misma clave en el mismo archivo ni
    siquiera en Postgres con RLS (el índice único ve todas las
    filas; ver ADR-0040). Por eso las filas ajenas usan otros ids;
    lo que se comprueba es que ninguna lectura del tenant propio
    las devuelve.
    """
    conn = sqlite3.connect(str(db_path))
    conn.execute(
        "INSERT INTO events (event_id, aggregate_id, tenant, seq, type,"
        " version, data, occurred_at, idempotency_key)"
        " VALUES ('evt-foreign-1', 'order-foreign', ?, 99, 'OrderPlaced', 1,"
        " '{\"total_cents\": 999}', '2026-12-02T00:00:00Z', NULL)",
        (OTHER,),
    )
    conn.execute(
        "INSERT INTO outbox (event_id, aggregate_id, tenant, type,"
        " payload, created_at, published)"
        " VALUES ('evt-foreign-1', 'order-foreign', ?, 'OrderPlaced', '{}',"
        " '2026-12-02T00:00:00Z', 0)",
        (OTHER,),
    )
    conn.execute(
        "INSERT INTO snapshots (aggregate_id, tenant, seq, state, updated_at)"
        " VALUES ('order-foreign', ?, 99, '{\"status\": \"ajeno\"}',"
        " '2026-12-02T00:00:00Z')",
        (OTHER,),
    )
    conn.execute(
        "INSERT INTO saga_states (saga_id, tenant, state, updated_at)"
        " VALUES ('saga-foreign', ?, '{\"status\": \"ajeno\"}',"
        " '2026-12-02T00:00:00Z')",
        (OTHER,),
    )
    conn.execute(
        "INSERT INTO inbox (event_id, tenant, processed_at)"
        " VALUES ('evt-foreign-1', ?, '2026-12-02T00:00:00Z')",
        (OTHER,),
    )
    conn.commit()
    conn.close()


# --- (a) Guarda del store ---------------------------------------------------


def test_append_rejects_other_tenant(store):
    with pytest.raises(TenantMismatchError):
        store.append("order-1", ORDER_PLACED, {}, tenant=OTHER)
    # Sin escribir nada: el store sigue vacío.
    assert store.all_events() == []
    # El tenant propio sí pasa.
    event = store.append("order-1", ORDER_PLACED, {}, tenant=TENANT)
    assert event.tenant == TENANT


def test_append_many_rejects_other_tenant_atomically(store):
    with pytest.raises(TenantMismatchError):
        store.append_many(
            [
                {"aggregate_id": "order-1", "type": ORDER_PLACED, "data": {}},
                {
                    "aggregate_id": "order-1",
                    "type": STOCK_RESERVED,
                    "data": {},
                    "tenant": OTHER,
                },
            ]
        )
    # El batch entero se rechaza antes de escribir: nada guardado.
    assert store.all_events() == []


def test_load_and_all_events_hide_foreign_rows(store, tmp_path):
    store.append("order-1", ORDER_PLACED, {"total_cents": 1000})
    store.append("order-1", STOCK_RESERVED, {"sku": "ARROZ-5KG"})
    db_path = tmp_path / "test.db"
    store.close()
    _insert_foreign_rows(db_path)
    reopened = EventStore(db_path)
    try:
        own = reopened.load("order-1")
        assert [e.seq for e in own] == [1, 2]
        assert all(e.tenant == TENANT for e in own)
        # El agregado ajeno es invisible aunque se pida por su id.
        assert reopened.load("order-foreign") == []
        assert reopened.all_events() == own
        # Pedir explícitamente otro tenant devuelve NADA (fail-closed),
        # no los eventos propios ni los ajenos.
        assert reopened.all_events(tenant=OTHER) == []
        assert reopened.all_events(tenant=TENANT) == own
    finally:
        reopened.close()


def test_snapshot_isolation_same_aggregate(store, tmp_path):
    store.save_snapshot("order-1", 2, {"status": "paid"})
    db_path = tmp_path / "test.db"
    store.close()
    _insert_foreign_rows(db_path)
    reopened = EventStore(db_path)
    try:
        assert reopened.load_snapshot("order-1") == (2, {"status": "paid"})
        assert reopened.load_snapshot("order-foreign") is None
        # Reemplazar el snapshot propio NO borra el ajeno.
        reopened.save_snapshot("order-1", 3, {"status": "confirmed"})
        assert reopened.load_snapshot("order-1") == (
            3,
            {"status": "confirmed"},
        )
        conn = sqlite3.connect(str(db_path))
        foreign = conn.execute(
            "SELECT state FROM snapshots WHERE aggregate_id = ? AND tenant = ?",
            ("order-foreign", OTHER),
        ).fetchone()
        conn.close()
        assert json.loads(foreign[0]) == {"status": "ajeno"}
    finally:
        reopened.close()


def test_saga_isolation_same_id(store, tmp_path):
    store.save_saga("saga-1", {"status": "running", "step": 1})
    db_path = tmp_path / "test.db"
    store.close()
    _insert_foreign_rows(db_path)
    reopened = EventStore(db_path)
    try:
        assert reopened.load_saga("saga-1") == {"status": "running", "step": 1}
        assert reopened.load_saga("saga-foreign") is None
        assert [s["saga_id"] for s in reopened.list_sagas()] == ["saga-1"]
        assert reopened.list_sagas(status="running") != []
        assert reopened.list_sagas(status="ajeno") == []
        assert reopened.load_saga("saga-inexistente") is None
    finally:
        reopened.close()


def test_outbox_and_inbox_only_own_tenant(store, tmp_path):
    store.append("order-1", ORDER_PLACED, {})
    db_path = tmp_path / "test.db"
    store.close()
    _insert_foreign_rows(db_path)
    reopened = EventStore(db_path)
    try:
        claimed = reopened.outbox_claim(limit=10)
        assert [r["event_id"] for r in claimed] != ["evt-foreign-1"]
        assert all(r["tenant"] == TENANT for r in claimed)
        assert reopened.outbox_pending() == []
        # La marca de inbox ajena no deduplica en este tenant.
        assert reopened.inbox_seen("evt-foreign-1") is False
    finally:
        reopened.close()


def test_migration_adds_tenant_column_to_old_file(tmp_path):
    """Un archivo de Fase 7 (sin columna tenant) se migra al abrirlo."""
    db_path = tmp_path / "old.db"
    conn = sqlite3.connect(str(db_path))
    conn.execute(
        "CREATE TABLE snapshots (aggregate_id TEXT PRIMARY KEY,"
        " seq INTEGER NOT NULL, state TEXT NOT NULL,"
        " updated_at TEXT NOT NULL)"
    )
    conn.execute(
        "CREATE TABLE saga_states (saga_id TEXT PRIMARY KEY,"
        " state TEXT NOT NULL, updated_at TEXT NOT NULL)"
    )
    conn.execute(
        "CREATE TABLE inbox (event_id TEXT PRIMARY KEY,"
        " processed_at TEXT NOT NULL)"
    )
    conn.commit()
    conn.close()
    store = EventStore(db_path)
    try:
        conn = sqlite3.connect(str(db_path))
        for table in ("snapshots", "saga_states", "inbox"):
            cols = [
                r[1]
                for r in conn.execute(f"PRAGMA table_info({table})").fetchall()
            ]
            assert "tenant" in cols
        conn.close()
        # Y el store funciona sobre el archivo migrado.
        store.save_snapshot("order-1", 1, {"status": "paid"})
        assert store.load_snapshot("order-1") == (1, {"status": "paid"})
    finally:
        store.close()


def test_default_tenant_acme_still_works():
    store = EventStore()
    assert store.tenant == "acme"
    event = store.append("order-1", ORDER_PLACED, {})
    assert event.tenant == "acme"
    assert store.load("order-1") == [event]
    store.close()


# --- (b) Middleware de tenant del gateway -----------------------------------


def test_mcp_body_tenant_mismatch_403():
    response = client.post(
        "/mcp", json=_mcp_body(tenant=OTHER), headers=_headers(TENANT)
    )
    assert response.status_code == 403
    assert response.json()["error"]["code"] == -32003


def test_mcp_body_tenant_id_mismatch_403():
    response = client.post(
        "/mcp", json=_mcp_body(tenant_id=OTHER), headers=_headers(TENANT)
    )
    assert response.status_code == 403


def test_mcp_params_tenant_mismatch_403():
    response = client.post(
        "/mcp",
        json=_mcp_body(params={"tenant": OTHER}),
        headers=_headers(TENANT),
    )
    assert response.status_code == 403


def test_mcp_body_tenant_match_ok():
    response = client.post(
        "/mcp", json=_mcp_body(tenant=TENANT), headers=_headers(TENANT)
    )
    assert response.status_code == 200
    assert response.headers["X-Tenant"] == TENANT


def test_mcp_without_body_tenant_ok_and_context_header():
    response = client.post("/mcp", json=_mcp_body(), headers=_headers(TENANT))
    assert response.status_code == 200
    # El middleware propagó el tenant del JWT a la respuesta.
    assert response.headers["X-Tenant"] == TENANT
    assert response.headers["X-Trace-Id"]


def test_health_has_no_tenant_context():
    response = client.get("/health")
    assert response.status_code == 200
    assert "X-Tenant" not in response.headers


def test_context_helpers_set_get_reset():
    assert get_current_tenant() is None
    assert get_current_context() is None
    ctx = TenantContext(tenant=TENANT, agent_id=AGENT, trace_id="trace-1")
    token = set_current_context(ctx)
    try:
        assert get_current_tenant() == TENANT
        assert get_current_context() == ctx
    finally:
        reset_current_context(token)
    assert get_current_tenant() is None


def test_run_with_tenant_context_propagates_and_restores():
    ctx = TenantContext(tenant=TENANT, agent_id=AGENT, trace_id="trace-1")
    seen: dict = {}

    def read_tenant():
        seen["tenant"] = get_current_tenant()

    run_with_tenant_context(ctx, read_tenant)
    assert seen["tenant"] == TENANT
    # El llamador sigue sin contexto: la propagación no contamina.
    assert get_current_tenant() is None

    # También propaga a un hilo (los hilos no heredan contextvars solos).
    with ThreadPoolExecutor(max_workers=1) as pool:
        future = pool.submit(run_with_tenant_context, ctx, read_tenant)
        future.result()
    assert seen["tenant"] == TENANT
    assert get_current_tenant() is None


# --- (c) DDL de Postgres (test estático sobre el texto) ----------------------


@pytest.fixture(scope="module")
def ddl_text():
    return DDL_PATH.read_text(encoding="utf-8")


TABLES = ["events", "outbox", "inbox", "saga_states", "snapshots"]


def test_ddl_forces_rls_on_all_five_tables(ddl_text):
    for table in TABLES:
        assert f"ALTER TABLE {table} FORCE ROW LEVEL SECURITY" in ddl_text


def test_ddl_has_one_policy_per_table_using_session_tenant(ddl_text):
    for table in TABLES:
        assert re.search(
            rf"CREATE POLICY \w+ ON {table}\b", ddl_text
        ), f"falta política RLS en {table}"
        assert re.search(
            rf"CREATE POLICY \w+ ON {table}\b.*?USING \(tenant = current_tenant\(\)\)",
            ddl_text,
            re.DOTALL,
        ), f"la política de {table} no filtra por current_tenant()"
    assert "current_setting('app.current_tenant', true)" in ddl_text
    assert "CREATE OR REPLACE FUNCTION current_tenant()" in ddl_text


def test_ddl_tenant_column_on_all_tables(ddl_text):
    # events y outbox ya la tenían; snapshots, saga_states e inbox la
    # ganan en Fase 8 (CREATE TABLE + migración para bases viejas).
    assert ddl_text.count("tenant TEXT NOT NULL") >= 5
    assert "ALTER TABLE snapshots" in ddl_text
    assert "ALTER TABLE saga_states" in ddl_text
    assert "ALTER TABLE inbox" in ddl_text


def test_ddl_app_role_has_no_privileges(ddl_text):
    match = re.search(
        r"CREATE ROLE agentguard_app.*?(?=\n--|\nGRANT|\Z)", ddl_text, re.DOTALL
    )
    assert match, "falta CREATE ROLE agentguard_app"
    role_stmt = match.group(0)
    assert "NOSUPERUSER" in role_stmt
    assert "NOCREATEDB" in role_stmt
    assert "NOCREATEROLE" in role_stmt
    assert "NOBYPASSRLS" in role_stmt
    assert "SUPERUSER" not in role_stmt.replace("NOSUPERUSER", "")
    assert "BYPASSRLS" not in role_stmt.replace("NOBYPASSRLS", "")


def test_ddl_minimal_grants_and_no_delete_on_events(ddl_text):
    assert "GRANT SELECT, INSERT ON events TO agentguard_app" in ddl_text
    assert "GRANT SELECT, INSERT, UPDATE ON outbox TO agentguard_app" in ddl_text
    assert "GRANT USAGE, SELECT ON ALL SEQUENCES" in ddl_text
    for line in ddl_text.splitlines():
        stripped = line.strip()
        if stripped.startswith("GRANT") and " ON events " in line:
            assert "DELETE" not in line, f"GRANT con DELETE sobre events: {line}"
        if stripped.startswith("GRANT") and "DELETE" in line:
            raise AssertionError(f"hay un GRANT con DELETE: {line}")


def test_ddl_documents_no_real_postgres_validation(ddl_text):
    # El DDL debe decir por escrito que no se validó contra un
    # Postgres real y qué hay que comprobar al validarlo.
    assert "NO se ha validado contra un" in ddl_text
    assert "PostgreSQL real" in ddl_text
