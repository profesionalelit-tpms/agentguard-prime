"""PKs compuestas (tenant, id) (Fase 9, ADR-0047).

Con la PK simple anterior (solo el id), dos tenants no podían
marcar el mismo event_id en el inbox del mismo archivo (el
``INSERT OR IGNORE`` de B chocaba con la fila de A y B reprocesaba
en cada entrega), ni guardar snapshot o saga con el mismo id sin
pisarse; la unicidad de ``idempotency_key`` también era global.
Ahora las cuatro tablas llevan PK ``(tenant, id)`` y la unicidad
de la clave de idempotencia es por tenant, en el DDL espejo de
SQLite (``retail/store.py``) y en el de Postgres
(``retail/schema_postgres.sql``).
"""

import sqlite3

from retail import EventStore
from retail.bus import InboxConsumer
from retail.events import ORDER_PLACED

TENANT = "acme"
OTHER = "globex"


def _pk_columns(conn: sqlite3.Connection, table: str) -> list[str]:
    """Columnas de la PK de una tabla, en orden de la constraint.

    Las filas de PRAGMA table_info vienen en orden de columna, no
    de PK: se ordenan por el campo `pk` (posición 1..n).
    """
    rows = conn.execute(f"PRAGMA table_info({table})").fetchall()
    return [row[1] for row in sorted(rows, key=lambda r: r[5]) if row[5]]


def test_pk_compuesta_en_las_cuatro_tablas(tmp_path):
    """El esquema nuevo nace con PK (tenant, id) en las 4 tablas."""
    db_path = tmp_path / "test.db"
    store = EventStore(db_path)
    store.close()
    conn = sqlite3.connect(str(db_path))
    try:
        assert _pk_columns(conn, "events") == ["tenant", "event_id"]
        assert _pk_columns(conn, "snapshots") == ["tenant", "aggregate_id"]
        assert _pk_columns(conn, "inbox") == ["tenant", "event_id"]
        assert _pk_columns(conn, "saga_states") == ["tenant", "saga_id"]
    finally:
        conn.close()


def test_inbox_mismo_event_id_dedup_por_tenant(tmp_path):
    """A y B marcan el mismo event_id: cada uno deduplica lo suyo.

    Es el residual de ADR-0046, ahora cerrado: con la PK simple,
    la marca de B se ignoraba en silencio y B reprocesaba el
    evento en cada entrega (ver el test antiguo
    ``test_inbox_same_event_id_two_tenants_reprocesses``).
    """
    db_path = tmp_path / "shared.db"
    store_a = EventStore(db_path, tenant=TENANT)
    store_b = EventStore(db_path, tenant=OTHER)
    store_a.inbox_mark("evt-compartido")
    assert store_a.inbox_seen("evt-compartido") is True
    assert store_b.inbox_seen("evt-compartido") is False

    ran: list[bool] = []
    consumer_b = InboxConsumer(store_b)
    assert consumer_b.handle("evt-compartido", lambda: ran.append(True)) is True
    # Segunda entrega en B: la marca SÍ quedó guardada, no reprocesa.
    assert consumer_b.handle("evt-compartido", lambda: ran.append(True)) is False
    assert ran == [True]
    # La marca de B no toca la de A.
    assert store_a.inbox_seen("evt-compartido") is True
    store_a.close()
    store_b.close()


def test_snapshot_mismo_agregado_por_tenant(tmp_path):
    """El mismo aggregate_id guarda un snapshot por tenant, sin pisarse."""
    db_path = tmp_path / "shared.db"
    store_a = EventStore(db_path, tenant=TENANT)
    store_b = EventStore(db_path, tenant=OTHER)
    store_a.save_snapshot("order-1", 3, {"status": "paid"})
    store_b.save_snapshot("order-1", 1, {"status": "created"})
    assert store_a.load_snapshot("order-1") == (3, {"status": "paid"})
    assert store_b.load_snapshot("order-1") == (1, {"status": "created"})
    # Reemplazar el de A no toca el de B.
    store_a.save_snapshot("order-1", 5, {"status": "confirmed"})
    assert store_a.load_snapshot("order-1") == (5, {"status": "confirmed"})
    assert store_b.load_snapshot("order-1") == (1, {"status": "created"})
    store_a.close()
    store_b.close()


def test_saga_mismo_id_por_tenant(tmp_path):
    """El mismo saga_id guarda un estado por tenant, sin pisarse."""
    db_path = tmp_path / "shared.db"
    store_a = EventStore(db_path, tenant=TENANT)
    store_b = EventStore(db_path, tenant=OTHER)
    store_a.save_saga("saga-1", {"status": "compensated"})
    store_b.save_saga("saga-1", {"status": "running"})
    assert store_a.load_saga("saga-1") == {"status": "compensated"}
    assert store_b.load_saga("saga-1") == {"status": "running"}
    store_a.save_saga("saga-1", {"status": "completed"})
    assert store_a.load_saga("saga-1") == {"status": "completed"}
    assert store_b.load_saga("saga-1") == {"status": "running"}
    assert [s["saga_id"] for s in store_b.list_sagas()] == ["saga-1"]
    store_a.close()
    store_b.close()


def test_idempotency_key_misma_clave_por_tenant(tmp_path):
    """La misma idempotency_key en dos tenants crea dos eventos.

    Antes, la unicidad global de la clave hacía que el segundo
    append devolviera el evento del primer tenant (o fallara por
    UNIQUE); ahora la unicidad es (tenant, idempotency_key).
    """
    db_path = tmp_path / "shared.db"
    store_a = EventStore(db_path, tenant=TENANT)
    store_b = EventStore(db_path, tenant=OTHER)
    event_a = store_a.append(
        "order-1", ORDER_PLACED, {"total_cents": 100},
        idempotency_key="pedido-1",
    )
    event_b = store_b.append(
        "order-1", ORDER_PLACED, {"total_cents": 200},
        idempotency_key="pedido-1",
    )
    assert event_a.event_id != event_b.event_id
    assert event_a.data == {"total_cents": 100}
    assert event_b.data == {"total_cents": 200}
    assert len(store_a.load("order-1")) == 1
    assert len(store_b.load("order-1")) == 1
    # Reintento dentro del mismo tenant: sigue devolviendo el guardado.
    assert (
        store_a.append(
            "order-1", ORDER_PLACED, {"total_cents": 999},
            idempotency_key="pedido-1",
        ).event_id
        == event_a.event_id
    )
    store_a.close()
    store_b.close()


# --- Migración desde el esquema viejo (PK simple, Fase 7/8) -------------

_OLD_SCHEMA = """
CREATE TABLE events (
    event_id TEXT PRIMARY KEY,
    aggregate_id TEXT NOT NULL,
    tenant TEXT NOT NULL,
    seq INTEGER NOT NULL,
    type TEXT NOT NULL,
    version INTEGER NOT NULL,
    data TEXT NOT NULL,
    occurred_at TEXT NOT NULL,
    idempotency_key TEXT UNIQUE
);
CREATE TABLE snapshots (
    aggregate_id TEXT PRIMARY KEY,
    seq INTEGER NOT NULL,
    state TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE TABLE outbox (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id TEXT NOT NULL,
    aggregate_id TEXT NOT NULL,
    tenant TEXT NOT NULL,
    type TEXT NOT NULL,
    payload TEXT NOT NULL,
    created_at TEXT NOT NULL,
    published INTEGER NOT NULL DEFAULT 0,
    claimed_at TEXT
);
CREATE TABLE inbox (
    event_id TEXT PRIMARY KEY,
    processed_at TEXT NOT NULL
);
CREATE TABLE saga_states (
    saga_id TEXT PRIMARY KEY,
    state TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
"""


def _build_old_db(db_path) -> None:
    """Archivo con el esquema viejo (PK simple, sin tenant en 3
    tablas) y datos de un tenant, como lo dejaba la Fase 7."""
    conn = sqlite3.connect(str(db_path))
    try:
        conn.executescript(_OLD_SCHEMA)
        conn.execute(
            "INSERT INTO events (event_id, aggregate_id, tenant, seq,"
            " type, version, data, occurred_at, idempotency_key)"
            " VALUES ('evt-1', 'order-1', 'acme', 1, 'OrderPlaced', 2,"
            " '{\"total_cents\": 100}', '2026-12-02T00:00:00+00:00', 'k-1')"
        )
        conn.execute(
            "INSERT INTO snapshots (aggregate_id, seq, state, updated_at)"
            " VALUES ('order-1', 1, '{\"status\": \"created\"}',"
            " '2026-12-02T00:00:00+00:00')"
        )
        conn.execute(
            "INSERT INTO inbox (event_id, processed_at)"
            " VALUES ('evt-visto', '2026-12-02T00:00:00+00:00')"
        )
        conn.execute(
            "INSERT INTO saga_states (saga_id, state, updated_at)"
            " VALUES ('saga-1', '{\"status\": \"running\"}',"
            " '2026-12-02T00:00:00+00:00')"
        )
        conn.commit()
    finally:
        conn.close()


def test_migracion_desde_esquema_viejo_conserva_datos(tmp_path):
    """Abrir un archivo de Fase 7 migra las PKs y conserva los datos."""
    db_path = tmp_path / "viejo.db"
    _build_old_db(db_path)

    store = EventStore(db_path, tenant=TENANT)
    # Los datos viejos siguen ahí (la columna tenant añadida vale 'acme').
    assert store.load_snapshot("order-1") == (1, {"status": "created"})
    assert store.inbox_seen("evt-visto") is True
    assert store.load_saga("saga-1") == {"status": "running"}
    assert [e.event_id for e in store.load("order-1")] == ["evt-1"]
    # Y la PK nueva ya está en efecto: otro tenant marca el mismo evento.
    store_b = EventStore(db_path, tenant=OTHER)
    assert store_b.inbox_seen("evt-visto") is False
    store_b.inbox_mark("evt-visto")
    assert store_b.inbox_seen("evt-visto") is True
    assert store.inbox_seen("evt-visto") is True
    # Reabrir es idempotente: nada se pierde ni se duplica.
    store.close()
    store_b.close()
    reopened = EventStore(db_path, tenant=TENANT)
    assert reopened.load_snapshot("order-1") == (1, {"status": "created"})
    assert reopened.inbox_seen("evt-visto") is True
    assert reopened.load_saga("saga-1") == {"status": "running"}
    assert [e.event_id for e in reopened.load("order-1")] == ["evt-1"]
    conn = sqlite3.connect(str(db_path))
    try:
        assert _pk_columns(conn, "events") == ["tenant", "event_id"]
        assert _pk_columns(conn, "inbox") == ["tenant", "event_id"]
        assert _pk_columns(conn, "snapshots") == ["tenant", "aggregate_id"]
        assert _pk_columns(conn, "saga_states") == ["tenant", "saga_id"]
    finally:
        conn.close()
    reopened.close()
