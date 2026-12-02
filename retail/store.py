"""Event store con outbox transaccional (AgentGuard Prime, Fase 7).

Por qué sqlite3 y no Postgres aquí: el dominio (agregados, outbox,
inbox, sagas) no debe depender del motor. En local y en tests el
store corre sobre SQLite en memoria o en archivo; en producción el
mismo esquema vive en PostgreSQL (ver ``retail/schema_postgres.sql``)
y el relay usa ``SELECT ... FOR UPDATE SKIP LOCKED`` (ADR-0009).
La única diferencia de comportamiento es el bloqueo: en SQLite el
reclamo del outbox se hace marcando ``claimed_at`` dentro de la misma
transacción, que es el stand-in documentado de ``SKIP LOCKED`` para
un solo proceso.

Invariantes que este módulo garantiza:

1. Evento y fila de outbox se escriben en UNA transacción: o aparecen
   los dos o ninguno. Un evento nunca se pierde sin su publicación
   pendiente, ni se publica un evento sin su cambio de estado.
2. ``seq`` es consecutivo por agregado (1, 2, 3...). Con
   ``expected_seq`` el llamador hace check-and-set optimista: si el
   agregado avanzó desde que lo leyó, el append falla con
   :class:`ConcurrencyError` en vez de pisar historia.
3. ``idempotency_key`` hace el append reintentable: repetirlo con la
   misma clave devuelve el evento ya guardado, sin duplicar evento
   ni fila de outbox. Por eso existe :class:`DuplicateIdempotency`
   pero NUNCA se lanza: devolver el existente es la decisión de
   diseño (un reintento de red no debe convertirse en un error para
   el cliente; el efecto ya ocurrió y basta con devolverlo).

Aislamiento por tenant (Fase 8, ADR-0040/ADR-0041): este guarda es
el ESPEJO en Python de la RLS de Postgres — el mismo patrón que el
evaluador Python espejo de Rego (ADR-0022). Un store es de UN
tenant y lo hace cumplir de forma explícita: ``append`` /
``append_many`` rechazan con :class:`TenantMismatchError` cualquier
evento de otro tenant, y todas las lecturas filtran por el tenant
del store aunque el llamador pida otro o ninguno (fail-closed: sin
tenant no se ve nada de otros tenants). La defensa real en
producción es la RLS FORZADA de Postgres
(``retail/schema_postgres.sql``); este guarda existe para que el
mismo fallo se detecte en local y en tests, antes de llegar a la
base de datos, y para que un bug del llamador no mezcle tenants ni
siquiera en SQLite.

Claves primarias compuestas (Fase 9, ADR-0047): las cuatro tablas
con identidad por tenant llevan PK ``(tenant, id)`` — events
``(tenant, event_id)``, snapshots ``(tenant, aggregate_id)``,
inbox ``(tenant, event_id)`` y saga_states ``(tenant, saga_id)`` —
y la unicidad de ``idempotency_key`` también es por tenant. Con la
PK simple anterior, dos tenants no podían marcar el mismo
``event_id`` en el inbox del mismo archivo (B reprocesaba en cada
entrega lo que A ya marcó) ni guardar snapshot/saga con el mismo
id sin pisarse. ``_ensure_composite_pks`` migra los archivos
viejos (reconstruye la tabla) de forma idempotente.
"""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

from .events import Event, new_event, utcnow_iso


class ConcurrencyError(Exception):
    """El agregado avanzó desde que el llamador lo leyó.

    Se lanza cuando ``expected_seq`` no coincide con el ``seq``
    actual del agregado: otro escritor appendeó entremedias. El
    llamador debe releer el agregado y reintentar.
    """


class DuplicateIdempotency(Exception):
    """Reservada: nunca se lanza (ver docstring del módulo).

    Existe para que el llamador pueda distinguir el caso en su
    propio código si algún día cambia la política, y para que el
    contrato quede explícito: hoy el store devuelve el evento
    existente en vez de fallar, así que esta excepción no se usa.
    """


class TenantMismatchError(Exception):
    """Un evento (o una lectura) trae un tenant distinto al del store.

    Espejo en Python de la política RLS de Postgres (Fase 8,
    ADR-0040): el tenant se fija en el store (que lo recibe del
    JWT verificado, nunca del cuerpo de la petición) y cualquier
    intento de escribir o leer con otro tenant se rechaza o se
    filtra, fail-closed.
    """


_SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
    event_id TEXT NOT NULL,
    aggregate_id TEXT NOT NULL,
    tenant TEXT NOT NULL,
    seq INTEGER NOT NULL,
    type TEXT NOT NULL,
    version INTEGER NOT NULL,
    data TEXT NOT NULL,
    occurred_at TEXT NOT NULL,
    idempotency_key TEXT,
    PRIMARY KEY (tenant, event_id),
    UNIQUE (tenant, idempotency_key)
);
CREATE INDEX IF NOT EXISTS idx_events_aggregate_seq
    ON events (aggregate_id, seq);
CREATE INDEX IF NOT EXISTS idx_events_tenant_seq
    ON events (tenant, seq);

CREATE TABLE IF NOT EXISTS snapshots (
    aggregate_id TEXT NOT NULL,
    tenant TEXT NOT NULL DEFAULT 'acme',
    seq INTEGER NOT NULL,
    state TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (tenant, aggregate_id)
);

CREATE TABLE IF NOT EXISTS outbox (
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

CREATE TABLE IF NOT EXISTS inbox (
    event_id TEXT NOT NULL,
    tenant TEXT NOT NULL DEFAULT 'acme',
    processed_at TEXT NOT NULL,
    PRIMARY KEY (tenant, event_id)
);

CREATE TABLE IF NOT EXISTS saga_states (
    saga_id TEXT NOT NULL,
    tenant TEXT NOT NULL DEFAULT 'acme',
    state TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (tenant, saga_id)
);
"""


# DDL de las tablas con PK compuesta (Fase 9, ADR-0047), para la
# migración de archivos viejos: ``_ensure_composite_pks`` crea la
# tabla nueva con ``{name}`` como nombre y copia las filas. Es el
# mismo esquema que ``_SCHEMA`` (misma columnas, misma PK), con el
# nombre parametrizado porque SQLite no permite renombrar la PK
# en su sitio.
_NEW_TABLE_DDL = {
    "events": """CREATE TABLE {name} (
    event_id TEXT NOT NULL,
    aggregate_id TEXT NOT NULL,
    tenant TEXT NOT NULL,
    seq INTEGER NOT NULL,
    type TEXT NOT NULL,
    version INTEGER NOT NULL,
    data TEXT NOT NULL,
    occurred_at TEXT NOT NULL,
    idempotency_key TEXT,
    PRIMARY KEY (tenant, event_id),
    UNIQUE (tenant, idempotency_key)
)""",
    "snapshots": """CREATE TABLE {name} (
    aggregate_id TEXT NOT NULL,
    tenant TEXT NOT NULL DEFAULT 'acme',
    seq INTEGER NOT NULL,
    state TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (tenant, aggregate_id)
)""",
    "inbox": """CREATE TABLE {name} (
    event_id TEXT NOT NULL,
    tenant TEXT NOT NULL DEFAULT 'acme',
    processed_at TEXT NOT NULL,
    PRIMARY KEY (tenant, event_id)
)""",
    "saga_states": """CREATE TABLE {name} (
    saga_id TEXT NOT NULL,
    tenant TEXT NOT NULL DEFAULT 'acme',
    state TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (tenant, saga_id)
)""",
}


# Índices por tenant: se crean DESPUÉS de la migración de
# `_ensure_tenant_columns`, porque un archivo de Fase 7 aún no tiene
# la columna `tenant` y el CREATE INDEX fallaría antes de migrar.
_TENANT_INDEXES = """
CREATE INDEX IF NOT EXISTS idx_snapshots_tenant
    ON snapshots (tenant);
CREATE INDEX IF NOT EXISTS idx_inbox_tenant
    ON inbox (tenant);
CREATE INDEX IF NOT EXISTS idx_saga_states_tenant
    ON saga_states (tenant);
"""


def _row_to_event(row: sqlite3.Row) -> Event:
    """Convierte una fila de ``events`` en un :class:`Event`."""
    return Event(
        event_id=row["event_id"],
        aggregate_id=row["aggregate_id"],
        tenant=row["tenant"],
        seq=row["seq"],
        type=row["type"],
        version=row["version"],
        data=json.loads(row["data"]),
        occurred_at=row["occurred_at"],
        idempotency_key=row["idempotency_key"],
    )


class EventStore:
    """Store de eventos append-only con outbox, inbox y estados de saga.

    Un store es de UN tenant (``tenant`` por defecto ``"acme"``): los
    eventos que appendea llevan ese tenant, y las escrituras con
    otro tenant se rechazan con :class:`TenantMismatchError`. Todas
    las lecturas filtran por ese tenant aunque el llamador pida
    otro o ninguno: un archivo compartido entre tenants nunca
    devuelve datos ajenos. Es el espejo en Python de la RLS de
    Postgres (Fase 8, ADR-0040); la defensa en producción es la
    RLS, este guarda es la segunda capa.
    """

    def __init__(self, path: str | Path | None = None, tenant: str = "acme") -> None:
        self.tenant = tenant
        if path is None:
            self.path: str | Path | None = None
            self._conn = sqlite3.connect(":memory:")
        else:
            self.path = Path(path)
            self.path.parent.mkdir(parents=True, exist_ok=True)
            self._conn = sqlite3.connect(str(self.path))
        self._conn.row_factory = sqlite3.Row
        self._conn.executescript(_SCHEMA)
        self._ensure_tenant_columns()
        self._ensure_composite_pks()
        # La reconstrucción de tablas (migración de PK) borra sus
        # índices con la tabla: se vuelve a aplicar el esquema para
        # recrearlos (CREATE TABLE/INDEX IF NOT EXISTS: no-op si ya
        # están).
        self._conn.executescript(_SCHEMA)
        self._conn.executescript(_TENANT_INDEXES)
        self._conn.commit()

    def _ensure_tenant_columns(self) -> None:
        """Migración: añade `tenant` a tablas de archivos de Fase 7.

        ``CREATE TABLE IF NOT EXISTS`` no añade columnas a tablas
        que ya existen, así que un archivo creado antes de la Fase 8
        seguiría sin columna `tenant` en snapshots, saga_states e
        inbox. Se añade con DEFAULT 'acme' (en Fase 7 todo era de
        un solo tenant) solo si falta.
        """
        for table in ("snapshots", "saga_states", "inbox"):
            cols = [
                row["name"]
                for row in self._conn.execute(
                    f"PRAGMA table_info({table})"
                ).fetchall()
            ]
            if "tenant" not in cols:
                self._conn.execute(
                    f"ALTER TABLE {table}"
                    " ADD COLUMN tenant TEXT NOT NULL DEFAULT 'acme'"
                )

    def _ensure_composite_pks(self) -> None:
        """Migración (Fase 9, ADR-0047): PK simple -> PK compuesta.

        SQLite no permite cambiar la PK de una tabla existente con
        ALTER, así que una tabla cuya PK sigue siendo la columna
        simple de antes (``event_id``, ``aggregate_id`` o
        ``saga_id``) se reconstruye: tabla nueva con la PK
        ``(tenant, id)``, copia de todas las filas, DROP de la
        vieja y RENAME. Los datos se conservan (mismas columnas,
        mismos valores) y la migración es idempotente: una tabla
        que ya tiene la PK compuesta no se toca, y reabrir el
        archivo no hace nada. Corre DESPUÉS de
        ``_ensure_tenant_columns`` (la tabla nueva exige la
        columna ``tenant``) y ANTES de recrear los índices (el
        DROP se lleva los índices de la tabla vieja; el
        ``executescript(_SCHEMA)`` posterior los recrea).
        """
        for table, old_pk in (
            ("events", "event_id"),
            ("snapshots", "aggregate_id"),
            ("inbox", "event_id"),
            ("saga_states", "saga_id"),
        ):
            cols = self._conn.execute(
                f"PRAGMA table_info({table})"
            ).fetchall()
            # Las filas de PRAGMA vienen en orden de columna, no de
            # PK: se ordenan por el campo `pk` (posición 1..n en la
            # constraint) para comparar con la PK declarada.
            pk_cols = [
                row["name"]
                for row in sorted(cols, key=lambda r: r["pk"])
                if row["pk"]
            ]
            if pk_cols != [old_pk]:
                continue
            col_names = [row["name"] for row in cols]
            columns = ", ".join(col_names)
            new_ddl = _NEW_TABLE_DDL[table].format(name=f"{table}_new")
            with self._conn:
                self._conn.execute(new_ddl)
                self._conn.execute(
                    f"INSERT INTO {table}_new ({columns})"
                    f" SELECT {columns} FROM {table}"
                )
                self._conn.execute(f"DROP TABLE {table}")
                self._conn.execute(
                    f"ALTER TABLE {table}_new RENAME TO {table}"
                )

    def close(self) -> None:
        """Cierra la conexión (útil con archivos; en memoria descarta)."""
        self._conn.close()

    # -- Escritura ------------------------------------------------------

    def _check_tenant(self, tenant: str | None) -> None:
        """Rechaza un tenant distinto al del store (guarda RLS espejo).

        ``None`` significa "el tenant del store" y pasa. Cualquier
        otro valor distinto de ``self.tenant`` lanza
        :class:`TenantMismatchError`: el tenant nunca se toma del
        cuerpo de una petición ni de un dato que venga de fuera.
        """
        if tenant is not None and tenant != self.tenant:
            raise TenantMismatchError(
                f"tenant {tenant!r} distinto al tenant del store"
                f" {self.tenant!r}"
            )

    def append(
        self,
        aggregate_id: str,
        type: str,
        data: dict,
        *,
        idempotency_key: str | None = None,
        version: int = 1,
        expected_seq: int | None = None,
        tenant: str | None = None,
    ) -> Event:
        """Appendea un evento y su fila de outbox en una transacción.

        ``seq`` se asigna como ``max(seq del agregado) + 1``. Si
        ``expected_seq`` no es None y difiere del ``seq`` actual del
        agregado, lanza :class:`ConcurrencyError` sin escribir nada.
        Si ``idempotency_key`` ya existe, devuelve el evento guardado
        sin duplicar (el reintento es seguro). Si ``tenant`` se pasa
        y difiere del tenant del store, lanza
        :class:`TenantMismatchError` sin escribir nada (guarda
        espejo de la política RLS WITH CHECK de Postgres).
        """
        self._check_tenant(tenant)
        with self._conn:
            if idempotency_key is not None:
                existing = self._conn.execute(
                    "SELECT * FROM events WHERE idempotency_key = ?"
                    " AND tenant = ?",
                    (idempotency_key, self.tenant),
                ).fetchone()
                if existing is not None:
                    return _row_to_event(existing)
            seq = self._next_seq_locked(aggregate_id, expected_seq)
            event = new_event(
                aggregate_id,
                self.tenant,
                seq,
                type,
                data,
                version=version,
                idempotency_key=idempotency_key,
            )
            self._insert_locked(event)
            return event

    def append_many(self, items: list[dict]) -> list[Event]:
        """Appendea varios eventos en UNA transacción.

        Cada item lleva ``aggregate_id``, ``type`` y ``data``, y
        opcionalmente ``idempotency_key``, ``version`` y
        ``expected_seq``. Sirve para la reserva de stock de un pedido
        (evento del pedido + un ``StockReserved`` por SKU) en un solo
        commit: o se reservan todos o ninguno. Un item cuya clave de
        idempotencia ya existe reutiliza el evento guardado. Un item
        con ``tenant`` distinto al del store rechaza el batch entero
        con :class:`TenantMismatchError` antes de escribir nada.
        """
        for item in items:
            self._check_tenant(item.get("tenant"))
        events: list[Event] = []
        with self._conn:
            for item in items:
                key = item.get("idempotency_key")
                if key is not None:
                    existing = self._conn.execute(
                        "SELECT * FROM events WHERE idempotency_key = ?"
                        " AND tenant = ?",
                        (key, self.tenant),
                    ).fetchone()
                    if existing is not None:
                        events.append(_row_to_event(existing))
                        continue
                seq = self._next_seq_locked(
                    item["aggregate_id"], item.get("expected_seq")
                )
                event = new_event(
                    item["aggregate_id"],
                    self.tenant,
                    seq,
                    item["type"],
                    item["data"],
                    version=item.get("version", 1),
                    idempotency_key=key,
                )
                self._insert_locked(event)
                events.append(event)
        return events

    def _next_seq_locked(self, aggregate_id: str, expected_seq: int | None) -> int:
        """Seq actual del agregado + 1, con chequeo optimista.

        Debe llamarse dentro de una transacción abierta (``with
        self._conn``): en SQLite la escritura implícita ya abrió
        la transacción y el ``max(seq)`` ve los inserts previos
        del mismo batch.
        """
        row = self._conn.execute(
            "SELECT COALESCE(MAX(seq), 0) AS m FROM events"
            " WHERE aggregate_id = ? AND tenant = ?",
            (aggregate_id, self.tenant),
        ).fetchone()
        current = row["m"]
        if expected_seq is not None and expected_seq != current:
            raise ConcurrencyError(
                f"agregado {aggregate_id!r}: expected_seq={expected_seq}, "
                f"actual={current}"
            )
        return current + 1

    def _insert_locked(self, event: Event) -> None:
        """Inserta evento + fila de outbox (dentro de transacción)."""
        self._conn.execute(
            "INSERT INTO events (event_id, aggregate_id, tenant, seq, type,"
            " version, data, occurred_at, idempotency_key)"
            " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                event.event_id,
                event.aggregate_id,
                event.tenant,
                event.seq,
                event.type,
                event.version,
                json.dumps(event.data),
                event.occurred_at,
                event.idempotency_key,
            ),
        )
        self._conn.execute(
            "INSERT INTO outbox (event_id, aggregate_id, tenant, type,"
            " payload, created_at, published)"
            " VALUES (?, ?, ?, ?, ?, ?, 0)",
            (
                event.event_id,
                event.aggregate_id,
                event.tenant,
                event.type,
                json.dumps(event.to_dict()),
                event.occurred_at,
            ),
        )

    # -- Lectura --------------------------------------------------------

    def load(self, aggregate_id: str, *, up_to_seq: int | None = None) -> list[Event]:
        """Historial de un agregado en orden de ``seq``.

        Con ``up_to_seq`` solo hasta ese ``seq`` (lo que usa el
        replay parcial desde un snapshot). Solo devuelve eventos
        del tenant del store: un agregado del mismo id en otro
        tenant es invisible (guarda espejo de la RLS).
        """
        if up_to_seq is None:
            rows = self._conn.execute(
                "SELECT * FROM events WHERE aggregate_id = ? AND tenant = ?"
                " ORDER BY seq ASC",
                (aggregate_id, self.tenant),
            ).fetchall()
        else:
            rows = self._conn.execute(
                "SELECT * FROM events WHERE aggregate_id = ? AND tenant = ?"
                " AND seq <= ? ORDER BY seq ASC",
                (aggregate_id, self.tenant, up_to_seq),
            ).fetchall()
        return [_row_to_event(r) for r in rows]

    def all_events(self, tenant: str | None = None) -> list[Event]:
        """Todos los eventos en orden global de inserción (rowid).

        Es el orden que usan las proyecciones para reconstruirse:
        el orden en que los hechos ocurrieron, no el ``seq`` por
        agregado (cada agregado tiene su propia secuencia). El
        filtro es la intersección del tenant pedido con el tenant
        del store: sin ``tenant`` devuelve los del store; con el
        tenant del store, los mismos; con OTRO tenant, NADA
        (fail-closed: pedir datos de otro tenant no devuelve nada,
        ni siquiera los propios). El tenant nunca se toma de un
        argumento que venga de fuera para ampliar lo visible.
        """
        wanted = tenant if tenant is not None else self.tenant
        if wanted != self.tenant:
            return []
        rows = self._conn.execute(
            "SELECT * FROM events WHERE tenant = ? ORDER BY rowid ASC",
            (self.tenant,),
        ).fetchall()
        return [_row_to_event(r) for r in rows]

    # -- Snapshots ------------------------------------------------------

    def save_snapshot(self, aggregate_id: str, seq: int, state: dict) -> None:
        """Guarda (o reemplaza) el snapshot de un agregado en ``seq``.

        El snapshot queda marcado con el tenant del store. La PK
        es compuesta ``(tenant, aggregate_id)`` (Fase 9,
        ADR-0047): el ``INSERT OR REPLACE`` solo reemplaza el
        snapshot PROPIO del agregado, nunca el del mismo agregado
        en otro tenant.
        """
        with self._conn:
            self._conn.execute(
                "INSERT OR REPLACE INTO snapshots"
                " (aggregate_id, tenant, seq, state, updated_at)"
                " VALUES (?, ?, ?, ?, ?)",
                (aggregate_id, self.tenant, seq, json.dumps(state), utcnow_iso()),
            )

    def load_snapshot(self, aggregate_id: str) -> tuple[int, dict] | None:
        """Devuelve ``(seq, state)`` del snapshot, o None si no hay.

        Solo ve snapshots del tenant del store: un snapshot del
        mismo agregado en otro tenant es invisible.
        """
        row = self._conn.execute(
            "SELECT seq, state FROM snapshots"
            " WHERE aggregate_id = ? AND tenant = ?",
            (aggregate_id, self.tenant),
        ).fetchone()
        if row is None:
            return None
        return row["seq"], json.loads(row["state"])

    # -- Outbox ---------------------------------------------------------

    def outbox_claim(self, limit: int = 100) -> list[dict]:
        """Reclama hasta ``limit`` filas pendientes para publicar.

        Marca ``claimed_at`` en la misma transacción: dos relays en
        el mismo proceso no reclaman la misma fila. Es el stand-in
        de ``SELECT ... FOR UPDATE SKIP LOCKED`` de Postgres
        (ADR-0009); en producción el relay usa ese bloqueo real.
        Devuelve las filas reclamadas con ``payload`` ya parseado.
        """
        now = utcnow_iso()
        with self._conn:
            rows = self._conn.execute(
                "SELECT id FROM outbox WHERE published = 0"
                " AND claimed_at IS NULL AND tenant = ?"
                " ORDER BY id ASC LIMIT ?",
                (self.tenant, limit),
            ).fetchall()
            ids = [r["id"] for r in rows]
            if not ids:
                return []
            placeholders = ",".join("?" for _ in ids)
            self._conn.execute(
                f"UPDATE outbox SET claimed_at = ? WHERE id IN ({placeholders})",
                (now, *ids),
            )
            claimed = self._conn.execute(
                f"SELECT * FROM outbox WHERE id IN ({placeholders}) ORDER BY id ASC",
                (*ids,),
            ).fetchall()
        return [self._outbox_dict(r) for r in claimed]

    def outbox_release(self, ids: list[int]) -> None:
        """Libera el reclamo de filas no publicadas (vuelven a
        pendientes).

        Lo usa el relay cuando publicar falla a mitad: la fila
        liberada se puede reclamar en la siguiente pasada en vez de
        quedar bloqueada con un ``claimed_at`` huérfano. Solo
        libera filas del tenant del store: un id ajeno es un no-op
        (Fase 8, ADR-0046).
        """
        if not ids:
            return
        placeholders = ",".join("?" for _ in ids)
        with self._conn:
            self._conn.execute(
                f"UPDATE outbox SET claimed_at = NULL"
                f" WHERE id IN ({placeholders}) AND published = 0"
                f" AND tenant = ?",
                (*ids, self.tenant),
            )

    def outbox_mark_published(self, ids: list[int]) -> None:
        """Marca filas del outbox como publicadas.

        Solo las del tenant del store: marcar un id ajeno es un
        no-op (Fase 8, ADR-0046). El relay solo marca lo que él
        mismo reclamó (que ya es de su tenant), así que el filtro
        no cambia el flujo normal.
        """
        if not ids:
            return
        placeholders = ",".join("?" for _ in ids)
        with self._conn:
            self._conn.execute(
                f"UPDATE outbox SET published = 1"
                f" WHERE id IN ({placeholders}) AND tenant = ?",
                (*ids, self.tenant),
            )

    def outbox_pending(self, limit: int = 100) -> list[dict]:
        """Filas pendientes sin reclamar (inspección y tests).

        Solo las del tenant del store: el relay de un tenant nunca
        ve (ni publica) el outbox de otro.
        """
        rows = self._conn.execute(
            "SELECT * FROM outbox WHERE published = 0 AND claimed_at IS NULL"
            " AND tenant = ? ORDER BY id ASC LIMIT ?",
            (self.tenant, limit),
        ).fetchall()
        return [self._outbox_dict(r) for r in rows]

    @staticmethod
    def _outbox_dict(row: sqlite3.Row) -> dict:
        return {
            "id": row["id"],
            "event_id": row["event_id"],
            "aggregate_id": row["aggregate_id"],
            "tenant": row["tenant"],
            "type": row["type"],
            "payload": json.loads(row["payload"]),
            "created_at": row["created_at"],
            "published": bool(row["published"]),
            "claimed_at": row["claimed_at"],
        }

    # -- Inbox (deduplicación del consumidor) ---------------------------

    def inbox_seen(self, event_id: str) -> bool:
        """True si el evento ya fue procesado por el consumidor.

        Solo cuenta la marca del tenant del store: que otro tenant
        haya procesado el mismo ``event_id`` no deduplica aquí. La
        PK compuesta ``(tenant, event_id)`` (Fase 9, ADR-0047) hace
        que la marca de cada tenant viva en su propia fila, así
        que la deduplicación de B ya no se rompe porque A marcó
        antes el mismo evento (residual de ADR-0046, ahora
        cerrado).
        """
        row = self._conn.execute(
            "SELECT 1 FROM inbox WHERE event_id = ? AND tenant = ?",
            (event_id, self.tenant),
        ).fetchone()
        return row is not None

    def inbox_mark(self, event_id: str) -> None:
        """Marca un evento como procesado (idempotente).

        La marca lleva el tenant del store y la PK compuesta
        ``(tenant, event_id)`` la guarda en su propia fila: marcar
        el mismo evento en otro tenant ya no se ignora en
        silencio (antes, con la PK simple, el ``INSERT OR IGNORE``
        de B chocaba con la fila de A).
        """
        with self._conn:
            self._conn.execute(
                "INSERT OR IGNORE INTO inbox (event_id, tenant, processed_at)"
                " VALUES (?, ?, ?)",
                (event_id, self.tenant, utcnow_iso()),
            )

    # -- Sagas ----------------------------------------------------------

    def save_saga(self, saga_id: str, state: dict) -> None:
        """Guarda (o reemplaza) el estado de una saga.

        El estado queda marcado con el tenant del store. La PK es
        compuesta ``(tenant, saga_id)`` (Fase 9, ADR-0047): el
        ``INSERT OR REPLACE`` solo reemplaza la saga PROPIA, nunca
        la del mismo ``saga_id`` en otro tenant.
        """
        with self._conn:
            self._conn.execute(
                "INSERT OR REPLACE INTO saga_states"
                " (saga_id, tenant, state, updated_at)"
                " VALUES (?, ?, ?, ?)",
                (saga_id, self.tenant, json.dumps(state), utcnow_iso()),
            )

    def load_saga(self, saga_id: str) -> dict | None:
        """Estado de una saga, o None si no existe.

        Solo ve sagas del tenant del store.
        """
        row = self._conn.execute(
            "SELECT state FROM saga_states WHERE saga_id = ? AND tenant = ?",
            (saga_id, self.tenant),
        ).fetchone()
        if row is None:
            return None
        return json.loads(row["state"])

    def list_sagas(self, status: str | None = None) -> list[dict]:
        """Sagas guardadas, opcionalmente filtradas por ``status``.

        Solo las del tenant del store: una saga de otro tenant no
        aparece ni siquiera en el listado (guarda espejo de la RLS).

        El filtro se hace en Python sobre ``state["status"]``: el
        estado es JSON y el store no asume su forma interna más
        allá de esa clave convencional del orquestador de saga
        (que llega en la siguiente oleada).
        """
        rows = self._conn.execute(
            "SELECT saga_id, state, updated_at FROM saga_states"
            " WHERE tenant = ? ORDER BY updated_at ASC",
            (self.tenant,),
        ).fetchall()
        sagas = [
            {
                "saga_id": r["saga_id"],
                "state": json.loads(r["state"]),
                "updated_at": r["updated_at"],
            }
            for r in rows
        ]
        if status is not None:
            sagas = [s for s in sagas if s["state"].get("status") == status]
        return sagas
