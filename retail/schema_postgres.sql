-- Esquema PostgreSQL del núcleo retail (AgentGuard Prime, Fase 7).
--
-- Refleja exactamente las mismas tablas y columnas del store SQLite
-- (retail/store.py), con tipos Postgres: TEXT, INTEGER, TIMESTAMPTZ,
-- JSONB y BOOLEAN. El store SQLite es el dominio en local/tests; este
-- DDL es la persistencia de producción (ADR-0009).
--
-- Notas de operación (no credenciales ni valores reales aquí):
--   * Event store append-only: sobre `events` nunca hay UPDATE ni
--     DELETE; el estado se reconstruye releyendo el historial.
--   * Relay del outbox: el relay publica con
--         SELECT ... FROM outbox
--          WHERE published = false
--          ORDER BY id
--          LIMIT $1
--            FOR UPDATE SKIP LOCKED;
--     así varios relays trabajan en paralelo sin pisarse ni publicar
--     dos veces. La entrega es at-least-once y el consumidor
--     deduplica con la tabla `inbox`.
--   * RLS por tenant: llega en la Fase 8 (multi-tenant). Cuando se
--     active, cada tabla con columna `tenant` llevará
--     `FORCE ROW LEVEL SECURITY` con el tenant fijado desde el JWT,
--     nunca desde el cuerpo de la petición (ADR-0009).
--
-- FASE 8 (ADR-0040): RLS ACTIVADA. Ver la sección "Aislamiento por
-- tenant (Fase 8)" al final de este archivo.
--
-- FASE 9 (ADR-0047): PKs compuestas (tenant, id) en events,
-- snapshots, inbox y saga_states (+ UNIQUE (tenant,
-- idempotency_key)); la migración idempotente vive en la sección
-- Fase 8, después de los ALTER de columna tenant.
--
--   * Migración desde el esquema de Fase 7 (sin columna `tenant` en
--     snapshots, saga_states ni inbox): los `ALTER TABLE ... ADD
--     COLUMN` de la sección Fase 8 son idempotentes (la columna se
--     añade solo si falta) y rellenan con el tenant por defecto
--     'acme' las filas que ya existían, porque en Fase 7 todo el
--     sistema era de un solo tenant. En un despliegue multi-tenant
--     real hay que revisar esas filas antes de activar FORCE RLS:
--     cualquier fila con el tenant por defecto que no sea de 'acme'
--     quedaría invisible para su tenant real.

CREATE TABLE IF NOT EXISTS events (
    event_id TEXT NOT NULL,
    aggregate_id TEXT NOT NULL,
    tenant TEXT NOT NULL,
    seq INTEGER NOT NULL,
    type TEXT NOT NULL,
    version INTEGER NOT NULL,
    data JSONB NOT NULL,
    occurred_at TIMESTAMPTZ NOT NULL,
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
    state JSONB NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (tenant, aggregate_id)
);
-- El índice por tenant se crea en la sección Fase 8, DESPUÉS de la
-- migración: una base de Fase 7 aún no tiene la columna `tenant`
-- y el CREATE INDEX fallaría antes de migrar.

CREATE TABLE IF NOT EXISTS outbox (
    id INTEGER GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    event_id TEXT NOT NULL,
    aggregate_id TEXT NOT NULL,
    tenant TEXT NOT NULL,
    type TEXT NOT NULL,
    payload JSONB NOT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    published BOOLEAN NOT NULL DEFAULT FALSE,
    claimed_at TIMESTAMPTZ
);
-- El relay reclama por (published, claimed_at); sin este índice el
-- `SELECT ... FOR UPDATE SKIP LOCKED` escanearía toda la tabla.
CREATE INDEX IF NOT EXISTS idx_outbox_pending
    ON outbox (published, claimed_at, id);

CREATE TABLE IF NOT EXISTS inbox (
    event_id TEXT NOT NULL,
    tenant TEXT NOT NULL DEFAULT 'acme',
    processed_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (tenant, event_id)
);

CREATE TABLE IF NOT EXISTS saga_states (
    saga_id TEXT NOT NULL,
    tenant TEXT NOT NULL DEFAULT 'acme',
    state JSONB NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (tenant, saga_id)
);
-- Los índices por tenant de snapshots, inbox y saga_states se
-- crean en la sección Fase 8, después de la migración (ver nota
-- en snapshots).

-- =====================================================================
-- Aislamiento por tenant (Fase 8, ADR-0040)
-- =====================================================================
--
-- ESTADO DE VALIDACIÓN: este DDL NO se ha validado contra un
-- PostgreSQL real en este entorno (no hay Docker aquí). Antes de
-- activarlo en producción hay que comprobar, contra un Postgres
-- real (p. ej. `docker compose up postgres` + psql):
--   1. Que el archivo se aplica limpio (`psql -f`) sobre una base
--      vacía y sobre una base con el esquema de Fase 7 (migración).
--   2. Que con `SET app.current_tenant = 'acme'` un SELECT sobre
--      cada tabla solo ve filas de 'acme', y con otro tenant solo
--      las suyas (invisibilidad cruzada, también para el owner:
--      FORCE RLS se aplica incluso al propietario de la tabla).
--   3. Que un INSERT con `tenant` distinto al de la sesión falla
--      por la política WITH CHECK.
--   4. Que DELETE sobre `events` falla para `agentguard_app`
--      (sin GRANT DELETE) y que UPDATE sobre `events` también
--      falla (append-only).
--   5. Que el relay del outbox, con el tenant de su sesión,
--      solo reclama filas de su tenant (`SELECT ... FOR UPDATE
--      SKIP LOCKED` ve solo lo que la política deja ver).
--   6. Que `current_setting('app.current_tenant', true)` devuelve
--      NULL (no error) cuando la variable no está fijada, y que
--      en ese caso ninguna fila es visible (fail-closed: sin
--      tenant de sesión no se ve nada).
--   7. Que la migración de PK compuesta (Fase 9, ADR-0047) se
--      aplica limpio sobre una base de Fase 8 (PK simple) y es
--      idempotente al aplicarla dos veces: las PK quedan
--      (tenant, id) en las 4 tablas, los datos se conservan y
--      dos tenants pueden marcar el mismo event_id en inbox.
--
-- Migración desde Fase 7: `snapshots`, `saga_states` e `inbox` no
-- tenían columna `tenant`. Los ALTER siguientes la añaden solo si
-- falta (bloque DO idempotente) con DEFAULT 'acme' para las filas
-- ya existentes; en un despliegue que ya fuera multi-tenant habría
-- que rellenar el tenant real de cada fila antes de activar FORCE.
DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM information_schema.columns
        WHERE table_name = 'snapshots' AND column_name = 'tenant'
    ) THEN
        ALTER TABLE snapshots
            ADD COLUMN tenant TEXT NOT NULL DEFAULT 'acme';
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM information_schema.columns
        WHERE table_name = 'saga_states' AND column_name = 'tenant'
    ) THEN
        ALTER TABLE saga_states
            ADD COLUMN tenant TEXT NOT NULL DEFAULT 'acme';
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM information_schema.columns
        WHERE table_name = 'inbox' AND column_name = 'tenant'
    ) THEN
        ALTER TABLE inbox
            ADD COLUMN tenant TEXT NOT NULL DEFAULT 'acme';
    END IF;
END $$;
-- FASE 9 (ADR-0047): CLAVES PRIMARIAS COMPUESTAS (tenant, id).
--
-- Las cuatro tablas con identidad por tenant llevan PK compuesta:
-- events (tenant, event_id), snapshots (tenant, aggregate_id),
-- inbox (tenant, event_id) y saga_states (tenant, saga_id); la
-- unicidad de idempotency_key también es por tenant. Con la PK
-- simple anterior, dos tenants no podían marcar el mismo event_id
-- en el inbox del mismo archivo (B reprocesaba en cada entrega lo
-- que A ya marcó; residual de ADR-0046) ni guardar snapshot/saga
-- con el mismo id sin pisarse.
--
-- Migración idempotente desde el esquema de Fase 8 (PK simple):
-- el bloque DO siguiente cambia la PK solo si sigue siendo la
-- simple (comprueba las columnas reales de la constraint); sobre
-- una base ya migrada o recién creada con la PK compuesta no hace
-- nada. Los datos se conservan: cambiar la PK no toca ninguna
-- fila, solo el índice único que la respalda. Lo mismo para la
-- unicidad de idempotency_key (de UNIQUE (idempotency_key) a
-- UNIQUE (tenant, idempotency_key)).
-- Como el resto de este archivo, NO validado contra un Postgres
-- real en este entorno (sin Docker): aplicar y comprobar en un
-- Postgres real antes de producción (ver "ESTADO DE VALIDACIÓN"
-- arriba; el punto 7 es la migración de PK).
DO $$
DECLARE
    pk_cols text[];
BEGIN
    -- events: (event_id) -> (tenant, event_id)
    SELECT array_agg(a.attname::text ORDER BY k.ord) INTO pk_cols
      FROM pg_constraint c
      JOIN LATERAL unnest(c.conkey) WITH ORDINALITY AS k(attnum, ord) ON true
      JOIN pg_attribute a ON a.attrelid = c.conrelid AND a.attnum = k.attnum
     WHERE c.conrelid = 'events'::regclass AND c.contype = 'p';
    IF pk_cols = ARRAY['event_id'] THEN
        ALTER TABLE events DROP CONSTRAINT events_pkey;
        ALTER TABLE events ADD CONSTRAINT events_pkey
            PRIMARY KEY (tenant, event_id);
    END IF;
    IF EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conrelid = 'events'::regclass
          AND conname = 'events_idempotency_key_key'
    ) THEN
        ALTER TABLE events DROP CONSTRAINT events_idempotency_key_key;
        ALTER TABLE events ADD CONSTRAINT events_tenant_idempotency_key_key
            UNIQUE (tenant, idempotency_key);
    END IF;
    -- snapshots: (aggregate_id) -> (tenant, aggregate_id)
    SELECT array_agg(a.attname::text ORDER BY k.ord) INTO pk_cols
      FROM pg_constraint c
      JOIN LATERAL unnest(c.conkey) WITH ORDINALITY AS k(attnum, ord) ON true
      JOIN pg_attribute a ON a.attrelid = c.conrelid AND a.attnum = k.attnum
     WHERE c.conrelid = 'snapshots'::regclass AND c.contype = 'p';
    IF pk_cols = ARRAY['aggregate_id'] THEN
        ALTER TABLE snapshots DROP CONSTRAINT snapshots_pkey;
        ALTER TABLE snapshots ADD CONSTRAINT snapshots_pkey
            PRIMARY KEY (tenant, aggregate_id);
    END IF;
    -- inbox: (event_id) -> (tenant, event_id)
    SELECT array_agg(a.attname::text ORDER BY k.ord) INTO pk_cols
      FROM pg_constraint c
      JOIN LATERAL unnest(c.conkey) WITH ORDINALITY AS k(attnum, ord) ON true
      JOIN pg_attribute a ON a.attrelid = c.conrelid AND a.attnum = k.attnum
     WHERE c.conrelid = 'inbox'::regclass AND c.contype = 'p';
    IF pk_cols = ARRAY['event_id'] THEN
        ALTER TABLE inbox DROP CONSTRAINT inbox_pkey;
        ALTER TABLE inbox ADD CONSTRAINT inbox_pkey
            PRIMARY KEY (tenant, event_id);
    END IF;
    -- saga_states: (saga_id) -> (tenant, saga_id)
    SELECT array_agg(a.attname::text ORDER BY k.ord) INTO pk_cols
      FROM pg_constraint c
      JOIN LATERAL unnest(c.conkey) WITH ORDINALITY AS k(attnum, ord) ON true
      JOIN pg_attribute a ON a.attrelid = c.conrelid AND a.attnum = k.attnum
     WHERE c.conrelid = 'saga_states'::regclass AND c.contype = 'p';
    IF pk_cols = ARRAY['saga_id'] THEN
        ALTER TABLE saga_states DROP CONSTRAINT saga_states_pkey;
        ALTER TABLE saga_states ADD CONSTRAINT saga_states_pkey
            PRIMARY KEY (tenant, saga_id);
    END IF;
END $$;
CREATE INDEX IF NOT EXISTS idx_snapshots_tenant
    ON snapshots (tenant);
CREATE INDEX IF NOT EXISTS idx_inbox_tenant
    ON inbox (tenant);
CREATE INDEX IF NOT EXISTS idx_saga_states_tenant
    ON saga_states (tenant);

-- El tenant de la sesión: lo fija el gateway desde el claim `tenant`
-- del JWT verificado (ADR-0012, ADR-0041), nunca desde el cuerpo de
-- la petición. `SET LOCAL app.current_tenant = 'acme'` dentro de la
-- transacción; fuera de ella, `SET`. Con `missing_ok = true` no
-- lanza error si la variable no existe: devuelve NULL y las
-- políticas no dejan ver ninguna fila (fail-closed).
CREATE OR REPLACE FUNCTION current_tenant() RETURNS text
LANGUAGE sql STABLE AS $$
    SELECT current_setting('app.current_tenant', true)
$$;

-- Row Level Security FORZADA en las 5 tablas. FORCE (y no solo
-- ENABLE) es lo que hace que la RLS se aplique también al owner de
-- la tabla y a cualquier rol con privilegios: sin FORCE, el dueño
-- vería todas las filas y el aislamiento dependería de no usar el
-- rol equivocado por accidente.
ALTER TABLE events FORCE ROW LEVEL SECURITY;
ALTER TABLE outbox FORCE ROW LEVEL SECURITY;
ALTER TABLE inbox FORCE ROW LEVEL SECURITY;
ALTER TABLE saga_states FORCE ROW LEVEL SECURITY;
ALTER TABLE snapshots FORCE ROW LEVEL SECURITY;

-- Políticas: una fila solo es visible (y escribible) si su tenant
-- es el tenant de la sesión. El `WITH CHECK` impide además insertar
-- o actualizar filas con otro tenant: el tenant se fija en la
-- sesión, nunca en los datos que manda el cliente.
CREATE POLICY events_tenant_isolation ON events
    USING (tenant = current_tenant())
    WITH CHECK (tenant = current_tenant());
CREATE POLICY outbox_tenant_isolation ON outbox
    USING (tenant = current_tenant())
    WITH CHECK (tenant = current_tenant());
CREATE POLICY inbox_tenant_isolation ON inbox
    USING (tenant = current_tenant())
    WITH CHECK (tenant = current_tenant());
CREATE POLICY saga_states_tenant_isolation ON saga_states
    USING (tenant = current_tenant())
    WITH CHECK (tenant = current_tenant());
CREATE POLICY snapshots_tenant_isolation ON snapshots
    USING (tenant = current_tenant())
    WITH CHECK (tenant = current_tenant());

-- Rol de aplicación sin privilegios (ADR-0009, patrón Breeze RMM).
-- Sin superusuario, sin crear bases ni roles, sin BYPASSRLS (lo
-- lleva explícito aunque sea el valor por defecto: que quede por
-- escrito que este rol NO puede saltarse la RLS). La contraseña se
-- fija en el despliegue desde la bóveda de secretos, NUNCA en este
-- archivo ni en el repo. Las migraciones usan un rol distinto, solo
-- en despliegue.
CREATE ROLE agentguard_app LOGIN
    NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS;

-- Permisos mínimos del rol de aplicación:
--   * events: append-only -> SELECT + INSERT. Sin UPDATE y, sobre
--     todo, SIN DELETE: el historial nunca se borra ni se reescribe.
--   * outbox: el relay reclama (UPDATE claimed_at) y marca
--     publicado (UPDATE published) -> SELECT + INSERT + UPDATE.
--   * inbox: deduplicación del consumidor -> SELECT + INSERT.
--   * saga_states / snapshots: el estado se reescribe -> SELECT +
--     INSERT + UPDATE. Tampoco llevan DELETE: un snapshot o un
--     estado de saga viejo se reemplaza, no se borra.
--   * Secuencias: USAGE (y SELECT) para que el INSERT en `outbox`
--     pueda avanzar su IDENTITY. Sin USAGE el INSERT fallaría.
GRANT USAGE ON SCHEMA public TO agentguard_app;
GRANT SELECT, INSERT ON events TO agentguard_app;
GRANT SELECT, INSERT, UPDATE ON outbox TO agentguard_app;
GRANT SELECT, INSERT ON inbox TO agentguard_app;
GRANT SELECT, INSERT, UPDATE ON saga_states TO agentguard_app;
GRANT SELECT, INSERT, UPDATE ON snapshots TO agentguard_app;
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO agentguard_app;
-- Ningún GRANT de DELETE en ninguna tabla: ni siquiera el rol de
-- aplicación puede borrar historia. Si un día hiciera falta un
-- borrado (p. ej. RGPD), se hará con un rol de mantenimiento
-- distinto, con aprobación y auditoría, nunca desde la aplicación.
