# ADR-0047: Claves primarias compuestas `(tenant, id)` en el event store

- **Estado:** Aceptado
- **Fecha:** 2026-12-02
- **Fase:** 9
- **Relacionados:** ADR-0036 (SQLite como stand-in de Postgres),
  ADR-0037 (outbox transaccional + inbox), ADR-0046 (residual de
  la PK de `inbox`), `docs/THREAT_MODEL.md` (R16)

## Contexto

El cierre de la Fase 8 (ADR-0046) dejó un residual: la PK de
`inbox` era solo `event_id`. Si el tenant A ya marcó un evento,
el `inbox_mark` del tenant B se ignoraba en silencio y B
reprocesaba ese evento en cada entrega. El mismo defecto existía
en `events`, `snapshots` y `saga_states`: su PK era solo el id,
así que dos tenants no podían tener filas con el mismo id (un
`snapshot` de B colisionaba con el de A, un `saga_state` de B
sobrescribía el de A, y la `UNIQUE` de `idempotency_key` era
global en vez de por tenant). El aislamiento real seguía siendo la
RLS en Postgres y la guarda del store, pero la clave primaria no
expresaba el modelo multi-tenant y la deduplicación cross-tenant
estaba rota.

## Decisión

- **PKs compuestas en los cuatro artefactos** (`retail/store.py`
  y `retail/schema_postgres.sql`, mismo esquema en ambos):
  - `events`: `PRIMARY KEY (tenant, event_id)`
  - `snapshots`: `PRIMARY KEY (tenant, aggregate_id)`
  - `saga_states`: `PRIMARY KEY (tenant, saga_id)`
  - `inbox`: `PRIMARY KEY (tenant, event_id)`
  - `events`: `UNIQUE (tenant, idempotency_key)` (antes global).
- **Migración idempotente para datos existentes.** SQLite
  (`retail/store.py::_ensure_composite_pks`): si la PK real de
  una tabla sigue siendo la columna simple, se reconstruye la
  tabla (tabla nueva + copia + `DROP` + `RENAME`) y se
  reaplican los índices del esquema; con la PK ya compuesta no
  hace nada. PostgreSQL (`retail/schema_postgres.sql`, bloque
  `DO`): comprueba las columnas reales de la PK vía
  `pg_constraint`/`unnest(conkey)` y solo entonces suelta la PK
  simple y la `UNIQUE` antigua de `idempotency_key`. Abrir dos
  veces el mismo store no migra dos veces y no pierde datos
  (fijado en tests: migración desde un esquema de Fase 7 con
  datos, reapertura idempotente).
- **`save_snapshot` / `save_saga` simplificados** a
  `INSERT OR REPLACE`: con la PK compuesta ya no hay colisión
  entre tenants que justifique el `INSERT ... ON CONFLICT`
  anterior.
- **Deduplicación cross-tenant:** `inbox_mark` de B es
  independiente del de A (mismo `event_id`, distinto tenant).
  El test que antes documentaba el reproceso
  (`test_inbox_same_event_id_two_tenants_reprocesses`) pasa a
  fijar la deduplicación independiente.

## Alternativas descartadas

- **Dejar la PK simple y filtrar por tenant en cada consulta.**
  Es lo que ya hacía el código (la guarda del store filtra), pero
  la PK es el último dique: sin ella, un `INSERT` sin filtro
  colisiona o sobrescribe datos de otro tenant y la deduplicación
  del inbox no puede ser por tenant.
- **Añadir `tenant` solo al inbox.** El mismo defecto existía en
  `events`, `snapshots` y `saga_states`; arreglar solo el inbox
  dejaba la colisión de snapshots y sagas para la siguiente ronda.

## Consecuencias

- **Positivo:** la deduplicación, los snapshots, las sagas y la
  idempotencia son por tenant por construcción, en SQLite y en
  PostgreSQL, con migración idempotente.
- **Negativo:** la migración de SQLite reconstruye la tabla (no
  es una operación en caliente sobre millones de filas); en
  PostgreSQL es un `DROP CONSTRAINT` + `ADD CONSTRAINT`, que
  reescribe el índice. En el laboratorio es instantáneo; en
  producción se corre en ventana de mantenimiento.
- **Pendiente:** validar la migración en PostgreSQL real con
  Docker (el DDL y el bloque `DO` solo se han validado en
  SQLite en este entorno).
