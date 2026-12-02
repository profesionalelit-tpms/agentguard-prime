# ADR-0040: RLS forzada por tenant + rol de aplicación sin privilegios

- **Estado:** Aceptado (DDL escrito; sin validar contra un Postgres real — ver abajo)
- **Fecha:** 2026-12-02
- **Fase:** 8

## Contexto

ADR-0009 decidió que el aislamiento por tenant lo impusiera la base
de datos (Row Level Security forzado en PostgreSQL) y que la
aplicación se conectara con un rol sin privilegios. La Fase 7 dejó
el esquema en `retail/schema_postgres.sql` sin RLS y sin la columna
`tenant` en `snapshots`, `saga_states` ni `inbox`. Esta fase lo
activa: si un bug del código se olvida de filtrar por tenant, la
base de datos debe seguir sin devolver filas ajenas (defensa en
profundidad contra el riesgo 5 de `docs/THREAT_MODEL.md`).

## Decisión

1. **Columna `tenant` en las 5 tablas.** `events` y `outbox` ya la
   tenían. Se añade `tenant TEXT NOT NULL DEFAULT 'acme'` a
   `snapshots`, `saga_states` e `inbox` en el `CREATE TABLE` (instalación
   limpia) y con un bloque `DO` idempotente (migración) para bases
   de Fase 7: las filas viejas se rellenan con `'acme'` porque en
   Fase 7 todo era de un solo tenant. En un despliegue que ya fuera
   multi-tenant habría que rellenar el tenant real de cada fila
   antes de activar FORCE.
2. **RLS FORZADA en las 5 tablas** (`ALTER TABLE ... FORCE ROW LEVEL
   SECURITY`). FORCE, y no solo ENABLE: con solo ENABLE, el owner
   de la tabla y los roles con privilegios verían todas las filas;
   con FORCE la RLS se aplica también a ellos. El aislamiento no
   depende de no usar el rol equivocado por accidente.
3. **Una política por tabla** (`<tabla>_tenant_isolation`):
   `USING (tenant = current_tenant()) WITH CHECK (tenant =
   current_tenant())`. La función `current_tenant()` lee
   `current_setting('app.current_tenant', true)` — `missing_ok =
   true`, así que si la variable no está fijada devuelve NULL y
   ninguna fila es visible (fail-closed: sin tenant de sesión no
   se ve nada). El `WITH CHECK` impide insertar o actualizar filas
   con otro tenant.
4. **El tenant de la sesión lo fija el gateway** desde el claim
   `tenant` del JWT verificado (ADR-0012, ADR-0041), con
   `SET LOCAL app.current_tenant = ...` dentro de la transacción.
   Nunca sale del cuerpo de la petición.
5. **Rol de aplicación `agentguard_app`**: `LOGIN NOSUPERUSER
   NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS`. La contraseña se
   fija en el despliegue desde la bóveda de secretos, nunca en el
   repo. Las migraciones usan un rol distinto, solo en despliegue.
6. **GRANTs mínimos:**
   - `events`: SELECT + INSERT. Sin UPDATE y SIN DELETE: append-only.
   - `outbox`: SELECT + INSERT + UPDATE (el relay reclama y marca).
   - `inbox`: SELECT + INSERT (deduplicación).
   - `saga_states` / `snapshots`: SELECT + INSERT + UPDATE.
   - Secuencias: USAGE + SELECT (el INSERT en `outbox` avanza su IDENTITY).
   - Ningún GRANT de DELETE en ninguna tabla.

## Consecuencias

- **Positivo:** el aislamiento por tenant deja de depender del
  código: un `SELECT * FROM events` sin filtro solo ve el tenant
  de la sesión.
- **Positivo:** el historial es append-only también a nivel de
  permisos: ni la aplicación puede borrar eventos.
- **Negativo:** RLS mal configurado bloquea lecturas legítimas; cada
  migración debe incluir tests de aislamiento por tenant (los de
  `tests/test_tenant_isolation.py` cubren el DDL de forma estática;
  la validación real contra Postgres queda pendiente, ver abajo).
- **Tensión conocida:** las claves primarias (`aggregate_id` en
  snapshots, `saga_id` en saga_states, `event_id` en inbox) son de
  una sola columna. El índice único ve TODAS las filas, también las
  invisibles por RLS: dos tenants no pueden tener el mismo
  `aggregate_id` de snapshot ni el mismo `saga_id`. En la práctica
  los ids son únicos por diseño (UUID / id de pedido del tenant),
  pero si un día hiciera falta compartirlos, la PK tendría que
  pasar a ser compuesta `(tenant, id)` — cambio de esquema que
  queda documentado aquí y no se hace en esta fase.
- **Pendiente (validación real):** este DDL NO se ha validado contra
  un PostgreSQL real en este entorno (no hay Docker). Antes de
  activarlo en producción hay que comprobar, contra un Postgres
  real (`docker compose up postgres` + psql), lo listado en el
  comentario final del propio `schema_postgres.sql`: aplicación
  limpia y migración desde Fase 7, invisibilidad cruzada también
  para el owner, INSERT con tenant ajeno rechazado, DELETE/UPDATE
  sobre `events` rechazados, relay reclamando solo su tenant, y
  sesión sin tenant sin ver nada.

## Alternativas descartadas

- **RLS solo con ENABLE (sin FORCE):** más simple, pero el owner de
  la tabla seguiría viendo todas las filas. Cualquier proceso que
  conecte como owner (migraciones, consola de emergencia) podría
  filtrar datos entre tenants por accidente. FORCE cierra ese hueco.
- **Aislamiento solo en código de aplicación (filtros `WHERE
  tenant = ?`):** es lo que hace el guarda espejo de
  `retail/store.py`, y es útil como segunda capa, pero un solo
  `SELECT` olvidado mezcla tenants. La base de datos es la única
  capa que no se puede olvidar.
- **Una base de datos por tenant:** aislamiento total, pero multiplica
  la operación (migraciones, backups, conexiones) por cada tenant y
  el relay del outbox tendría que recorrerlas todas. RLS con una
  sola base cubre el volumen previsto con una sola operación.
- **Esquema por tenant (`CREATE SCHEMA tenant_x`):** aislamiento
  fuerte y un solo servidor, pero cada migración debe aplicarse a
  N esquemas y el código debe cambiar de `search_path` por petición;
  el riesgo de usar el esquema equivocado es el mismo que el de
  olvidar el filtro, sin la garantía de la RLS.
- **Política permisiva en `inbox` (sin columna `tenant`):** se
  descartó: `inbox` es deduplicación por `event_id` globalmente
  único, pero sin tenant en la fila la política no podría filtrar
  y un consumidor vería marcas de otro tenant. Se añadió la
  columna como en las demás tablas.
