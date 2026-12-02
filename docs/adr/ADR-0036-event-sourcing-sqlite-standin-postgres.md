# ADR-0036: Event sourcing implementado + SQLite como stand-in de PostgreSQL

- **Estado:** Aceptado
- **Fecha:** 2026-12-02
- **Fase:** 7
- **Relacionados:** ADR-0009 (PostgreSQL event store + outbox + RLS),
  ADR-0010 (sagas orquestadas), `retail/schema_postgres.sql`

## Contexto

ADR-0009 decidió el event store en PostgreSQL: el historial como
eventos inmutables, nunca sobrescribir filas. La Fase 7 implementa
ese diseño en `retail/store.py`, `retail/events.py`,
`retail/aggregate.py` y `retail/projections.py`, pero sobre
**SQLite** (en memoria o en archivo), no sobre PostgreSQL. Este
ADR fija qué se implementó, por qué SQLite aquí y qué cambia al
pasar a Postgres, para que nadie confunda el stand-in con la
decisión de producción.

## Decisión

### 1. El historial manda: eventos append-only con `seq` por agregado

Cada cambio es un evento con `event_id`, `aggregate_id`, `tenant`,
`seq` consecutivo dentro de su agregado (1, 2, 3…), `type`,
`version`, `data` JSON e `idempotency_key` opcional. El estado
actual de un pedido se reconstruye plegando (`OrderAggregate.replay`)
y nunca se sobrescribe: no hay UPDATE ni DELETE sobre `events`.

- **`expected_seq` es check-and-set optimista:** si el agregado
  avanzó desde que el llamador lo leyó, el append falla con
  `ConcurrencyError` en vez de pisar historia. El llamador relee
  y reintenta.
- **La idempotencia no falla, devuelve:** repetir un append con la
  misma `idempotency_key` devuelve el evento ya guardado, sin
  duplicar evento ni fila de outbox. Por eso existe
  `DuplicateIdempotency` pero **nunca se lanza** (ver el docstring
  de `retail/store.py`): un reintento de red no debe convertirse
  en un error para el cliente; el efecto ya ocurrió y basta con
  devolverlo.
- **Importes en céntimos enteros, nunca floats:** `price_cents` y
  `total_cents` son enteros; la moneda va en el dato del evento
  (`currency: "PEN"`), no en el tipo.

### 2. SQLite en local/tests; PostgreSQL en producción

El dominio (agregados, outbox, inbox, sagas) no depende del
motor: el store corre sobre SQLite en memoria o en archivo en
local y en tests, y el mismo esquema vive en PostgreSQL en
producción (`retail/schema_postgres.sql`, con tipos Postgres:
`TIMESTAMPTZ`, `JSONB`, `BOOLEAN`). La única diferencia de
comportamiento documentada es el bloqueo del outbox (ver
ADR-0037 §2): en SQLite el reclamo marca `claimed_at` dentro de
la misma transacción; en Postgres es `SELECT ... FOR UPDATE SKIP
LOCKED`.

El esquema es el mismo en los dos motores: `events`, `snapshots`,
`outbox`, `inbox`, `saga_states`, con los mismos índices
(`aggregate_id, seq` y `tenant, seq`).

### 3. Snapshots para acortar el replay

`save_snapshot`/`load_snapshot` guardan el estado de un agregado
en un `seq` N; `OrderAggregate.load_with_snapshot` solo repliega
los eventos con `seq > N`. Si el snapshot está por delante de los
eventos, el snapshot manda: ya resume todo el historial hasta N.
Un snapshot corrupto o perdido no es un problema de integridad:
se borra y se reconstruye releyendo el historial.

### 4. Versionado de eventos con upcasters

Los eventos llevan `version`. `OrderPlaced` ya sale en v2 (con
`currency`); los v1 viejos los migra el upcaster al leer
(`retail/upcasters.py`). La regla es: **nunca reescribir el
historial para migrarlo**; se lee con upcast y se escribe ya en la
versión nueva. Añadir un campo nuevo es una versión nueva del
evento, no un cambio del pasado.

## Alternativas descartadas

- **PostgreSQL también en tests:** obligaría a levantar un
  servidor para correr la suite (o a un contenedor), y la suite
  tiene que correr en segundos sin infraestructura. El dominio no
  depende del motor, así que el test sobre SQLite prueba el
  dominio; el DDL de Postgres se revisa por inspección y se
  validará con Docker (Fase 11).
- **ORM (SQLAlchemy) sobre el store:** el store es SQL directo y
  pequeño (5 tablas, transacciones explícitas con `with conn`).
  Un ORM añadiría una dependencia y escondería justo lo que hay
  que ver: que evento y fila de outbox se escriben en UNA
  transacción (ADR-0037).
- **Guardar el estado actual en una tabla y los eventos como
  "log" secundario:** invierte la fuente de verdad: si el estado
  y el log discrepan, nadie sabe cuál manda. Aquí el log manda y
  el estado se deriva; las proyecciones son vistas desechables
  que se reconstruyen (`rebuild()`).
- **Seq global en vez de por agregado:** un contador global
  serializaría todas las escrituras y haría el `expected_seq`
  inútil para detectar conflictos por agregado. El orden global
  que usan las proyecciones es el de inserción (`rowid`), no un
  seq global.

## Consecuencias

- **Positivo:** la suite corre sin infraestructura (SQLite en
  memoria) y el dominio es portable a Postgres sin tocar la
  lógica: solo cambia el motor y el bloqueo del outbox.
- **Positivo:** el historial es auditable por construcción: cada
  cambio tiene su evento, su secuencia y su clave de idempotencia.
- **Positivo:** las proyecciones son reconstruibles desde cero;
  una proyección corrupta se tira y se rehace, sin migraciones.
- **Negativo:** SQLite no tiene RLS ni `SKIP LOCKED` real: el
  aislamiento entre tenants y el reclamo concurrente del outbox
  son stand-ins de un solo proceso (Fase 8 y ADR-0037). En
  producción con varios relays, el reclamo de SQLite no sirve.
- **Negativo:** el DDL de Postgres (`schema_postgres.sql`) no se
  ejecuta en ningún test: una divergencia entre ambos esquemas
  solo se caza por revisión. La validación con Docker queda
  pendiente (Fase 11).
