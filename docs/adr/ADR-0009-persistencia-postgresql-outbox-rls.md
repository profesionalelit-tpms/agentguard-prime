# ADR-0009: Persistencia — PostgreSQL como event store (append-only) + outbox + RLS forzado

- **Estado:** Aceptado (diseño previsto; la implementación llega en una fase posterior)
- **Fecha:** 2026-12-02
- **Fase:** 1

## Contexto

El sistema necesita guardar tres cosas que no se pueden perder ni
mezclar: el historial de eventos del retail (event sourcing), los
eventos pendientes de publicar (outbox) y los datos de cada tenant
aislados entre sí. Hace falta una sola base de datos fiable, gratuita
y conocida, que además pueda hacer cumplir el aislamiento por tenant
aunque el código de aplicación tenga un bug.

Referencia: patrón Breeze RMM (rol de aplicación sin privilegios +
Row Level Security forzado en PostgreSQL).

## Decisión

La persistencia es **PostgreSQL** (una sola base de datos para todo el
sistema), con estas reglas:

1. **Event store append-only.** Los eventos se guardan en una tabla
   de solo inserción (nunca UPDATE ni DELETE sobre eventos). El estado
   actual se reconstruye releyendo los eventos. La tabla de auditoría
   (ADR-0005) vive aquí como tabla append-only por tenant.
2. **Outbox transaccional.** Cada cambio de estado y su evento de
   outbox se escriben en la **misma transacción**: o se guardan los
   dos o ninguno. Un relay lee la tabla outbox y publica en NATS
   (ADR-0008) con `SELECT ... FOR UPDATE SKIP LOCKED`, para que varios
   relays puedan trabajar sin pisarse y sin publicar dos veces.
3. **RLS forzado.** Cada tabla de tenant tiene Row Level Security
   activado con `FORCE ROW LEVEL SECURITY`, y el `tenant_id` de cada
   fila se fija desde el JWT (ADR-0012), nunca desde el cuerpo de la
   petición. El aislamiento no depende de que el programador se acuerde
   de filtrar: la base de datos lo impone.
4. **Rol de aplicación sin privilegios.** La aplicación se conecta con
   un rol que solo puede hacer lo que necesita (sin CREATE, sin DROP,
   sin BYPASSRLS, sin leer tablas de otros tenants). Las migraciones
   usan un rol distinto, solo en despliegue.

## Alternativas descartadas

- **EventStoreDB / base de datos de eventos dedicada:** hecha para
  event sourcing, pero añade un servicio y una tecnología más; Postgres
  append-only cubre el volumen previsto y ya se necesita para lo demás.
- **MongoDB / base documental:** flexible, pero sin RLS nativo ni
  transacciones multi-documento tan maduras; el aislamiento por tenant
  quedaría solo en código de aplicación.
- **SQLite:** perfecta para un solo proceso, pero no para varios
  servicios concurrentes ni RLS; no escala al compose completo.
- **Outbox con polling simple (sin SKIP LOCKED):** funciona con un
  solo relay, pero al escalar a varios relays dos pueden publicar el
  mismo evento; `SKIP LOCKED` lo evita sin bloqueos.

## Consecuencias

- **Positivo:** una sola base de datos que aprender y operar; el
  aislamiento por tenant lo garantiza la base de datos, no solo el
  código (defensa en profundidad contra el riesgo 5 de
  `docs/THREAT_MODEL.md`).
- **Positivo:** outbox transaccional = nunca se pierde un evento ni se
  publica uno sin su cambio de estado correspondiente.
- **Negativo:** el event store en Postgres no tiene las herramientas
  de proyección de una base de eventos dedicada; las proyecciones
  (vistas de lectura) se construyen a mano.
- **Negativo:** RLS mal configurado puede bloquear lecturas legítimas;
  cada migración debe incluir tests de aislamiento por tenant.
- **Pendiente:** definir el esquema de eventos, la tabla outbox, las
  políticas RLS por tabla y el relay en la fase del núcleo retail.
