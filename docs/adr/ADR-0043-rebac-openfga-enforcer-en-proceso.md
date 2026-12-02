# ADR-0043: ReBAC con OpenFGA — modelo y enforcer en proceso como espejo del sidecar

- **Estado:** Aceptado
- **Fecha:** 2026-12-02
- **Fase:** 8 (actualizado en Fase 9: ReBAC en observe y auto-seed
  solo en laboratorio)
- **Relacionados:** ADR-0048 (retail-mcp multi-tenant)

## Contexto

ADR-0007 decidió que la autorización de grano fino se hace con
OpenFGA (ReBAC estilo Zanzibar): la pregunta es "¿puede este agente
hacer esta acción sobre este recurso de este tenant?". Faltaba el
modelo concreto (tipos, relaciones y tuplas iniciales) y la
implementación. Sin Docker en este entorno, el sidecar OpenFGA no se
puede validar aquí, así que la fase 8 entrega el modelo y un
enforcer en proceso con exactamente la misma semántica, que es el
que corre en el laboratorio y en los tests; el sidecar real queda
documentado en `docker-compose.yml` para producción.

## Decisión

- **Modelo** (`gateway/authorization/model.fga`, esquema 1.1):
  tipos `agent`, `tool`, `resource`, `tenant` y `session`.
  - `agent`: `supervisor: [agent]`, `member_of: [tenant]`.
  - `tenant`: `member`, `admin`, `owner: [agent]`.
  - `tool`: `owner: [tenant]`, `can_invoke: [agent, agent#supervisor]`
    (el agente directo o su supervisor).
  - `resource`: `owner: [tenant]`, `parent: [resource]`,
    `can_read: [agent, agent#supervisor, tenant#member]`,
    `can_write: [agent, agent#supervisor]`.
  - `session`: `agent: [agent]`, `tenant: [tenant]`.
  La identidad del agente incluye el tenant
  (`agent:<tenant>:<agente>`): el cruce entre tenants es imposible
  por construcción.
- **Enforcer en proceso** (`gateway/authorization/enforcer.py`):
  store de tuplas en memoria con `check(agent, action, resource,
  tenant) -> bool` y la misma resolución que OpenFGA (tupla directa
  o vía userset `agent#supervisor` / `tenant#member`). API espejo de
  OpenFGA: `write_tuples` / `delete_tuples`.
- **Auto-seed** (por defecto activo **solo en laboratorio**,
  Fase 9): sin tuplas explícitas, el enforcer refleja el registro
  del gateway (`registry.is_allowed`): lo que el registro permite,
  la relación lo permite. Con `auto_seed=False` solo valen las
  tuplas escritas. Esto mantiene verdes los flujos existentes
  mientras permite denegar por tupla. El auto-seed se decide por
  entorno: `InProcessEnforcer(auto_seed=None)` lee
  `AGENTGUARD_LAB_AUTO_SEED` (activo salvo `=0`); un valor
  explícito en el constructor manda sobre el entorno. **En
  producción el auto-seed debe estar desactivado
  (`AGENTGUARD_LAB_AUTO_SEED=0`)**: las tuplas se escriben en
  OpenFGA y el enforcer en proceso solo refleja lo escrito; si el
  auto-seed quedara activo en producción, el registro del gateway
  seguiría decidiendo por sí solo y las tuplas de OpenFGA no
  serían la fuente de verdad.
- **Cableado en `/mcp`**: después de la evaluación de políticas
  (OPA) y antes de la detección. Ambas deben permitir; la denegación
  es el error JSON-RPC `-32006` (`denied_authorization`) y queda en
  el ledger. Si el enforcer no está disponible o falla, **fail-closed**:
  se deniega (ADR-0016).
- **ReBAC en modo observe: solo registra, no bloquea** (Fase 9):
  en modo observe del tenant, una denegación ReBAC explícita se
  registra en el ledger (`denied_authorization` con el motivo y
  "(modo observe: se registra, no se bloquea)") y la llamada
  continúa; en enforce bloquea con -32006 como antes. El
  enforcer que no responde o no existe sigue siendo fail-closed
  también en observe: una denegación por falta de respuesta no es
  una denegación explícita, es un fallo de seguridad, y la llamada
  se deniega con -32006. Para distinguirlas, el fallo interno del
  enforcer ahora lanza `AuthorizationUnavailable` en vez de
  devolver `False` (un fallo al responder no es una denegación).
- **Sidecar real**: servicio `openfga` en `docker-compose.yml`
  (imagen `openfga/openfga`, datastore en memoria para el
  laboratorio, puertos 8080/8081), sin validar con Docker en este
  entorno, como el sidecar OPA. Cuando se valide, el gateway podrá
  consultar al sidecar y usar el enforcer en proceso solo como
  espejo local; el cambio de cliente es un punto único
  (`_authorization_check` en `main.py`).

## Alternativas descartadas

- **Solo OPA con relaciones cargadas como datos:** OPA evalúa
  relaciones si se le cargan, pero hay que sincronizar cada cambio
  y su modelo no es un grafo de permisos (ya descartado en ADR-0007).
- **Solo RBAC con roles por recurso:** la tabla de roles explota con
  cada recurso nuevo; ReBAC expresa "este agente sobre este recurso"
  sin roles nuevos (ya descartado en ADR-0007).
- **Enforcer en proceso como única implementación (sin sidecar):**
  sirve en el laboratorio, pero en producción el modelo debe vivir
  en un servicio auditable y compartido, con persistencia en
  PostgreSQL; el espejo en proceso no sustituye al sidecar.
- **Consultar el sidecar en cada llamada sin espejo local:** es el
  diseño de producción, pero sin Docker no se puede validar aquí y
  el laboratorio quedaría sin autorización; el espejo desbloquea la
  fase sin cambiar la semántica.

## Consecuencias

- **Positivo:** el modelo de permisos es explícito, auditable y
  testeable sin Docker; la semántica es la misma en laboratorio y
  en producción.
- **Positivo:** la delegación por supervisor y la lectura por
  miembro del tenant quedan expresadas como relaciones, no como
  código ad hoc.
- **Negativo:** dos implementaciones de la misma semántica (sidecar
  y espejo) que pueden divergir; el modelo `.fga` es la fuente de
  verdad y cualquier cambio debe reflejarse en ambas.
- **Negativo:** el store en memoria no persiste: las tuplas se
  pierden al reiniciar (solo laboratorio; en producción el sidecar
  persiste en PostgreSQL).
- **Negativo:** el auto-seed por defecto activo es un riesgo si
  alguien despliega el enforcer en proceso en producción sin
  desactivarlo: el registro decidiría por sí solo. La variable
  `AGENTGUARD_LAB_AUTO_SEED=0` es la única barrera; el despliegue
  de producción debe fijarla (y el sidecar OpenFGA es el que debe
  decidir allí).
- **Pendiente:** validar el servicio `openfga` del compose con
  Docker; migrar el cliente del gateway al sidecar HTTP cuando se
  valide; añadir caché de decisiones con TTL corto (ADR-0007).
