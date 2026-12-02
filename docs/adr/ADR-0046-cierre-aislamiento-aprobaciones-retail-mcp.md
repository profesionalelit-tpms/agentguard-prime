# ADR-0046: Cierre de aislamiento multi-tenant — `GET /approvals` y tenant en retail-mcp

- **Estado:** Aceptado
- **Fecha:** 2026-12-02
- **Fase:** 8 (cierre) (actualizado en Fase 9: residuales
  cerrados — PKs compuestas, mode/simulate, multi-tenant, 403,
  facturación de denegadas)
- **Relacionados:** ADR-0040 (RLS forzada), ADR-0041 (middleware de
  tenant), ADR-0042 (RBAC), ADR-0043 (ReBAC OpenFGA), ADR-0045
  (`RETAIL_MCP_URL` en el sandbox), `docs/THREAT_MODEL.md` (R14,
  R16), `tests/test_isolation_attacks.py`

## Contexto

La ronda 1 de la Fase 8 entregó las tres capas de aislamiento
(RLS forzada + guarda del store + middleware de tenant, RBAC +
enforcer OpenFGA, facturación por uso) y la ronda de cierre las
puso a prueba con una suite de ataques
(`tests/test_isolation_attacks.py`, 33 tests). Dos ataques
pasaron: eran huecos reales, no falsos positivos del test.

1. **H1 — `GET /approvals` cruzaba tenants.** El endpoint
   pasaba el parámetro `?tenant=` tal cual a
   `approvals.list_pending(wanted)` cuando quien llamaba era
   admin, y sin parámetro listaba todos los tenants. Un admin
   de A veía las aprobaciones pendientes de B, incluidos sus
   `arguments` (p. ej. `order_id`, paths de `read_file`). Los
   demás endpoints de aprobaciones (`approve`, `reject`, `get`
   por id) ya exigían mismo tenant; solo el listado estaba roto,
   y su propio docstring lo describía como comportamiento
   ("un admin ve el `?tenant=` pedido o todo si no lo pasa").
2. **H2 — El tenant se perdía en el límite del sandbox.**
   El gateway construye el `SandboxSpec` con el tenant
   verificado del JWT, pero ni `FakeRuntime` ni `DockerRuntime`
   lo incluían en el payload JSON que le pasan al runner, y el
   runner reenviaba a retail-mcp solo con el token interno, sin
   tenant. retail-mcp es de UN tenant (su store lleva ese
   tenant) y no comprobaba nada: cualquier tenant registrado en
   el gateway con herramientas retail podía leer (`consultar_pedido`)
   y enviar (`enviar_pedido`) pedidos del tenant de retail-mcp.
   Reproducido: un token de `globex` devolvió el pedido completo
   de `acme` (items, total, `payment_ref`, `tracking`).
3. **H3 (endurecimiento) — `outbox_mark_published` /
   `outbox_release` sin filtro de tenant.** Operaban por `id`
   sin comprobar el tenant: conociendo el id de una fila de B,
   un relay de A podía marcarla como publicada o liberar su
   reclamo. Los ids solo salen de `outbox_claim` (que sí
   filtra), así que no era explotable por la API; se endurece
   igual, por defensa en profundidad.

Además, la denegación de H2 no dejaba rastro en auditoría: la
llamada quedaba como `auth_ok` + `allowed_observed` y el fallo
del sandbox no se registraba como decisión.

## Decisión

### 1. `GET /approvals` siempre filtrado al tenant del JWT

- `gateway/main.py::list_approvals`: el listado se filtra
  siempre al tenant del llamador. Si `?tenant=` difiere del
  tenant del JWT, la lista sale vacía (mismo trato que ya
  tenía el no-admin). El rol admin ya no abre tenants ajenos
  en ningún endpoint de aprobaciones.

### 2. El tenant viaja hasta retail-mcp y retail-mcp lo exige

- **Runtimes** (`gateway/sandbox/fake.py`,
  `gateway/sandbox/docker_runtime.py`): el payload JSON al
  runner incluye `"tenant": spec.tenant` (el verificado del
  JWT, nunca el del cuerpo).
- **Runner** (`gateway/sandbox/runner.py`): reenvía el tenant
  como header `X-Retail-Tenant` a retail-mcp. Sin tenant en el
  payload no llama: fail-closed con -32603.
- **retail-mcp** (`retail-mcp/main.py`): cada instancia sirve
  a UN tenant (`RETAIL_TENANT`, por defecto `acme`; también
  acepta el parámetro `tenant` de `create_app`). En
  `tools/call` exige `X-Retail-Tenant` igual al suyo
  (comparación en tiempo constante); sin header o con otro
  tenant, 401. `tools/list` no exige el header: solo anuncia
  definiciones estáticas, sin datos de ningún tenant, y el
  pin-check del gateway lo usa para verificarlas antes de
  ejecutar nada. **Superado en Fase 9 (ADR-0048):** una sola
  instancia sirve a todos los tenants con un store por tenant;
  `RETAIL_TENANT` queda como tenant por defecto y el 401 solo
  se da por header ausente o nombre de tenant inválido.
- **Compose / `.env.example`**: el servicio `retail-mcp`
  fija `RETAIL_TENANT=${RETAIL_TENANT:-acme}`. Un despliegue
  con dos tenants necesita dos instancias de retail-mcp (una
  por tenant, cada una con su `RETAIL_DB_PATH` y su
  `RETAIL_TENANT`); el gateway no enruta por tenant a
  retail-mcp, solo propaga el tenant del JWT.

### 3. Outbox: marcar y liberar solo filas propias

- `retail/store.py`: `outbox_mark_published` y
  `outbox_release` añaden `AND tenant = ?` (el tenant del
  store). Marcar o liberar un id ajeno es un no-op. El relay
  solo marca lo que él mismo reclamó, así que el flujo normal
  no cambia.

### 4. La denegación en el sandbox queda en auditoría

- Nueva decisión `sandbox_failed` (`gateway/observe.py`): el
  gateway la registra cuando `_execute_in_sandbox` lanza
  `_SandboxFailed` (p. ej. retail-mcp responde 401 por tenant
  distinto). No factura (no está en `_BILLABLE_DECISIONS`): **Fase
  9 (ADR-0044):** confirmado — una llamada denegada en el sandbox
  no factura el `tool_call` (el cargo solo se genera tras la
  ejecución confirmada), fijado como regresión en
  `tests/test_retail_gateway.py`.

## Alternativas descartadas

- **Que el gateway deniegue las herramientas retail para
  tenants distintos al de retail-mcp antes del pin-check.**
  El gateway no conoce el tenant de la instancia de retail-mcp
  sin otra variable que mantener sincronizada (`RETAIL_TENANT`
  también en el gateway); el control pertenece al servicio que
  guarda los datos, que es quien puede verificarlo sin
  configuración duplicada. La denegación llega como -32603
  (sandbox error) en vez de un 403 limpio, pero sin fuga de
  datos y con rastro en auditoría (`sandbox_failed`). **Fase 9
  (ADR-0048):** el runner reenvía el error JSON-RPC de
  retail-mcp tal cual y el gateway lo traduce a 403 limpio
  (`-32003`, "Cross-tenant retail access denied"), con rastro
  en auditoría y sin cargo.
- **Exigir `X-Retail-Tenant` también en `tools/list`.**
  Rompería el pin-check del gateway para tenants que no son el
  de retail-mcp sin aportar nada: las definiciones no son
  datos de ningún tenant y ya son públicas (están en el repo y
  en el registro). El punto de control que importa es
  `tools/call`.
- **Hacer retail-mcp multi-tenant (un store por tenant).**
  Mucho más cambio para un despliegue que hoy es una tienda
  (un tenant por instancia, mismo modelo que el store). Queda
  como trabajo futuro si aparece una segunda tienda real; el
  header ya deja el camino abierto (la instancia sabe qué
  tenant le pide). **Fase 9 (ADR-0048):** hecho — una sola
  instancia sirve a todos los tenants con un store por tenant.

## Consecuencias

- **Positivo:** los dos huecos reales quedan cerrados y
  fijados como regresión en `tests/test_isolation_attacks.py`
  (33 tests: API, eventos, auditoría, datos desde el servicio
  y desde retail-mcp, cuotas).
- **Positivo:** la denegación cross-tenant retail queda
  registrada en el ledger del llamante (`sandbox_failed` con
  el 401) y fuera del ledger de la víctima.
- **Negativo (residual, CERRADO en Fase 9 — ADR-0047):** la PK de
  `inbox` sigue siendo solo `event_id`: si A ya marcó un evento,
  el `inbox_mark` de B se ignora en silencio y B reprocesa ese
  evento en cada entrega (ver el test
  `test_inbox_same_event_id_two_tenants_reprocesses`). El
  arreglo es la PK compuesta `(tenant, event_id)` — pregunta
  pendiente del trabajador A, decisión del dueño. **Fase 9:**
  PKs compuestas `(tenant, id)` en `events`, `snapshots`,
  `saga_states` e `inbox`, con migración idempotente; el test
  pasa a fijar la deduplicación independiente por tenant.
- **Negativo (residual):** el bus en memoria (y NATS sin ACL
  por tenant) no impide que un consumidor se suscriba a
  `orders.*` y lea eventos de todos los tenants: el aislamiento
  real ahí sigue siendo la RLS + la disciplina del consumidor
  (ver R14 y R16). La suite fija que el relay nunca publica
  fuera del subject propio, pero no puede impedir una
  suscripción amplia.
- **Negativo (residual, CERRADO en Fase 9):** `GET
  /policies/mode` y `POST /policies/simulate` aceptan un
  `tenant` distinto al del JWT (devuelven solo el modo o un
  veredicto simulado, no datos del tenant). No se consideran
  fuga de datos y no se cambian en este cierre; si el dueño
  quiere endurecerlos, es un cambio de un línea por endpoint
  (forzar el tenant del JWT). **Fase 9:** el tenant del JWT
  manda siempre en ambos endpoints; tenant distinto → 403
  (tests `test_get_mode_otro_tenant_403`,
  `test_simulate_otro_tenant_403`).
