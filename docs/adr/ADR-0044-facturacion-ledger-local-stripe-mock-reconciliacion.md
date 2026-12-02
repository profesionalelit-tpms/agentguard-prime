# ADR-0044: Facturación por uso — ledger local + mock de Stripe Billing Meters + reconciliación

- **Estado:** Aceptado
- **Fecha:** 2026-12-02
- **Fase:** 8 (actualizado en Fase 9: corrección de facturación
  de denegadas + job de sync cada hora)
- **Relacionados:** ADR-0013 (diseño: ledger local + Stripe Meters),
  ADR-0009 (PostgreSQL, outbox, RLS), ADR-0032 (facturación
  fail-open, como la auditoría), ADR-0016 (fail-closed, excepción
  deliberada aquí), ADR-0036 (SQLite como stand-in de Postgres)

## Contexto

ADR-0013 dejó decidido el diseño pero pendiente la implementación:
definir las unidades facturables, los precios y el job de
reconciliación. La Fase 8 lo implementa en `gateway/billing/` con
el mismo patrón que el event store de `retail/store.py` (SQLite en
local/tests, mismo esquema en PostgreSQL en producción).

## Decisión

### 1. Ledger local append-only como fuente de verdad

Tabla `usage_ledger` (`id`, `tenant`, `agent_id`, `meter`,
`quantity`, `unit_price_cents`, `occurred_at`, `idempotency_key`
UNIQUE, `synced`, `created_at`). Append-only de los hechos de uso:
nunca se hace UPDATE ni DELETE sobre tenant, agente, meter,
cantidad, precio, fecha o clave. Una corrección es una fila nueva
con cantidad negativa y su propia `idempotency_key`; la suma neta
es lo que se factura. La única escritura in situ es `synced`
(metadato de envío, no hecho de uso), igual que `published` del
outbox de `retail/store.py`.

El precio se congela en cada fila (`unit_price_cents` vigente al
registrar): cambiar un precio nunca reescribe el pasado.

### 2. Unidades facturables y precios (laboratorio, sin dinero real)

| Meter | Unidad | Precio por defecto |
|---|---|---|
| `tool_call` | 1 por llamada gobernada ejecutada | 2 céntimos |
| `sandbox_second` | segundos de sandbox, techo, mín. 1 s | 1 céntimo |
| `retail_event` | 1 por evento retail publicado | 5 céntimos |

Precios configurables por entorno
(`AGENTGUARD_BILLING_PRICE_*_CENTS`, ver `.env.example`). Un valor
roto o negativo cae al default con un warning, nunca se factura
con un precio roto.

### 3. Idempotencia

`record_usage` con una `idempotency_key` que ya existe devuelve la
fila guardada sin crear otra. Un reintento nunca cobra dos veces.

### 4. Enganche en el gateway: `observe.record_decision`

Cada llamada gobernada ejecutada deja su fila con el tenant del
JWT (nunca del cuerpo) y su `idempotency_key` derivada de
`(tenant, trace_id, herramienta, meter)`:

- `ALLOWED_OBSERVED` → 1 `tool_call`, **solo después de la
  ejecución confirmada** (Fase 9; ver abajo).
- `SANDBOX_EXECUTED` → `sandbox_second` con la duración del
  `reason` (`duration=<s>s`, techo, mín. 1 s).

Las llamadas denegadas, bloqueadas por detección o rechazadas por
pin NO se facturan: no hubo ejecución que cobrar. El enganche vive
en `observe.py`, igual que el espejo de auditoría, para que ningún
punto futuro se quede fuera por olvidar una línea. Los eventos
retail se registran con `record_retail_event` (clave derivada del
`event_id` del evento).

**Corrección de Fase 9 (discrepancia de Fase 8):** el cierre de
Fase 8 encontró que una llamada denegada en el sandbox ya
facturaba el `tool_call`: `ALLOWED_OBSERVED` se registraba en el
gateway antes de la ejecución y `record_decision` lo facturaba
al registrarlo, así que un fallo del sandbox (p. ej. retail-mcp
401) dejaba el cargo. El orden de las decisiones no se puede
cambiar (los tests fijan `["allowed_observed",
"sandbox_executed"]` para una llamada limpia), así que el arreglo
separa registrar de facturar: `record_decision` solo factura las
decisiones de `_BILLABLE_ON_RECORD` (hoy solo
`SANDBOX_EXECUTED`); el `tool_call` se factura con
`record_usage_for_decision(ALLOWED_OBSERVED)` en un bloque
post-ejecución del gateway, que solo se alcanza si el sandbox
(o el legado) devolvió un resultado. Una llamada denegada,
bloqueada o con timeout nunca llega ahí y no genera cargo.
Fijado como regresión en `tests/test_retail_gateway.py`
(`test_llamada_denegada_en_retail_no_se_factura`): control con
cargo y llamada denegada sin filas en el ledger.

### 5. Facturación fail-open (excepción deliberada a ADR-0016)

Si el ledger falla, se registra el error y la petición sigue su
curso. Es la misma decisión que la auditoría en ADR-0032: un fallo
de facturación no es un fallo de seguridad de la llamada, y
convertir una llamada permitida en un 500 por no poder escribir
su fila sería peor que perderla — además de dar a un atacante una
forma de denegar el servicio rompiendo el disco de facturación.
La pérdida queda visible en el log (`logger.error`) y se detecta
en la reconciliación como fila local ausente (hueco). El registro
de uso nunca rompe una petición; la seguridad (pin, política,
detección, sandbox) sigue siendo fail-closed.

### 6. Mock de Stripe Billing Meters (nunca la API real)

`gateway/billing/stripe_mock.py` es un sink en memoria que
registra los eventos que recibiría Stripe. Imita su deduplicación:
mismo identificador (`meter`, `idempotency_key`) dentro de 24 h
se rechaza como duplicado; fuera de la ventana se acepta de
nuevo. **No acepta claves**: el constructor rechaza cualquier
`api_key` con `ValueError` — no hay API real que llamar y una
clave aquí sería un secreto en el repo y un gasto real.

### 7. Sync y reconciliación

- `sync_unsynced(ledger, sink)`: envía las filas con
  `synced = 0` y las marca `synced`. Una fila que el sink rechaza
  como duplicada también se marca: el evento ya estaba en Stripe,
  solo faltaba la marca local (recuperación idempotente).
- `reconcile(ledger, sink)`: devuelve `missing_in_sink` (filas
  locales sin enviar o borradas del lado de Stripe),
  `missing_in_ledger` (eventos del sink sin fila local) y
  `quantity_mismatch` (misma clave, cantidad distinta), más `ok`.

**Job en background cada hora (Fase 9):**
`gateway/billing/scheduler.py` corre `sync_unsynced` +
`reconcile` en un bucle asyncio del gateway
(`run_billing_sync_once`), con el sink mock de proceso
(`get_sink`). Arranca en el lifespan del gateway
(`start_billing_scheduler`) y se detiene al apagar. Intervalo
por defecto **3600 s** (`AGENTGUARD_BILLING_SYNC_INTERVAL_SECONDS`;
valor roto o no positivo cae al default con warning). Kill-switch
por entorno: `AGENTGUARD_BILLING_SCHEDULER=0` no arranca el job.
Cada ejecución queda en el ledger de auditoría (tenant
`system`, agente `billing-scheduler`, decisiones
`billing_sync` y `billing_reconcile` con enviados/duplicados y
el resultado de la reconciliación); una reconciliación con
divergencias además deja un warning en el log. El job nunca
rompe el gateway: una pasada que falla se registra y se
reintenta en el siguiente intervalo. Limitación del laboratorio:
el sink mock no persiste entre reinicios, así que tras un
reinicio la reconciliación reporta como `missing_in_sink` las
filas ya enviadas antes del reinicio; con el sink real de Stripe
eso no ocurre.

### 8. Aislamiento por tenant

`get_usage` y `totals` exigen `tenant` y solo devuelven filas de
ese tenant. No hay ninguna consulta de uso sin filtro de tenant.
El sync/reconcile es un job global que enumera tenants con
`ledger.tenants()` y consulta por tenant; cada fila y cada evento
del sink llevan su tenant.

## Alternativas descartadas

- **Stripe como única fuente de verdad:** si el envío se pierde,
  el uso desaparece; si se reintenta sin idempotencia, se cobra
  dos veces. Decidido ya en ADR-0013; se mantiene.
- **Facturar también las llamadas denegadas/bloqueadas:** cobrar
  por algo que no se ejecutó es indefendible ante el tenant y
  mezcla seguridad con negocio. Solo se factura lo ejecutado.
- **Facturación fail-closed (romper la petición si el ledger
  falla):** un disco de facturación lleno o roto tumbaría el
  gateway entero; la auditoría ya resolvió este mismo dilema en
  ADR-0032 a favor de fail-open con hueco visible.
- **Llamar a la API real de Stripe en laboratorio:** necesita
  claves reales, red y gasta dinero; el mock registra lo mismo
  sin ninguno de los tres. La integración real es un cambio de
  sink, no de conteo.
- **Contar el uso en memoria o en logs:** se pierde al reiniciar
  y no se puede reconciliar (descartado ya en ADR-0013).
- **Meter `sandbox_second` con duración exacta (sin techo):**
  fracciones de segundo no son facturables en la práctica y
  complican la reconciliación; el techo con mínimo de 1 s es el
  redondeo estándar de los meters de uso.
- **Endpoint HTTP de consulta de uso en esta fase:** la consulta
  es la función `get_usage(tenant, ...)`; exponerla por HTTP es
  trabajo de la fase de API multi-tenant (autenticación y
  autorización del endpoint), no de facturación.

## Consecuencias

- **Positivo:** el doble cobro por reintento es imposible por
  diseño; la reconciliación detecta cualquier divergencia en
  ambos sentidos.
- **Positivo:** el laboratorio no necesita claves, red ni dinero:
  el mock registra el uso igual que Stripe.
- **Positivo:** el tenant nunca ve uso ajeno: todas las consultas
  filtran por tenant.
- **Negativo:** hay que mantener ledger, sync y reconciliación, y
  correr el job de sync/reconciliación en producción (el job
  existe desde Fase 9: cada hora, con kill-switch; quedan las
  alertas sobre `reconcile()["ok"] == False`).
- **Pendiente:** el sink real de Stripe (mismo contrato que el
  mock) y el endpoint HTTP de consulta de uso con autorización
  por tenant.
