# ADR-0050: Cierre de integración de la Fase 9 — cableado, facturación, gauges y decisiones registradas

- **Estado:** Aceptado (Fase 9, cierre, 2026-12-02)
- **Fecha:** 2026-12-02
- **Fase:** 9 (cierre)

## Contexto

Los tres trabajadores de la Fase 9 terminaron en paralelo
(decisiones de la Fase 8, OTel/métricas, dashboards/carga/caos)
y dejaron cabos sueltos entre ellos: la observabilidad no estaba
cableada en ninguna app (el `install()` existía pero nadie lo
llamaba), la métrica de facturación sobre-contaba las llamadas
denegadas frente al ledger, el regex de denegación de dashboards
y alertas no coincidía con los valores reales del label
`decision`, faltaban los dos gauges que el trabajador de
dashboards propuso (stock y sagas abiertas), el compose
describía retail-mcp como de un solo tenant, y varias decisiones
del cierre (scheduler de facturación, envoltorio de `observe`,
perfilado de serialización) estaban tomadas pero sin registrar.

## Decisión

1. **Cableado de observabilidad (tarea 1).** `gateway/main.py`
   llama a `setup_logging()` + `install(app)` y
   `retail-mcp/main.py` llama a `observability.install(app)` en
   `create_app`. El cableado del gateway va DESPUÉS de registrar
   los middlewares propios (`tenant_context_middleware`,
   `trace_id_middleware`), no junto a `app = FastAPI(...)`:
   Starlette ejecuta primero el ÚLTIMO middleware registrado,
   así que `install()` debe ser la última llamada de registro
   para que el middleware de observabilidad sea el MÁS externo.
   Si quedara por dentro, el span de servidor no sería el padre
   de `tenant.resolve` ni de las etapas, y `X-Trace-Id` no
   coincidiría con el span cuando no viene traceparent
   (verificado por `test_no_traceparent_generates_matching_trace_id`
   y el test e2e). La importación es tolerante en ambos servicios
   (sin el paquete, el servicio arranca igual sin observabilidad).
2. **`install()` idempotente y reenlazable (tarea 1).** Llamarlo
   dos veces sobre la misma app no duplica nada: el middleware
   ya instalado se REENLAZA (se actualizan su tracer y sus
   métricas y se mueve al frente, el más externo) en vez de
   añadir otro, que contaría cada petición dos veces; la ruta
   `/metrics` no se añade dos veces; y el envoltorio de `observe`
   se reenlaza solo ante una reinstalación de LA MISMA app (los
   tests instalan el gateway real de nuevo con otro registro).
   Una instalación en OTRA app no redirige las decisiones
   (diseño original de ADR-0049): esa app usa sus métricas solo
   en su middleware y su `/metrics`. En producción hay una sola
   instalación y esto no hace nada. En retail-mcp la guarda del
   middleware compara por NOMBRE de clase, no por identidad:
   ese archivo se carga bajo varios nombres en los tests y dos
   cargas tienen clases distintas con `is`.
3. **Alineación de la métrica de facturación (tarea 2).** La
   métrica `agentguard_billing_cents_total` ya NO se calcula en
   `record_decision_metrics()`: `allowed_observed` se registra
   ANTES de ejecutar, así que mapearlo a `tool_call` facturaba
   también las llamadas que luego se denegaban en el sandbox
   (p. ej. retail-mcp 401 por tenant no autorizado), mientras
   el ledger (arreglo de la Fase 8, `_BILLABLE_ON_RECORD` en
   `gateway/observe.py`, solo `SANDBOX_EXECUTED` al registrarse,
   y el `tool_call` explícito del gateway tras la ejecución
   confirmada) no las facturaba. El punto de verdad es el
   ledger: los céntimos los registra el envoltorio de
   `observe.record_usage_for_decision` en `install()`, solo
   cuando el ledger escribe una fila de verdad, con el importe
   de la fila (`amount_cents`: cantidad x precio congelado).
   Una decisión denegada nunca llega ahí: su métrica queda en 0
   (regresión en `tests/test_observability.py::
   test_denied_decision_bills_zero_cents`). Límite honesto: si
   el mismo `trace_id` ejecutara dos veces (reintento con el
   mismo traceparent y sin `Idempotency-Key`), el ledger
   devuelve la fila guardada sin duplicar el cargo, pero el
   envoltorio contaría los céntimos otra vez; en producción los
   trace-id son únicos por petición y la idempotencia del
   gateway impide la re-ejecución, así que el caso no se da.
4. **Regex de denegación verificado (tarea 3).** Los valores
   reales del label `decision` que deniegan son
   `denied_observed`, `denied_policy`, `denied_authorization`,
   `rejected_unregistered` y `rejected_pin_mismatch` (ver
   `POLICY_DECISIONS` en `gateway/observability/metrics.py`). El
   regex es `denied.*|rejected.*` en `grafana/alerts/rules.yaml`
   (alerta de tasa de denegación), en
   `grafana/dashboards/policy-decisions.json` (paneles de
   denegaciones y tasa), en `grafana/alerts/README.md` y en el
   runbook. Los regex de Prometheus van anclados (coincidencia
   completa): el regex anterior (`deny|denied|reject.*|block.*`)
   NO cazaba `denied_observed`, `denied_policy` ni
   `denied_authorization` — la alerta y el dashboard eran ciegos
   a las denegaciones de política. De paso, el panel de sagas
   compensadas/fallidas usaba el estado inexistente
   `compensating`: ahora es `compensated|failed|
   needs_manual_review` (estados terminales reales).
5. **Gauges nuevos (tarea 4).** `agentguard_stock_units`
   (gauge, labels `tenant`, `sku`: unidades disponibles por SKU,
   desde la proyección de stock) y `agentguard_saga_open`
   (gauge, label `tenant`: sagas en `running`, no terminales).
   Definidos en los dos servicios (en el gateway quedan a 0 /
   sin series: solo retail-mcp los mueve); los actualiza
   `refresh_retail_gauges(service, tenant)` en
   `retail-mcp/observability.py`, llamado por `retail-mcp/main.py`
   tras cada `tools/call` en el hilo del store (el servicio y su
   store solo se tocan ahí), y nunca rompe la respuesta. El
   dashboard `grafana/dashboards/retail.json` tiene paneles
   reales de stock y de sagas abiertas (antes un aviso de texto)
   y la regla de saga atascada usa el gauge (`pedidos nuevos y
   ninguna transición y agentguard_saga_open > 0` durante 15 min).
   El contrato pasa de 9 a 11 métricas canónicas.
6. **Compose (tarea 5).** El comentario de retail-mcp ya no
   describe una instancia por tenant: retail-mcp es multi-tenant
   con una sola instancia y un store por tenant (ADR-0048).
   El conflicto del puerto 3000 (playground de OpenFGA vs
   Grafana) queda documentado con sus variables de escape
   (`GRAFANA_PORT` / `OPENFGA_PLAYGROUND_PORT`) en el compose y
   en el runbook.
7. **Scheduler de facturación (decisión registrada).** El job
   SÍ arranca con el gateway en el lifespan (ya estaba así).
   En producción, si no hay sink real de Stripe configurado
   (`AGENTGUARD_STRIPE_API_KEY` vacío), cada pasada AVISA en el
   log (`"sin sink real de Stripe configurado..."`) y sigue con
   el mock de laboratorio: no falla en silencio (el uso no
   saldría nunca a Stripe sin que nadie lo notara) ni rompe el
   gateway. Cuando llegue el cliente real de Stripe, `get_sink()`
   debe devolverlo con la clave puesta y el aviso desaparecerá
   solo. Test: `test_scheduler_avisa_sin_sink_real_de_stripe`.
8. **Decisiones registradas (no re-preguntadas).** El envoltorio
   de `observe` dentro de `install()` es aceptable (se amplía
   además a `record_usage_for_decision` para la facturación,
   punto 3). Las métricas retail definidas en ambos servicios
   (a 0 en el gateway) son aceptables (punto 5). ADR-0049 es el
   de observabilidad (0047 PKs, 0048 retail multi-tenant). El
   perfilado de la serialización del gateway (p95 742 ms a 10
   concurrentes) es prioridad nº 1 de la Fase 10 (ver
   `load/README.md`); no se toca en este cierre.

## Consecuencias

- **Positivo:** el gateway y retail-mcp exponen `/metrics` de
  verdad al arrancar (verificado con TestClient y con uvicorn
  local en el cierre); la métrica de facturación coincide con
  el ledger (la reconciliación ya no verá divergencias por
  denegadas); la alerta de denegación ve las denegaciones
  reales; stock y sagas abiertas se ven en Grafana y la alerta
  de saga atascada deja de ser una aproximación.
- **Positivo:** `install()` es seguro de llamar dos veces y
  reenlazable, lo que quita una trampa para los tests y para
  quien instale observabilidad en otra app del mismo proceso.
- **Negativo:** el cableado del gateway no va junto a
  `app = FastAPI(...)` como decía el plan inicial, sino tras
  los middlewares propios; quien lo mueva debe saber por qué
  (punto 1). Los tests fijan `OTEL_EXPORTER_OTLP_ENDPOINT=""`
  en `conftest.py` para que importar `gateway.main` no construya
  un proveedor OTLP real en el proceso de tests.
- **Pendiente (con Docker):** que el exportador OTLP entregue
  spans al colector de otel-lgtm; que Grafana responda y
  Prometheus reciba las 11 métricas del contrato; que el
  compose levante con los perfiles `observability` y `chaos`.
  En este entorno no hay Docker: todo lo anterior queda
  pendiente de validar con Docker, como el resto de la fase.

## Verificación del cierre

- Suite completa 3 veces: ver README (conteos finales).
- `GET /metrics` del gateway y de retail-mcp responden con las
  11 métricas (TestClient; retail-mcp además como
  `uvicorn main:app` con cwd `retail-mcp/`).
- Regresión de facturación: denegada → 0 céntimos
  (`test_denied_decision_bills_zero_cents`); e2e con
  `tool_call` +2 céntimos tras ejecución confirmada.
- Gauges: `test_retail_gauges_refresh_from_service` (stock 40 →
  39, sagas abiertas 0 → 1 → 0) y
  `test_retail_gauges_end_to_end_via_tools_call` (crear_pedido
  de 2 de arroz → stock 38, sagas abiertas 0).
- `docker-compose.yml`, `grafana/alerts/rules.yaml` y los 4
  dashboards parsean (YAML/JSON válidos).
- Auditoría de secretos: sin `.env` ni `.pem`/`.key` reales en
  el repo; sin literales con formato de secreto real en tests
  (las fixtures falsas usan valores evidentes, p. ej.
  `clave-falsa-de-pruebas`).
