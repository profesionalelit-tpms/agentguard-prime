# ADR-0014: Observabilidad — OpenTelemetry + grafana/otel-lgtm; k6 con thresholds en CI; Toxiproxy para fallos

- **Estado:** Aceptado e implementado (Fase 9, 2026-12-02; ver
  "Implementación (Fase 9)" abajo). Pendiente de validar con Docker.
- **Fecha:** 2026-12-02
- **Fase:** 1 (diseño), 9 (implementación)

## Contexto

Un gateway que decide sobre seguridad no puede ser una caja negra: hay
que ver cada decisión (trazas), contar cada denegación (métricas),
leer cada error (logs) y medir la latencia que añade (p50/p95/p99 con
y sin gateway). Además hay que probar que el sistema aguanta carga y
que se comporta bien cuando algo falla (un servicio caído, una red
lenta). Todo eso tiene que funcionar en local con un solo comando, sin
suscripciones de pago.

## Decisión

- **OpenTelemetry (OTel)** como única instrumentación: trazas, métricas
  y logs salen del código con el mismo estándar, en Python con el SDK
  oficial.
- **grafana/otel-lgtm como stack local:** un solo contenedor con
  Collector + Prometheus + Loki + Tempo + Pyroscope + Grafana. Un
  `docker compose up` levanta observabilidad completa sin configurar
  seis servicios por separado.
- **k6 con thresholds en CI:** las pruebas de carga se escriben en k6
  y llevan umbrales (por ejemplo, p95 < X ms, errores < 1%); si un
  cambio rompe un umbral, la CI falla. La latencia del gateway se
  publica (compromiso del ADR-0002) con y sin gateway.
- **Toxiproxy para inyección de fallos:** en laboratorio, las
  dependencias (OPA, OpenFGA, NATS, Postgres) pasan por Toxiproxy,
  que simula latencia, cortes y paquetes corruptos. Así se prueban las
  compensaciones de saga (ADR-0010) y el fail-closed (ADR-0016) con
  fallos reales, no imaginados.

## Alternativas descartadas

- **Stack ELK (Elasticsearch + Logstash + Kibana):** potente, pero
  pesado en RAM y disco para un Linux ligero; otel-lgtm lo sustituye
  con mucho menos consumo.
- **Prometheus + Grafana sueltos sin OTel:** cubre métricas, pero no
  trazas distribuidas; OTel da las tres señales con un solo estándar.
- **Proveedor SaaS de observabilidad (Datadog, New Relic, Honeycomb):**
  cómodo, pero de pago y con los datos fuera; el laboratorio debe ser
  gratuito y local.
- **Pruebas de carga manuales sin thresholds:** se hacen una vez y se
  olvidan; con thresholds en CI, cada cambio se mide siempre.

## Consecuencias

- **Positivo:** una sola pila local para trazas, métricas, logs y
  perfiles; la latencia y la tasa de bloqueo se publican con números,
  no con promesas.
- **Positivo:** los fallos se prueban de verdad (Toxiproxy) antes de
  que ocurran en producción.
- **Negativo:** otel-lgtm es un contenedor grande para una máquina muy
  justa; se puede arrancar con un perfil de compose separado
  (`--profile observability`) para no cargarlo siempre.
- **Pendiente:** definir los dashboards (decisiones por minuto,
  denegaciones por motivo, latencia p50/p95/p99, uso por tenant) y los
  escenarios k6 en la fase de observabilidad.

## Implementación (Fase 9, 2026-12-02)

### Instrumentación: OTel + Prometheus + logs JSON

Lo construido en esta fase (23 tests en `tests/test_observability.py`,
suite completa 921 tests, cobertura global 94%):

- **OpenTelemetry** (`gateway/observability/`, `retail-mcp/observability.py`):
  SDK con exportador OTLP gRPC (endpoint por `OTEL_EXPORTER_OTLP_ENDPOINT`,
  por defecto `http://localhost:4317`); sin exportador o sin SDK degrada a
  no-op sin romper el gateway (ADR-0049). Spans de servidor por petición y
  spans por etapa: autenticación, resolución de tenant, decisión de
  política, detección, sandbox y registro de auditoría (gateway); por
  herramienta en retail-mcp (`retail-mcp.crear_pedido`, ...). El trace-id
  de OTel y el header `X-Trace-Id` son el MISMO; el runner del sandbox
  reenvía el trace-id como `traceparent` W3C a retail-mcp, así la traza
  es de punta a punta con un solo trace-id (verificado en el test e2e).
- **Métricas Prometheus** (`GET /metrics` en ambos servicios): las
  11 métricas canónicas de `gateway/observability/metrics.py`
  (histograma de duración; contadores de decisiones de política,
  hallazgos de detección, ejecuciones de sandbox, estados de saga,
  céntimos facturados, errores HTTP, fallos de auditoría y pedidos
  retail; gauges de stock disponible y sagas abiertas). El gateway
  registra los 7 suyos; retail-mcp registra pedidos, estados de
  saga y los dos gauges (la saga y el stock corren en su proceso).
  El enganche es un envoltorio de `observe.record_decision` /
  `audit_append` / `record_usage_for_decision` en `install(app)`:
  ningún módulo existente se editó para las métricas, salvo el
  `_save` de la saga (una llamada fail-open). La facturación se
  mide en el envoltorio de `record_usage_for_decision`, no en
  `record_decision_metrics`: solo lo ejecutado se factura
  (ADR-0050).
- **Logs JSON** (`setup_logging()`): logger `agentguard.observability` /
  `agentguard.retail-mcp` a stdout con `trace_id`, `tenant`, `agent` y
  `decision` (contextvars por petición); no toca ningún logger existente.
- **Cableado:** `gateway/main.py` llama a `setup_logging()` + `install(app)`
  (tras registrar sus middlewares, para que el de observabilidad sea
  el más externo; ver ADR-0050) y `retail-mcp/main.py` llama a
  `observability.install(app)` en `create_app`.
- **Pendiente de validar con Docker:** el exportador OTLP contra el
  colector de otel-lgtm (en este entorno no hay Docker ni colector: el
  exportador se construye pero no se ha verificado el envío real de
  spans).

### Stack, dashboards, carga y caos

- **Stack:** servicios `otel-lgtm` (`grafana/otel-lgtm:latest`,
  perfil `observability`: Grafana :3000, OTLP :4317/:4318,
  Prometheus :9090) y `toxiproxy`
  (`ghcr.io/shopify/toxiproxy:2.9.0`, perfil `chaos`, API :8474,
  proxies :8475–8477) en `docker-compose.yml`. Gateway y
  retail-mcp exportan a `http://otel-lgtm:4317` por las variables
  `OTEL_*` (servicio, exporters, `service.namespace=agentguard`).
  Conflicto de puerto conocido: el playground de OpenFGA tambien
  usa el 3000 por defecto en el host (`GRAFANA_PORT=3001` o
  `OPENFGA_PLAYGROUND_PORT=3002` si ambos se levantan).
- **Dashboards:** 4 JSON en `grafana/dashboards/` (latencia del
  gateway; decisiones y denegaciones; retail; uso por tenant),
  con provisioning en `grafana/provisioning/`. Todas las queries
  usan solo las 11 métricas del contrato de la Fase 9 (validado
  por script).
- **Alertas:** 4 reglas en `grafana/alerts/rules.yaml` (p95 >
  200 ms 5 min; denegación > 10% 5 min; cualquier fallo de
  auditoría; pedidos nuevos sin avance de saga en 15 min, con
  el gauge `agentguard_saga_open`).
  Borrador de laboratorio: sin contact point, no avisan a nadie.
- **Carga:** `load/gateway-load.js` (k6, listo para Docker/CI;
  k6 no instalado en el laboratorio) y `load/harness.py`
  (sustituto de laboratorio con httpx + uvicorn reales). Números
  medidos: sobrecoste del gateway ~90 ms de p95 a concurrencia 1
  (SLO p95 < 200 ms cumple), pero crece lineal con la
  concurrencia (p95 742 ms a 10 concurrentes): el camino del
  gateway hoy se serializa; ver `load/README.md`. Es el hallazgo
  principal para la Fase 10.
- **Caos:** `chaos/toxiproxy.json` + `toxiproxy_up.sh` /
  `toxiproxy_down.sh` (Toxiproxy real, Docker) y
  `chaos/lab_shim.py` (proxy TCP shim de laboratorio, sustituto
  documentado) con `chaos/run_chaos_lab.py`: 4 experimentos
  reales, todos pasaron (latencia +500 ms, caída transitoria con
  reintento sin duplicar el cobro, caída permanente con
  compensación, fail-closed del gateway con 502/-32603).
- **Runbook:** `docs/RUNBOOK-OBSERVABILIDAD.md` (cómo ver cada
  señal, qué hacer ante cada alerta, huecos del contrato).
- **Huecos del contrato, cerrados en el cierre de la Fase 9
  (ADR-0050):** `agentguard_stock_units` (gauge, labels `tenant`,
  `sku`) y `agentguard_saga_open` (gauge, label `tenant`) ya
  existen y los mueve retail-mcp tras cada `tools/call`; el regex
  de denegación es `denied.*|rejected.*`, verificado contra los
  valores reales del label `decision` (el anterior no cazaba
  `denied_observed`, `denied_policy` ni `denied_authorization`).
- **Pendiente de validar con Docker:** que otel-lgtm recibe las
  métricas/trazas, que Grafana carga los dashboards y las
  alertas, que Toxiproxy corta de verdad NATS/Postgres/retail-mcp
  y que k6 corre en CI con sus thresholds.
