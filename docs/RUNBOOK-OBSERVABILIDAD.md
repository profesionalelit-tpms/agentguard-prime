# Runbook de observabilidad — AgentGuard Prime (Fase 9)

## 1. Levantar el stack

```bash
# Stack completo con observabilidad (Grafana + Prometheus + Loki + Tempo):
docker compose --profile observability up -d

# Solo caos:
docker compose --profile chaos up -d toxiproxy
```

- **Grafana:** http://localhost:3000 (usuario/clave por defecto
  de otel-lgtm: `admin` / `admin`).
  OJO: el playground de OpenFGA tambien usa el puerto 3000 por
  defecto en el host; si ambos se levantan, cambiar uno de los
  dos (`GRAFANA_PORT=3001` o `OPENFGA_PLAYGROUND_PORT=3002`).
- **Prometheus:** http://localhost:9090 (consultas PromQL directas).
- **OTLP (ingesta):** gRPC `:4317`, HTTP `:4318`. El gateway y
  retail-mcp exportan ahi con `OTEL_EXPORTER_OTLP_ENDPOINT=
  http://otel-lgtm:4317` (ver `docker-compose.yml`).
- **Toxiproxy API:** http://localhost:8474.

Sin Docker, en el laboratorio no hay Grafana ni Prometheus: las
metricas del contrato se pueden consultar igualmente si el
trabajador de metricas expone el endpoint `/metrics` del gateway;
los dashboards y las alertas usan esas mismas series.

## 2. Donde ver cada senal

| Senal | Donde |
|---|---|
| Metricas | Grafana (dashboards en `grafana/dashboards/`) o Prometheus `:9090` |
| Trazas | Grafana > Explore > Tempo (por `trace_id`; el gateway lo devuelve en el header `X-Trace-Id`) |
| Logs | Grafana > Explore > Loki (por `service.name`: `agentguard-gateway`, `agentguard-retail-mcp`) |
| Decisiones de politica | Dashboard "Decisiones de politica y denegaciones" + `observe` (decision log en memoria) |
| Auditoria | Ledger por tenant en `./audit-data/` + verificador de hash-chain (Fase 5) |
| Facturacion | Ledger sqlite en `./billing-data/usage.db` + dashboard "Uso por tenant" |
| Aviso de sink de Stripe | Log del gateway: `sin sink real de Stripe configurado` en cada pasada del job de facturacion significa que el uso NO sale a Stripe (el job usa el mock de laboratorio); en produccion poner `AGENTGUARD_STRIPE_API_KEY`, en laboratorio se acepta el mock |

## 3. Dashboards

| Dashboard | Archivo | Que responde |
|---|---|---|
| Latencia del gateway | `grafana/dashboards/gateway-latency.json` | p50/p95/p99, peticiones por ruta, errores, sandbox, deteccion |
| Decisiones de politica | `grafana/dashboards/policy-decisions.json` | Decisiones por tipo, denegaciones por tenant, tasa de denegacion, fallos de auditoria |
| Retail | `grafana/dashboards/retail.json` | Pedidos por estado, transiciones de saga, sagas compensadas/fallidas, stock disponible por SKU (`agentguard_stock_units`) y sagas abiertas (`agentguard_saga_open`) |
| Uso por tenant | `grafana/dashboards/tenant-usage.json` | Llamadas, errores y facturacion (centimos) por tenant |

El provisioning esta en `grafana/provisioning/` (datasources y
dashboards). Nota: otel-lgtm ya trae sus datasources
preconfigurados; el provisioning de datasources solo hace falta
si Grafana corre fuera de otel-lgtm.

## 4. Que hacer ante cada alerta

Reglas en `grafana/alerts/rules.yaml`; umbrales justificados en
`grafana/alerts/README.md`. En laboratorio las alertas quedan
registradas pero no avisan a nadie (sin contact point).

### Gateway p95 > 200 ms durante 5 min (warning)

1. Abrir el dashboard de latencia: ¿es una ruta o todas?
2. Mirar Tempo: ¿el tiempo esta en el pin-check, en la politica,
   en el sandbox o en el upstream?
3. Si es generalizado y sostenido, revisar saturacion (CPU del
   host, `docker stats`) y el hallazgo de la Fase 9: el camino
   del gateway se serializa bajo concurrencia (ver
   `load/README.md`); escalar workers o mover el trabajo de
   auditoria/facturacion fuera del camino caliente.
4. Si es una sola ruta, revisar el upstream de esa herramienta.

### Tasa de denegacion > 10% durante 5 min (warning)

1. Dashboard de decisiones: ¿que tenant y que decision dominan?
2. Si es un solo tenant: revisar sus llamadas (¿un agente roto
   que repite una herramienta no permitida?) y sus politicas.
3. Si es generalizado tras un despliegue: sospechar un cambio de
   politica o de registro (pin) roto; revisar el ultimo cambio.
4. Si huele a ataque (muchos agentes/tenants, patrones de
   deteccion disparados): avisar a seguridad; el gateway ya esta
   denegando, que es lo correcto (fail-closed).

### Fallo de auditoria > 0 (critical, inmediato)

1. NO seguir operando a ciegas: verificar el ledger con el
   verificador de hash-chain (Fase 5) para el tenant afectado.
2. Revisar los logs del gateway (Loki) buscando errores de
   escritura en `./audit-data/` (disco lleno, permisos).
3. Si el ledger esta corrupto, avisar a seguridad: la cadena
   rota invalida la prueba de las decisiones registradas.
4. Un fallo aislado de escritura no convierte una llamada
   permitida en un 500 (la auditoria nunca bloquea), pero hay que
   registrar el incidente.

### Saga atascada: pedidos nuevos sin avance de saga en 15 min (critical)

La alerta usa el gauge `agentguard_saga_open` (sagas en
`running` por tenant): si hay pedidos nuevos, ninguna saga
avanza y el gauge no baja de 0 en 15 min, dispara.

1. Ver el dashboard de retail: ¿hay pedidos en curso? El panel
   de sagas abiertas (`agentguard_saga_open` por tenant) dice
   cuántas siguen en `running` y desde cuándo no avanzan.
2. Revisar el log del orquestador / retail-mcp y el estado de
   NATS y Postgres (¿estan caidos? ¿Toxiproxy con un toxic
   activo de un experimento anterior? `chaos/toxiproxy_down.sh`).
3. Reanudar sagas en `running` con `resume_all()` (ADR-0039):
   los pasos ya hechos no se re-ejecutan (idempotencia).
4. Si una saga quedo en `needs_manual_review` (envio ya salido),
   NO reembolsar ni liberar stock automaticamente: revision
   humana.

## 5. Huecos conocidos del contrato de metricas

- **Stock:** desde el cierre de la Fase 9 (ADR-0050) existe
  `agentguard_stock_units` (gauge, labels `tenant`, `sku`:
  unidades disponibles por SKU, desde la proyección de stock
  de retail; la actualiza retail-mcp tras cada `tools/call`).
  Ver el panel de stock del dashboard de retail.
- **Sagas abiertas:** desde el cierre de la Fase 9 existe
  `agentguard_saga_open` (gauge, label `tenant`: sagas en
  `running`, no terminales). La alerta de saga atascada usa
  este gauge (`agentguard_saga_open > 0` durante 15 min con
  pedidos nuevos y sin transiciones), no la aproximación por
  contadores.
- **Valores del label `decision`:** las denegaciones se detectan
  con el regex `denied.*|rejected.*` (verificado en el cierre
  de la Fase 9, ADR-0050, contra los valores reales de
  `POLICY_DECISIONS` en `gateway/observability/metrics.py`:
  `denied_observed`, `denied_policy`, `denied_authorization`,
  `rejected_unregistered`, `rejected_pin_mismatch`).
