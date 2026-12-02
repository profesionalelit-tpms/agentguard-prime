# Pruebas de carga (Fase 9, ADR-0014)

## Scripts

| Archivo | Que es |
|---|---|
| `gateway-load.js` | Escenarios k6: directo al mock-mcp vs a traves del gateway. Listo para Docker/CI. k6 NO esta instalado en este entorno, asi que no se ha ejecutado aqui. |
| `harness.py` | Sustituto de laboratorio: mide lo mismo con httpx + asyncio del `.venv` y servidores uvicorn reales por socket. |
| `results/` | Informes JSON de cada corrida del harness. |

## Como correrlo

```bash
# k6 (con Docker, donde vive k6):
docker compose --profile observability up -d
k6 run load/gateway-load.js

# k6 en local, sin Docker (Fase 10, ADR-0051; k6 v0.55.0 en ~/bin/k6):
load/run-k6-local.sh [VUS] [DURATION]   # p. ej. load/run-k6-local.sh 10 20s

# Laboratorio (sin Docker ni k6):
.venv/bin/python load/harness.py [--requests 200] [--concurrency 10]
```

El harness levanta mock-mcp (puerto 18081) y el gateway (18000)
con `AGENTGUARD_SANDBOX=0` (sin Docker no hay sandbox) y limites
de rate elevados, pide un token de laboratorio (`agente-ventas` /
`acme`, el unico agente del registro) y mide `tools/call echo`
con y sin gateway.

## Numeros medidos (reales, laboratorio, 2026-12-02)

VM compartida de 1,5 CPU; `tools/call echo`, 200 peticiones por
escenario. **Fase 10 (ADR-0051) — DESPUÉS del arreglo** (cliente HTTP
compartido + ledger O(1)): el informe completo antes/después, con
causa raíz y evidencia, está en `load/RESULTADOS-FASE-10.md`.
Informes en `load/results/` (antes: `lab-load-20261202-1817*.json`;
después: `lab-load-20261202-1823*.json`).

| Concurrencia | Directo p50 / p95 / p99 | Gateway p50 / p95 / p99 | Sobrecoste p95 | SLO p95 < 200 ms |
|---|---|---|---|---|
| 1 | 1,8 / 4,3 / 13,8 ms | 11,4 / 15,8 / 66,1 ms | ~12 ms | CUMPLE |
| 5 | 7,4 / 12,1 / 13,4 ms | 49,7 / 81,5 / 100,8 ms | ~69 ms | CUMPLE |
| 10 | 16,0 / 51,1 / 52,9 ms | 109,9 / 157,9 / 182,3 ms | ~107 ms | CUMPLE |
| 20 | 42,7 / 141,0 / 277,4 ms | 230,3 / 464,5 / 580,0 ms | ~323 ms | NO CUMPLE |

Error rate: 0% en todos los escenarios (200/200 OK).

Antes del arreglo (Fase 9, misma máquina y mismo harness) el gateway
estaba serializado a ~13 rps: p95 95 ms a 1 concurrente, 384 ms a 5,
1.100 ms a 10 y 1.814 ms a 20. La causa era real del gateway, no del
harness: cada llamada upstream construía un `httpx.AsyncClient` nuevo
(~26 ms de CPU síncrona en el bucle por cliente, 2 llamadas por
petición) y cada append al ledger releía el fichero entero (O(n),
hasta ~15 ms con 1.200 entradas). Ver `RESULTADOS-FASE-10.md` y
`docs/adr/ADR-0051-carga-rendimiento-serializacion-gateway.md`.

k6 en local (Fase 10, `load/run-k6-local.sh 10 20s`): directo p95
6,24 ms, gateway p95 163,52 ms, 0 errores, umbrales OK (resumen en
`load/results/k6-20261202-182544.json`).

## Lectura honesta

- **El sobrecoste de una sola peticion es ahora ~12 ms de p95**
  (antes ~90 ms): pin-check + politica + reenvio + auditoria +
  facturacion, con el cliente HTTP compartido y el ledger O(1).
- **El gateway ya no se serializa**: el throughput es plano
  (~74–94 rps de 1 a 20 concurrentes) en vez de clavarse en ~13 rps.
  La latencia que queda a 20 concurrentes (p95 464 ms) es contención
  de CPU de la VM compartida (el mock directo ya tiene p95 ~141 ms
  a 20) por 2 llamadas upstream por petición, no un defecto del
  gateway: ninguna etapa del gateway supera 1 ms por petición en el
  perfilado. Queda validar con Docker real y más CPU, con Postgres
  y NATS reales, y con sandbox activo — ver `RESULTADOS-FASE-10.md`.
- **El mock directo también se degrada algo** (p95 2,5 ms a 1
  concurrente frente a ~141 ms a 20), pero un orden de magnitud
  menos que el gateway antes del arreglo.
- Estos numeros son de **laboratorio sin sandbox** (`SANDBOX=0`).
  Con sandbox Docker activo el sobrecoste sera mayor (arranque de
  contenedor por llamada) y hay que medirlo aparte con Docker.

## SLOs (k6, `gateway-load.js`)

- `http_req_duration{scenario:gateway}`: p95 < 200 ms.
- `http_req_duration{scenario:direct}`: p95 < 100 ms.
- `http_req_failed`: rate < 1%.

Con los numeros de laboratorio tras la Fase 10, el umbral del
gateway se cumple hasta 10 concurrentes (10 VUs en k6); a 20
concurrentes sigue sin cumplirse en esta VM de 1,5 CPU — ver
`RESULTADOS-FASE-10.md`. **k6 NO corre en CI (decisión de la Fase
11, ADR-0054 §"Qué NO corre en CI"):** los números de un runner
compartido no son comparables con los del laboratorio; la carga se
corre solo en local con `load/run-k6-local.sh`.
