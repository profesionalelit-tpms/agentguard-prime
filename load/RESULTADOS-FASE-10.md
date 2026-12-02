# Resultados — Fase 10: carga y rendimiento (serialización del gateway)

Fecha: 2026-12-02. Decisión registrada en
`docs/adr/ADR-0051-carga-rendimiento-serializacion-gateway.md`.

## Método

- **Harness:** `load/harness.py` (httpx + asyncio, servidores uvicorn
  reales por socket: mock-mcp en 18081, gateway en 18000).
  Escenario `tools/call echo`, 200 peticiones por escenario, token de
  laboratorio (`agente-ventas` / `acme`), `AGENTGUARD_SANDBOX=0`,
  rate limits a 100.000/min, auditoría y facturación en tmp.
  Se mide CON gateway y SIN gateway (directo al mock) a 1, 5, 10 y 20
  concurrentes, con el mismo harness antes y después del arreglo.
- **Perfilado:** `cProfile` + temporización por etapas sobre el
  gateway en proceso (script de trabajo en `/tmp/profile_gateway.py`,
  no forma parte del repo) y micro-benchmarks dirigidos (coste de
  crear un `AsyncClient`, coste del `append` del ledger según crece
  el fichero).
- **k6:** `load/gateway-load.js` con `load/run-k6-local.sh` (k6
  v0.55.0, binario oficial en `~/bin/k6`; no hay Docker en el lab).

## Entorno

VM compartida de **1,5 CPU**; Python 3.12.3; httpx 0.29.0; uvicorn de
1 worker (gateway y mock); sin Docker, sin Postgres, sin NATS.
Los números son de laboratorio con `SANDBOX=0`.

## Tabla antes / después (gateway, 200 peticiones)

| Concurrencia | Antes p50 / p95 / p99 (ms) | Después p50 / p95 / p99 (ms) | Antes rps | Después rps | SLO p95 < 200 ms |
|---|---|---|---|---|---|
| 1 | 73,44 / 95,36 / 110,52 | 11,42 / 15,78 / 66,14 | 13,1 | 73,7 | antes ✓ / después ✓ |
| 5 | 338,36 / 384,10 / 429,06 | 49,67 / 81,54 / 100,84 | 14,6 | 93,5 | antes ✗ / después ✓ |
| 10 | 711,97 / 1099,78 / 1109,61 | 109,91 / 157,89 / 182,33 | 13,4 | 77,9 | antes ✗ / después ✓ |
| 20 | 1574,76 / 1814,44 / 1821,17 | 230,26 / 464,48 / 579,97 | 12,6 | 74,8 | antes ✗ / después ✗ |

Error rate: **0 %** en todos los escenarios, antes y después
(200/200 OK). Informes JSON en `load/results/`:

- Antes: `lab-load-20261202-181735.json` (c1),
  `lab-load-20261202-181751.json` (c5),
  `lab-load-20261202-181808.json` (c10),
  `lab-load-20261202-181827.json` (c20).
- Después: `lab-load-20261202-182315.json` (c1),
  `lab-load-20261202-182319.json` (c5),
  `lab-load-20261202-182324.json` (c10),
  `lab-load-20261202-182329.json` (c20).

El directo al mock (sin gateway) apenas cambió, como era de esperar
— el arreglo es del gateway:

| Concurrencia | Directo antes p50 / p95 | Directo después p50 / p95 |
|---|---|---|
| 1 | 1,85 / 2,22 | 1,84 / 4,32 |
| 5 | 7,37 / 10,58 | 7,43 / 12,10 |
| 10 | 17,54 / 61,95 | 16,01 / 51,13 |
| 20 | 38,94 / 118,09 | 42,72 / 140,99 |

El mock también se degrada con la concurrencia (p95 2,2 ms a 1
frente a ~141 ms a 20): contención de CPU de la VM compartida, no un
defecto del gateway, y un orden de magnitud menos que el gateway
antes del arreglo.

## Causa raíz (con evidencia, no intuición)

Defecto **real del gateway**, no artefacto del harness (el harness ya
usaba un cliente compartido y el directo llegaba a 300–600 rps).
Dos causas, en orden de peso:

### 1. Un `httpx.AsyncClient` nuevo por cada llamada upstream (causa principal)

`gateway/main.py::_post_to_mcp` construía un cliente nuevo en cada
llamada. Construirlo carga el contexto SSL
(`SSLContext.load_verify_locations`): **~26 ms de CPU síncrona en el
bucle de eventos por cliente** (micro-benchmark: 50 repeticiones de
crear+cerrar). Cada `tools/call` hace 2 llamadas upstream (pin-check
+ ejecución) → ~50 ms de bucle bloqueado por petición → techo de
~13 rps y latencia lineal con la concurrencia. Evidencia:

- cProfile (200 peticiones, 10 concurrentes, antes):
  `load_verify_locations` nº 1 en `tottime`: 9,33 s en 400 llamadas
  (23,3 ms cada una). Tras el arreglo desaparece del top.
- Micro-benchmark contra el mock real: cliente nuevo por petición
  **40,86 ms/req** frente a cliente compartido con keep-alive
  **3,67 ms/req**.
- Perfilado por etapas (antes, 10 concurrentes): `_post_to_mcp`
  249,6 ms de media por llamada (tiempo de espera acumulado detrás
  del bucle bloqueado); después: 36,5 ms.

### 2. El ledger de auditoría releía el fichero entero en cada append (causa secundaria, creciente)

`gateway/audit/ledger.py::AuditLedger.append` leía y reparseaba todo
el fichero JSONL del tenant para hallar la última entrada
(`seq`/`prev_hash`), bajo el lock por tenant, en el hilo del bucle.
Medido: **0,62 ms** por append con 100 entradas, **2,90 ms** con 600,
**14,86 ms** con 1.200 (O(n) por append, O(n²) en total). Con 3
appends por `tools/call`, el coste crecía durante la propia corrida
y en producción acabaría dominando. En el perfilado previo,
`audit._parse_file` sumaba 2,39 s acumulados en 600 llamadas.

### Descartado

- **Billing (sqlite), rate limiting, idempotencia, detección,
  política:** medidos por etapa después del arreglo, todos ≤ 1 ms
  por llamada (`audit.append` 0,31 ms, `billing_record_usage`
  0,55 ms, `identity.authenticate` 0,65 ms). Ninguno serializa.
- **Servidor de un solo worker:** con el arreglo, el mismo uvicorn
  de 1 worker pasa de 13 a ~78 rps a 10 concurrentes.

## Arreglo aplicado

1. **`gateway/main.py` — cliente HTTP compartido hacia los MCP
   upstream** (`_upstream_client()`, con keep-alive; cierre en el
   `lifespan`). Mismo timeout (10 s), mismo `trust_env=False`, mismo
   pin-check **en cada petición** (la definición NO se cachea:
   cachear el pin debilitaría la capa 0 anti rug-pull). El cliente
   se recrea si cambia el bucle de eventos (tests con varios
   bucles); en producción el bucle no cambia. Nada sale del camino
   caliente: pin-check, política, detección, ReBAC, auditoría y
   facturación siguen en cada petición.
2. **`gateway/audit/ledger.py` — cache O(1) de la última entrada
   por tenant** `(tamaño del fichero, última entrada)`, bajo el lock
   del tenant; invalidación por tamaño (cualquier escritor externo
   obliga a releer entero como antes) y revalidación justo antes de
   escribir. El lock por tenant se mantiene (la cadena seq/hash lo
   exige); la sección crítica pasa a ser hash + escritura (~0,5 ms).
   Medido: **0,07 ms** por append con 0, 600 y 1.200 entradas
   previas (antes: hasta 14,86 ms). La cadena sigue verificando
   (`verify_chain` sin errores) y un fichero corrupto sigue
   lanzando `ValueError`.
3. **`load/run-k6-local.sh`** — runner de k6 en local sin Docker
   (levanta mock+gateway como el harness y guarda el resumen en
   `load/results/k6-<fecha>.json`). Nota actualizada en
   `load/gateway-load.js`.
4. **`docs/adr/ADR-0051-carga-rendimiento-serializacion-gateway.md`**
   — la decisión, con consecuencias y pendientes.

## k6 en local (verificado)

k6 v0.55.0 corre en este laboratorio (`~/bin/k6`, binario oficial
descargado de GitHub; no hay Docker). Corrida 2026-12-02,
`load/run-k6-local.sh 10 20s` (resumen en
`load/results/k6-20261202-182544.json`):

| Escenario | p50 | p95 | Errores | Umbral |
|---|---|---|---|---|
| direct (10 VUs, 20 s) | 2,91 ms | 6,24 ms | 0 % | p95 < 100 ms ✓ |
| gateway (10 VUs, 20 s) | 105,51 ms | 163,52 ms | 0 % | p95 < 200 ms ✓ |

50.641 iteraciones, 100 % checks, exit code 0. Segunda corrida de
confirmación (10 s): gateway p95 150,06 ms, directo p95 7,23 ms,
0 errores. Coherente con el harness a 10 concurrentes (p95 157,89 ms).

Peculiaridades registradas (no son fallos): en el JSON de
`--summary-export` de k6 v0.55.0 el campo `thresholds` sale `false`
en las tres métricas aunque la consola marca ✓ y el exit code es 0
— en CI, fiarse del exit code y de la consola, no de ese campo.
En ambas corridas k6 aparece un `http_req_duration` máximo de ~5 s
(una sola petición por corrida, 0 errores, p95 no afectado):
outlier sin explicar, probablemente calentamiento del primer
`tools/call` tras el arranque.

## Qué queda sin medir / pendiente de validar en máquina con Docker

- **20 concurrentes: SLO sin cumplir (p95 464 ms).** Tras el arreglo
  el throughput ya no colapsa (rps plano ~75–93 de 5 a 20
  concurrentes) y ninguna etapa del gateway supera 1 ms por
  petición; la latencia restante es la del mock bajo contención de
  CPU (el directo a 20 ya tiene p95 ~141 ms) por 2 llamadas upstream
  por petición, en una VM de 1,5 CPU compartida entre harness,
  gateway y mock. Validar con Docker real y más CPU.
- **`uvicorn --workers N`:** no probado. El estado global (locks,
  cachés, ledger por fichero) es por proceso; el ledger lo tolera,
  pero el rate limiter y la idempotencia en memoria se fragmentarían
  por worker — hace falta Redis o un store compartido antes de
  prometer multi-worker en producción.
- **Con Postgres real y NATS real:** hoy sqlite y colas en memoria;
  la facturación sqlite (0,55 ms) y la auditoría JSONL no se han
  medido con esos backends.
- **Con sandbox Docker activo (`AGENTGUARD_SANDBOX=1`):** todo lo
  medido aquí es con `SANDBOX=0`; el arranque de contenedor por
  llamada añade un sobrecoste aparte que hay que medir con Docker.
- **CI completa con k6:** es Fase 11. Aquí queda el script
  (`load/gateway-load.js`), el runner local (`load/run-k6-local.sh`)
  y la verificación de que ambos corren y pasan los umbrales a
  10 VUs.
