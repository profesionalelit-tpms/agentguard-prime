# ADR-0051: Carga y rendimiento — la serialización del gateway era real (cliente HTTP nuevo por llamada + ledger O(n))

- **Estado:** Aceptado (Fase 10, 2026-12-02)
- **Fecha:** 2026-12-02
- **Fase:** 10 (carga y rendimiento)

## Contexto

La Fase 9 midió (laboratorio, `tools/call echo`, 100–200 peticiones):

| Concurrencia | Gateway p95 | rps |
|---|---|---|
| 1 | 92 ms | ~11 |
| 5 | 375 ms | ~15 |
| 10 | 742 ms | ~13 |

El sobrecoste crecía lineal con la concurrencia (~65 ms por petición
concurrente) y el throughput se quedaba clavado en ~13–15 rps: el
gateway se comportaba como si procesara una petición cada ~75 ms en
serie. La sospecha era trabajo síncrono bloqueante por petición, sin
perfilar. Esta fase lo reprodujo, lo perfiló y lo corrigió.

## Decisión

### 1. Causa raíz principal (defecto real del gateway): un `httpx.AsyncClient` nuevo por cada llamada upstream

`gateway/main.py::_post_to_mcp` construía un `httpx.AsyncClient` nuevo
en cada llamada. Construir el cliente carga el contexto SSL
(`SSLContext.load_verify_locations`, lee el bundle de CA del disco):
**~26 ms de CPU síncrona en el bucle de eventos por cliente**
(medido en micro-benchmark: crear+cerrar un cliente, 50 repeticiones).
Cada `tools/call` hace 2 llamadas upstream (pin-check `tools/list` +
ejecución), así que cada petición bloqueaba el bucle ~50 ms solo en
construir clientes, sin contar el trabajo real. Con un solo bucle de
eventos (uvicorn, 1 worker) eso fija el techo en ~1/0,075 ≈ 13 rps y
hace que la latencia crezca lineal con la concurrencia: las peticiones
hacen cola detrás del bucle bloqueado. Evidencia:

- cProfile del camino caliente (200 peticiones, 10 concurrentes,
  gateway en proceso): `load_verify_locations` fue el nº 1 en
  `tottime` — 9,33 s acumulados en 400 llamadas (23,3 ms cada una).
- Micro-benchmark contra el mock real: cliente nuevo por petición
  40,86 ms/req frente a cliente compartido (keep-alive) 3,67 ms/req.
- Tras el arreglo el techo de rps subió de ~13 a ~75–93 y el p95 a
  1 concurrente bajó de 95 ms a 16 ms.

**Arreglo:** un solo `httpx.AsyncClient` compartido por proceso
(`_upstream_client()` en `gateway/main.py`, con keep-alive), creado
perezosamente bajo lock y cerrado en el `lifespan` al parar el
gateway. Sin cambio de seguridad ni de comportamiento: mismo timeout
(10 s), mismo `trust_env=False` (la llamada interna nunca pasa por
proxy), mismo pin-check en cada petición (la definición se sigue
pidiendo al mock en cada `tools/call`; NO se cachea: cachear el pin
debilitaría la capa 0 anti rug-pull). El cliente se recrea si cambia
el bucle de eventos (los tests levantan un bucle por `TestClient`);
en producción el bucle no cambia nunca.

### 2. Causa raíz secundaria (defecto real, creciente): el ledger de auditoría releía el fichero entero en cada append

`gateway/audit/ledger.py::AuditLedger.append` llamaba a `_last_entry`,
que lee y reparsea **todo** el fichero JSONL del tenant para encontrar
la última entrada (para `seq` y `prev_hash`). Coste O(n) por append,
O(n²) en total, bajo un lock por tenant sostenido durante toda la
lectura en el hilo del bucle de eventos. Medido: 0,62 ms por append
con 100 entradas, 2,90 ms con 600 y **14,86 ms con 1.200**. Con 3
appends por `tools/call` (auth_ok, allowed_observed,
sandbox_disabled) el coste crecía durante la propia corrida y en
producción, con miles de entradas, acabaría dominando.

**Arreglo:** cache en memoria por tenant de `(tamaño del fichero,
última entrada)`, consultada y actualizada siempre bajo el lock del
tenant. Si el tamaño no cambió, nadie escribió y el append es O(1)
(medido: 0,07 ms por append con 0, 600 y 1.200 entradas previas). Si
el tamaño difiere (otro escritor, borrado, primera vez), se relee el
fichero entero como antes; y justo antes de escribir se revalida el
tamaño por si otro escritor tocó el fichero fuera del lock, en cuyo
caso se relee y se reconstruye la entrada sobre la cadena real. La
CLI de auditoría nunca escribe (solo lee/verifica), así que el único
escritor es el gateway; el lock por tenant se mantiene (la cadena
seq/hash exige serializar los appends del mismo tenant), pero la
sección crítica ya es solo hash + escritura (~0,5 ms). Un fichero
corrupto sigue lanzando `ValueError` como antes (lo cubre
`test_archivo_corrupto_lanza_excepcion_clara`).

### 3. Lo que NO era la causa (descartado con evidencia)

- **El harness no era el artefacto.** Usa un solo `AsyncClient`
  compartido y `asyncio` con semáforo; el escenario directo al mock
  con el mismo harness llega a 300–600 rps. La serialización estaba
  en el gateway, no en la medición.
- **El servidor de un solo worker no es la causa principal.** Con
  el arreglo, el mismo uvicorn de 1 worker pasa de 13 a ~78 rps a
  10 concurrentes. Multi-worker queda como mejora futura (ver
  "Pendiente"), no como arreglo de este defecto.
- **Billing (sqlite), rate limiting, idempotencia, detección y
  política son ruido en este camino.** Medidos por etapa (200
  peticiones, 10 concurrentes, después del arreglo): `audit.append`
  0,31 ms, `billing_record_usage` 0,55 ms, `identity.authenticate`
  0,65 ms por llamada. Ninguno serializa.
- **El mock también se degrada con la concurrencia** (directo p95
  2,2 ms a 1 concurrente frente a 141 ms a 20), pero un orden de
  magnitud menos que el gateway antes del arreglo; es contención de
  CPU de la VM compartida (1,5 CPU para harness + gateway + mock),
  no un defecto del gateway.

## Consecuencias

- Nada sale del camino caliente: pin-check, política, detección,
  ReBAC, auditoría y facturación siguen en cada petición. La
  auditoría sigue siendo síncrona y fail-open como antes (ADR-0032);
  solo se eliminó su relectura O(n).
- El SLO p95 < 200 ms del gateway (ADR-0014) ahora se cumple hasta
  10 concurrentes en laboratorio (antes solo a 1). A 20 concurrentes
  sigue sin cumplirse (p95 464 ms); ver "Pendiente".
- k6 **sí** corre en local en este laboratorio (v0.55.0, `~/bin/k6`,
  binario oficial; `load/run-k6-local.sh` lo usa). Verificado:
  10 VUs, 20 s por escenario, directo p95 6,24 ms, gateway p95
  163,52 ms, 0 errores, umbrales OK. El `load/harness.py` sigue
  siendo el método de referencia para la tabla antes/después por
  concurrencia.

## Pendiente (no es de esta fase)

- **20 concurrentes (p95 464 ms, SLO no cumplido).** Tras el arreglo
  el throughput ya no colapsa (rps plano ~75–93 de 5 a 20
  concurrentes) y ninguna etapa del gateway supera 1 ms por
  petición; la latencia restante es la del mock bajo contención de
  CPU (el directo a 20 concurrentes ya tiene p95 141 ms) por 2
  llamadas upstream por petición, en una VM de 1,5 CPU compartida.
  Validar con Docker real y más CPU, y considerar
  `uvicorn --workers N` (el estado global —locks, cachés, ledger—
  es por proceso; el ledger por fichero lo tolera, pero el
  rate limiter y la idempotencia en memoria se fragmentarían por
  worker: hace falta Redis o un store compartido antes de prometer
  multi-worker en producción).
- **Con Postgres real y NATS real** (hoy sqlite y colas en memoria):
  la facturación sqlite (0,55 ms) y la auditoría JSONL no se han
  medido con esos backends.
- **Con sandbox Docker activo** (`AGENTGUARD_SANDBOX=1`): todo lo
  medido aquí es con `SANDBOX=0`; el arranque de contenedor por
  llamada añade un sobrecoste aparte que hay que medir con Docker.
- Un `http_req_duration` máximo de ~5 s aparece en las corridas k6
  (una sola petición por corrida, 0 errores, p95 no afectado):
  outlier sin explicar, probablemente calentamiento del primer
  `tools/call` tras el arranque; vigilar en CI.
- En el JSON de `--summary-export` de k6 v0.55.0 el campo
  `thresholds` sale `false` en las tres métricas aunque la consola
  marca ✓ y el exit code es 0: peculiaridad de la exportación, no
  un fallo de umbral. En CI, fiarse del exit code y de la consola,
  no de ese campo del JSON.
