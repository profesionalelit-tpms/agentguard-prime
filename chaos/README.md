# Caos con Toxiproxy (Fase 9, ADR-0014)

## Archivos

| Archivo | Que es |
|---|---|
| `toxiproxy.json` | Proxies (NATS, Postgres, retail-mcp) y presets de toxics para Toxiproxy real. |
| `toxiproxy_up.sh` / `toxiproxy_down.sh` | Crean los proxies y aplican/quitan toxics contra la API de Toxiproxy (`:8474`). |
| `lab_shim.py` | **Sustituto de laboratorio** de Toxiproxy (Python stdlib, asyncio): proxy TCP con toxics `pass`, `latency`, `drop`, `blackhole` y `drop_first_n` (fallo transitorio). |
| `run_chaos_lab.py` | Corrida de caos de laboratorio: 4 experimentos reales contra el shim + informe JSON. |
| `results/` | Informes JSON de cada corrida. |

## Con Toxiproxy real (Docker)

```bash
docker compose --profile chaos up -d toxiproxy
chaos/toxiproxy_up.sh              # proxies limpios
chaos/toxiproxy_up.sh latency-500ms   # +500 ms a los tres proxies
chaos/toxiproxy_up.sh down           # los tres upstreams "caidos"
chaos/toxiproxy_down.sh           # limpiar todo
```

Los puertos de los proxies son 8475 (NATS), 8476 (Postgres) y
8477 (retail-mcp). Las apps apuntan a ellos solo durante el
experimento (p. ej. `NATS_URL=http://toxiproxy:8475`); en el
camino normal nada usa los proxies.

## En el laboratorio (sin Docker)

```bash
.venv/bin/python chaos/run_chaos_lab.py
```

## Experimentos y resultado (corrida 2026-12-02, `chaos/results/lab-chaos-20261202-173023.json`)

| Experimento | Resultado |
|---|---|
| Latencia +500 ms en el cobro | Saga `completed` en 1.457 ms, 1 intento TCP, 1 `PAYMENT_RECEIVED`. El shim aplica la latencia en ambos sentidos (peticion + respuesta), como el toxic `latency` de Toxiproxy. |
| Caida transitoria del cobro + reintento | Saga `completed`; 2 conexiones TCP (1 cortada + 1 OK), el servidor vio 1 intento y el store tiene 1 solo `PAYMENT_RECEIVED`: el reintento no duplico el cobro (idempotencia). |
| Caida permanente del cobro | Saga `compensated`, paso fallido `charge`, compensacion `release_stock`, 0 cobros, stock de ARROZ-5KG restaurado (40 -> 40). |
| Fail-closed del gateway | Mock caido: HTTP 502, error JSON-RPC -32603 `Upstream MCP unavailable (fail-closed)`, sin `result` inventado. Herramienta no registrada: -32602 denegada. Mock sano: echo OK. |

**Los 4 experimentos pasaron.** Limitacion honesta: el cobro es
un servidor TCP falso y la saga corre sobre el EventStore sqlite
de laboratorio, no sobre NATS/Postgres reales; los toxics reales
contra NATS y Postgres quedan pendientes de validar con Docker
(`toxiproxy.json` + `toxiproxy_up.sh` estan listos para eso).

## Nota sobre el bug de `EventStore` (ADR-0047)

Durante esta fase `retail/store.py` tuvo un bug transitorio: el
cuerpo de `close()` quedo fusionado dentro de
`_ensure_composite_pks` y ningun `EventStore` se podia construir.
Otro trabajador lo arreglo mientras se escribia este script (la
suite completa vuelve a pasar: 883 passed, 5 skipped). No queda
ningun workaround en `chaos/`.
