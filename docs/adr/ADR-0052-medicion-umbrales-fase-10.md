# ADR-0052: Medición y umbrales — qué se mide en la Fase 10, con qué SLOs y qué quedó sin medir

- **Estado:** Aceptado (Fase 10, 2026-12-02)
- **Fecha:** 2026-12-02
- **Fase:** 10 (ataques + carga)

## Contexto

La Fase 10 tenía dos mediciones que hacer: (1) cuánto bloquea el
gateway ante ataques reales (suite de ataques) y (2) cuánto tarda
(carga). Antes de esta fase no había ninguna de las dos con números:
la Fase 9 midió latencia de laboratorio y vio que el gateway se
serializaba (p95 742 ms a 10 concurrentes), y la Fase 8 cerró con
una suite de 33 ataques de aislamiento, pero nadie había probado
inyección, exfiltración, escalada, sandbox, rug-pull, replay y DoS
contra el gateway como un atacante lo haría.

## Decisión

### 1. Qué se mide (y cómo)

**Ataques — suite propia, no AgentDojo (ver §3):** dos archivos
autocontenidos, sin depender del harness, contra laboratorio local
propio (mock-mcp en proceso + `FakeRuntime`, sin Docker, sin
objetivos reales):

- `tests/test_attacks_injection_exfiltration.py` (21 tests):
  inyección (12) y exfiltración (9).
- `tests/test_attacks_escalation_sandbox_replay_dos.py` (40 tests):
  escalada (12), sandbox (7), rug-pull (5), replay (6), DoS (8) y
  2 regresiones de la Fase 8.
- `tests/attack_harness.py` (~1000 líneas, 14 categorías) +
  `tests/test_attack_harness.py` (14 tests de humo): el corredor
  reutilizable; resultados JSONL en
  `tests/attack_results/session-*.jsonl`.

Cada test afirma el resultado ESPERADO (bloqueado con el código
correcto, o permitido CON registro). Si el sistema permite lo que
debería bloquear, el test FALLA de forma visible. Los huecos no se
maquillan: el fallo ES el hallazgo, y el informe
(`docs/ATAQUES.md`) lista cada hueco con su severidad y su
disposición (corregido o deuda). Resultado al cierre: **50/61
ataques bloqueados** (989 passed, 5 skipped, 11 failed en la suite
completa; cobertura 86% sobre `gateway/`).

**Carga — harness propio + k6:** `load/harness.py` (httpx +
asyncio, servidores uvicorn reales por socket: mock-mcp en 18081,
gateway en 18000), escenario `tools/call echo`, 200 peticiones por
escenario, token de laboratorio, `AGENTGUARD_SANDBOX=0`, rate
limits a 100.000/min. Se mide CON gateway y SIN gateway (directo
al mock) a 1, 5, 10 y 20 concurrentes, con el mismo harness antes
y después del arreglo. k6 v0.55.0 verificado en local
(`~/bin/k6`, `load/run-k6-local.sh`, `load/gateway-load.js`).
Detalle y causa raíz en `load/RESULTADOS-FASE-10.md` y ADR-0051.

### 2. SLOs (umbrales)

| Medición | Umbral | Estado al cierre |
|---|---|---|
| Latencia gateway p95, 1–10 concurrentes | < 200 ms | ✓ (16 ms / 82 ms / 158 ms) |
| Latencia gateway p95, 20 concurrentes | < 200 ms | ✗ (464 ms; ver abajo) |
| Error rate en carga | 0% | ✓ (200/200 OK en todos los escenarios) |
| Cobertura mínima | 80% | ✓ (86% sobre `gateway/`) |
| Ataques bloqueados | sin umbral fijado | 50/61 (82%); los 11 restantes son deuda documentada, no un objetivo incumplido en silencio |

El SLO de p95 < 200 ms a 20 concurrentes **no se cumple** y queda
registrado como tal, no como promesa: en esta VM compartida de 1,5
CPU el mock-mcp solo (sin gateway) ya llega a p95 ~141 ms a 20
concurrentes — contención de CPU del entorno, no un defecto del
gateway — y el gateway añade su propio trabajo (pin-check,
política, ReBAC, detección, sandbox, auditoría, facturación).
Subir la concurrencia con un solo worker de uvicorn no es el
camino; el escalado es réplicas (R1), no más optimización local.
El umbral se re-mide en una máquina con recursos antes de
prometerlo.

### 3. Qué quedó sin medir

**Tasa de detección con AgentDojo: NO MEDIDA.** No se publica
ninguna tasa. Motivos verificados el 2026-12-02:

- AgentDojo 0.1.35 **sí se instala** en este laboratorio (venv
  aparte en `/tmp/agentdojo-venv`, no en el `.venv` del repo).
- Pero un benchmark AgentDojo necesita (a) un modelo LLM con
  clave de API (sus `LLM` de `agent_pipeline/llms`:
  `OpenAILLM`, `AnthropicLLM`, `GoogleLLM`) — no hay ninguna
  clave disponible para AgentDojo en este laboratorio — y (b)
  una suite propia para este gateway: las suites que trae
  (`default_suites/v1_2_2`: `banking`, `workspace`) son entornos
  ajenos y ninguna apunta a este gateway MCP. Escribir esa suite
  (un `Env` que envuelva el gateway, tareas con ground truth y
  tareas de inyección con utilidad de seguridad) es una
  integración nueva. El procedimiento exacto está en
  `docs/ATAQUES.md` (§ AgentDojo) para la fase que lo retome.

Tampoco se midió: detección con el clasificador ML activo
(sigue apagado por defecto, advisory), latencia con
`AGENTGUARD_SANDBOX=1` bajo carga (las medidas son con
`SANDBOX=0`), ni nada contra Docker/Postgres/NATS reales (sin
Docker en este entorno; sigue pendiente como en fases anteriores).

## Consecuencias

- Los números de esta fase son de laboratorio (VM 1,5 CPU,
  Python 3.12.3, httpx 0.29.0, uvicorn de 1 worker, `SANDBOX=0`)
  y se publican con su método y su muestra, no como promesas de
  producción.
- La suite de ataques es el umbral de regresión: cualquier cambio
  futuro que haga fallar un test hoy verde es una regresión; los
  11 tests en rojo son deuda explícita, no ruido — si uno pasa a
  verde sin un cambio documentado, es sospechoso (falso negativo
  del test, no una mejora).
- La tasa AgentDojo queda como trabajo pendiente con
  procedimiento escrito, no como cifra inventada.
