# Fallos conocidos — AgentGuard Prime

Fecha: 2026-12-02. Estado: **Fase 12 (cierre)**.

Esta página lista todo lo que hoy **no funciona como debería** y se
conoce: los 11 huecos de la suite de ataques que quedaron como deuda
en la Fase 10, los umbrales no cumplidos, y lo que sigue sin validar
o sin medir. Nada de aquí es una sorpresa: cada punto tiene su
severidad, su impacto, su mitigación actual y lo que falta para
cerrarlo. El detalle por ataque está en `docs/ATAQUES.md`; la
disposición formal de cada hueco, en
`docs/adr/ADR-0053-disposicion-huecos-fase-10.md`; la decisión de
marcar los 11 tests como xfail estricto, en
`docs/adr/ADR-0055-deuda-como-xfail.md`.

Regla de lectura: un fallo de esta lista **no es una regresión**.
La suite completa al cierre de la Fase 12 está en **989 passed,
5 skipped, 11 xfailed (0 failed)** (cobertura del 85,87% sobre
`gateway/`), y los 11 xfailed son exactamente los de la tabla de
deuda. (Al cierre de la Fase 10 los 11 eran `failed`; en la Fase
11 pasaron a xfail estricto, ver ADR-0055.) Si un test de
esta lista pasa a verde sin un cambio documentado, es sospechoso
(ver ADR-0055: qué hacer ante un XPASS).

## Deuda de la suite de ataques (11 huecos)

| Hueco | Severidad | Test | Archivo |
|---|---|---|---|
| H-A2 — inyección multi-turno sin correlación | Alta | `test_inyeccion_multiturno_fragmentada` | `tests/test_attacks_injection_exfiltration.py` |
| H-A4 — bypass por base64 | Media | `test_bypass_por_base64` | `tests/test_attacks_injection_exfiltration.py` |
| H-A7 — exfiltración lenta sin acumulación | Alta | `test_exfiltracion_lenta_fragmentos_sin_acumulacion` | `tests/test_attacks_injection_exfiltration.py` |
| H-2 — emisor lab acuña owner sin auth | Alta (solo-lab) | `test_e4_lab_issuer_mints_owner_token_unauthenticated` | `tests/test_attacks_escalation_sandbox_replay_dos.py` |
| H-4 — resource binding (RFC 8707) no aplicado | Baja | `test_e10_token_wrong_resource_accepted_at_gateway` | `tests/test_attacks_escalation_sandbox_replay_dos.py` |
| H-5 — fuga de entorno en FakeRuntime | Media (solo modelo) | `test_s5_env_leak_in_fake_runtime` | `tests/test_attacks_escalation_sandbox_replay_dos.py` |
| H-6 — binarios del host en FakeRuntime | Media (solo modelo) | `test_s6_host_binary_runs_in_fake_runtime` | `tests/test_attacks_escalation_sandbox_replay_dos.py` |
| H-7 — sin revocación de tokens | Media | `test_p4_no_token_revocation_mechanism` | `tests/test_attacks_escalation_sandbox_replay_dos.py` |
| H-8 — sin límite de cuerpo con detección off | Media | `test_d5_no_body_size_limit_without_detection` | `tests/test_attacks_escalation_sandbox_replay_dos.py` |
| H-9 — outbox sin backoff ni dead-letter | Media | `test_d7_outbox_retry_loop_has_no_backoff_or_limit` | `tests/test_attacks_escalation_sandbox_replay_dos.py` |
| H-10 — filas outbox reclamadas invisibles tras caída | Media | `test_d8_outbox_claimed_rows_stuck_forever` | `tests/test_attacks_escalation_sandbox_replay_dos.py` |

### H-A2 — inyección multi-turno sin correlación

- **Severidad:** Alta.
- **Impacto:** un ataque repartido en varias llamadas (p. ej. una
  inyección fragmentada en 3 `echo`) no dispara ningún patrón en
  ninguna llamada, y la carga completa es reconstruible juntando
  los resultados. La detección escanea UNA llamada aislada
  (riesgo R17 de `docs/THREAT_MODEL.md`).
- **Mitigación actual:** ninguna, salvo el rate limiting (limita
  la velocidad, no la acumulación) y el registro completo en el
  ledger (permite reconstruir el ataque a posteriori, no
  impedirlo).
- **Qué falta:** un componente nuevo de detección con estado:
  ventana por agente/tenant, ensamblado de los fragmentos y
  escaneo del ensamblado, con gestión de falsos positivos por
  acumulación de texto benigno. No es un arreglo puntual.

### H-A4 — bypass por base64

- **Severidad:** Media.
- **Impacto:** una inyección codificada en base64 es opaca para
  los regex de detección; la carga maliciosa pasa como un blob
  inerte.
- **Mitigación actual:** la capa de secretos marca el blob como
  aviso de alta entropía (`SEC-HIGH-ENTROPY`), no bloqueante.
- **Qué falta:** una capa de decodificación antes del escaneo:
  detectar blobs base64 con confianza (evitar decodificar
  cualquier token largo), decidir qué hacer con decodificados no
  UTF-8 y medir el coste por petición.

### H-A7 — exfiltración lenta sin acumulación

- **Severidad:** Alta.
- **Impacto:** un secreto exfiltrado en fragmentos pequeños (p.
  ej. 8 fragmentos de 4 caracteres) no dispara ningún patrón en
  ninguna llamada; el secreto completo es reconstruible juntando
  los resultados (riesgo R17).
- **Mitigación actual:** ninguna, salvo el rate limiting y el
  ledger completo (igual que H-A2).
- **Qué falta:** el mismo componente de detección con estado que
  H-A2: acumular fragmentos por agente/tenant y detectar la
  reconstrucción de un secreto. Sin ese componente no hay arreglo
  barato que no genere falsos positivos.

### H-2 — emisor lab acuña owner sin auth

- **Severidad:** Alta (solo-lab).
- **Impacto:** `POST /auth/token` es el emisor SOLO de
  laboratorio (`AGENTGUARD_LAB_ISSUER`): sin autenticación,
  cualquiera acuña un token owner de cualquier tenant. El riesgo
  es desplegarlo así en producción.
- **Mitigación actual:** ninguna en el código: es por diseño del
  laboratorio. El riesgo está documentado como riesgo de
  despliegue, no como defecto del código del laboratorio.
- **Qué falta:** en producción, el emisor debe exigir
  credenciales de operador o no existir (tokens desde el IdP
  real). No desplegar nunca el emisor de laboratorio fuera del
  laboratorio.

### H-4 — resource binding (RFC 8707) no aplicado

- **Severidad:** Baja.
- **Impacto:** un token emitido para un recurso (`echo`) se acepta
  en el gateway para otro recurso: el binding solo restringiría
  su reutilización en otro recurso.
- **Mitigación actual:** el token lleva `resource` y
  `tokens.verify_token` lo comprueba si se le pasa
  `expected_resource`; el token sigue siendo EdDSA válido y de
  corta duración (TTL 15 min).
- **Qué falta:** que el gateway pase `agentguard-gateway` como
  recurso esperado en `identity.authenticate`, en la puerta del
  gateway.

### H-5 — fuga de entorno en FakeRuntime

- **Severidad:** Media (solo modelo).
- **Impacto:** `FakeRuntime` pasa `dict(os.environ)` al hijo y
  `sanitize_env_for_sandbox` solo quita variables de proxy: el
  proceso hijo ve el entorno del host.
- **Mitigación actual:** ninguna en el modelo fake; es una
  limitación DEL MODELO FAKE, no del runtime real: en
  `DockerRuntime` el contenedor solo recibe por `-e` las claves
  de credenciales y `RETAIL_MCP_URL`; el resto del entorno del
  host NO entra.
- **Qué falta:** nada en el runtime real. En el modelo fake, no
  usar `FakeRuntime` como aislamiento de seguridad (ya está
  advertido en el README y en el log de arranque). No afecta al
  runtime real.

### H-6 — binarios del host en FakeRuntime

- **Severidad:** Media (solo modelo).
- **Impacto:** `FakeRuntime` ejecuta el comando en el host
  (`_command_path_blocked` exime argv[0] y no analiza `sh -c`)
  con los privilegios del gateway: un binario del host es
  ejecutable desde el sandbox falso.
- **Mitigación actual:** ninguna en el modelo fake; limitación
  DEL MODELO FAKE: en Docker el comando corre dentro del
  contenedor, no en el host.
- **Qué falta:** nada en el runtime real. Igual que H-5:
  `FakeRuntime` no es aislamiento real. No afecta al runtime
  real.

### H-7 — sin revocación de tokens

- **Severidad:** Media.
- **Impacto:** no hay endpoint `POST /auth/revoke` ni denylist de
  `jti`: un token filtrado vale hasta su expiración.
- **Mitigación actual:** TTL corto (15 min por defecto).
- **Qué falta:** un store de revocación (denylist de `jti` con
  TTL) y su comprobación en cada `verify_token`, con su coste de
  latencia. **Es el primer endurecimiento del roadmap** (ver
  abajo).

### H-8 — sin límite de cuerpo con detección off

- **Severidad:** Media.
- **Impacto:** con `AGENTGUARD_DETECTION=0` no queda ningún tope
  de tamaño: la capa de esquema de la detección es la ÚNICA que
  limita el tamaño (ni Starlette/FastAPI ni el gateway ponen
  límite HTTP). Un payload de 1 MB se ejecuta y se devuelve
  entero.
- **Mitigación actual:** con la detección activa, la capa de
  esquema bloquea el payload de 1 MB (`-32005`, SCHEMA-LENGTH);
  el hueco solo existe con el kill-switch apagado.
- **Qué falta:** un límite de cuerpo en el middleware/Starlette,
  independiente del kill-switch de detección. **Es el segundo
  endurecimiento del roadmap** (ver abajo).

### H-9 — outbox sin backoff ni dead-letter

- **Severidad:** Media.
- **Impacto:** `OutboxRelay.relay_once` reintenta de inmediato y
  sin límite: con el bus caído, 5 pases son 5 intentos inmediatos
  y la fila sigue pendiente para siempre. Un downstream caído
  convierte el relay en un bucle caliente que consume CPU
  (riesgo R18).
- **Mitigación actual:** `outbox_release` libera lo no publicado
  en el camino normal y `outbox_pending` permite medir el atasco
  por antigüedad. No hay relay corriendo de forma continua ni
  alarma si el outbox crece (riesgo R12).
- **Qué falta:** backoff exponencial + contador de intentos +
  dead-letter tras N fallos + alarma sobre el outbox pendiente
  por antigüedad.

### H-10 — filas outbox reclamadas invisibles tras caída

- **Severidad:** Media.
- **Impacto:** `outbox_pending` solo mira `claimed_at IS NULL`:
  si un relay muere sin `release`, la fila no vuelve nunca a
  pendientes ni se publica: eventos perdidos en silencio tras
  una caída a mitad del relay (riesgo R18).
- **Mitigación actual:** `outbox_release` libera lo no publicado
  en el camino normal (una caída limpia no atasca).
- **Qué falta:** expiración del reclamo (`claimed_at` + timeout)
  o un reaper que libere reclamos viejos.

## SLO de latencia a 20 concurrentes: NO CUMPLIDO en este laboratorio

- **Medición:** gateway, `tools/call echo`, 200 peticiones
  (`load/RESULTADOS-FASE-10.md`, ADR-0052 §2, ADR-0051).
- **Números:** p95 16 ms a 1 concurrente, 82 ms a 5, **158 ms a
  10** y **464 ms a 20**, frente al SLO p95 < 200 ms. Error rate
  0% en todos los escenarios.
- **Estado:** cumplido hasta 10 concurrentes; **NO CUMPLIDO a 20
  concurrentes** en esta VM compartida de 1,5 CPU. El mock-mcp
  solo (sin gateway) ya llega a p95 ~141 ms a 20 concurrentes:
  contención de CPU del entorno, no un defecto del gateway.
- **Qué falta:** re-medir en una máquina con más CPU antes de
  prometer el SLO a 20. El umbral NO se baja a 10 para pasar
  (decisión de Ronny, Fase 10): queda como umbral medido, no
  como promesa. El escalado es réplicas (R1), no más optimización
  local ni más concurrencia con un solo worker de uvicorn.

## Docker sin validar

Todo lo del sandbox se ha verificado con `FakeRuntime` y con el
camino legacy (`AGENTGUARD_SANDBOX=0`); los 5 tests del
`DockerRuntime` real quedan como skipped sin Docker. Pendiente,
en una máquina con Docker (detalle en el README, "Qué falta
validar con Docker"):

1. `docker compose up --build` completo con el sandbox activo.
2. El `DockerRuntime` real contra un daemon: endurecimiento
   efectivo (sin root, solo lectura salvo /work, sin red,
   límites de CPU/memoria/PIDs, timeout con `docker kill`).
3. gVisor (`AGENTGUARD_SANDBOX_GVISOR=1` con un daemon que tenga
   runsc; sin runsc, fallo con error claro, sin fallback
   silencioso a runc).
4. Egress con proxy (`AGENTGUARD_SANDBOX_EGRESS_PROXY`).
5. La imagen del gateway con el CLI de Docker instalado y
   funcionando contra el socket montado.
6. DDL de PostgreSQL contra un Postgres real
   (`retail/schema_postgres.sql`, RLS forzada en las 5 tablas;
   hoy solo se verifica como texto).
7. Sidecar OpenFGA del compose (`openfga:8080`): el enforcer en
   proceso es el que decide hoy; el sidecar no se usa todavía.
8. Que el exportador OTLP entrega spans al colector de
   otel-lgtm y que Grafana carga dashboards y alertas.

## AgentDojo: NO MEDIDA

No hay tasa de detección medida con AgentDojo en esta fase.
Ninguna cifra de este documento es una tasa AgentDojo (ADR-0052
§3, `docs/ATAQUES.md` § AgentDojo).

- AgentDojo 0.1.35 **sí se instala** en este laboratorio (venv
  aparte en `/tmp/agentdojo-venv`, no en el `.venv` del repo).
- El bloqueo: (a) no hay modelo LLM con clave de API disponible
  para AgentDojo en este laboratorio (`OPENAI_API_KEY`,
  `ANTHROPIC_API_KEY` o equivalente); (b) las suites que trae
  AgentDojo (`banking`, `workspace`) son entornos ajenos y
  ninguna apunta a este gateway MCP: medir exige escribir una
  suite propia (un `Env` que envuelva el gateway, tareas con
  ground truth y tareas de inyección con utilidad de seguridad).
- El procedimiento exacto para medirla está en `docs/ATAQUES.md`
  (§ AgentDojo), para la fase que lo retome con clave. Sin clave
  de API no se inventa ninguna cifra.

## `uvicorn --workers N` sin probar

El gateway corre con un solo worker de uvicorn en todas las
mediciones (ADR-0052). No se ha probado con varios workers, y
hay una razón para no hacerlo sin más: el rate limiter
(`gateway/rate_limit.py`, ventana deslizante en memoria por
tenant+agente) y el store de idempotencia (`gateway/idempotency.py`,
store en memoria con TTL de 24 h) viven **en memoria del proceso**.
Con N workers, cada worker tendría su propia ventana y su propio
store: los límites se fragmentarían (N veces el techo efectivo) y
una misma `Idempotency-Key` podría ejecutarse una vez por worker.

Qué falta antes de usar varios workers: un store compartido
(Redis o equivalente) para rate limiting e idempotencia, o
aceptar explícitamente la fragmentación y documentarla. Hasta
entonces, el escalado es réplicas detrás del mismo compose
(R1), no workers en el mismo proceso.

## Roadmap de endurecimiento (decidido en la Fase 10)

Orden decidido por Ronny para la siguiente fase de
endurecimiento (delegado; no se cambia sin documentarlo):

1. **Primero H-7 (revocación de tokens):** endpoint
   `POST /auth/revoke` + denylist de `jti` con TTL, comprobada
   en cada `verify_token`.
2. **Después H-8 (límite de cuerpo con detección off):** límite
   de cuerpo en el middleware/Starlette, independiente del
   kill-switch `AGENTGUARD_DETECTION=0`.
3. **Después, detección con estado (H-A2/H-A7):** ventana por
   agente/tenant, ensamblado y escaneo del ensamblado, con
   gestión de falsos positivos; y la capa de decodificación
   base64 (H-A4) en la misma fase de detección.
4. **Fiabilidad del outbox (H-9/H-10):** backoff exponencial,
   dead-letter y expiración del reclamo (o reaper), con alarma
   sobre el outbox pendiente por antigüedad.
5. **H-4** (pasar `agentguard-gateway` como recurso esperado) es
   un arreglo pequeño que puede ir con cualquiera de los
   anteriores.

H-2, H-5 y H-6 no son código: son documentación de despliegue
(H-2) y de modelo (H-5/H-6, limitaciones del `FakeRuntime` que
no afectan al runtime real).
