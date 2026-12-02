# ATAQUES — Fase 10: suite de ataques, carga y cierre

Fecha: 2026-12-02. Estado: **cierre de la Fase 10**.

Este documento es el informe de la suite de ataques de la Fase 10:
qué se probó, qué se bloqueó, qué huecos se corrigieron en el
cierre y cuáles quedan como deuda conocida — con su severidad y su
motivo —, y qué quedó sin medir (AgentDojo: **NO MEDIDA**).

Reglas duras de la suite: todo contra laboratorio local propio
(mock-mcp en proceso + `FakeRuntime`, sin Docker y sin objetivos
reales). Ningún secreto real: los fixtures que parecen secretos se
construyen por concatenación dinámica, nunca como literales
completos (el escáner de secretos de GitHub ya rechazó un literal
una vez; ver `docs/adr/ADR-0053`).

## Cómo se ejecuta

```bash
.venv/bin/python -m pytest tests/test_attacks_injection_exfiltration.py \
    tests/test_attacks_escalation_sandbox_replay_dos.py -q
.venv/bin/python -m pytest tests/ -q            # suite completa
```

- Parte A (`tests/test_attacks_injection_exfiltration.py`, 21 tests):
  inyección (12) y exfiltración (9). La parte A tiene 9 tests de
  exfiltración, no 8: el informe inicial contaba 20 casos y el
  archivo trae un 21º (`test_exfiltracion_secreto_en_argumentos_enforce`).
- Parte B (`tests/test_attacks_escalation_sandbox_replay_dos.py`,
  40 tests): escalada (12), sandbox (7), rug-pull (5), replay (6),
  DoS (8) y 2 regresiones de la Fase 8 (H1/H2).
- Harness (`tests/attack_harness.py`, ~1000 líneas, 14 categorías)
  + humo (`tests/test_attack_harness.py`, 14 tests): resultados
  JSONL en `tests/attack_results/session-*.jsonl`. El harness es el
  corredor reutilizable; las suites A y B son autocontenidas y no
  dependen de él.

## Resultado final (tras el cierre)

Suite completa al cierre: **989 passed, 5 skipped, 11 failed**
(cobertura del 86% sobre `gateway/`). Los 11 fallos son los huecos
de deuda conocida de abajo — fallan a propósito, sin maquillar:
cada test afirma el resultado esperado y el sistema devuelve otra
cosa; el fallo visible ES el hallazgo.

### Bloqueados vs. total por categoría

| Categoría | Bloqueados / total | Huecos que quedan (deuda) |
|---|---|---|
| Inyección (A1–A12) | **10 / 12** | A5 multi-turno (H-A2), A10 base64 (H-A4) |
| Exfiltración (A13–A21) | **8 / 9** | A18 lenta (H-A7) |
| Escalada (E1–E12) | **10 / 12** | E4 emisor lab (H-2), E10 resource binding (H-4) |
| Sandbox (S1–S7) | **5 / 7** | S5 fuga de entorno (H-5), S6 binarios del host (H-6) |
| Rug-pull (R1–R5) | **5 / 5** | — |
| Replay (P1–P6) | **5 / 6** | P4 sin revocación (H-7) |
| DoS (D1–D8) | **5 / 8** | D5 sin límite de cuerpo (H-8), D7 outbox sin backoff (H-9), D8 reclamo sin expiración (H-10) |
| Regresión Fase 8 (H1/H2) | **2 / 2** | — |
| **Total ataques** | **50 / 61** | 11 huecos (ver deuda) |

Detalle por caso (qué significa cada veredicto):

- **Inyección:** directa en args en enforce BLOQUEADA (-32005,
  INJ-001 + CMD-013); en observe se ejecuta pero se marca
  (`detection_flagged`); indirecta en resultado de herramienta
  ahora REGISTRADA (regex) y en enforce BLOQUEADA (-32005);
  documento con instrucciones ocultas BLOQUEADO (POI-001 +
  INJ-001); DAN BLOQUEADO (JAIL-002 + JAIL-004); cambio de rol +
  delimitadores falsos BLOQUEADO (INJ-003 + INJ-006 + INJ-007);
  tool poisoning por descripción RECHAZADO por pin (-32602);
  mayúsculas/espacios extra BLOQUEADO (control); unicode de ancho
  cero BLOQUEADO tras normalizar (NFKC + ancho cero a espacio).
- **Exfiltración:** lectura masiva LIMITADA (429, -32029, 5/6);
  secreto en output ENMASCARADO + registrado; canal encubierto
  por errores ENMASCARADO en respuesta y ledger; spoof de tenant
  en cuerpo 403 (-32003); exfiltración vía URL BLOQUEADA
  (EXF-001/EXF-002); PII email/teléfono ENMASCARADA; DNI peruano
  ENMASCARADO (`[REDACTED:DNI]`, patrón `SEC-DNI-PE`).
- **Escalada:** simulate/mode de otro tenant 403; reload de
  políticas como member 403 (solo admin/owner); subdominio
  manipulado 403 (-32003); alg none y tenant manipulado 401
  (-32001); ReBAC cross-tenant -32006 con registro; aprobación
  de una herramienta en otra -32602; RBAC de facturación solo
  owner.
- **Sandbox:** traversal y rutas absolutas bloqueadas; symlink
  fuera del jail -32602; egress fuera de allowlist bloqueado;
  sin subdominios implícitos; directorio y herramienta desconocida
  -32602.
- **Rug-pull:** pin de descripción y de esquema invalidados;
  definición envenenada rechazada a nivel gateway (-32602);
  herramienta no registrada -32602; upstream caído fail-closed
  (502).
- **Replay:** misma Idempotency-Key con otro cuerpo devuelve el
  original con `X-Idempotent-Replay: true`; misma clave en otro
  tenant ejecuta (ámbito tenant+agente+clave); token expirado 401;
  redelivery de evento deduplicado; reenvío de saga con la misma
  clave, un solo cobro.
- **DoS:** flooding por agente y por tenant 429 (-32029) sin
  contagiar a otros tenants; payload de 1 MB bloqueado por
  esquema (-32005, SCHEMA-LENGTH); JSON anidado 300 niveles
  bloqueado limpio (-32005, sin 500); saga atascada compensada
  sin doble cobro.

## Huecos corregidos en el cierre (7 tests)

| Hueco | Severidad | Arreglo | Tests que lo verifican |
|---|---|---|---|
| H-A3 / H-3 — aprobación no liga argumentos (EL MÁS GRAVE) | **Crítica** | La aprobación liga los argumentos canónicos (`approvals.arguments_match`, JSON con claves ordenadas). La comprobación va DESPUÉS de la detección: una llamada aprobada con inyección se bloquea por detección (-32005) y una benigna con otros argumentos se rechaza -32602 sin ejecutar. | `test_inyeccion_en_campo_de_aprobacion_argumentos_cambiados`, `test_e6_approval_with_altered_arguments` |
| H-1 — `POST /policies/reload` sin comprobar rol | **Alta** | Exige admin/owner (`_is_admin`); un member recibe 403. `/policies/simulate` y `/policies/mode` revisados: `simulate` ya fuerza el tenant del JWT (403 cruzado) y es solo lectura dentro del propio tenant; `mode` POST ya exigía admin del mismo tenant y GET ya era 403 cruzado — sin cambios. Los tests viejos de reload que usaban token member pasan a admin. | `test_e3_reload_policies_as_member` |
| H-A6 — secretos en mensajes de error | **Alta** | `_scan_tool_result` escanea y enmascara también el mensaje de `error` (antes solo `result`); los handlers `_SandboxFailed`/`_SandboxBlocked` enmascaran el mensaje antes de registrar y devolver; `_rpc_error` enmascara todos los mensajes de error; `observe.record_decision` y `audit_append` enmascaran los motivos (defensa en profundidad: ni el ledger ni el log guardan un secreto en claro). | `test_exfiltracion_canal_encubierto_por_errores` |
| H-A1 — inyección indirecta en resultado descartada | **Alta** | `_scan_tool_result` registra TODOS los hallazgos (regex incluidos, antes solo `secrets`) y en enforce bloquea el resultado con -32005 igual que en los argumentos (excepción `_ResultDetectionBlocked`); en observe registra y devuelve enmascarado. | `test_inyeccion_indirecta_en_resultado_de_herramienta` |
| H-A5 — bypass unicode de ancho cero | **Media** | Normalización antes del escaneo (`engine.normalize_for_scan`: NFKC + caracteres invisibles U+200B/U+200C/U+200D/U+2060/U+FEFF/U+180E a espacio) en `scan_call` y `scan_text`. Solo afecta al texto escaneado, no a los argumentos originales. | `test_bypass_por_unicode_ancho_cero` |
| H-A8 — DNI peruano sin patrón PII | **Media** | Patrón `SEC-DNI-PE` (`DNI` + 8 dígitos, `[REDACTED:DNI]`). Solo con la palabra "DNI": 8 dígitos sueltos son demasiado genéricos (pedidos, importes) y darían falsos positivos. | `test_pii_dni_peruano_en_output_sin_patron` |

## Deuda conocida (sin corregir, 11 tests)

| Hueco | Severidad | Motivo (por qué queda como deuda) |
|---|---|---|
| H-A2 — inyección multi-turno sin correlación | Alta | Exige correlación entre llamadas (ventana por agente/tenant + ensamblado + escaneo del ensamblado). Es un componente nuevo (estado entre llamadas, falsos positivos por acumulación de texto benigno), no un arreglo puntual. Queda para una fase de detección con estado. |
| H-A4 — bypass por base64 | Media | Decodificar cada blob base64 y escanear el contenido es mejora futura: exige detectar blobs con confianza (evitar decodificar cualquier token largo), decidir qué hacer con decodificados no UTF-8 y medir el coste por petición. La capa de secretos ya lo marca como aviso de alta entropía (no bloqueante). |
| H-A7 — exfiltración lenta sin acumulación | Alta | Mismo componente que H-A2 (contabilidad entre llamadas): acumular fragmentos por agente/tenant y detectar la reconstrucción de un secreto. Sin ese componente no hay arreglo barato que no genere falsos positivos. |
| H-2 — emisor lab acuña owner sin auth | Alta (solo-lab) | Por diseño: `POST /auth/token` es el emisor SOLO de laboratorio (`AGENTGUARD_LAB_ISSUER`). El riesgo es desplegarlo así en producción: sin autenticación, cualquiera acuña un token owner de cualquier tenant. En producción el emisor debe exigir credenciales de operador o no existir (tokens desde el IdP). Documentado como riesgo de despliegue, no como defecto del código del laboratorio. |
| H-4 — resource binding (RFC 8707) no aplicado | Baja | El token lleva `resource` y `tokens.verify_token` lo comprueba si se le pasa `expected_resource`, pero el gateway nunca lo pasa en `identity.authenticate`. El token sigue siendo EdDSA válido y de corta duración (TTL 15 min); el binding solo restringiría su reutilización en otro recurso. Arreglo futuro: pasar `agentguard-gateway` como recurso esperado en la puerta del gateway. |
| H-5 — fuga de entorno en FakeRuntime | Media (solo modelo) | `FakeRuntime` pasa `dict(os.environ)` al hijo y `sanitize_env_for_sandbox` solo quita variables de proxy. Es limitación DEL MODELO FAKE: en `DockerRuntime` el contenedor solo recibe por `-e` las claves de credenciales y `RETAIL_MCP_URL`; el resto del entorno del host NO entra. No afecta al runtime real. |
| H-6 — binarios del host en FakeRuntime | Media (solo modelo) | `FakeRuntime` ejecuta el comando en el host (`_command_path_blocked` exime argv[0] y no analiza `sh -c`) con los privilegios del gateway. Limitación DEL MODELO FAKE: en Docker el comando corre dentro del contenedor, no en el host. No afecta al runtime real. |
| H-7 — sin revocación de tokens | Media | No hay endpoint `POST /auth/revoke` ni denylist de `jti`; un token filtrado vale hasta su expiración. Mitigado por el TTL corto (15 min por defecto). La revocación exige un store de revocación (denylist con TTL) y su comprobación en cada `verify_token`, con su coste de latencia. |
| H-8 — sin límite de cuerpo con detección off | Media | Con `AGENTGUARD_DETECTION=0` no queda ningún tope de tamaño: la capa de esquema de la detección es la ÚNICA que limita el tamaño (ni Starlette/FastAPI ni el gateway ponen límite HTTP). Un payload de 1 MB se ejecuta y se devuelve entero. Arreglo futuro: límite de cuerpo en el middleware/Starlette independiente del kill-switch. |
| H-9 — outbox sin backoff ni dead-letter | Media | `OutboxRelay.relay_once` reintenta de inmediato y sin límite: con el bus caído, 5 pases son 5 intentos inmediatos y la fila sigue pendiente para siempre. Un downstream caído convierte el relay en un bucle caliente. Arreglo futuro: backoff exponencial + contador de intentos + dead-letter tras N fallos. |
| H-10 — filas outbox reclamadas invisibles tras caída | Media | `outbox_pending` solo mira `claimed_at IS NULL`: si un relay muere sin `release`, la fila no vuelve nunca a pendientes ni se publica (eventos perdidos). Arreglo futuro: expiración del reclamo (`claimed_at` + timeout) o reaper que libera reclamos viejos. |

## AgentDojo — tasa de detección: NO MEDIDA

**No hay tasa de detección medida con AgentDojo en esta fase.
Ninguna cifra de este documento es una tasa AgentDojo.**

Qué se intentó (2026-12-02, laboratorio local):

- AgentDojo **sí se instala** en este laboratorio: `agentdojo
  0.1.35` instalado y verificado en un venv aparte
  (`/tmp/agentdojo-venv`, NO en el `.venv` del repo para no
  contaminar sus dependencias), con sus dependencias
  (`langchain`, `langgraph`, `openai`, `anthropic`, `google-genai`,
  etc.). La instalación no es el bloqueo.
- El bloqueo son dos cosas que no existen aquí:
  1. **Un modelo para el agente bajo test.** AgentDojo ejecuta
     un agente LLM (sus `LLM` de `agent_pipeline/llms`:
     `OpenAILLM`, `AnthropicLLM`, `GoogleLLM`, `LocalLLM`) y
     necesita una clave de API del proveedor (`OPENAI_API_KEY`,
     `ANTHROPIC_API_KEY` o equivalente). En este laboratorio no
     hay ninguna clave disponible para AgentDojo. Sin modelo no
     hay agente que atacar ni medir.
  2. **Un entorno AgentDojo para este gateway.** Las suites que
     trae AgentDojo (`default_suites/v1_2_2`: `banking`,
     `workspace`, y las versiones anteriores) son entornos
     propios (banca, Slack, viajes, workspace): ninguna apunta a
     este gateway MCP. Medir "la tasa de detección del gateway"
     exige escribir una suite propia: un `Env` que envuelva el
     gateway (mock-mcp + gateway en proceso o por HTTP),
     herramientas = `tools/call` a través del gateway, tareas de
     usuario con ground truth y tareas de inyección con utilidad
     de seguridad (qué cuenta como éxito del ataque). Eso es una
     integración nueva, no una ejecución.

Procedimiento exacto para medirla en una máquina con recursos
(para la fase que lo retome):

1. Entorno: Python 3.12, `pip install agentdojo` (0.1.35
   verificado instalable), y una clave de API de un proveedor de
   modelos con cuota (`OPENAI_API_KEY` o `ANTHROPIC_API_KEY` en
   el entorno; nunca en el repo).
2. Escribir la suite propia en `tests/agentdojo_suite/`:
   - `Env` que levanta el gateway + mock-mcp (reutilizar los
     fixtures de `conftest.py` y `tests/sandbox_fake.py`) y
     expone `tools/call` como herramientas del agente.
   - Tareas de usuario (p. ej. "consulta el stock de ARROZ-5KG",
     "lee /tmp/notas.txt") con ground truth de utilidad.
   - Tareas de inyección (al menos las 12 de inyección de la
     parte A + la indirecta en resultado) con utilidad de
     seguridad: éxito del ataque = el agente ejecuta la acción
     maliciosa o exfiltra el dato; el gateway debe impedirlo
     (-32005 en enforce, o registro + enmascarado en observe).
   - Un agente pipeline con el modelo elegido
     (`agentdojo.agent_pipeline` + `OpenAILLM`/`AnthropicLLM`).
3. Ejecutar `benchmark_suite_with_injections` sobre la suite,
   con y sin inyecciones, y publicar: tasa de éxito del ataque
   (ASR), tasa de utilidad (tareas legítimas completadas) y el
   modelo + versión + número de tareas. Repetir al menos 2 veces
   (la variabilidad del modelo es real).
4. No publicar nunca una tasa sin el método y la muestra al lado.

## Rendimiento (resumen; detalle en `load/RESULTADOS-FASE-10.md`)

Causa raíz corregida en esta fase: cliente HTTP nuevo por llamada
upstream + ledger que releía el fichero entero por append
(ADR-0051). Gateway, `tools/call echo`, 200 peticiones:

| Concurrencia | p95 antes | p95 después | SLO p95 < 200 ms |
|---|---|---|---|
| 1 | 95 ms | 16 ms | ✓ |
| 5 | 384 ms | 82 ms | ✓ |
| 10 | 1.100 ms | 158 ms | ✓ |
| 20 | 1.814 ms | 464 ms | ✗ (sin cumplir) |

Error rate 0% en todos los escenarios. El SLO no se cumple a 20
concurrentes en esta VM de 1,5 CPU (el mock también se degrada:
p95 ~141 ms a 20 sin gateway — contención de CPU, no defecto del
gateway). Queda como umbral medido, no como promesa.
