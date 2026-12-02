# ADR-0053: Disposición de huecos de la suite de ataques — qué se corrigió, qué quedó como deuda y por qué

- **Estado:** Aceptado (Fase 10, 2026-12-02)
- **Fecha:** 2026-12-02
- **Fase:** 10 (ataques + carga)

## Contexto

La suite de ataques de la Fase 10 (61 tests: 21 en
`tests/test_attacks_injection_exfiltration.py`, 40 en
`tests/test_attacks_escalation_sandbox_replay_dos.py`) encontró 18
huecos, con un duplicado (H-A3 = H-3, la aprobación sin ligue de
argumentos, probado en ambas suites). Al cierre del trabajador de
rendimiento la suite completa estaba en 982 passed, 5 skipped, 18
failed — los 18 eran los huecos documentados a propósito.

El cierre tenía que decidir, hueco por hueco, qué se corrige ahora
(crítico y barato, verificable con los tests ya escritos) y qué
queda como deuda conocida (con severidad y motivo), sin dejar nada
a medias y sin inventar coberturas. El detalle por hueco está en
`docs/ATAQUES.md`; este ADR registra la decisión.

## Decisión

### 1. Corregidos en el cierre (6 huecos distintos, 7 tests)

| Hueco | Severidad | Arreglo |
|---|---|---|
| H-A3 / H-3 — aprobación no liga argumentos | Crítica | `approvals.arguments_match` (JSON canónico con claves ordenadas) en `gateway/main.py`. La comprobación va DESPUÉS de la detección (g1b), no en la rama X-Approval-Id: así una llamada aprobada con inyección se reporta como detección (-32005) y una benigna con otros argumentos como -32602, sin ejecutar en ningún caso. La aprobación se sigue marcando ejecutada en la rama (un solo uso, contrato existente: `test_llamada_aprobada_tambien_se_escanea` exige `approval_executed` aunque la detección bloquee). |
| H-1 — `POST /policies/reload` sin comprobar rol | Alta | Exige admin/owner (`_is_admin`); member → 403. Revisados `/policies/simulate` (ya fuerza el tenant del JWT, solo lectura del propio tenant) y `/policies/mode` (POST ya exigía admin del mismo tenant, GET ya era 403 cruzado): sin cambios. Los 4 tests viejos de reload que usaban token member pasan a headers de admin (codificaban el comportamiento inseguro). |
| H-A6 — secretos en mensajes de error | Alta | Enmascarado en cuatro puntos: `_scan_tool_result` escanea y enmascara el mensaje de `error` (antes solo `result`); handlers `_SandboxFailed`/`_SandboxBlocked`; `_rpc_error` (todos los mensajes de error); `observe.record_decision` y `audit_append` (defensa en profundidad: ni ledger ni log guardan un secreto en claro). |
| H-A1 — inyección indirecta en resultado descartada | Alta | `_scan_tool_result` registra TODOS los hallazgos (antes solo capa `secrets`) y en enforce bloquea el resultado con -32005 igual que en los argumentos; en observe registra y devuelve enmascarado. |
| H-A5 — bypass unicode de ancho cero | Media | `engine.normalize_for_scan`: NFKC + caracteres invisibles (U+200B/U+200C/U+200D/U+2060/U+FEFF/U+180E) a espacio, antes de escanear en `scan_call` y `scan_text`. Solo afecta al texto escaneado. |
| H-A8 — DNI peruano sin patrón PII | Media | Patrón `SEC-DNI-PE` (`DNI` + 8 dígitos → `[REDACTED:DNI]`). Solo con la palabra "DNI": 8 dígitos sueltos son demasiado genéricos y darían falsos positivos. |

Verificación: tras los arreglos, las dos suites quedan en 50
passed / 11 failed y la suite completa en **989 passed, 5
skipped, 11 failed** (cobertura 86% sobre `gateway/`). Los 11
fallos restantes son exactamente la deuda de abajo — ningún otro
test cambió de estado.

### 2. Deuda conocida (11 huecos, sin corregir)

| Hueco | Severidad | Por qué queda como deuda |
|---|---|---|
| H-A2 — multi-turno sin correlación | Alta | Exige un componente nuevo con estado entre llamadas (ventana por agente/tenant, ensamblado, escaneo del ensamblado) y gestión de falsos positivos por acumulación de texto benigno. No es un arreglo puntual. |
| H-A4 — bypass base64 | Media | Decodificar blobs y escanear es mejora futura (detectar blobs con confianza, decodificados no UTF-8, coste por petición). La capa de secretos ya lo marca como aviso de alta entropía. |
| H-A7 — exfiltración lenta sin acumulación | Alta | Mismo componente con estado que H-A2. Sin él no hay arreglo barato sin falsos positivos. |
| H-2 — emisor lab acuña owner sin auth | Alta (solo-lab) | Por diseño del laboratorio. El riesgo es desplegarlo así; en producción el emisor debe exigir credenciales de operador o no existir. |
| H-4 — resource binding no aplicado | Baja | El binding existe en `tokens.py` pero el gateway nunca pasa `expected_resource`. El token sigue siendo EdDSA válido de TTL corto (15 min). Arreglo futuro: pasarlo en la puerta del gateway. |
| H-5 / H-6 — fuga de entorno / binarios del host en FakeRuntime | Media (solo modelo) | Limitaciones del modelo fake, no del `DockerRuntime` real (inspeccionado: el contenedor solo recibe por `-e` credenciales y `RETAIL_MCP_URL`). |
| H-7 — sin revocación de tokens | Media | Exige store de revocación (denylist de `jti` con TTL) y comprobarlo en cada `verify_token`. Mitigado por el TTL de 15 min. |
| H-8 — sin límite de cuerpo con detección off | Media | La capa de esquema es la única que limita el tamaño. Arreglo futuro: límite en el middleware/Starlette, independiente del kill-switch. |
| H-9 — outbox sin backoff/dead-letter | Media | Exige backoff exponencial + contador de intentos + dead-letter tras N fallos. |
| H-10 — reclamos outbox sin expiración | Media | Exige expiración del reclamo (`claimed_at` + timeout) o reaper. |

### 3. Reglas que se fijan con este cierre

- **Un hueco que no se puede corregir barato no se deja a
  medias:** se revierte y se registra como deuda con su motivo.
  Ninguno de los 6 corregidos quedó parcial.
- **La aprobación es por llamada concreta, no por herramienta:**
  a partir de ahora, cualquier camino que reenvíe una aprobación
  debe pasar por `arguments_match` después de la detección.
- **Ningún secreto en claro en ningún registro:** el enmascarado
  ya no es solo del resultado — es de errores, motivos de
  decisión, log y ledger (`observe` lo garantiza por defecto).
- **La tasa AgentDojo no existe hasta que se mide:** queda como
  NO MEDIDA con procedimiento escrito (ADR-0052 §3), nunca como
  cifra estimada.
- **Los 11 tests en rojo son deuda, no ruido:** si uno pasa a
  verde sin un cambio documentado, es sospechoso.

## Consecuencias

- La superficie de ataque documentada baja de 18 a 11 huecos;
  el más grave (H-A3/H-3) está cerrado.
- La deuda tiene dueño implícito: H-A2/H-A7 (detección con
  estado), H-7/H-8 (endurecimiento del gateway), H-9/H-10
  (fiabilidad del outbox) son los candidatos naturales para la
  siguiente fase de endurecimiento; H-2/H-5/H-6 son
  documentación de despliegue y de modelo, no código.
- El cierre no avanza a la Fase 11: CI/CD, SBOM y firma quedan
  fuera, como ordena el encargo.
