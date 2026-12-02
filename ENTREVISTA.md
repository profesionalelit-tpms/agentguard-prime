# ENTREVISTA — AgentGuard Prime

30 preguntas y respuestas técnicas que un entrevistador senior haría
sobre este proyecto, con respuestas honestas y concretas. Los números
son los medidos en el laboratorio (VM compartida de 1,5 CPU, sin
Docker): suite completa **989 passed, 5 skipped, 11 xfailed, 0
failed**, cobertura **85,87%** (las fuentes de la Fase 10/11 citan
86% sobre `gateway/`; la diferencia es redondeo de la medición);
suite de ataques **50 bloqueados de 61**. Nada de lo aquí escrito
es una promesa de producción: lo no validado se dice como tal.

## Arquitectura

### 1. ¿Qué es AgentGuard Prime en una frase, y por qué no es solo "otro gateway MCP"?

Es un plano de control de seguridad para agentes de IA (gateway que
decide, sandbox que ejecuta y auditoría que registra) unido a un
núcleo retail real y a un SaaS multi-tenant, para demostrar que el
sistema aguanta carga y fallos de verdad, no solo en laboratorio.
El referente a superar es MCP Guardian v4.1.8: 100% abierto, en
Python, multi-tenant desde el diseño y con dominio real detrás.
Ref.: `README.md`, ADR-0006.

### 2. ¿Cuál es el camino completo de una llamada `tools/call` por el gateway?

Autenticación (JWT Ed25519, tenant del JWT) → rate limit por agente
y por tenant → pin-check de la definición registrada (capa 0) →
política YAML (deny/aprobación) → ReBAC OpenFGA → detección en
capas (regex → esquema → secretos → clasificador) → sandbox →
escaneo y enmascarado del resultado → registro en el ledger de
auditoría y facturación solo si se ejecutó. Todo pasa por el
gateway: ningún agente toca una herramienta directamente.
Ref.: `README.md`, `gateway/main.py`.

### 3. ¿Qué protege el pin-check y por qué va antes que la política?

El pin-check compara byte a byte la definición de la herramienta
que anuncia el servidor MCP con la registrada en el gateway; si
cambia (tool poisoning o rug-pull), se rechaza con `-32602` sin
ejecutar. Va antes que todo porque una definición envenenada
puede mentir sobre lo que la herramienta hace, y ninguna política
puede decidir bien sobre una herramienta que no es la que cree.
Ref.: `gateway/registry.py`, ADR-0018, `docs/ATAQUES.md` (rug-pull 5/5).

### 4. ¿Cómo funciona el sandbox y qué aislamiento da de verdad?

Un contenedor efímero por llamada aprobada (`DockerRuntime`):
`--user 10001:10001`, `--read-only` con `--tmpfs /work`,
`--cap-drop=ALL`, `--pids-limit 64`, seccomp por defecto,
`--network none` salvo egress por allowlist, timeout con
`docker kill`, gVisor opcional con `--runtime=runsc` sin fallback
silencioso a runc. El runner tiene jail de rutas en `/work` y nunca
corre en el proceso del gateway. Ref.: ADR-0025, ADR-0026, ADR-0027.

### 5. ¿Qué es `FakeRuntime` y por qué no debe confundirse con aislamiento real?

Es el runtime de laboratorio sin Docker: ejecuta el runner como
subproceso local en un tempdir, sin contenedor, sin seccomp, sin
cgroups y heredando la red y el entorno del host. El gateway avisa
en el log al arrancar con él. Toda la verificación de este entorno
se hizo con `FakeRuntime`; el aislamiento real solo está verificado
a nivel de comando construido, no en ejecución contra un daemon.
Ref.: `README.md`, `docs/FALLOS-CONOCIDOS.md`, huecos H-5/H-6.

### 6. ¿Qué decisiones quedan en el ledger de auditoría y cómo se verifica?

Cada decisión del gateway (auth, política, aprobaciones, sandbox,
modo, detección, facturación) se appendea a un JSONL por tenant
con `seq` sin huecos, `prev_hash` y `hash` SHA-256 canónico, más
una firma Ed25519 por lote de 10 entradas. Se verifica con
`python -m gateway.audit verify <tenant>`, que devuelve `OK`,
`PARTIAL`, `FAIL` o `INCOMPLETE` (ver pregunta 22).
Ref.: `gateway/audit/`, ADR-0028–ADR-0032.

### 7. ¿Cómo funciona el núcleo retail y por qué hay un dominio real en un proyecto de seguridad?

Pedidos, stock y envíos como eventos (event sourcing, outbox
transaccional, inbox, bus NATS JetStream con `InMemoryBus` como
stand-in y saga orquestada durable de 5 pasos con compensaciones
LIFO). El dominio real demuestra que el plano de control aguanta
carga, caídas y reintentos: un gateway que solo bloquea `echo`
no prueba nada sobre dinero, stock ni estados a medias.
Ref.: `retail/`, ADR-0036–ADR-0039.

### 8. ¿Cómo se evita cobrar dos veces el mismo pedido?

Tres capas: el `idempotency_key` del pedido deriva en un solo
`order_id` (misma clave → mismo pedido, sin duplicar); el paso
`charge` comprueba el estado antes de actuar (si ya está `paid`,
no hace nada) y appendea con clave determinista única
(`order:<id>:payment`); y el gateway tiene su propio
`Idempotency-Key` por llamada. Las pruebas de propiedades con
Hypothesis verifican un solo `PaymentReceived` para cualquier
items y cualquier clave. Ref.: ADR-0039, `docs/THREAT_MODEL.md` (R11).

### 9. ¿Cómo se aísla un tenant de otro? ¿En cuántas capas?

En tres: RLS FORZADA en las 5 tablas de Postgres con rol de
aplicación sin privilegios (ADR-0040); guarda del store SQLite,
espejo en Python de la RLS, que rechaza eventos de otro tenant
(ADR-0040); y middleware del gateway que fija el tenant del JWT
en `contextvars` y devuelve 403 si el tenant del cuerpo difiere
(ADR-0041). Encima, RBAC owner/admin/member (ADR-0042) y ReBAC
con OpenFGA en proceso (ADR-0043). Ref.: `docs/THREAT_MODEL.md` (R5, R14, R16).

### 10. ¿Qué encontró la suite de ataques de aislamiento de la Fase 8 y qué se cerró?

Encontró dos huecos reales: `GET /approvals` listaba aprobaciones
de otros tenants a un admin, y el tenant se perdía en el límite
del sandbox, así que retail-mcp servía pedidos de otro tenant.
Se cerraron filtrando siempre al tenant del JWT y propagando el
tenant en el payload del sandbox y como header `X-Retail-Tenant`
(retail-mcp solo sirve a su propio tenant, 401 si difiere).
Ref.: ADR-0046, `tests/test_isolation_attacks.py` (33 tests).

### 11. ¿Cómo se factura el uso y qué pasa con una llamada denegada?

Ledger local append-only (`usage_ledger`, SQLite; mismo esquema
en Postgres en producción) con idempotencia por `idempotency_key`,
precios congelados por fila y correcciones como filas negativas
nuevas. Solo se factura lo ejecutado: el `tool_call` se genera
tras la ejecución confirmada, así que una llamada denegada en el
sandbox deja 0 céntimos. Mock de Stripe Billing Meters en
laboratorio, sin dinero real; `sync_unsynced` + `reconcile` cada
hora. Ref.: ADR-0044, `gateway/billing/`.

### 12. ¿Qué observabilidad hay y qué está degradado a no-op?

Trazas OpenTelemetry con el mismo trace-id que el header
`X-Trace-Id` de punta a punta, 11 métricas Prometheus canónicas
en `GET /metrics`, logs JSON y 4 dashboards Grafana + 4 alertas.
Si no hay exportador OTLP o el SDK no está instalado, la
instrumentación degrada a no-op sin romper el gateway. Pendiente
de validar con Docker: que el exportador entrega spans a
otel-lgtm y que Grafana carga dashboards y alertas.
Ref.: ADR-0049, ADR-0050, `docs/RUNBOOK-OBSERVABILIDAD.md`.

## Decisiones y trade-offs

### 13. ¿Por qué las políticas se escriben en YAML si el motor es OPA/Rego?

Porque el YAML es legible y revisable en Git por personas, y el
mismo YAML compila a Rego (`python -m gateway.policies.cli`).
En el laboratorio, sin Docker ni OPA, el gateway evalúa con un
evaluador Python espejo de Rego con la misma semántica
(ADR-0022). El coste es mantener dos evaluadores sincronizados;
el beneficio, que el laboratorio corre sin sidecar. El sidecar
OPA del compose no se ha validado ni lo consume el gateway.
Ref.: ADR-0004, ADR-0022.

### 14. ¿Por qué SQLite como stand-in de PostgreSQL en retail, y qué se pierde?

Porque el laboratorio no tiene Docker ni Postgres, y el mismo
esquema existe en `retail/schema_postgres.sql` para producción
(ADR-0036). Se pierde la validación real: el DDL de RLS forzada
solo se verifica como texto, no contra un motor, y el relay usa
el bus en memoria en vez de NATS JetStream. Ningún servicio se
conecta aún a ese Postgres ni a ese NATS aunque el compose los
levante. Ref.: ADR-0036, ADR-0038, `docs/FALLOS-CONOCIDOS.md`.

### 15. ¿Por qué saga orquestada y no coreografía?

Porque el checkout (reserva → cobro → confirmación → envío →
aviso) necesita un responsable único del estado: el orquestador
persiste el estado antes de cada paso, compensa en orden inverso
(LIFO) y `resume_all()` retoma tras una caída sin repetir pasos.
Con coreografía, cada servicio reaccionaría a eventos sin nadie
que supiera en qué punto quedó el pedido ni quién compensa qué.
El precio es un componente con estado y cuatro estados terminales
explícitos (`completed`, `compensated`, `failed`,
`needs_manual_review`). Ref.: ADR-0039, `retail/saga.py`.

### 16. ¿Por qué la auditoría es fail-open si el resto del sistema es fail-closed?

Es una excepción deliberada a ADR-0016, documentada en ADR-0032:
si un fallo de auditoría convirtiera una llamada permitida en un
500, un atacante podría denegar el servicio llenando o rompiendo
el disco de auditoría. La petición sigue, la decisión queda en
memoria y en el log, y la pérdida se detecta como hueco al
verificar la cadena. La disponibilidad del servicio pesa más que
la completitud del registro, y la pérdida queda visible.
Ref.: ADR-0032, `docs/RUNBOOK.md` §7.1.

### 17. ¿Por qué la detección también es fail-open si el escaneo falla?

Por la misma razón (ADR-0033): si el paquete de detección no es
importable o el escaneo lanza una excepción, la llamada se ejecuta
sin escanear con un aviso en el log. El bloqueo fail-closed queda
en pin, política y sandbox. Es un riesgo aceptado y documentado:
la última línea de defensa es pin + política + sandbox, no el
detector. Además existe el kill-switch `AGENTGUARD_DETECTION=0`,
que salta la detección entera y solo deja `detection_disabled`
en el log. Ref.: ADR-0033, `docs/THREAT_MODEL.md` (R2).

### 18. ¿Qué pasa si falla la escritura de auditoría?

La petición sigue su curso (fail-open, pregunta 16) y la decisión
queda en memoria y en el log, con la métrica
`agentguard_audit_failures_total` y una alerta crítica. Las
entradas perdidas no se recuperan: al verificar, la cadena muestra
un hueco en la secuencia y el verificador da `FAIL` en ese punto.
No se edita el archivo para "arreglarlo": se preserva una copia,
se acota el daño con el verificador y se avisa a seguridad.
Causa habitual: disco lleno o permisos en `./audit-data/`.
Ref.: ADR-0032, `docs/RUNBOOK.md` §7.1.

### 19. ¿Por qué el clasificador de IA nunca bloquea solo?

Porque es un modelo probabilístico con falsos positivos y falsos
negativos que no se pueden auditar patrón a patrón, a diferencia
de los 51 regex y los 53 patrones de secretos, que son
deterministas y revisables. Es siempre advisory (umbral 0.9) y
está apagado por defecto: solo se activa si
`AGENTGUARD_CLASSIFIER_PATH` apunta a una ruta existente y hay un
loader registrado; no hay loader por defecto, no se descarga
ningún modelo y no se usa la nube. Sin modelo configurado, la
capa 4 no existe. Ref.: ADR-0034, `gateway/detection/`.

### 20. ¿Por qué la aprobación humana no salta la detección?

Porque son dos decisiones distintas: la aprobación es de
política (un humano autoriza ejecutar esa herramienta) y la
detección es de contenido (el texto puede llevar una inyección
aunque la herramienta esté autorizada). Una llamada aprobada con
inyección se bloquea por detección (`-32005`) antes de llegar al
ligue de argumentos. Además la aprobación está ligada a los
argumentos canónicos aprobados (`arguments_match`): reenviarla
con otros argumentos se rechaza con `-32602` sin ejecutar.
Ref.: ADR-0053 (hueco H-A3/H-3, el más grave, corregido en Fase 10).

## Las preguntas difíciles

### 21. ¿Por qué el sistema no es 100% seguro?

Porque ninguna capa bloquea al 100% y prometerlo sería mentira:
el regex solo caza ataques conocidos con otra redacción, el
esquema valida la forma no la intención, los patrones de secretos
no cazan un secreto transformado (base64, partido en dos), la
entropía de Shannon es solo un aviso que nunca bloquea y el
clasificador es advisory y apagado por defecto. La suite propia
mide 50 de 61 ataques bloqueados; el resto es daño limitado, no
eliminado: least privilege, aprobación humana, sandbox y
compensación de saga. Ref.: `docs/THREAT_MODEL.md` (R2), ADR-0052.

### 22. ¿Qué pasa si el atacante es el operador que controla el servidor?

Puede reescribir toda la cadena de auditoría desde el génesis y
firmarla de nuevo con la clave del tenant: la cadena recomputa
bien y el verificador no lo nota. Por eso el mejor resultado sin
anclaje es `PARTIAL`, nunca `OK`: "garantía solo local, protege
contra terceros, NO contra el operador". La única defensa real es
el anclaje Rekor (hashes de lote en un registro público que no se
puede reescribir), hoy apagado por defecto. Y quien roba la clave
de firma de un tenant puede reescribir su cadena igual que el
operador. Ref.: ADR-0031, `docs/THREAT_MODEL.md` (R10).

### 23. ¿Por qué no se publica la tasa de detección de AgentDojo?

Porque no se midió. AgentDojo 0.1.35 sí se instala en el
laboratorio, pero hacen falta dos cosas que no hay: un modelo LLM
con clave de API (`OPENAI_API_KEY`, `ANTHROPIC_API_KEY` o
equivalente) y una suite propia para este gateway, porque las
suites que trae (`banking`, `workspace`) son entornos ajenos que
no apuntan a este gateway MCP. Publicar una cifra sin modelo, sin
suite y sin muestra sería inventarla. El procedimiento exacto para
medirla está escrito en `docs/ATAQUES.md` para la fase que lo
retome. Ref.: ADR-0052 §3.

### 24. ¿Por qué no se cumple el SLO a 20 concurrentes en el laboratorio?

El SLO es p95 < 200 ms; a 20 concurrentes el gateway mide p95
464 ms (16 ms a 1, 82 ms a 5, 158 ms a 10), con 0% de errores.
La causa raíz ya se corrigió en Fase 10 (cliente HTTP nuevo por
llamada + ledger que releía el fichero entero, ADR-0051) y el
throughput ya no colapsa (~75–93 rps de 5 a 20 concurrentes),
pero el mock-mcp solo, sin gateway, ya llega a p95 ~141 ms a 20:
es contención de CPU de una VM compartida de 1,5 CPU, no un
defecto del gateway. El umbral no se baja a 10 para pasar: queda
como umbral medido, no como promesa, y hay que re-medir en una
máquina con más CPU. Ref.: `load/RESULTADOS-FASE-10.md`, ADR-0051, ADR-0052.

### 25. ¿Qué significa que 11 ataques queden en xfail y por qué es honesto dejarlos así?

Significa que 11 tests afirman el resultado esperado y el sistema
devuelve otra cosa, y se marcan con `@pytest.mark.xfail(strict=True)`
para que la CI esté en verde con la deuda dentro: 989 passed, 11
xfailed, 5 skipped. Es honesto porque el fallo sigue visible y
documentado (severidad y motivo en `docs/ATAQUES.md` y ADR-0053),
y porque con `strict=True` un XPASS —un test de deuda que pasa a
verde— falla el build y obliga a investigar si el hueco se cerró
de verdad o si el test dejó de detectarlo. Borrarlos sería esconder
la deuda; dejar la CI en rojo permanente sería dejar de ver las
regresiones nuevas. Ref.: ADR-0055, ADR-0053.

### 26. ¿Cuáles son los 11 huecos de deuda y cuál es el primero del roadmap?

Dos altos: inyección multi-turno sin correlación (H-A2) y
exfiltración lenta sin acumulación (H-A7), que exigen detección
con estado; y el emisor de laboratorio que acuña `owner` sin
autenticación (H-2, solo-lab, riesgo de despliegue). El resto:
bypass por base64 (H-A4), resource binding sin aplicar (H-4),
fuga de entorno y binarios del host en `FakeRuntime` (H-5/H-6,
solo modelo), sin revocación de tokens (H-7), sin límite de
cuerpo con detección off (H-8) y outbox sin backoff ni expiración
del reclamo (H-9/H-10). El roadmap decidido por Ronny empieza
por H-7 (revocación), luego H-8, luego detección con estado
(H-A2/H-A7/H-A4) y fiabilidad del outbox (H-9/H-10).
Ref.: `docs/FALLOS-CONOCIDOS.md`, ADR-0053.

### 27. ¿Qué se corrigió en el cierre de la Fase 10 y cuál fue el hueco más grave?

Se corrigieron 6 huecos (7 tests): el más grave, H-A3/H-3
(crítica), la aprobación que no ligaba argumentos —se podía
aprobar `read_file` sobre un archivo y ejecutarla sobre otro—;
además H-1 (`/policies/reload` sin comprobar rol), H-A6
(secretos en mensajes de error), H-A1 (inyección indirecta en
resultado descartada), H-A5 (bypass unicode de ancho cero) y
H-A8 (DNI peruano sin patrón PII). La superficie documentada
bajó de 18 a 11 huecos. Ref.: ADR-0053, `docs/ATAQUES.md`.

## Qué no se validó, qué deuda queda, números reales

### 28. ¿Qué no se ha validado todavía y qué habría que hacer en una máquina con Docker?

`docker compose up --build` completo con el sandbox activo; el
`DockerRuntime` real contra un daemon (sin root, solo lectura
salvo `/work`, sin red, límites de CPU/memoria/PIDs, timeout);
gVisor con runsc y fallo claro sin runsc; egress con proxy;
la imagen del gateway con el CLI de Docker contra el socket
montado; el DDL de Postgres con RLS contra un Postgres real;
el sidecar OpenFGA (crear el store y cargar `model.fga` vía
API); el sidecar OPA; NATS JetStream con el relay publicando;
y que otel-lgtm recibe spans y Grafana carga dashboards y
alertas. También: latencia con `AGENTGUARD_SANDBOX=1` y con
Postgres/NATS reales, y `uvicorn --workers N` (hoy imposible sin
un store compartido para rate limiting e idempotencia, que viven
en memoria del proceso). Ref.: `README.md`, `docs/FALLOS-CONOCIDOS.md`.

### 29. ¿Qué deuda de dependencias y de CI queda abierta en la Fase 12?

La de `pyjwt` quedó **cerrada** en la Fase 12 (ADR-0056):
subió de **2.10.1 a 2.15.1** en `gateway/requirements.txt` y
pip-audit ya no encuentra nada ("No known vulnerabilities
found"). Los 22 hallazgos que tenía 2.10.1 (PYSEC-2025-183,
PYSEC-2026-120, PYSEC-2026-175/176/177/178/179,
PYSEC-2026-4140/4141/4144/4145/4147/4148/4149/4152/4183,
GHSA-pxh4-856f-4h89) quedan cerrados como contexto del hallazgo.
La suite completa sigue en 989 passed, 5 skipped, 11 xfailed, 0
failed, cobertura 85,87%, y `ruff check` limpio. En el cierre de
la Fase 12 (ADR-0057) se quitó el `continue-on-error: true` del
job de pip-audit en `.github/workflows/ci.yml`, así que el
escaneo vuelve a bloquear el merge: el job escanea exactamente
los dos archivos ya verificados limpios en local
(`gateway/requirements.txt` y `requirements-dev.txt`). Queda
abierto: la firma con cosign/Sigstore, desactivada (`if: false`)
hasta que haya un flujo de release. Ref.: `.github/workflows/ci.yml`, ADR-0054,
ADR-0056, ADR-0057.

### 30. ¿Qué números puede defender este proyecto delante de un entrevistador y cuáles no?

Puede defender: 989 passed, 5 skipped, 11 xfailed, 0 failed,
cobertura 85,87%; 50 de 61 ataques bloqueados en 7 categorías
con los 11 restantes como deuda documentada; p95 del gateway
16/82/158/464 ms a 1/5/10/20 concurrentes con 0% de errores;
detección con 51 patrones regex y 53 de secretos/PII; 731 tests
al cierre de la Fase 7 y 925 al de la Fase 9. No puede defender:
ninguna tasa de detección AgentDojo (no medida), ningún SLO a
20 concurrentes (no cumplido en este laboratorio), ningún
aislamiento real de sandbox (solo `FakeRuntime` verificado),
ninguna RLS contra Postgres real ni ningún `docker compose up`
(pendientes de una máquina con Docker). Ref.: ADR-0052,
`docs/ATAQUES.md`, `load/RESULTADOS-FASE-10.md`,
`docs/FALLOS-CONOCIDOS.md`.
