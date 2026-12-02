# THREAT_MODEL.md — Esbozo inicial (Fase 1)

> **Estado:** esbozo. El documento completo (STRIDE por componente,
> diagramas de flujo de datos, inventario de activos y matriz de
> riesgos con severidad) se escribe en fases posteriores. Este esbozo
> recoge los 5 riesgos mayores identificados por la investigación de
> referencias mundiales, para que las fases siguientes diseñen contra
> ellos desde el principio.
>
> **Actualización Fase 4 (2026-12-02):** el sandbox se implementó
> (ADR-0025, ADR-0026, ADR-0027) y se añaden los riesgos R7, R8 y
> R9. El riesgo R3 (escape sin KVM) sigue vigente: su riesgo
> residual es el kernel compartido, ya documentado, y gVisor solo
> lo reduce, no lo elimina. Los riesgos R1–R6 se mantienen.
>
> **Actualización Fase 5 (2026-12-02):** la auditoría encadenada
> por hash se implementó (ADR-0028, ADR-0029, ADR-0030, ADR-0031,
> ADR-0032): ledger por tenant, firma Ed25519 por lotes, anclaje
> Rekor apagado por defecto y verificador CLI. Se añade el riesgo
> R10 (compromiso de la clave de firma de auditoría). La cláusula
> de honestidad de ADR-0005 sigue vigente: sin anclaje externo, la
> cadena no protege contra el propio operador.
>
> **Actualización Fase 6 (2026-12-02):** la detección en capas se
> implementó (ADR-0033, ADR-0034, ADR-0035): 51 patrones regex,
> validación de esquema, 52 patrones de secretos/PII + entropía de
> Shannon, clasificador local opcional apagado por defecto; error
> JSON-RPC `-32005`; escaneo y enmascarado de resultados. Se
> actualiza el riesgo R2 con la cobertura real y sus límites
> honestos: ninguna capa bloquea al 100%, el clasificador es
> advisory, la entropía sola no bloquea y la detección es
> fail-open si el escaneo falla (con kill-switch explícito).
>
> **Actualización Fase 7 (2026-12-02):** el núcleo retail se
> implementó (ADR-0036, ADR-0037, ADR-0038, ADR-0039): event
> sourcing sobre SQLite con el DDL de PostgreSQL como referencia,
> outbox transaccional + inbox, bus NATS JetStream con
> `InMemoryBus` como stand-in y saga orquestada durable con
> recuperación tras caída. Se añaden los riesgos R11, R12, R13,
> R14 y R15. El riesgo R4 (consistencia eventual) se actualiza
> con lo que la Fase 7 demuestra y lo que deja pendiente: la
> entrega es at-least-once con deduplicación y las compensaciones
> a medias quedan en estados terminales explícitos, pero el fallo
> de envío deja trabajo manual (R13) y el outbox sin relay crece
> en silencio (R12).
>
> **Actualización Fase 10 (2026-12-02):** la suite de ataques se
> ejecutó y se cerró (ADR-0052, ADR-0053, `docs/ATAQUES.md`):
> 61 ataques en 7 categorías, **50 bloqueados**; se corrigieron 6
> huecos (el más grave, H-A3/H-3, la aprobación sin ligue de
> argumentos) y quedan 11 como deuda conocida. Se añaden los
> riesgos R17 (detección sin estado) y R18 (fiabilidad del outbox).
> El riesgo R2 se actualiza con la cobertura real medida y R12 con
> H-9/H-10. La tasa de detección con AgentDojo sigue **NO MEDIDA**:
> el paquete se instala en el laboratorio, pero no hay modelo con
> clave de API ni suite propia para este gateway; el procedimiento
> exacto para medirla está en `docs/ATAQUES.md`.
>
> **Actualización Fase 8 (2026-12-02):** el multi-tenant fuerte se
> implementó (ADR-0040, ADR-0041, ADR-0042, ADR-0043, ADR-0044) y
> se cerró con una suite de ataques (`tests/test_isolation_attacks.py`,
> 33 tests, ADR-0046). El riesgo R14 se actualiza: la RLS forzada,
> el guarda del store y el middleware ya mitigan la fuga por
> eventos, pero la validación con Postgres real sigue pendiente y
> el bus sin ACL por tenant sigue siendo residual. El riesgo R15
> queda resuelto (ADR-0045, verificado en el cierre). Se añade el
> riesgo R16 (fuga entre tenants por los caminos que la RLS no
> cubre: listado de aprobaciones, tenant perdido hacia retail-mcp
> y outbox), con sus tres capas de mitigación.


Referencias: OWASP MCP Top 10 (MCP03 tool poisoning, MCP08 falta de
auditoría), OWASP Top 10 for Agentic (ASI01 goal hijack, ASI02 tool
misuse, ASI05 unexpected code execution), NSA "MCP: Security Design
Considerations" (may 2026) y guía Five Eyes, Invariant Labs
(mcp-scan, AgentDojo), Tracelane audit ledger.

## Activos (resumen)

- Decisiones del gateway (permitir/denegar) y su registro de auditoría.
- Credenciales y tokens de agentes y de herramientas.
- Datos de cada tenant (pedidos, stock, datos de clientes).
- El propio plano de control: si cae el gateway, cae la seguridad.

## Los 5 riesgos mayores

### R1. Gateway como cuello de botella / punto único de fallo

- **Descripción:** todo el tráfico pasa por el gateway; si es lento,
  todo es lento; si cae, nada funciona (o peor: algo pasa sin control).
- **Mitigaciones:** gateway sin estado y replicable (varias réplicas
  detrás del mismo compose); caché de decisiones OPA con TTL corto;
  la detección ejecuta todas sus capas sin short-circuit interno
  (ADR-0033: deliberado en esta fase para ver qué dispara cada capa;
  las capas son cómputo local barato y el short-circuit queda como
  optimización futura cuando haya una capa cara); medir p50/p95/p99
  **con y sin gateway** y publicar los números (ADR-0002, ADR-0014).
- **Residual:** la latencia añadida existe siempre; se gestiona con
  datos, no con promesas.
- **ADR:** ADR-0002, ADR-0014, ADR-0016.

### R2. Inyección de prompt no bloqueable al 100%

- **Descripción:** ningún detector caza todos los ataques de inyección
  (en la petición del usuario, en un documento o en el resultado de
  una herramienta). Prometer un 100% de bloqueo sería mentira.
- **Mitigaciones:** defensa en profundidad en capas (ADR-0018),
  implementada en la Fase 6 (ADR-0033, ADR-0034, ADR-0035): pin-check
  como capa 0 (definición cambiada → `-32602` antes de la detección);
  regex con 51 patrones (inyección, jailbreak, exfiltración, comandos,
  tool poisoning) diseñados contra falsos positivos (exigen el objeto
  o el contexto que hace maliciosa la frase; casos en
  `docs/FALSE_POSITIVES.md`); validación de esquema contra el
  `inputSchema` registrado; 53 patrones de secretos/PII con
  enmascarado `[REDACTED:<TIPO>]` en hallazgos, logs, ledger y
  resultados devueltos (la respuesta guardada en idempotencia es la
  enmascarada); clasificador local opcional, siempre advisory y
  apagado por defecto. En `enforce` un hallazgo bloqueante devuelve
  `-32005` sin ejecutar; en `observe` se registra y se ejecuta. La
  aprobación humana (`X-Approval-Id`) no salta la detección. Además:
  least privilege (el agente solo puede lo mínimo, ADR-0004,
  ADR-0007); aprobación humana en escrituras sensibles; sandbox sin
  credenciales (ADR-0011); compensación de saga si algo sale mal
  (ADR-0010). Medir la tasa de bloqueo con AgentDojo y **publicarla**;
  nunca prometer el 100%.
- **Residual:** siempre quedará un porcentaje de ataques que pasan;
  el daño se limita, no se elimina. Con honestidad, capa por capa:
  el regex solo caza ataques conocidos (una variante nueva con otra
  redacción pasa; los 51 patrones son un punto de partida, no una
  lista cerrada); el esquema solo valida la forma, no la intención
  (una inyección con la forma correcta pasa la capa 2); los patrones
  de secretos solo cazan formatos conocidos (un secreto transformado
  — base64, partido en dos — no lo caza ningún patrón, igual que la
  redacción del sandbox en R9); la entropía de Shannon es solo un
  aviso con confianza 0.6 y **nunca bloquea** (no distingue un
  secreto de una cadena aleatoria legítima); el clasificador es
  **advisory** (nunca bloquea solo) y por defecto está **apagado**,
  así que sin modelo configurado la capa 4 no existe. Hay falsos
  positivos (un patrón que dispara con texto legítimo bloquea
  trabajo real en `enforce`) y falsos negativos (todo lo que ninguna
  capa reconoce pasa); el modo `observe` existe para medir los
  primeros antes de bloquear, pero la tasa real de bloqueo no se ha
  medido todavía con un agente LLM: **el benchmark AgentDojo sigue
  pendiente (NO MEDIDO, ADR-0052 §3)** y no hay ningún número de
  eficacia publicado. Lo que SÍ se midió en la Fase 10 es la suite
  propia de ataques (`docs/ATAQUES.md`): **50 de 61 ataques
  bloqueados** (inyección 10/12, exfiltración 8/9, escalada 10/12,
  sandbox 5/7, rug-pull 5/5, replay 5/6, DoS 5/8). Los 11 que
  pasan son conocidos y documentados: inyección multi-turno y
  exfiltración lenta (sin correlación entre llamadas, R17), bypass
  por base64 (sin capa de decodificación), emisor lab sin auth
  (H-2, solo-lab), resource binding sin aplicar (H-4), revocación
  inexistente (H-7, mitigada por TTL de 15 min), sin límite de
  cuerpo con detección off (H-8) y outbox sin backoff ni expiración
  de reclamo (H-9/H-10, R18). Además, la detección es
  **fail-open** si el escaneo falla o el paquete falta (ADR-0033):
  la llamada se ejecuta sin escanear con solo un warning en el log;
  y el kill-switch `AGENTGUARD_DETECTION=0` la desactiva entera.
  La última línea de defensa sigue siendo pin + política + sandbox,
  no el detector.
- **ADR:** ADR-0018, ADR-0004, ADR-0007, ADR-0011, ADR-0012,
  ADR-0033, ADR-0034, ADR-0035, ADR-0052, ADR-0053.

### R3. Escape de sandbox sin KVM

- **Descripción:** sin KVM (Firecracker no disponible), el sandbox
  comparte el kernel del host con el resto del sistema. Un escape del
  contenedor llega al host.
- **Mitigaciones:** capas — Docker endurecido (sin root,
  no-new-privileges, FS de solo lectura, seccomp, cgroups, sin red,
  egress por allowlist) + runtime gVisor opcional (ADR-0011);
  credenciales inyectadas solo dentro del sandbox, con vida corta.
  Implementado en la Fase 4 (ADR-0025): un contenedor efímero por
  llamada con `--user 10001:10001`, `--read-only` con `--tmpfs
  /work`, `--cap-drop=ALL`, `--pids-limit 64`, seccomp por defecto
  y `--network none`; gVisor con `AGENTGUARD_SANDBOX_GVISOR=1`
  (ADR-0026) añade `--runtime=runsc` y falla sin fallback
  silencioso a runc si el daemon no tiene runsc. El runner
  (`runner.py`) tiene jail de rutas en `/work` y nunca corre en el
  proceso del gateway.
- **Residual:** el kernel compartido es un riesgo documentado, no
  eliminado. Donde el entorno tenga KVM, Firecracker es el escalón
  superior. gVisor reduce la superficie (las syscalls pasan por su
  kernel en espacio de usuario) pero no la elimina: un fallo en
  gVisor o en el kernel del host sigue siendo un escape posible.
  Sin Docker validado en este entorno, el `DockerRuntime` real
  tampoco está probado contra un daemon: el aislamiento real solo
  está verificado en tests de comando construido, no en ejecución.
- **ADR:** ADR-0011, ADR-0025, ADR-0026.

### R4. Consistencia eventual (duplicados, outbox atascado, compensaciones a medias)

- **Descripción:** con eventos y sagas, el sistema es eventualmente
  consistente: un evento puede entregarse dos veces, el outbox puede
  atascarse, una compensación puede fallar a medias y dejar un pedido
  en estado incoherente.
- **Mitigaciones:** `Idempotency-Key` en toda mutación (ADR-0013 para
  facturación; mismo patrón en retail); patrón inbox en los
  consumidores; compensaciones idempotentes testeadas con fallos
  inyectados (Toxiproxy, ADR-0014); pruebas de propiedades con
  Hypothesis sobre el modelo de eventos.
- **Residual:** hay ventanas transitorias de incoherencia; el sistema
  debe mostrarlas como "pendiente", nunca como "confirmado".
- **ADR:** ADR-0008, ADR-0009, ADR-0010, ADR-0013, ADR-0014.

### R5. Fuga entre tenants

- **Descripción:** un agente o un bug accede a datos de otro tenant:
  el fallo más grave para un SaaS multi-tenant, porque rompe la
  confianza de todos los clientes a la vez.
- **Mitigaciones:** RLS forzado en PostgreSQL (ADR-0009); middleware
  de tenant que toma el `tenant_id` del JWT, **nunca del cuerpo de la
  petición** (ADR-0012); suite de ataques de aislamiento en CI
  (ADR-0015); ledger de auditoría separado por tenant con su propia
  clave Ed25519 (ADR-0005).
- **Residual:** un error en la política RLS o en el middleware es
  crítico; por eso el aislamiento se prueba con ataques reales en
  cada cambio, no solo con tests de "funciona".
- **ADR:** ADR-0005, ADR-0007, ADR-0009, ADR-0012, ADR-0015.

### R6. Bypass de políticas por YAML malicioso o aprobación abusada

- **Descripción:** las políticas son código que decide qué puede
  hacer cada agente. Un YAML malicioso o con errores (una regla
  allow demasiado amplia, un `effect` con errata que no se aplica,
  un `require_approval` que nunca se exige) puede abrir más de lo
  debido; y una aprobación humana abusada (aprobar sin leer, o
  aprobar una llamada de otro agente) puede ejecutar una
  herramienta sensible que nadie revisó de verdad. El riesgo es
  mayor porque el YAML lo escribe una persona y la aprobación la da
  otra, y ambas pueden equivocarse.
- **Mitigaciones:** validación de esquema estricta antes de cargar
  (`extra="forbid"`: un campo con errata no se ignora en silencio;
  `require_approval` solo vale con `effect: allow`; ids de regla
  únicos; `version >= 1`); fail-closed ante cualquier YAML
  inválido (la carga falla en bloque, nunca a medias; la llamada
  se deniega con -32004 y la recarga fallida conserva el bundle
  viejo válido); default-deny (sin regla que case, denegado);
  aprobación de un solo uso, solo desde `pending`, con
  coincidencia de tenant+agente+herramienta y error -32602 si no
  coincide; endpoints de aprobación solo con token válido; toda
  decisión (denegación, aprobación pendiente, aprobación
  ejecutada) queda en el registro de decisiones para auditarla;
  políticas versionadas en Git, con revisión por pares antes de
  aplicarlas.
- **Residual:** quien tiene escritura en `policies/` puede cambiar
  las reglas (es el diseño: el YAML es la cara de las políticas);
  el control es la revisión en Git, no el gateway. La aprobación
  humana depende de que el humano lea qué aprueba: el endpoint
  muestra herramienta y argumentos, pero no puede obligar a
  leerlos. El store de aprobaciones es en memoria: se pierde al
  reiniciar (fail-closed: hay que pedir la aprobación de nuevo).
- **ADR:** ADR-0004, ADR-0016, ADR-0022, ADR-0023, ADR-0024.

### R7. Socket de Docker montado en el gateway (Fase 4)

- **Descripción:** para crear los contenedores del sandbox, el
  compose monta `/var/run/docker.sock` en el gateway
  (`docker-compose.yml`) y la imagen del gateway instala el CLI
  de Docker. Quien controla el socket de Docker controla el host:
  con acceso al socket se puede arrancar un contenedor
  privilegiado con el sistema de archivos del host montado, lo
  que equivale a root en la máquina Docker. Un escape del
  gateway, o un bug que deje ejecutar comandos de Docker
  arbitrarios, convierte un compromiso del gateway en un
  compromiso total del host.
- **Mitigaciones:** en el laboratorio, el socket solo existe en
  el compose y el gateway es el único servicio que lo monta; el
  CLI instalado es solo el cliente (`docker.io`) y el daemon no
  corre dentro del contenedor del gateway. El riesgo está
  documentado en el compose, en el README y en ADR-0025, no
  escondido.
- **Residual:** en el laboratorio el riesgo es real y aceptado
  conscientemente: el gateway con el socket es root efectivo del
  host Docker. **En producción el sandboxer debe ser un servicio
  aparte con un proxy de socket restringido** (solo
  crear/borrar contenedores de una imagen fijada, sin montar el
  socket entero en el gateway); hasta que ese servicio exista,
  no hay despliegue de producción seguro del sandbox.
- **ADR:** ADR-0025.

### R8. Egress por allowlist mal configurada (Fase 4)

- **Descripción:** la salida del sandbox depende de dos piezas
  de configuración: lo que pide el spec
  (`SandboxSpec.egress_allowlist`) y el techo del operador
  (`AGENTGUARD_SANDBOX_EGRESS_ALLOWLIST`). Un error las abre más
  de lo debido: una allowlist demasiado amplia (p. ej.
  `api.example.com` escrita como `example.com`, o una lista con
  un host que resuelve a un servicio interno), el techo sin
  definir (entonces manda el spec sin límite superior), o un
  proxy heredado del entorno del gateway que saltara la
  allowlist. Un sandbox con salida puede exfiltrar datos del
  tenant o atacar servicios internos desde dentro del contenedor.
- **Mitigaciones:** sin red por defecto (`--network none` salvo
  egress pedido); comparación por host exacto, sin subdominios
  implícitos; si el techo está definido — aunque sea vacío — es
  el techo, y lista vacía es cero egress; el bloqueo ocurre antes
  de crear el contenedor (`egress_blocked_reason`) y queda
  registrado como `sandbox_blocked`; el entorno hijo se limpia
  de proxies heredados (`sanitize_env_for_sandbox`) y solo se
  fija el proxy controlado (`AGENTGUARD_SANDBOX_EGRESS_PROXY`).
  Ver ADR-0027.
- **Residual:** la allowlist es tan buena como lo que el operador
  escribe: un host permitido que sirva contenido atacante o que
  sea un servicio interno expuesto sigue siendo una salida real.
  El proxy controlado todavía no existe como servicio: hoy la
  variable apunta a un proxy que el operador debe proporcionar,
  y sin él el egress permitido sale por la red por defecto de
  Docker, sin inspección. El egress con proxy no está validado
  con Docker real.
- **ADR:** ADR-0027.

### R9. Credenciales de corta duración dentro del sandbox (Fase 4)

- **Descripción:** cuando una herramienta necesite una
  credencial (p. ej. un token de API), esa credencial entra en el
  sandbox. Si se filtra — en un log del gateway, en la línea de
  comandos del `docker run` (visible en `ps`), en el stdout del
  sandbox devuelto al agente, o en un archivo que el sandbox
  escriba en `/work` —, un agente comprometido la roba y la usa
  fuera del sandbox hasta que caduque. La credencial es de corta
  duración, pero "corta" no es "inútil".
- **Mitigaciones:** las credenciales solo viajan como variables
  de entorno dentro del sandbox: el comando lleva `-e NOMBRE`
  sin valor y el valor va en el entorno del proceso hijo de
  `docker`, nunca en argv; `redact()` sustituye cada valor por
  `[REDACTED]` en stdout, stderr y líneas de log antes de
  devolverlos o registrarlos (ordenadas por longitud descendente
  para que un secreto que contenga a otro se redacte entero).
  Hoy el gateway construye el spec con `credentials` vacío: no
  hay credenciales reales en juego todavía. Ver ADR-0027.
- **Residual:** la redacción es por coincidencia de texto: si el
  sandbox transforma el secreto (p. ej. lo codifica en base64 o
  lo parte en dos), la redacción no lo caza. El contenedor
  efímero se borra con `--rm`, pero mientras corre, un proceso
  dentro puede leer el entorno completo: la credencial solo es
  segura si el sandbox no está comprometido, y el sandbox es
  justo lo que un atacante intenta comprometer. La inyección de
  credenciales reales desde el gateway todavía no existe: cuando
  llegue, habrá que definir su TTL, su ámbito por herramienta y
  su revocación.
- **ADR:** ADR-0027.

### R10. Compromiso de la clave de firma de auditoría (Fase 5)

- **Descripción:** cada tenant firma sus lotes de auditoría con su
  propia clave Ed25519 (`AGENTGUARD_AUDIT_KEYS_DIR/<tenant>.pem`,
  ADR-0029). Quien roba esa clave puede **reescribir toda la
  cadena del tenant desde el génesis y firmarla de nuevo**: la
  cadena recomputa bien, las firmas verifican con la pública
  correspondiente y el verificador no tiene forma de notar la
  reescritura. Es la misma debilidad que la cláusula de honestidad
  de ADR-0005 describe para el propio operador, pero en manos de
  un tercero: la cadena detecta manipulación por terceros solo
  mientras el tercero no tenga la clave. El robo puede llegar por
  el propio servidor (acceso al directorio de claves), por una
  copia de seguridad sin cifrar, por un `.pem` que alguien subió
  al repo por error, o por una clave efímera de laboratorio que
  alguien persistió sin darse cuenta de que era efímera.
- **Mitigaciones:** anclaje Rekor (ADR-0030): con los hashes de
  lote ya publicados en un registro público que no se puede
  reescribir, una cadena reescrita y firmada de nuevo no coincide
  con los anclajes y la manipulación se detecta; rotación de
  claves documentada (ADR-0029): al rotar, los lotes antiguos
  siguen verificando con la pública antigua (su `key_id` queda en
  la línea de firma) y los nuevos con la nueva, de modo que una
  clave comprometida deja de firmar lotes nuevos; regla de
  Tracelane: **la clave pública de confianza nunca se acepta desde
  el propio export que se verifica** — se entrega por un canal
  aparte (`--public-key` o `AGENTGUARD_AUDIT_KEYS_DIR/<tenant>.pub`
  del verificador), porque aceptar la pública del mismo archivo
  que se comprueba sería dejar que el atacante se verificara a sí
  mismo; claves separadas por tenant: un compromiso afecta solo
  al tenant de esa clave, no a los demás (ADR-0005); el módulo de
  claves nunca escribe claves en disco (ni en el repo ni en el
  directorio de auditoría) y `audit-data/` y `audit-keys/` están
  en `.gitignore`; el verificador exige clave pública de confianza
  cuando hay firmas de lote y devuelve `INCOMPLETE` si no la hay,
  en vez de dar la cadena por buena (ADR-0031).
- **Residual:** sin anclaje Rekor, una clave robada permite una
  reescritura indetectable: la única protección real contra el
  robo de la clave es el anclaje externo, y el anclaje está apagado
  por defecto. La rotación de claves está documentada pero no
  implementada (ADR-0029/ADR-0030): hoy no hay procedimiento para
  conservar las públicas antiguas ni para gestionar los anclajes
  de lotes firmados con la clave antigua, así que rotar sin
  conservar la pública antigua convierte los lotes antiguos en no
  verificables. En laboratorio la clave es efímera y muere con el
  proceso: las firmas no sobreviven a un reinicio y el
  verificador devuelve `INCOMPLETE` sin clave de confianza.
- **ADR:** ADR-0005, ADR-0029, ADR-0030, ADR-0031, ADR-0032.

### R11. Cobro duplicado (Fase 7)

- **Descripción:** un reintento del checkout (el cliente pulsa
  dos veces, la red se cae a mitad, el gateway reintenta) cobra
  dos veces el mismo pedido: dos `PaymentReceived`, dos cargos
  en la tarjeta, un solo pedido.
- **Mitigaciones:** el cobro es idempotente por diseño: el
  `idempotency_key` del pedido deriva en un solo `order_id`
  (mismo key → mismo pedido, la saga ya creada se devuelve sin
  duplicar nada); el paso `charge` comprueba el estado antes de
  actuar (si ya está `paid`, no hace nada) y appendea con clave
  determinista (`order:<id>:payment`, única en el store: repetir
  el append devuelve el evento guardado); el gateway además
  tiene su propio `Idempotency-Key` por llamada. Las pruebas de
  propiedades verifican con Hypothesis que el mismo key da un
  solo pedido y un solo `PaymentReceived` para cualquier items
  y cualquier clave.
- **Residual:** la idempotencia cubre el cobro dentro de este
  sistema; el cobro real contra una pasarela (Stripe, Fase 8)
  necesita además la clave de idempotencia de la pasarela: si el
  mock de cobro se sustituye por una pasarela sin pasarle la
  clave, un reintento a mitad puede cobrar dos veces fuera.
  Ninguna prueba cubre hoy la pasarela real porque no existe.
- **ADR:** ADR-0036, ADR-0039.

### R12. Outbox atascado sin relay (Fase 7)

- **Descripción:** el outbox solo publica si alguien corre el
  relay (`OutboxRelay.relay_once`). Si el relay no corre — no se
  arrancó, se cayó, el scheduler murió — las filas pendientes
  crecen en silencio: los eventos existen en el store pero nadie
  los ve en el bus. El sistema parece funcionar (el pedido se
  crea, la saga completa) mientras el resto de servicios trabaja
  con datos viejos.
- **Mitigaciones:** `outbox_release` evita que una caída del
  relay deje filas reclamadas para siempre: lo no publicado se
  libera para la siguiente pasada. El relay marca lo publicado,
  así que el atasco se puede medir (`outbox_pending` por
  antigüedad).
- **Residual:** hoy no hay ningún relay corriendo de forma
  continua ni ninguna alarma si el outbox crece: el relay solo
  se ejecuta cuando alguien lo llama (tests y demo). Sin
  monitoreo del outbox pendiente, el atasco es silencioso. El
  scheduler del relay y la alarma quedan para la Fase 9.
  **Fase 10 (H-9/H-10, ver R18):** aunque el relay corriera, un
  bus caído lo convierte en un bucle caliente sin backoff ni
  dead-letter, y una fila reclamada por un relay que muere a
  mitad queda invisible para siempre (sin expiración del
  reclamo): eventos perdidos en silencio tras una caída.
- **ADR:** ADR-0037, ADR-0052, ADR-0053.

### R13. Saga a medio compensar (Fase 7)

- **Descripción:** una saga que falla a mitad deja el pedido en
  un estado intermedio: pagado pero no confirmado, confirmado
  pero no enviado, reembolsado pero con la reserva retenida. Si
  ese estado no se entiende ni se resuelve, el stock queda
  retenido, el cliente pagó por algo que no llega, o el pedido
  queda listo para enviarse dos veces.
- **Mitigaciones:** fallar cerrado (ADR-0039): si una
  compensación falla, la saga se para en `failed` sin seguir
  deshaciendo a medias; si el envío ya salió, queda en
  `needs_manual_review` y no se reembolsa un pedido en camino;
  el dinero nunca se mueve sin el resto de la deshecha. Los
  cuatro estados terminales (`completed`, `compensated`,
  `failed`, `needs_manual_review`) son explícitos: siempre se
  sabe en qué quedó una saga. Las pruebas de propiedades
  verifican que cualquier subconjunto de pasos que falle deja la
  saga en terminal, el stock conservado y cada paso ejecutado
  como mucho una vez.
- **Residual:** dos casos dejan trabajo manual por diseño: el
  fallo de envío con pedido confirmado (saga `failed`, pedido
  pagado+confirmado, sin reembolso: decide un humano) y el fallo
  de confirmación (saga `compensated` con reembolso emitido pero
  reserva retenida: `release_stock` es no-op en `paid`). Ninguno
  es un error: son las consecuencias documentadas de no mentir
  sobre el resultado ni mover el dinero a ciegas (ADR-0039 §5).
  Pero sin un panel que liste las sagas en `failed` y
  `needs_manual_review`, ese trabajo manual no tiene dónde
  verse: el listado existe en el store (`list_sagas`), el panel
  no.
- **ADR:** ADR-0039.

### R14. Fuga entre tenants por eventos (Fase 7)

- **Descripción:** un evento del tenant A que llega a un
  consumidor del tenant B (o que un consumidor lee sin filtrar
  por tenant) expone pedidos, stock y datos de clientes de A a
  B. El bus y el outbox son el camino nuevo para esa fuga: antes
  de la Fase 7 no había eventos cruzando servicios.
- **Mitigaciones:** el tenant va en cada evento (`tenant` en el
  `Event` y en la fila de outbox) y en cada subject
  (`orders.<tenant>.<evento>`): un consumidor se suscribe al
  subject de su tenant y el payload lleva el tenant del evento
  que lo originó. El store es de un tenant por instancia. Las
  proyecciones y la saga trabajan con el tenant del store, no
  con uno que venga en el cuerpo de la petición. **Fase 8
  (ADR-0040/ADR-0041):** RLS FORZADA en las 5 tablas de
  Postgres + guarda del store SQLite (espejo en Python de la
  RLS: `append` rechaza otro tenant, las lecturas filtran por
  el tenant del store) + middleware que fija el tenant del JWT
  en `contextvars` y rechaza el tenant del cuerpo con 403. El
  relay publica con el tenant de la fila del outbox, nunca con
  uno del cuerpo, y `outbox_mark_published` / `outbox_release`
  solo tocan filas del tenant del store (ADR-0046). Suite de
  ataques de aislamiento sobre eventos en
  `tests/test_isolation_attacks.py` (relay, subjects, inbox).
- **Residual:** el DDL de RLS **no se ha validado contra un
  Postgres real** en este entorno (sin Docker): es un test
  estático sobre el texto del SQL y la pregunta de validación
  con Postgres real sigue pendiente (trabajador A). El tenant
  en el subject sigue siendo defensa en profundidad, no
  aislamiento: nada impide hoy que un consumidor se suscriba a
  `orders.*` y lea eventos de todos los tenants (el bus en
  memoria y NATS no tienen ACL por tenant). Y la PK de `inbox`
  sigue siendo solo `event_id`: si A ya marcó un evento, el
  `inbox_mark` de B se ignora en silencio y B reprocesa ese
  evento en cada entrega (el arreglo es la PK compuesta
  `(tenant, event_id)`, pregunta pendiente del trabajador A).
- **ADR:** ADR-0008, ADR-0009, ADR-0037, ADR-0038, ADR-0040,
  ADR-0041, ADR-0046.

### R15. Caveat Docker: `RETAIL_MCP_URL` no entra en el sandbox (Fase 7) — RESUELTO en Fase 8 (ADR-0045)

- **Descripción:** el runner del sandbox lee `RETAIL_MCP_URL`
  del entorno para saber dónde está retail-mcp (por defecto
  `http://127.0.0.1:8082`). Con `FakeRuntime` funciona: el
  runner corre en el proceso del gateway y hereda su entorno.
  Con `DockerRuntime` no entraba: `docker_runtime.build_command`
  solo pasaba al contenedor `-e` para las variables de proxy (si
  hay egress con proxy), `SANDBOX_WORKDIR` y las claves de
  `spec.credentials` (hoy solo `RETAIL_INTERNAL_TOKEN`). El
  entorno del proceso `docker` no entra en el contenedor.
  Dentro del contenedor, `RETAIL_MCP_URL` no existía, el runner
  caía al valor por defecto `http://127.0.0.1:8082` — que dentro
  del contenedor es el propio contenedor, no el host — y
  `crear_pedido` fallaba con `-32603` ("retail-mcp no disponible")
  aunque retail-mcp estuviera levantado y sano en el host.
- **Mitigaciones (Fase 8, ADR-0045):** `DockerRuntime` ahora
  inyecta la variable: `build_command` añade `-e RETAIL_MCP_URL`
  (solo el nombre, sin valor, igual que las credenciales) cuando
  el spec pide egress al host de retail-mcp, y `run()` fija
  `env["RETAIL_MCP_URL"]` con el valor resuelto desde el entorno
  del gateway (`RETAIL_MCP_URL` o el default
  `http://retail-mcp:8082`, misma resolución que
  `gateway.main._retail_mcp_url()`). Verificado con tests sin
  daemon (`tests/test_sandbox_retail_url.py`): el comando
  incluye `-e RETAIL_MCP_URL` solo con egress a retail, y
  `run()` pasa el valor resuelto en el entorno hijo. `FakeRuntime`
  no necesitó cambios: hereda el entorno y hay un test que lo
  fija contra un retail-mcp de mentira por HTTP.
- **Residual:** la URL debe ser alcanzable DESDE el contenedor:
  `127.0.0.1` no vale ahí (es el propio contenedor); en Compose
  es el nombre del servicio, p. ej. `http://retail-mcp:8082`.
  Si el operador configura `RETAIL_MCP_URL` con `127.0.0.1`, la
  inyección funciona pero las herramientas retail fallan con
  -32603 dentro del contenedor. Y la validación con Docker real
  sigue pendiente en una máquina con Docker: en este entorno no
  hay daemon, así que el camino gateway -> sandbox Docker ->
  retail-mcp está verificado a nivel de comando y entorno, no
  contra un contenedor de verdad.
- **ADR:** ADR-0025, ADR-0027, ADR-0045.

### R16. Fuga entre tenants por caminos que la RLS no cubre (Fase 8)

- **Descripción:** la RLS forzada protege las filas de Postgres,
  pero hay caminos de fuga que no pasan por la base de datos: un
  endpoint del gateway que lista datos de otro tenant, un servicio
  que no recibe el tenant y sirve al suyo por defecto, o una
  operación del outbox que actúa por id sin mirar el tenant. La
  suite de ataques de la Fase 8 encontró dos huecos reales por
  estos caminos (H1 y H2, ADR-0046) y un tercero como
  endurecimiento (H3).
- **Mitigaciones en sus 3 capas:**
  - **Capa gateway / API:** `GET /approvals` siempre se filtra
    al tenant del JWT (un admin ya no ve aprobaciones de otro
    tenant ni con `?tenant=` ni sin parámetro; H1); aprobar,
    rechazar y ver una aprobación por id exigen admin del mismo
    tenant; cambiar el modo exige admin del mismo tenant; el
    tenant del cuerpo que difiere del JWT es 403 (ADR-0041);
    `GET /policies/mode` y `POST /policies/simulate` fuerzan el
    tenant del JWT (otro tenant → 403, Fase 9); el rol RBAC
    nunca da permisos sobre otro tenant y la identidad ReBAC
    incluye el tenant (`agent:<tenant>:<agente>`, ADR-0043).
  - **Capa ejecución / datos:** el tenant verificado viaja del
    gateway al runner en el payload del sandbox y de ahí a
    retail-mcp como header `X-Retail-Tenant`; retail-mcp
    multi-tenant con un store por tenant (Fase 9, ADR-0048):
    cada tenant ve solo lo suyo y un nombre de tenant inválido
    o ausente es 401; la denegación cross-tenant llega al
    cliente como 403 limpio (`-32003`) en vez de -32603.
    `tools/list` no exige el header porque solo anuncia
    definiciones, sin datos. El guarda del store espeja la RLS
    (ADR-0040) y `outbox_mark_published` / `outbox_release`
    solo tocan filas del tenant del store (H3). Las PKs son
    compuestas `(tenant, id)` en `events`, `snapshots`,
    `saga_states` e `inbox` (Fase 9, ADR-0047): la
    deduplicación del inbox es por tenant y un snapshot o una
    saga de B no colisiona con los de A.
  - **Capa auditoría:** un ledger por tenant (archivo y clave
    Ed25519 propios); el verificador con la clave de A no
    verifica el ledger de B (FAIL) y el verificador rechaza
    entradas de otro tenant en la cadena; la denegación
    cross-tenant retail queda registrada como `sandbox_failed`
    en el ledger del llamante, no en el de la víctima
    (ADR-0046). Una llamada denegada no se factura: el
    `tool_call` solo se genera tras la ejecución confirmada
    (Fase 9, ADR-0044).
- **Residual:** la validación con Postgres real sigue pendiente
  (el DDL solo se verifica como texto; la migración de PKs
  compuestas también); el bus sin ACL por tenant sigue
  permitiendo suscribirse a `orders.*` (ver R14); y el camino
  sandbox Docker -> retail-mcp con el header `X-Retail-Tenant`
  está verificado a nivel de payload y entorno, no contra un
  contenedor de verdad (sin Docker en este entorno). Cerrados
  en Fase 9: la PK de `inbox` (ahora compuesta, ADR-0047) y
  `GET /policies/mode` / `POST /policies/simulate` (ahora
  fuerzan el tenant del JWT).
- **ADR:** ADR-0040, ADR-0041, ADR-0042, ADR-0043, ADR-0046,
  ADR-0047, ADR-0048.

### R17. Detección sin estado: multi-turno, exfiltración lenta y base64 (Fase 10)

- **Descripción:** la detección escanea UNA llamada (o UN
  resultado) aislada. Un ataque repartido en varias llamadas —
  una inyección fragmentada en 3 echo, o un secreto exfiltrado
  en 8 fragmentos de 4 caracteres — no dispara ningún patrón en
  ninguna llamada, y la carga completa es reconstruible juntando
  los resultados. Igual con la codificación: una inyección en
  base64 es opaca para los regex (la capa de secretos solo la
  marca como aviso de alta entropía, no bloqueante).
- **Mitigaciones:** ninguna hoy, salvo el rate limiting (que
  limita la velocidad, no la acumulación) y el registro completo
  en el ledger (que permite reconstruir el ataque a posteriori,
  no impedirlo). El cierre de la Fase 10 corrigió lo que era
  puntual (normalización unicode H-A5, patrón DNI H-A8,
  inyección indirecta en resultado H-A1, secretos en errores
  H-A6), pero dejó estos tres como deuda explícita (H-A2, H-A7,
  H-A4) porque exigen un componente nuevo con estado.
- **Residual:** un agente (o un atacante con acceso al agente)
  paciente puede exfiltrar un secreto por fragmentos o inyectar
  por turnos sin que ninguna capa lo vea. El arreglo es
  detección con estado: ventana por agente/tenant, ensamblado y
  escaneo del ensamblado, con gestión de falsos positivos por
  acumulación de texto benigno; y una capa de decodificación de
  blobs base64 antes del escaneo. Ambas quedan para una fase de
  endurecimiento de la detección.
- **ADR:** ADR-0052, ADR-0053.

### R18. Outbox sin backoff, sin dead-letter y sin expiración del reclamo (Fase 10)

- **Descripción:** el relay del outbox (`OutboxRelay.relay_once`)
  reintenta de inmediato y sin límite: con el bus caído, cada
  pase es un intento inmediato y la fila sigue pendiente para
  siempre (H-9). Y `outbox_pending` solo mira `claimed_at IS
  NULL`: si un relay muere sin `release`, la fila reclamada no
  vuelve nunca a pendientes ni se publica (H-10). Los dos fallos
  combinados pierden eventos en silencio tras una caída a mitad
  del relay, y convierten un downstream caído en un bucle
  caliente que consume CPU.
- **Mitigaciones:** `outbox_release` libera lo no publicado en
  el camino normal (una caída limpia no atasca), y
  `outbox_pending` permite medir el atasco por antigüedad. Pero
  no hay backoff, ni contador de intentos, ni dead-letter, ni
  expiración del reclamo, ni reaper.
- **Residual:** disponibilidad y pérdida silenciosa de eventos:
  un bus caído + relay corriendo = bucle caliente; una caída a
  mitad del relay = eventos que nunca se publican y que nadie
  echa en falta hasta que un consumidor los necesita. El arreglo
  es backoff exponencial + dead-letter tras N fallos + expiración
  del reclamo (o reaper de reclamos viejos) + alarma sobre el
  outbox pendiente por antigüedad.
- **ADR:** ADR-0037, ADR-0052, ADR-0053.
