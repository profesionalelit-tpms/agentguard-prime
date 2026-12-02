# ADR-0033: Capas y orden de detección (implementación de la Fase 6)

- **Estado:** Aceptado
- **Fecha:** 2026-12-02
- **Fase:** 6
- **Relacionados:** ADR-0018 (diseño de la detección en capas),
  ADR-0016 (fail-closed), ADR-0024 (modo observar/bloquear por
  tenant), ADR-0032 (la auditoría es fail-open), ADR-0034
  (clasificador opcional), ADR-0035 (enmascarado de secretos y PII)

## Contexto

ADR-0018 diseñó la detección como una cadena de capas en un orden
dado (regex → esquema → clasificador → veredicto LLM → escaneo de
resultados → análisis de trazas) y dejó la implementación para una
fase posterior. La Fase 6 implementa el núcleo determinista de esa
cadena en `gateway/detection/` (51 patrones regex, validación de
esquema, 52 patrones de secretos/PII + entropía de Shannon,
clasificador opcional) y su integración en `gateway/main.py`. Este
ADR fija el orden realmente implementado, donde difiere del diseño
y por qué, y el comportamiento cuando la detección no puede correr.

## Decisión

### 1. Orden implementado: regex → schema → secrets → classifier

| Capa | Módulo | Qué caza | Bloqueante |
|---|---|---|---|
| 0. Pin-check | `gateway/registry.py` | definición de herramienta cambiada (rug-pull) | sí, antes de todo |
| 1. Regex | `gateway/detection/patterns.py` | 51 patrones de inyección, jailbreak, exfiltración, comandos y tool poisoning | sí |
| 2. Schema | `gateway/detection/schema.py` | argumentos que no encajan en el `inputSchema` (tipo, rango, enum, longitud) | sí |
| 3. Secrets | `gateway/detection/secrets.py` | 52 patrones de secretos/PII + entropía de Shannon | sí, salvo entropía (aviso) |
| 4. Classifier | `gateway/detection/classifier.py` | clasificador local opcional (ADR-0034) | nunca |

El motor (`gateway/detection/engine.py`: `scan_call` para
llamadas, `scan_text` para textos sueltos como resultados de
herramientas) ejecuta las capas en ese orden y devuelve todos los
hallazgos de todas las capas.

**Por qué ese orden:**

- **Regex primero:** es el triaje barato. Caza lo conocido sin
  coste y sin latencia apreciable, y su veredicto no depende de
  nada más. Un ataque conocido no necesita pasar por el resto de
  la cadena para ser reconocido.
- **Schema segundo:** la validez estructural de la llamada es
  independiente del contenido: un argumento con el tipo
  incorrecto o fuera de rango es inválido aunque el texto sea
  inocente, y un texto malicioso con la forma correcta sigue
  siendo malicioso. Validar el esquema antes de buscar secretos
  evita gastar la capa de secretos en una llamada que ya es
  inválida por forma.
- **Secrets tercero:** un secreto en los argumentos es un dato
  que no debe salir del gateway en claro bajo ningún concepto
  (ni en el error, ni en el log, ni en el ledger). Va antes del
  clasificador porque su veredicto es determinista y de formato
  conocido, mientras que el clasificador es probabilístico; y
  porque el enmascarado (ADR-0035) que aplica esta capa protege
  todo lo que sale después, incluidos los mensajes de hallazgo
  de las demás capas.
- **Classifier último:** es la capa más cara (un modelo, aunque
  sea local) y la menos determinista. Va al final porque solo
  aporta señal donde las capas deterministas no han dicho nada
  concluyente, y porque sus hallazgos son siempre de aviso
  (ADR-0034): su posición no cambia ningún bloqueo.

**Desviaciones respecto a ADR-0018, registradas aquí:**

- La capa de **secretos** no era una capa numerada en ADR-0018
  (aparecía solo como "McpGuard enmascara PII" en el contexto).
  En la implementación es la capa 3, entre esquema y
  clasificador: detectar y enmascarar secretos es una función
  propia, no un subproducto del regex, y su orden antes del
  clasificador es lo que garantiza que ningún secreto llegue al
  modelo ni a ningún mensaje.
- El **veredicto LLM** (capa 4 de ADR-0018) y el **análisis de
  trazas** (capa 6) **no se implementan en esta fase**: el
  primero por coste y latencia (y porque el propio LLM puede ser
  engañado), el segundo porque exige un analizador de secuencias
  completas que aún no existe. Quedan como trabajo futuro; este
  ADR no los cancela, solo deja constancia de que la Fase 6 no
  los trae.
- El **escaneo de resultados** sí se implementa, pero no como
  una capa numerada dentro de `scan_call`: es una llamada
  aparte a `scan_text` sobre el resultado de la herramienta, en
  `gateway/main.py` (ver §5).

### 2. Motor sin short-circuit interno

El motor ejecuta **todas** las capas aunque una ya haya marcado
un hallazgo bloqueante, y devuelve todos los hallazgos. No hay
short-circuit interno.

ADR-0018 mencionaba el short-circuit como mitigación de latencia
("si una capa rechaza, no se evalúan las demás"). En esta fase se
decide deliberadamente **no** implementarlo:

- En laboratorio interesa ver qué dispara **cada** capa, no solo
  la primera: un ataque que dispara regex y secretos a la vez es
  más informativo que uno que solo dispara regex, y el modo
  `observe` existe precisamente para medir falsos positivos por
  capa antes de bloquear.
- El coste es despreciable en las capas implementadas: regex,
  esquema y secretos son cómputo local barato; el clasificador,
  cuando existe, es un modelo local pequeño. La latencia que
  justificaría un short-circuit llegaría con el veredicto LLM,
  que no está en esta fase.

El short-circuit queda como **optimización futura documentada**:
cuando se añada una capa cara (veredicto LLM), se reevaluará
parar en la primera capa bloqueante, con una variable de entorno
para mantener el modo "todas las capas" en laboratorio. El test
`test_sin_short_circuit_todas_las_capas_informan` fija el
comportamiento actual: si alguien añade un short-circuit sin
actualizar este ADR, ese test falla.

### 3. Pin-check como capa 0 (ya existe, no duplicado)

El pinning de definiciones de herramientas (ADR-0006/ADR-0018)
ya existe en el gateway (`registry` + `tools/list`): si el
servidor anuncia una definición distinta a la registrada, la
llamada se rechaza con `-32602` ("pin mismatch") **antes** de
llegar a la detección. La detección no duplica ese chequeo: el
paquete `gateway/detection` no emite hallazgos de pin (el valor
`"pin"` queda reservado en `Finding.layer` para una integración
futura, pero esta fase no lo usa). El test
`test_pin_mismatch_se_rechaza_antes_de_la_deteccion` fija que
una llamada con pin mismatch **y** una inyección no genera
ningún hallazgo de detección.

### 4. Fail-open deliberado si el escaneo falla o el paquete falta

Si el paquete `gateway/detection` no es importable, o si el
escaneo de una llamada lanza una excepción, **la llamada se
ejecuta sin escanear**. En ambos casos queda un aviso en el log
(`logger.warning`) y nada más.

Esta es una **excepción deliberada a ADR-0016 (fail-closed)**,
en la misma línea que la excepción de la auditoría en ADR-0032,
y por el mismo motivo: la detección es una capa de defensa en
profundidad, no el único control. El bloqueo fail-closed sigue
en pie en:

- **pin-check** (definición cambiada → rechazo `-32602`),
- **política** (YAML inválido o sin regla → denegación
  `-32004`, default-deny),
- **sandbox** (sin sandbox válido, la llamada no se ejecuta;
  error `-32602`/`-32603`).

Convertir un fallo del escáner en un bloqueo convertiría un bug
del detector (o un paquete ausente en un entorno mínimo) en una
denegación de servicio de todo el gateway, y daría a un atacante
una forma de tumbar el servicio rompiendo el escaneo. La
pérdida de cobertura queda visible en el log; el operador que
vea esos warnings sabe que el gateway corre sin detección. En
producción el paquete es obligatorio (la importación tolerante
existe solo para el laboratorio y para entornos mínimos), y el
kill-switch es explícito (ver §6), no silencioso.

El mismo criterio se aplica al clasificador: si su carga falla,
se sigue con la detección determinista (ADR-0034).

### 5. Escaneo de resultados: enmascara, nunca bloquea

Lo que devuelve una herramienta se escanea con `scan_text`
**después** de ejecutar y **antes** de guardar en idempotencia
y de devolver:

- El escaneo de resultados **nunca bloquea**: un resultado con
  secretos no se rechaza, se devuelve enmascarado
  (ADR-0035). La razón es que el resultado ya existe — la
  herramienta ya lo produjo — y rechazarlo no deshace nada;
  lo que hay que evitar es que el secreto viaje más allá
  (al agente, al log, al ledger, al store de idempotencia).
- Cada hallazgo de la capa `secrets` en un resultado se registra
  como `detection_flagged` en el log de observación (y por tanto
  en el ledger). Los hallazgos de otras capas en resultados no
  se registran como bloqueos: el resultado no se ejecuta, solo
  se devuelve.
- La respuesta guardada en idempotencia es la **enmascarada**:
  un replay con la misma `Idempotency-Key` devuelve la versión
  sin secretos, nunca la original.

Si la detección está desactivada (kill-switch) o el escaneo del
resultado falla, la respuesta se devuelve tal cual, con un aviso
en el log.

### 6. Kill-switch `AGENTGUARD_DETECTION=0`

Con `AGENTGUARD_DETECTION=0` la detección se salta entera
(llamadas y resultados). Queda constancia como
`detection_disabled` **solo en el log** de observación
(`observe.log_event`): no entra en memoria ni en el ledger,
para no contaminar la auditoría con eventos de algo que no se
evaluó. Es un interruptor de emergencia para el operador (por
ejemplo, si un patrón genera falsos positivos en producción),
no una configuración normal: con el kill-switch activo el
gateway confía solo en pin, política y sandbox.

### 7. Cada detección queda en el ledger con capa, patrón y confianza

Cada hallazgo de una llamada se registra con
`observe.record_decision` (y por tanto en el ledger del tenant,
ADR-0032) como `detection_blocked` (en `enforce`, si algún
hallazgo es bloqueante) o `detection_flagged` (en `observe`, o
si ningún hallazgo es bloqueante). El motivo tiene formato fijo:

```
<capa> <patrón> conf=<confianza>: <mensaje>
```

por ejemplo `regex INJ-001 conf=0.95: Patrón de inyeccion: Orden
de ignorar las instrucciones previas.` El mensaje ya viene
enmascarado por el motor (ADR-0035) y los argumentos de la llamada
**nunca** se vuelcan en el motivo: un secreto en los argumentos no
puede llegar al ledger a través de una razón de detección. Una llamada
sin hallazgos no registra nada extra. En `enforce`, un hallazgo
bloqueante devuelve el error JSON-RPC `-32005` (`Detection
blocked: <resumen enmascarado>`) sin ejecutar nada; en
`observe` se registra y se ejecuta igualmente. La aprobación
humana (`X-Approval-Id`) **no** salta la detección: la
aprobación es de política, la detección es de contenido.

## Alternativas descartadas

- **Short-circuit desde el primer día:** habría ahorrado
  microsegundos por llamada a cambio de perder la visibilidad
  por capa que el modo `observe` necesita para medir falsos
  positivos. Se pospone hasta que haya una capa cara.
- **Fail-closed si el escaneo falla:** convertiría un fallo del
  detector en denegación de servicio de todo el gateway (ver
  §4). El fail-closed queda donde el control es estructural
  (pin, política, sandbox), no en el detector heurístico.
- **Bloquear también por el resultado:** rechazar una respuesta
  que trae secretos no deshace su producción y dejaría al
  agente sin respuesta; enmascarar protege lo que importa (que
  el secreto no viaje) sin romper el flujo.
- **Duplicar el pin-check dentro del paquete de detección:** el
  pinning ya existe en el gateway y ya corre antes; duplicarlo
  crearía dos fuentes de verdad sobre qué definición es la
  registrada.
- **Orden secrets antes que schema:** el esquema es más barato
  y su veredicto es independiente del contenido; además el
  enmascarado de la capa de secretos es lo que protege los
  mensajes de las capas posteriores, no de las anteriores
  (el motor enmascara todos los hallazgos al final, ADR-0035).

## Consecuencias

- **Positivo:** cuatro capas independientes con un orden
  razonado: que falle una no abre la puerta; cada hallazgo
  lleva su capa, su patrón y su confianza al ledger.
- **Positivo:** el escaneo de resultados cierra el agujero de la
  inyección que entra por la respuesta de la herramienta, y el
  enmascarado garantiza que ningún secreto salga del gateway en
  claro por esa vía.
- **Positivo:** la detección no añade puntos de fallo a las
  peticiones: ni un paquete ausente ni un escaneo roto
  convierten una llamada permitida en un 500.
- **Negativo:** sin short-circuit, cada llamada paga todas las
  capas; hoy es barato (regex + esquema + secretos en local),
  pero la latencia deberá medirse (p50/p95/p99, ADR-0014) antes
  de añadir una capa cara.
- **Negativo:** el fail-open es una ventana real: si el escaneo
  falla silenciosamente, las llamadas pasan sin detección y
  solo queda el warning en el log. El operador debe vigilar
  esos warnings; no hay alerta automática todavía.
- **Negativo:** el kill-switch desactiva toda la detección de un
  plumazo: útil en emergencia, peligroso como configuración
  permanente. No hay distinción entre "apagado temporal" y
  "apagado para siempre" más allá del log.
- **Pendiente:** veredicto LLM y análisis de trazas (ADR-0018);
  benchmark AgentDojo en CI para medir la tasa de bloqueo real
  y publicarla; alerta operativa sobre warnings de escaneo
  fallido.
