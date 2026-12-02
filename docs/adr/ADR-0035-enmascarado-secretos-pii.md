# ADR-0035: Enmascarado de secretos y PII

- **Estado:** Aceptado
- **Fecha:** 2026-12-02
- **Fase:** 6
- **Relacionados:** ADR-0018 (diseño de la detección en capas),
  ADR-0033 (capas y orden de detección), ADR-0032 (auditoría),
  ADR-0027 (redacción de credenciales en el sandbox)

## Contexto

La capa de secretos (ADR-0033) detecta secretos y PII en los
argumentos de una llamada y en los resultados de las herramientas.
Detectar no basta: el secreto detectado no puede seguir viajando
en claro por el sistema — ni en el mensaje de error que ve el
agente, ni en el motivo que queda en el log de observación y en
el ledger de auditoría, ni en la respuesta que se guarda en
idempotencia y se devuelve en un replay. Este ADR fija cómo se
enmascara, dónde se aplica y qué garantías tiene.

## Decisión

### 1. Formato: `mask_secrets` → `[REDACTED:<TIPO>]`

`mask_secrets(text)` (`gateway/detection/secrets.py`) reemplaza
cada coincidencia de un patrón conocido por
`[REDACTED:<TIPO>]`, donde `<TIPO>` es la etiqueta del patrón
(`AWS_ACCESS_KEY`, `GITHUB_TOKEN`, `EMAIL`, `CREDIT_CARD`,
`HIGH_ENTROPY`, …). La etiqueta dice **qué clase** de secreto
había, nunca su valor: saber que en un argumento había una clave
de AWS es información útil para operar; la clave en sí no debe
aparecer en ningún sitio fuera del argumento original.

La función es **idempotente**: enmascarar un texto ya
enmascarado no lo cambia (`mask_secrets(mask_secrets(x)) ==
mask_secrets(x)`). Esto es lo que hace seguro aplicarla varias
veces sobre el mismo texto (motor, integración, resultado) sin
corromperlo: `[REDACTED:EMAIL]` no vuelve a casar con ningún
patrón, porque sus fragmentos (`REDACTED`, `EMAIL`) son cortos y
no forman un token de 20+ caracteres de alta entropía.

### 2. Dónde se aplica: mensajes de hallazgos, logs y resultados

El enmascarado se aplica en tres puntos, siempre antes de que el
texto salga del gateway:

1. **Hallazgos del motor** (`engine._sanitize`): cada
   `Finding` que sale de `scan_call`/`scan_text` pasa su
   `message` y su `matched_text` por `mask_secrets` antes de
   devolverse. Además, la capa de secretos ya construye sus
   hallazgos con `matched_text` enmascarado de origen
   (`[REDACTED:<TIPO>]` en vez del fragmento real): el secreto
   nunca llega a existir como `matched_text` en claro dentro
   del paquete. Los mensajes de la capa de esquema nunca
   incluyen el valor infractor, solo la ruta del argumento y la
   restricción violada (por ejemplo, `El argumento '$.text'
   supera la longitud máxima permitida.`).
2. **Razones de log y ledger** (`main._finding_reason`): el
   motivo que se registra con `observe.record_decision` — y que
   por tanto llega al ledger del tenant — se construye a partir
   de hallazgos ya enmascarados, y nunca vuelca los argumentos
   de la llamada. Un secreto en los argumentos no puede llegar
   al ledger a través de una razón de detección.
3. **Resultados devueltos** (`main._scan_tool_result`): el
   resultado de la herramienta se escanea con `scan_text` y se
   enmascara entero con `mask_secrets` antes de devolverse. La
   respuesta devuelta — **y la guardada en idempotencia** — es
   la versión enmascarada: un replay con la misma
   `Idempotency-Key` devuelve la versión sin secretos, nunca la
   original. Si el enmascarado produce algo que no es JSON
   válido, se devuelve la respuesta original y queda un aviso en
   el log (fallo visible, no silencioso).

El error `-32005` también usa el resumen enmascarado
(`_detection_summary`): el agente que recibe el bloqueo ve la
capa, el patrón y la confianza, nunca el secreto.

### 3. Orden de patrones: específicos antes que genéricos

Los patrones de `SECRET_PATTERNS` están ordenados: primero los
de formato distintivo (claves, tokens, URLs con credenciales) y
después los genéricos (asignaciones `password=`/`api_key=`,
email, teléfono, SSN). El orden importa porque el escaneo y el
enmascarado recorren la lista en ese orden y **las
coincidencias que se solapan con una ya registrada se
descartan**: gana el patrón más específico, que va primero.

Dos casos que fijan el orden y que tienen test propio:

- **`SEC-SLACK-CONFIG-TOKEN` antes de `SEC-SLACK-TOKEN`:** un
  token de configuración (`xoxe.xoxp-…`) contiene en su
  interior un fragmento (`xoxp-…`) que casaría con el patrón
  genérico de Slack. Si el genérico fuera primero, el token
  quedaría etiquetado como `SLACK_TOKEN` y el específico se
  descartaría por solapamiento.
- **`SEC-DB-URL` antes de `SEC-EMAIL`:** una URL de base de
  datos (`postgres://user:clave@host…`) contiene un
  `usuario@host` que parecería un email. El patrón específico
  la reporta como `DATABASE_URL` completa, no como un email
  suelto dentro de ella.

La misma regla rige para el resto: `SEC-AWS-SECRET` antes que
las asignaciones genéricas, `SEC-GCP-SERVICE-ACCOUNT` antes que
cualquier coincidencia dentro del JSON, etc. **Añadir un patrón
nuevo exige colocarlo en el lugar correcto de la lista** (ver
`docs/FALSE_POSITIVES.md`): un patrón específico añadido al
final quedaría tapado por uno genérico anterior.

### 4. Entropía después de los patrones conocidos, y nunca duplicada

La detección por entropía de Shannon (token de 20+ caracteres
con ≥ 4.5 bits por carácter → `SEC-HIGH-ENTROPY`, aviso con
confianza 0.6, nunca bloqueante) corre **después** de los
patrones conocidos y **descarta** cualquier token que ya se
solape con uno de ellos: un secreto con formato conocido se
reporta una sola vez, con su patrón, no dos veces (una como
formato y otra como entropía). Los hashes hexadecimales quedan
fuera por diseño (entropía máxima 4.0 bits/car, por debajo del
umbral). Ver ADR-0033 §4 y `docs/THREAT_MODEL.md` (R2): la
entropía sola no bloquea porque no distingue un secreto de una
cadena aleatoria legítima.

### 5. Luhn para tarjetas

El patrón de tarjeta de crédito (`SEC-CREDIT-CARD`) exige
además que el número pase la comprobación de Luhn, tanto en el
escaneo como en el enmascarado: una secuencia de 13–19 dígitos
que no pasa Luhn (un número de pedido, un contador) no se
reporta ni se enmascara. Sin Luhn, cualquier número largo
sería un falso positivo.

## Alternativas descartadas

- **Enmascarar solo en el log, no en la respuesta:** dejaría el
  secreto en la respuesta devuelta al agente y en el store de
  idempotencia, que es justo donde un agente comprometido lo
  leería. El enmascarado tiene que cubrir todo el camino de
  salida, no solo el registro.
- **Borrar el secreto en vez de etiquetarlo (`[REDACTED]` sin
  tipo):** perdería la información operativa de qué clase de
  secreto había (una clave de AWS exige rotación; un email, un
  aviso de PII). La etiqueta no revela el valor y ayuda a
  decidir la respuesta al incidente.
- **Enmascarar los argumentos antes de escanear:** el escaneo
  necesita ver el texto real para detectar (un secreto
  enmascarado antes de tiempo no casaría con su patrón). El
  orden es: escanear el texto real, enmascarar todo lo que sale.
  El texto real solo existe dentro del proceso del gateway
  durante el escaneo; no se registra ni se devuelve.
- **Redacción por coincidencia exacta del valor conocido
  (estilo sandbox, ADR-0027):** aquí no hay un valor conocido
  que buscar: el secreto llega sin avisar dentro de un texto
  arbitrario. Solo los patrones de formato y la entropía pueden
  encontrarlo.

## Consecuencias

- **Positivo:** ningún secreto detectado sale del gateway en
  claro por ninguna vía: error `-32005`, log de observación,
  ledger de auditoría, respuesta al agente ni replay de
  idempotencia. Los tests de integración lo verifican buscando
  el secreto en la respuesta, en las decisiones en memoria y en
  el ledger serializado.
- **Positivo:** la idempotencia guarda la versión enmascarada,
  así que un replay no resucita el secreto.
- **Positivo:** el orden específico-antes-que-genérico y el
  descarte de solapamientos dan una sola etiqueta por secreto,
  la más precisa.
- **Negativo:** el enmascarado es por formato, no por
  significado: un secreto transformado (codificado en base64,
  partido en dos, con caracteres insertados) no lo caza ningún
  patrón. Es la misma limitación que la redacción del sandbox
  (riesgo R9) y se documenta igual: el enmascarado reduce la
  exposición, no la elimina.
- **Negativo:** un falso positivo de un patrón (por ejemplo, un
  email en un texto legítimo) enmascara un dato legítimo en la
  respuesta devuelta: el agente recibe `[REDACTED:EMAIL]` en
  vez del email. Es el precio de enmascarar siempre; el modo
  `observe` permite medirlo antes de bloquear.
- **Negativo:** la etiqueta revela la clase de secreto
  (un observador del ledger sabe que había una clave de AWS,
  aunque no cuál). Es una fuga de metadatos aceptada a cambio
  de operabilidad; el contenido del secreto sigue protegido.
