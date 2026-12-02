# ADR-0005: Auditoría encadenada por hash por tenant, con firma y anclaje opcional

- **Estado:** Aceptado (diseño previsto; la implementación llega en una fase posterior)
- **Fecha:** 2026-12-02
- **Fase:** 1
- **Revisión:** 2026-12-02 — la investigación de referencias mundiales
  (Tracelane audit ledger, docs.tracelane.dev/audit-ledger) precisó el
  diseño: cadena **por tenant**, firma **Ed25519 por lotes** y anclaje
  opcional en **Sigstore Rekor**. Se añade la cláusula de honestidad
  obligatoria: la cadena sola no protege contra el propio operador.
- **Decisión del dueño (2026-12-02):** el anclaje Rekor queda
  **apagado por defecto**, como ya decía este ADR. En la fase de
  auditoría se documenta el procedimiento exacto para activarlo
  (publicar hashes de lote en Rekor, verificar la clave del log desde
  el TUF trusted root) y la rotación de claves Ed25519 por tenant.

## Contexto

Cada decisión del gateway (permitir o denegar una llamada, qué agente,
qué herramienta, con qué argumentos, a qué hora) debe quedar registrada
de forma que **nadie pueda borrar o modificar un registro sin que se
note**. Si un agente hace algo malo, la auditoría es la prueba; si
alguien manipula el registro después, la prueba deja de valer. Un log
de texto plano no basta: cualquiera con acceso al archivo puede
editarlo.

Referencias: Tracelane audit ledger (ledger SHA-256 encadenado por
tenant, firma Ed25519 por lotes, anclaje opcional en Sigstore Rekor,
verificador abierto); McpGuard (muhammetsafak.com/labs/mcpguard-lab/)
también usa log de auditoría encadenado por hash; OWASP MCP Top 10
MCP08 señala la falta de auditoría como riesgo propio.

## Decisión

La auditoría será un **registro encadenado por hash, uno por tenant**:

1. **Una cadena por tenant.** Cada tenant tiene su propio ledger y su
   propia clave Ed25519. Así una fuga o una manipulación en un tenant
   no contamina la evidencia de los demás, y cada tenant puede verificar
   su cadena sin ver la de otros.
2. **Encadenamiento SHA-256.** Cada evento guarda: marca de tiempo,
   tenant, agente, acción, decisión (permitido/denegado), motivo y el
   hash del evento anterior. El hash de cada evento se calcula sobre su
   propio contenido **más** el hash del evento anterior. El primer
   evento (génesis) usa un hash inicial fijo documentado.
3. **Firma Ed25519 por lotes.** Cada N eventos (lote) se firma con la
   clave Ed25519 del tenant. La firma cubre el hash del último evento
   del lote, así que verificar un lote es verificar todo lo anterior.
4. **Anclaje opcional en Sigstore Rekor, apagado por defecto.** Si se
   activa, el hash de cada lote firmado se publica en el registro de
   transparencia Rekor. Del sistema **solo salen hashes**, nunca el
   contenido de los eventos.
5. **Verificador abierto.** Un comando propio (`verify-audit-chain`)
   recalcula la cadena desde el génesis, comprueba las firmas Ed25519
   y, si hay anclajes, los comprueba contra Rekor.

## Cláusula de honestidad (obligatoria)

> **La cadena sola NO protege contra el propio operador.** Quien
> controla el servidor y las claves puede reescribir toda la cadena
> desde el principio y firmarla de nuevo. La cadena detecta
> manipulación por terceros y errores, pero la única protección real
> contra el operador es el **anclaje externo** (Rekor): un hash ya
> publicado no se puede "despublicar".
>
> Por eso el verificador **debe fallar (INCOMPLETE)** si hay anclajes
> configurados sin clave pública de confianza con la que comprobarlos,
> y debe distinguir siempre tres resultados: VERIFIED (cadena +
> firmas + anclajes comprobados), PARTIAL (cadena y firmas bien, sin
> anclaje externo) e INCOMPLETE (no se pudo comprobar algo). **Un check
> parcial nunca se presenta como verificación total.**

## Alternativas descartadas

- **Log de texto plano sin encadenar:** simple, pero no detecta
  manipulación posterior; solo sirve si se confía por completo en
  quien guarda los logs.
- **Una sola cadena global para todos los tenants:** más simple, pero
  mezcla la evidencia de los clientes y un tenant podría verificar
  (o contaminar) datos de otro. La separación por tenant es también
  una defensa contra fugas entre tenants (riesgo 5 de
  `docs/THREAT_MODEL.md`).
- **Blockchain / ledger distribuido:** encadena hashes igual, pero
  añade consenso, nodos y complejidad que un solo servidor no necesita.
- **Solo Rekor, sin cadena local:** depender de un servicio externo
  para cada evento añade latencia, coste y un punto de fallo; la cadena
  local es autocontenida y gratuita, y Rekor se usa solo como anclaje
  periódico de lotes.
- **Base de datos con triggers de solo-lectura:** depende de que la
  base de datos no sea comprometida por el mismo atacante; la cadena
  de hashes se verifica fuera de la base de datos.

## Consecuencias

- **Positivo:** cualquier manipulación del registro se detecta
  recalculando la cadena; la auditoría sirve como evidencia, con su
  nivel de garantía declarado honestamente (VERIFIED / PARTIAL /
  INCOMPLETE).
- **Positivo:** el diseño es simple de implementar (SHA-256 y Ed25519
  de bibliotecas estándar) y no necesita servicios externos ni claves
  mientras el anclaje siga apagado.
- **Negativo:** sin anclaje, la protección contra el operador es nula
  (ver cláusula de honestidad); con anclaje, hay que gestionar claves
  Ed25519 por tenant y su rotación.
- **Negativo:** verificar la cadena completa es O(n); con millones de
  eventos habrá que verificar por rangos o con checkpoints periódicos.
- **Pendiente:** elegir el almacenamiento del registro (tabla
  append-only en PostgreSQL, ver ADR-0009), definir el formato exacto
  de cada evento, el tamaño de lote, el hash génesis, la gestión de
  claves por tenant y el comando de verificación, en la fase de
  auditoría.

## Revisión (Fase 5 — cierre, 2026-12-02)

Revisada la cláusula de honestidad contra lo implementado
(`gateway/audit/verify.py`, `cli.py`): **sigue coherente, con dos
precisiones documentadas en ADR-0031, no en este ADR** (los ADR
aceptados no se reescriben; la precisión vive en el ADR nuevo):

- Los tres resultados previstos (VERIFIED / PARTIAL / INCOMPLETE)
  son ahora cuatro: `OK` es VERIFIED con otro nombre, y se añadió
  `FAIL` para separar "manipulación detectada" de "no se pudo
  comprobar". Sin `FAIL`, un hash alterado caería en el mismo saco
  que "falta la clave".
- "Fallar (INCOMPLETE) si hay anclajes configurados sin clave
  pública de confianza" se implementa como: si el ledger tiene
  firmas de lote pero no se dio clave pública de confianza
  (`--public-key` o `AGENTGUARD_AUDIT_KEYS_DIR/<tenant>.pub`), el
  resultado es `INCOMPLETE` (código 2), nunca un aprobado. Un
  registro de anclaje que no se puede comprobar contra Rekor
  también es `INCOMPLETE`, jamás `OK`.

La garantía declarada no cambió: sin anclaje externo, el mejor
resultado posible es `PARTIAL`, y todo `PARTIAL` dice
explícitamente que la garantía es solo local.

## Revisión (Fase 5, 2026-12-02 — integración en el gateway, ADR-0032)

La integración implementada espeja cada decisión del gateway en el
ledger del tenant (``observe.record_decision`` más los eventos de
autenticación, emisión de tokens, aprobaciones y recarga de
políticas). Decisión de integración: **la auditoría es fail-open** —
si el módulo no es importable o el append falla, la decisión queda
en memoria y en el log y la petición sigue; la auditoría nunca
convierte una llamada permitida en un 500. Es una excepción
deliberada a ADR-0016 (fail-closed), documentada en ADR-0032: un
fallo de auditoría no es un fallo de seguridad de la llamada, y
perder una línea (visible en el log y detectable como hueco al
verificar la cadena) es mejor que dar una vía de denegación de
servicio rompiendo el disco de auditoría.
