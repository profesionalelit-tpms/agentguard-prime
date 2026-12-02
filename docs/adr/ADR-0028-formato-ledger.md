# ADR-0028: Formato del ledger de auditoría — JSONL por tenant, hash encadenado

- **Estado:** Aceptado
- **Fecha:** 2026-12-02
- **Fase:** 5
- **Relacionados:** ADR-0005 (diseño de la auditoría), ADR-0029 (firma
  por lotes), ADR-0030 (anclaje Rekor), ADR-0031 (honestidad del
  verificador)

## Contexto

ADR-0005 fijó el diseño — una cadena por tenant, encadenamiento
SHA-256, firma Ed25519 por lotes y anclaje Rekor opcional — y dejó
pendiente "definir el formato exacto de cada evento, el tamaño de
lote, el hash génesis, la gestión de claves por tenant y el comando
de verificación". Este ADR cierra el formato exacto del evento y del
archivo, tal como quedó implementado en `gateway/audit/ledger.py`.

La revisión de la investigación de Tracelane (Tracelane audit
ledger, docs.tracelane.dev/audit-ledger) precisó el diseño: ledger
SHA-256 encadenado **por tenant**, con una cadena independiente por
cliente, de modo que un tenant pueda verificar su evidencia sin ver
la de los demás y una manipulación en un tenant no contamine la de
los otros. El formato que fija este ADR sigue esa revisión.

## Decisión

### 1. Un archivo JSONL por tenant, append-only

Cada tenant tiene su propio archivo, `<tenant>.jsonl`, dentro del
directorio de auditoría (`AGENTGUARD_AUDIT_DIR`, por defecto
`<raíz del repo>/audit-data`). Cada línea es un objeto JSON: una
entrada de auditoría o una línea de firma de lote (ADR-0029). El
archivo solo crece por append: nunca se reescribe, nunca se borra
una línea, nunca se edita una entrada. Borrar o reordenar líneas
rompe la secuencia y se detecta al verificar (ADR-0031).

El nombre del archivo es el nombre del tenant validado
(`_validate_tenant` rechaza nombres vacíos, `.`, `..` y nombres
con `/` o `\`): el tenant no puede salirse del directorio de
auditoría con un nombre de archivo tramposo.

### 2. Campos de cada entrada

```json
{"seq": 1, "timestamp": "...", "tenant": "acme", "agent_id": "...",
 "action": "tools/call", "decision": "allowed_observed",
 "reason": "...", "trace_id": "...",
 "prev_hash": "GENESIS", "hash": "<hex>"}
```

- `seq`: entero, secuencia **1..n sin huecos** por tenant. La
  primera entrada de la cadena es `seq == 1`.
- `timestamp`: ISO 8601 en UTC (`datetime.now(timezone.utc)`).
- `tenant`: el tenant al que pertenece la entrada; el archivo y la
  entrada siempre coinciden (el verificador lo comprueba).
- `agent_id`: el agente que hizo la llamada (o `"unknown"` cuando
  la autenticación falló y no hay identidad verificada, ADR-0032).
- `action`: herramienta o endpoint (`tools/call`, `auth`,
  `policies/reload`, …; ver ADR-0032 para el inventario completo).
- `decision`: la decisión del gateway (`allowed_observed`,
  `denied_policy`, `sandbox_executed`, `auth_ok`, `mode_changed`,
  `approval_executed`, …). Es la misma decisión del registro en
  memoria de `observe.py`: el ledger es su espejo, no una segunda
  fuente de verdad.
- `reason`: motivo legible de la decisión. **Nunca contiene
  secretos**: ni tokens, ni credenciales, ni argumentos sensibles
  (ADR-0032).
- `trace_id`: el trace-id de la petición, para cruzar el ledger con
  los logs y las trazas.
- `prev_hash`: el `hash` de la entrada anterior, o `"GENESIS"`
  (el hash génesis) para `seq == 1`.
- `hash`: SHA-256 en hex del JSON canónico de la entrada **sin**
  el campo `hash` (ver punto 3).

El verificador exige los diez campos en cada entrada: una entrada
incompleta hace el archivo ilegible (`INCOMPLETE`, ADR-0031), no se
salta y se sigue como si nada.

### 3. Hash canónico

El hash de cada entrada es el SHA-256 del JSON de la entrada sin el
campo `hash`, serializado de forma canónica:

- claves ordenadas (`sort_keys=True`),
- separadores `(",", ":")` (sin espacios),
- `ensure_ascii=False`,
- codificado en UTF-8.

La misma función (`canonical_json` en `gateway/audit/ledger.py`)
la usan el escritor y el verificador: la serialización no puede
divergir entre ambos, porque divergir haría que una cadena bien
escrita no verificara. El `prev_hash` de cada entrada es el `hash`
guardado de la anterior, no el recomputado: así una entrada
manipulada suma solo su propio error y no arrastra falsos errores a
las entradas siguientes.

### 4. Génesis

La primera entrada (`seq == 1`) usa `prev_hash = "GENESIS"`, una
constante documentada (`GENESIS_PREV_HASH`), no un hash de ceros ni
un valor inventado por entrada. El verificador recalcula la cadena
desde ese génesis fijo: cualquier reescritura que cambie la primera
entrada cambia su hash y rompe todo el encadenado posterior.

### 5. Persistencia append-only por archivo

Cada append abre el archivo en modo `"a"` y escribe la línea (y, si
cierra un lote, la línea de firma) en una sola operación, bajo un
lock por tenant. La escritura es síncrona dentro del lock: el
gateway es asíncrono, pero el append no deja dos escrituras del
mismo tenant entrelazarse.

Si el append falla por E/S (disco lleno, directorio no escribible),
**no se lanza la excepción**: se registra el error en el log y se
devuelve `None` (la auditoría es fail-open, ADR-0032). En cambio,
si el archivo está corrupto al leer el último `seq`, sí se lanza
`ValueError` con un mensaje claro: inventar un `seq` sobre una
cadena rota rompería la cadena, y eso no se puede esconder.

## Alternativas descartadas

- **Una sola cadena global para todos los tenants:** más simple,
  pero mezcla la evidencia de los clientes y un tenant podría
  verificar (o contaminar) datos de otro. La separación por tenant
  es la revisión de Tracelane y también una defensa contra fugas
  entre tenants (riesgo R5 de `docs/THREAT_MODEL.md`).
- **Tabla append-only en PostgreSQL (ADR-0009):** era la opción
  pendiente en ADR-0005. Para la Fase 5 se descartó: el ledger en
  archivo es autocontenido, no necesita base de datos ni migraciones,
  se verifica fuera del servidor con un solo comando y no añade un
  punto de fallo a las peticiones. La tabla en PostgreSQL sigue
  siendo una opción para fases posteriores, cuando el núcleo retail
  (Fase 7) traiga la base de datos; el formato de la entrada no
  cambiaría, solo su almacenamiento.
- **JSON con formato legible (indentado, claves sin ordenar):** el
  hash dependería del formato de escritura y dos escritores
  distintos producirían hashes distintos para el mismo contenido.
  El JSON canónico (claves ordenadas, sin espacios, UTF-8) hace el
  hash independiente del escritor.
- **Hash génesis como hash de ceros o de una cadena vacía:** parece
  más "criptográfico", pero no aporta nada y es más fácil de
  confundir con un hash real. `"GENESIS"` es legible, inequívoco y
  no puede colisionar con un hash SHA-256 en hex.
- **Binario (MessagePack, CBOR) en vez de JSONL:** más compacto,
  pero ilegible sin herramientas y más difícil de inspeccionar en
  una investigación. JSONL se lee con `cat`, `grep` y `jq`, y cada
  línea es autocontenida.

## Consecuencias

- **Positivo:** el formato es verificable a mano: `sha256` del JSON
  canónico sin `hash`, con `prev_hash` encadenado desde `"GENESIS"`.
  Cualquier herramienta externa puede reimplementar la verificación
  sin depender del código del gateway.
- **Positivo:** un archivo por tenant aísla la evidencia: borrar el
  archivo de un tenant no toca a los demás, y cada tenant verifica
  solo el suyo.
- **Positivo:** la secuencia 1..n sin huecos convierte una pérdida
  (append fallido por E/S) en algo detectable: el hueco se ve al
  verificar, no se esconde.
- **Negativo:** verificar la cadena completa es O(n); con millones
  de eventos habrá que verificar por rangos o con checkpoints
  periódicos (ya advertido en ADR-0005).
- **Negativo:** el archivo crece sin límite y sin rotación: la
  rotación de archivos (y qué hacer con los anclajes al rotar)
  sigue pendiente (ADR-0030).
- **Negativo:** `auth_ok` es una línea por llamada autenticada:
  ruidoso, pero la fase lo exige (todas las decisiones de
  autenticación quedan registradas).
