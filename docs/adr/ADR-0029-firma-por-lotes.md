# ADR-0029: Firma Ed25519 por lotes del ledger de auditoría

- **Estado:** Aceptado
- **Fecha:** 2026-12-02
- **Fase:** 5
- **Relacionados:** ADR-0005 (diseño de la auditoría), ADR-0028
  (formato del ledger), ADR-0030 (anclaje Rekor), ADR-0031
  (honestidad del verificador)

## Contexto

ADR-0005 fijó que cada N eventos se firmaran con la clave Ed25519
del tenant y dejó pendiente el tamaño de lote, el formato exacto de
la firma y la gestión de claves. Este ADR cierra esos tres puntos,
tal como quedaron implementados en `gateway/audit/ledger.py` y
`gateway/audit/keys.py`.

La revisión de la investigación de Tracelane (Tracelane audit
ledger, docs.tracelane.dev/audit-ledger) precisó el diseño: firma
Ed25519 **por lotes**, no por evento, con una clave por tenant. La
firma cubre el hash del último evento del lote, así que verificar un
lote es verificar todo lo anterior: no hace falta firmar cada
entrada para atar la cadena a la clave del tenant.

## Decisión

### 1. Firma por lotes cada N entradas (defecto 10)

Cada `batch_size` entradas (por defecto 10, variable
`AGENTGUARD_AUDIT_BATCH_SIZE`, mínimo 1) se añade una línea de
firma de lote justo después de la entrada que cierra el lote (la de
`seq` múltiplo del tamaño de lote). La firma se calcula sobre
`bytes.fromhex(batch_hash)`, donde `batch_hash` es el `hash` de la
última entrada del lote. Firmar el hash — y no el contenido entero
del lote — basta porque el hash ya ata todo el contenido anterior
vía el encadenado (ADR-0028): si cambia cualquier entrada del lote,
cambia el hash final y la firma deja de verificar.

El tamaño de lote es configurable, pero el verificador debe usar el
mismo tamaño con el que se firmaron los lotes (lee la misma
variable): si difieren, los lotes completos sin firmar se detectan
mal. Un lote completo sin su línea de firma es `INCOMPLETE`, no
`OK` (ADR-0031).

### 2. La línea de firma no forma parte de la cadena

La línea de firma es una línea JSON más del archivo, con su propio
formato:

```json
{"type": "batch_signature", "tenant": "acme", "seq": 10,
 "batch_hash": "<hex>", "signature": "<base64>",
 "key_id": "<hex>", "timestamp": "..."}
```

- `type`: siempre `"batch_signature"`, para distinguirla de las
  entradas.
- `seq`: el `seq` de la entrada que cierra el lote.
- `batch_hash`: el `hash` de esa entrada (lo que se firma).
- `signature`: la firma Ed25519 en base64, sobre
  `bytes.fromhex(batch_hash)`.
- `key_id`: el identificador de la clave que firmó (ver punto 3).
- `timestamp`: ISO 8601 en UTC, momento de la firma.

La línea de firma **no lleva `prev_hash` ni `hash` de entrada, no
ocupa un `seq` de entrada y no afecta a `prev_hash`**: la cadena
sigue siendo 1..n solo con entradas (ADR-0028). El verificador la
salta al recomputar la cadena y la comprueba aparte: que cubra el
hash real de su `seq`, que pertenezca al tenant y a la clave pública
de confianza, y que la firma verifique. Si la firma es inválida, el
resultado es `FAIL` (manipulación), no un error de formato.

La firma del lote se calcula **antes** de escribir la entrada: si
firmar falla, la entrada se escribe igual y solo se registra el
error en el log. La auditoría no debe romper la petición por no
poder firmar (fail-open, ADR-0032); el lote queda sin firmar y el
verificador lo marcará como `INCOMPLETE` hasta que se resuelva.

### 3. `key_id` como fingerprint de la clave

El `key_id` es el SHA-256 en hex de la clave pública en bytes
crudos (`public_bytes` en formato `Raw`, 32 bytes). Es un
fingerprint, no la clave: no revela material secreto y basta para
saber qué clave firmó cada lote. El verificador compara el `key_id`
de cada línea de firma con el de la clave pública de confianza
(`--public-key` o `AGENTGUARD_AUDIT_KEYS_DIR/<tenant>.pub`): si no
coincide, la firma no es de la clave en la que se confía y el
resultado es `FAIL`.

### 4. Claves: efímeras en laboratorio, por archivo en producción

Una clave Ed25519 por tenant (`gateway/audit/keys.py`):

- Si existe `AGENTGUARD_AUDIT_KEYS_DIR/<tenant>.pem` (PEM PKCS8),
  se usa esa clave. La clave pública correspondiente vive en
  `<tenant>.pub` junto a la privada, puesta ahí por el operador.
- Si no existe, se genera una **clave efímera en memoria** y se
  avisa con un warning en el log (modo laboratorio): la clave muere
  con el proceso y las firmas de ese proceso no se podrán verificar
  tras reiniciar. La clave efímera queda en caché por tenant durante
  la vida del proceso: si cada lote se firmara con una clave
  distinta, su `key_id` cambiaría y nada verificaría.

Aquí **nunca se escribe ninguna clave**: ni en el repo ni en el
directorio de auditoría. El módulo solo lee `<tenant>.pem` si el
operador ya lo puso, o genera en memoria. Los directorios
`audit-data/` y `audit-keys/` están en `.gitignore`.

### 5. Rotación de claves

La rotación está **documentada como pendiente, no implementada**
(ADR-0030): al rotar la clave de un tenant, los lotes antiguos
siguen verificando con la clave pública antigua (su `key_id` queda
en la línea de firma) y los nuevos con la nueva. Lo que falta
definir — y se hará en la fase que toque la rotación — es dónde
viven las claves públicas antiguas de confianza, cómo se publica la
rotación y qué hacer con los anclajes Rekor de lotes firmados con
la clave antigua. Hasta entonces, rotar una clave sin conservar la
pública antigua convierte los lotes antiguos en no verificables
(`INCOMPLETE` sin clave de confianza, o `FAIL` si se verifica con
la clave nueva).

## Alternativas descartadas

- **Firmar cada entrada:** ataría cada evento a la clave, pero
  multiplica las firmas por 10 (con el lote por defecto) y el coste
  de verificación. El encadenado ya ata cada entrada a la anterior;
  la firma por lote ata la cadena entera a la clave con una
  fracción del coste. Es la revisión de Tracelane.
- **Firmar el contenido entero del lote (todas las entradas):**
  más datos firmados, misma garantía: el hash del último evento ya
  resume todo el lote vía el encadenado. Firmar el hash es más
  barato y más simple de verificar.
- **Lote de tamaño 1 (firma por entrada con otro nombre):** lo
  mismo que firmar cada entrada, con el mismo coste. El tamaño de
  lote es configurable (`AGENTGUARD_AUDIT_BATCH_SIZE`, mínimo 1),
  así que quien quiera lote 1 puede ponerlo, pero no es el
  defecto.
- **HMAC con secreto compartido en vez de Ed25519:** más simple,
  pero cualquiera con el secreto puede firmar y verificar: no hay
  separación entre quien firma y quien verifica, y no se puede
  publicar la clave de verificación sin entregar la de firma. Con
  Ed25519, la pública se puede entregar al verificador sin riesgo.
- **Incluir la línea de firma en la cadena (con `seq` y
  `prev_hash` propios):** mezclaría dos clases de líneas en la
  secuencia y haría que la firma dependiera de sí misma (la firma
  cubre el hash del lote, y su propio `hash` entraría en la
  cadena). Fuera de la cadena, la firma es un sello sobre el lote,
  no un eslabón más.
- **Generar y guardar la clave en disco automáticamente si no
  existe:** cómodo, pero escribir material secreto sin que el
  operador lo pida es una decisión de seguridad que no se toma
  sola: la clave acabaría en un directorio con permisos que nadie
  revisó. El operador crea la clave y la pone en
  `AGENTGUARD_AUDIT_KEYS_DIR`; si no la hay, laboratorio efímero
  y aviso en el log.

## Consecuencias

- **Positivo:** verificar un lote es verificar todo lo anterior:
  una sola comprobación Ed25519 por cada 10 entradas ata la cadena
  a la clave del tenant.
- **Positivo:** la firma no forma parte de la cadena, así que un
  fallo de firma nunca rompe la secuencia: el lote queda sin
  firmar y el verificador lo dice (`INCOMPLETE`), sin inventar
  datos.
- **Positivo:** el `key_id` deja auditar qué clave firmó cada lote
  sin exponer material secreto, y prepara la rotación.
- **Negativo:** en laboratorio (clave efímera) las firmas no
  sobreviven a un reinicio: tras reiniciar, el verificador no
  tiene clave de confianza y el resultado es `INCOMPLETE`. Es
  deliberado y se avisa en el log; en producción hay que poner la
  `.pem` y la `.pub`.
- **Negativo:** la rotación de claves no está implementada: rotar
  sin conservar la pública antigua rompe la verificación de los
  lotes antiguos.
- **Pendiente:** definir el procedimiento de rotación (dónde viven
  las públicas antiguas, publicación de la rotación, anclajes
  Rekor de lotes con la clave antigua).
