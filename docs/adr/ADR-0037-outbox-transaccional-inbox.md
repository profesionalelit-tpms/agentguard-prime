# ADR-0037: Outbox transaccional + inbox (at-least-once, deduplicación)

- **Estado:** Aceptado
- **Fecha:** 2026-12-02
- **Fase:** 7
- **Relacionados:** ADR-0008 (bus NATS JetStream), ADR-0009
  (PostgreSQL event store + outbox + RLS), ADR-0036 (event
  sourcing), ADR-0038 (bus)

## Contexto

Guardar el evento y publicarlo en el bus son dos escrituras en
dos sistemas distintos: si se guarda el evento pero no se
publica, el resto del sistema no se entera; si se publica pero no
se guarda, el bus anuncia un cambio que no existe. El patrón
outbox resuelve el doble commit escribiendo evento + fila de
outbox en UNA transacción y dejando que un relay publique
después. El precio es que la entrega es **at-least-once** (un
evento puede llegar dos veces) y el consumidor tiene que
deduplicar con inbox. Este ADR fija ese contrato tal como está
implementado en `retail/store.py` y `retail/bus.py`.

## Decisión

### 1. Evento y fila de outbox en una sola transacción

`EventStore.append` y `append_many` insertan el evento y su fila
de outbox dentro del mismo `with conn`: o aparecen los dos o
ninguno. Un evento nunca se pierde sin su publicación pendiente,
ni se publica un evento sin su cambio de estado. `append_many`
es lo que hace atómica la reserva de stock (evento del pedido +
un espejo por SKU en un solo commit: o se reservan todos o
ninguno).

### 2. Reclamo con `claimed_at`: stand-in de `SKIP LOCKED`

`outbox_claim(limit)` marca `claimed_at` en la misma transacción
en la que lee las filas pendientes: dos relays en el mismo
proceso no reclaman la misma fila. Es el stand-in documentado de
`SELECT ... FOR UPDATE SKIP LOCKED` de Postgres (ADR-0009); en
producción el relay usa ese bloqueo real y varios relays pueden
trabajar en paralelo sin pisarse. En SQLite el reclamo solo vale
para un solo proceso: con dos procesos contra el mismo archivo,
el reclamo no es atómico entre ellos.

### 3. `outbox_release`: la recuperación cuando publicar falla

Si el relay falla a mitad de una pasada, lo ya publicado queda
marcado (`published = 1`) y la fila que falló más las que
quedaban se **liberan** (`claimed_at` a NULL) con
`outbox_release`, para que la siguiente pasada las vuelva a
reclamar en vez de quedar bloqueadas con un `claimed_at`
huérfano. Sin `outbox_release`, una caída del relay dejaría filas
reclamadas para siempre: publicadas cero veces y nunca
reintentadas. La excepción se propaga para que el llamador (el
scheduler del relay) se entere de que la pasada falló.

### 4. At-least-once + inbox: el consumidor deduplica

`OutboxRelay.relay_once` publica cada fila reclamada en
`subject_for(tenant, type)` y la marca; si publicar falla a
mitad, la fila se libera y se republicará en la siguiente
pasada. Un evento puede por tanto llegar **dos veces** al
consumidor. `InboxConsumer.handle(event_id, handler)` devuelve
False si el evento ya se vio (se salta sin ejecutar el handler)
y True si ejecutó el handler y lo marcó. Si el handler lanza, el
evento NO se marca: la siguiente entrega lo reintentará. La
marca es `INSERT OR IGNORE` en la tabla `inbox`: idempotente.

La regla que esto impone a quien escribe un consumidor: **el
handler tiene que ser idempotente o, como mínimo, no tener
efectos que duelan dos veces**. El inbox protege contra la doble
entrega del mismo `event_id`, no contra un handler que hace dos
cosas distintas con dos eventos distintos que representan el
mismo hecho (eso se evita con claves de idempotencia en el
origen, no en el consumidor).

### 5. El outbox es por tenant, como el evento

Cada fila lleva `tenant`, y el subject lo incluye
(`orders.<tenant>.<evento>`). Un relay que publica para varios
tenants no mezcla: el subject y el payload llevan el tenant del
evento que los originó.

## Alternativas descartadas

- **Publicar directo desde el servicio (sin outbox):** el
  doble commit: si el proceso muere entre guardar y publicar,
  el evento existe pero nadie se entera; si muere entre publicar
  y guardar, el bus anuncia algo que no existe. El outbox es lo
  que hace que "guardado" implique "publicación pendiente".
- **Exactly-once en la entrega:** no existe con un bus real
  (NATS JetStream da at-least-once con acks). Prometer
  exactly-once sería mentir; el diseño correcto es at-least-once
  + deduplicación en el receptor, que es lo implementado.
- **Borrar la fila del outbox al publicar, en vez de marcarla:**
  perdería el historial de qué se publicó y cuándo, y haría
  imposible auditar si un evento llegó al bus. Marcar
  (`published = 1`) conserva la evidencia.
- **Reclamo sin `claimed_at` (leer y marcar después):** dos
  relays leerían las mismas filas pendientes y las publicarían
  dos veces cada uno. El reclamo tiene que ser parte de la misma
  transacción que la lectura.

## Consecuencias

- **Positivo:** ningún evento se pierde entre el store y el bus,
  y ningún evento se publica sin su cambio de estado: la
  transacción lo garantiza.
- **Positivo:** una caída del relay no atasca el outbox: lo
  publicado queda marcado y lo demás se libera para la siguiente
  pasada (`outbox_release`).
- **Positivo:** el consumidor es seguro ante la doble entrega:
  el mismo `event_id` se procesa una sola vez.
- **Negativo:** la entrega es at-least-once por diseño: quien
  consuma sin inbox verá eventos duplicados. El inbox es
  obligatorio, no opcional.
- **Negativo:** en SQLite el reclamo no es seguro entre
  procesos: con dos relays en procesos distintos contra el mismo
  archivo, ambos pueden reclamar la misma fila. En producción
  manda `SKIP LOCKED` (ADR-0009).
- **Negativo:** un relay que no corre deja el outbox creciendo
  en silencio: no hay ninguna alarma si nadie reclama. El
  monitoreo del outbox pendiente (filas con `published = 0` por
  antigüedad) queda para la Fase 9.
