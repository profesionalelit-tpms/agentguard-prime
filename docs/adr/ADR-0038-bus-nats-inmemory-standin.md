# ADR-0038: Bus NATS JetStream + InMemoryBus como stand-in de laboratorio

- **Estado:** Aceptado
- **Fecha:** 2026-12-02
- **Fase:** 7
- **Relacionados:** ADR-0008 (bus de eventos NATS JetStream),
  ADR-0037 (outbox transaccional + inbox), `retail/bus.py`

## Contexto

ADR-0008 decidió NATS JetStream como bus de eventos del núcleo
retail. La Fase 7 implementa el contrato del bus (`retail/bus.py`:
`Bus`, `subject_for`, `OutboxRelay`, `InboxConsumer`) y dos
implementaciones: `NatsBus` (producción) e `InMemoryBus`
(laboratorio y tests). Este ADR fija por qué NATS sigue siendo la
decisión, qué hace cada implementación y por qué no Kafka o
Redpanda aquí.

## Decisión

### 1. Subjects jerárquicos con el tenant dentro

`subject_for(tenant, event_type)` da
`orders.<tenant>.<evento_snake>`: por ejemplo,
`orders.acme.order_placed`. El tenant va en el subject y en el
payload del evento. Un consumidor se suscribe al subject exacto
del evento que le interesa; un consumidor de otro tenant no
recibe (ni puede suscribirse a) subjects de un tenant que no es
el suyo sin que el subject lo delate. El tenant en el subject es
defensa en profundidad, no el aislamiento: el aislamiento real
es la RLS de Postgres (Fase 8).

### 2. `NatsBus`: producción, y falla rápido sin `nats-py`

`NatsBus` publica en NATS JetStream (URL por entorno `NATS_URL`,
por defecto `nats://localhost:4222`, el servicio `nats` del
`docker-compose.yml`, con persistencia, streams con replay y
acks). En este repo `nats-py` **no está instalado**: publicar o
suscribirse lanza `RuntimeError` con el motivo. Es deliberado:
un bus que publica en el vacío es peor que un bus que no
arranca. Cuando la dependencia exista (imagen del compose), la
publicación usa el cliente asyncio de `nats-py` con acks de
JetStream. JetStream da lo que el dominio necesita y nada más:
persistencia del stream (replay), entrega at-least-once con ack
y deduplicación en el receptor vía inbox (ADR-0037).

### 3. `InMemoryBus`: stand-in de laboratorio, no un segundo bus

`InMemoryBus` entrega síncrona a los handlers del subject
exacto, en orden de suscripción, y guarda todo lo publicado en
`.published` para que los tests lo inspeccionen. Es lo que usan
los tests, el desarrollo local y `retail-mcp`. No es un bus de
producción: no persiste, no hay replay, no hay acks y todo vive
en un proceso. Su única promesa es el contrato `Bus`
(`publish`/`subscribe`) y el formato de subject, que son los
mismos que en NATS. Cambiar de uno a otro no cambia el código
que publica o consume: solo cambia la implementación inyectada.

### 4. Por qué no Kafka ni Redpanda aquí

- **Kafka:** es el referente de buses de eventos, pero es un
  sistema aparte (ZooKeeper/KRaft, brokers, topics, particiones)
  con una operación que no se corresponde con el tamaño de este
  proyecto: un solo binario de NATS con JetStream embebido cubre
  streams persistentes, replay y acks sin clúster. Kafka además
  cobra su exactly-once aparente con transacciones e
  idempotencia del productor, que es justo lo que el diseño ya
  resuelve con outbox + inbox (ADR-0037): pagar el coste
  operativo de Kafka para duplicar una garantía que ya existe
  no compensa.
- **Redpanda:** misma objeción, menor: es compatible con Kafka
  y más ligero (un solo binario, sin ZooKeeper), y sería la
  alternativa si NATS se quedara corto. Pero introduce el
  protocolo Kafka entero (particiones, grupos de consumidores,
  offsets) para un dominio que solo necesita publicar un evento
  por subject y consumirlo con ack. NATS JetStream es más simple
  de operar, su cliente es más pequeño y el compose ya levanta
  el servicio `nats`. Si algún día hace falta el ecosistema
  Kafka (conectores, stream processing), Redpanda es el cambio
  documentado, no Kafka con ZooKeeper.

## Alternativas descartadas

- **Kafka como bus principal:** ver §4: coste operativo
  desproporcionado para un solo servicio publicando eventos de
  pedidos; la garantía exactly-once que vende la duplica el
  outbox + inbox que ya existe.
- **Redpanda como bus principal:** ver §4: más ligero que
  Kafka, pero sigue siendo protocolo Kafka para un problema que
  NATS resuelve con menos piezas. Queda como alternativa si
  NATS se queda corto.
- **Publicar directo en Postgres con `LISTEN`/`NOTIFY`:** el
  store ya es Postgres en producción y `NOTIFY` es tentador,
  pero no persiste el mensaje (si nadie escucha, se pierde), no
  tiene replay y no escala a varios consumidores con acks. El
  outbox + bus separa "guardar" de "publicar" por diseño
  (ADR-0037).
- **Un bus propio sobre HTTP (webhooks):** cada consumidor
  necesitaría endpoint, reintentos, firma y deduplicación por
  su cuenta. Es reinventar JetStream peor: sin persistencia ni
  replay, y con el acoplamiento de que el publicador conoce a
  cada consumidor.

## Consecuencias

- **Positivo:** el dominio no depende del bus: `InMemoryBus` en
  tests y `NatsBus` en producción comparten contrato y subjects.
- **Positivo:** NATS JetStream es operable con un solo binario
  y da persistencia, replay y acks sin clúster.
- **Positivo:** `NatsBus` sin `nats-py` falla rápido y claro en
  vez de publicar en el vacío.
- **Negativo:** `InMemoryBus` no prueba nada de NATS: la
  publicación real contra JetStream (acks, replay, streams)
  solo se valida con el compose (pendiente, Fase 11).
- **Negativo:** si el dominio crece hasta necesitar el
  ecosistema Kafka (conectores, procesamiento de streams), el
  cambio de bus es un cambio de implementación del contrato
  `Bus`, no del dominio; pero habrá que escribirlo.
