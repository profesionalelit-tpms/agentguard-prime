# ADR-0008: Bus de eventos con NATS JetStream

- **Estado:** Aceptado (diseño previsto; la implementación llega en una fase posterior)
- **Fecha:** 2026-12-02
- **Fase:** 1

## Contexto

El núcleo retail (pedidos, stock, envíos) y el plano de seguridad
(decisiones del gateway, eventos de auditoría) se comunican por
eventos: un pedido creado debe descontar stock, avisar al envío y
quedar registrado, aunque un servicio esté caído un momento. Hace
falta un bus de eventos ligero, persistente (que no pierda mensajes),
con entrega garantizada y que corra bien en un Linux ligero.

## Decisión

El bus de eventos es **NATS JetStream** (Apache 2.0, CNCF):

- Un solo binario de ~20 MB, ~140 MiB de RAM en reposo: cabe en el
  Linux ligero del proyecto sin pelear por recursos.
- JetStream añade persistencia en disco, streams con replay y
  confirmación de entrega (ack) sobre NATS.
- Los consumidores usan entrega at-least-once con idempotencia en el
  receptor (ADR-0009, ADR-0010): un evento puede llegar dos veces,
  pero su efecto se aplica una sola vez.

## Alternativas descartadas

- **Redpanda:** compatible con la API de Kafka, en un solo binario y
  muy rápido. Queda como **alternativa documentada**: si en el futuro
  hace falta compatibilidad Kafka o más rendimiento, se puede cambiar
  el bus sin tocar la lógica de eventos (los eventos son JSON con el
  mismo esquema). Hoy NATS gana por ser más ligero.
- **Kafka:** el estándar de la industria para eventos, pero exige
  JVM, ZooKeeper/KRaft y mucha más RAM y disco; es sobreingeniería
  para este volumen. Queda solo como **perfil opcional** si algún
  despliegue futuro lo exige (por ejemplo, integrarse con un Kafka
  ya existente).
- **RabbitMQ:** buen broker con colas y routing flexible, pero su
  modelo es de colas, no de streams con replay; para event sourcing
  (releer el historial desde el principio) JetStream encaja mejor.
- **PostgreSQL LISTEN/NOTIFY como bus:** evita un servicio más, pero
  no persiste mensajes, no reintenta y no escala; el outbox (ADR-0009)
  ya usa Postgres para publicar, pero el transporte entre servicios es
  NATS.

## Consecuencias

- **Positivo:** bus ligero y persistente con un solo contenedor en el
  compose; replay de eventos gratis para reconstruir estado.
- **Positivo:** el cambio a Redpanda/Kafka, si llega, es de transporte,
  no de modelo de eventos.
- **Negativo:** NATS JetStream es menos conocido que Kafka en
  entrevistas y en equipos; hay que documentar su operación básica
  (streams, consumers, acks) en el repo.
- **Pendiente:** definir los streams (`orders`, `stock`, `shipping`,
  `audit`), el esquema de eventos y la política de retención en la
  fase del núcleo retail.
