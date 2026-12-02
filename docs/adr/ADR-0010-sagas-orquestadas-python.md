# ADR-0010: Sagas orquestadas durables en Python

- **Estado:** Aceptado (diseño previsto; la implementación llega en una fase posterior)
- **Fecha:** 2026-12-02
- **Fase:** 1

## Contexto

Un pedido retail cruza varios pasos que pueden fallar por separado:
reservar stock → cobrar → crear envío. Si el cobro falla después de
reservar stock, hay que liberar la reserva (compensación). Sin un
mecanismo que recuerde en qué paso iba cada pedido, un fallo a mitad
deja el sistema en un estado a medias: stock reservado y pedido sin
cobrar, o cobrado y sin envío.

## Decisión

Las sagas son **orquestadas y durables, en Python**:

- Un **orquestador** (servicio propio) guarda la saga como una
  **máquina de estados con historial persistido** en PostgreSQL
  (ADR-0009): cada paso ejecutado y cada compensación quedan
  registrados como eventos, así que si el orquestador se cae, retoma
  donde iba al rearrancar.
- Cada paso es idempotente y cada **compensación también es
  idempotente** (liberar la misma reserva dos veces no descuenta dos
  veces); las compensaciones se prueban con fallos inyectados
  (Toxiproxy, ADR-0014) y con pruebas de propiedades (Hypothesis).
- **Regla de cuándo orquestar:** si el flujo tiene más de 3 pasos, o
  tiene ramas (según el resultado va por un camino u otro), o tiene
  plazos (si no se cobra en X minutos, se cancela), se orquesta. Los
  flujos simples de 2–3 pasos lineales pueden hacerse con coreografía
  de eventos sin orquestador.

## Alternativas descartadas

- **Coreografía pura (cada servicio reacciona a eventos, sin
  orquestador):** más simple al principio, pero con más de 3 pasos el
  flujo queda repartido por varios servicios y nadie sabe en qué paso
  va un pedido; depurar una saga a medias es muy difícil.
- **Temporal (motor de workflows durable):** el estándar para sagas
  durables, con reintentos y visibilidad incorporados. Queda como
  **perfil opcional**: si el volumen o la complejidad lo exige, el
  orquestador Python se puede sustituir por Temporal sin cambiar los
  pasos (cada paso ya es una función idempotente). Hoy no se adopta
  porque añade un servicio pesado (JVM, base de datos propia) a un
  sistema que aún no lo necesita.
- **Transacción distribuida 2PC / XA:** garantiza atomicidad entre
  servicios, pero bloquea recursos, no escala y casi ningún servicio
  moderno la soporta; las sagas con compensación son el patrón
  aceptado para este caso.

## Consecuencias

- **Positivo:** el estado de cada pedido es visible y reanudable; un
  fallo a mitad no deja datos a medias sin compensar.
- **Positivo:** el diseño deja la puerta abierta a Temporal sin
  reescribir los pasos.
- **Negativo:** hay que escribir el orquestador y su persistencia; es
  más código que la coreografía pura.
- **Negativo:** la consistencia es eventual: entre el fallo y la
  compensación hay una ventana en la que el estado es transitorio
  (ver riesgo 4 de `docs/THREAT_MODEL.md`).
- **Pendiente:** definir los flujos de saga (pedido, devolución),
  sus pasos, compensaciones y plazos en la fase del núcleo retail.
