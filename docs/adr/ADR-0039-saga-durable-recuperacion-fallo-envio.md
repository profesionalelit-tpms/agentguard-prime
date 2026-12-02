# ADR-0039: Saga orquestada durable + recuperación tras caída + tensión del fallo de envío

- **Estado:** Aceptado
- **Fecha:** 2026-12-02
- **Fase:** 7
- **Relacionados:** ADR-0010 (sagas orquestadas), ADR-0036 (event
  sourcing), ADR-0037 (outbox + inbox), `retail/saga.py`

## Contexto

Un pedido toca stock, cobro, confirmación, envío y aviso, y cada
paso puede fallar a mitad. ADR-0010 decidió sagas orquestadas
durables en Python. La Fase 7 las implementa en
`retail/saga.py` (`SagaOrchestrator`, `RetailSagaServices`) con el
estado persistido en el store (`save_saga`/`load_saga`). Este ADR
fija las reglas que el orquestador garantiza, cómo se recupera
tras una caída y, sobre todo, la tensión que queda documentada
sin resolver: qué pasa cuando el envío falla con el pedido ya
confirmado.

## Decisión

### 1. Persistir antes de ejecutar

Antes de cada paso se guarda el estado con `current_step`
fijado y `attempts` incrementado. Si el proceso muere dentro del
paso, la reanudación sabe dónde estaba y no repite lo ya
completado. `resume_all()` retoma todas las sagas en `running`
desde sus `completed_steps`: los pasos ya hechos no se
re-ejecutan. Las pruebas de propiedades (Hypothesis, 50 ejemplos
por invariante) verifican que, para cualquier subconjunto de
pasos que fallen y cualquier orden de caída, cada
`SagaStepCompleted` aparece como mucho una vez por saga.

### 2. Pasos y compensaciones idempotentes

Cada servicio recarga el agregado desde el store antes de actuar
(el log manda, no el dict) y comprueba el estado actual: si el
efecto ya ocurrió, no hace nada. Los appends usan claves de
idempotencia deterministas (`order:<id>:<paso>`): re-ejecutar un
paso no duplica eventos ni efectos. El cobro es reintentable a
nivel de servicio (`charge` acepta cobrar desde
`payment_failed`), no a nivel de saga.

### 3. El paso que falla no se reintenta dentro de la saga

Una saga no es un bucle de reintentos: si un paso falla, se
compensa en orden inverso (LIFO). El reintento de cobro es de una
saga nueva o del servicio, no del orquestador.

### 4. Fallar cerrado: si una compensación falla, se para

Si una compensación falla, la saga queda en `failed` **sin
seguir deshaciendo a medias**. El motivo: deshacer a medias es
peor que no deshacer. Si el envío ya salió, la saga queda en
`needs_manual_review` y la compensación se detiene: reembolsar
un pedido en camino sería peor que pedirle a un humano que
decida. Los estados terminales son exactamente cuatro:
`completed`, `compensated`, `failed`, `needs_manual_review`.

### 5. La tensión documentada: fallo de envío con pedido confirmado

Con los servicios reales, una saga que falla en `ship_order`
tras confirmar termina en **`failed`**: la primera compensación
LIFO es `cancel_order`, y el agregado **prohíbe cancelar desde
`confirmed`** (solo desde `created`, `stock_reserved` o
`payment_failed`). La compensación se detiene ahí, antes del
reembolso: el pedido queda pagado y confirmado, el stock sigue
reservado y **no hay ningún `PaymentRefunded`**. Un humano
decide (por ejemplo, enviar el pedido a mano con
`RetailService.ship_order`, que es el camino diseñado: el pedido
sigue siendo enviable desde `confirmed`).

Por qué es así y por qué no se "arregla":

- **No se reembolsa a ciegas.** Reembolsar sin haber cancelado
  el pedido ni liberado el stock movería el dinero dejando el
  resto sin deshacer: el cliente tendría el dinero de vuelta y
  el pedido seguiría confirmado con el stock reservado, listo
  para enviarse dos veces (una con el reembolso ya hecho). El
  dinero no se mueve sin el resto de la deshecha.
- **No se cambia el agregado para permitir cancelar desde
  `confirmed`.** La prohibición existe porque un pedido
  confirmado es un compromiso con el cliente y con el almacén:
  cancelarlo por programa, en caliente, dentro de una
  compensación automática, escondería que algo falló en el
  envío. Fingir una cancelación que el dominio no permite sería
  mentir sobre el resultado de la saga. Si algún día el negocio
  decide que un pedido confirmado sí se puede cancelar, ese
  cambio es una decisión de dominio con su propio ADR, no un
  apaño para que la saga "quede bonita".
- **No se reintenta el envío dentro de la saga.** Ver §3: la
  saga no es un bucle de reintentos. Un reintento de envío es
  una saga nueva o una acción manual del operador.

El mismo patrón vale para el fallo de confirmación, que las
pruebas de propiedades cazaron: si `confirm_order` falla, la
compensación LIFO es `refund` + `release_stock`. **RESUELTO en
Fase 8 por ADR-0045** ("cuando hay reembolso, la reserva se
libera sola"): `release_stock` ahora permite liberar un pedido
`paid` solo si ya hay un `PaymentRefunded` en su historial, y
la compensación LIFO ejecuta `refund` antes que
`release_stock`, así que el orden funciona. La saga queda
`compensated`, el dinero volvió **y el stock queda libre**
(pedido `paid` + reembolsado, 2 unidades de vuelta en
disponible). Un pedido pagado SIN reembolso sigue sin
liberarse por programa: `release_stock` es no-op en ese caso.

### 6. El orquestador no publica en el bus

Los eventos de saga van al store y de ahí al outbox; quien
publica es `OutboxRelay` (ADR-0037). Publicar también desde el
orquestador duplicaría la entrega. El bus se recibe en el
constructor solo para el cableado futuro.

## Alternativas descartadas

- **Coreografía (cada servicio escucha eventos y reacciona) en
  vez de orquestación:** sin un orquestador no hay un sitio
  donde ver el estado de la saga ni desde donde retomarla tras
  una caída; la compensación LIFO y el "fallar cerrado" se
  repartirían entre servicios y serían imposibles de probar
  como un todo. La orquestación es lo que hace testeable la
  recuperación.
- **Temporal como motor de saga:** ADR-0010 ya lo dejó como
  perfil opcional: un servidor aparte, un SDK y una operación
  que no se corresponden con una saga de 5 pasos. El
  orquestador en Python con el estado en el store da lo mismo
  para este tamaño sin infraestructura nueva.
- **Reembolsar a ciegas cuando la cancelación falla:** ver §5:
  mueve el dinero sin deshacer el resto y deja el pedido en un
  estado que permite enviarlo dos veces.
- **Permitir `cancel` desde `confirmed` solo para la saga:**
  una excepción por el llamador rompe la máquina de estados del
  agregado: el agregado dejaría de ser la única fuente de qué
  transiciones existen. Si se permite, se permite para todos,
  con su ADR.
- **Reintentar el paso fallido dentro de `run`:** convierte la
  saga en un bucle con tiempos de espera y políticas de
  reintento por paso, y esconde fallos transitorios (un
  transportista caído) detrás de esperas. El reintento vive en
  el servicio o en una saga nueva.

## Consecuencias

- **Positivo:** la saga sobrevive a la caída del proceso:
  `resume_all()` retoma sin repetir pasos ni duplicar eventos
  (verificado con Hypothesis y con la prueba de integración de
  caída a mitad).
- **Positivo:** fallar cerrado deja el dinero quieto: ningún
  reembolso sin el resto de la deshecha, ningún pedido en camino
  reembolsado por programa.
- **Positivo:** los estados terminales son cuatro y explícitos:
  siempre se sabe en qué quedó una saga, sin estados
  intermedios que duren para siempre.
- **Negativo:** el fallo de envío deja trabajo manual: un pedido
  pagado y confirmado esperando a que un humano decida. Es el
  precio de no mentir sobre el resultado ni mover el dinero a
  ciegas; el camino manual (`ship_order` del servicio) existe y
  está probado.
- **Negativo:** el fallo de confirmación dejaba la reserva
  retenida (quirk documentado en §5). **Resuelto en Fase 8
  (ADR-0045):** la compensación LIFO ahora libera la reserva
  del pedido pagado y reembolsado; el quirk ya no existe.
- **Negativo:** la saga es síncrona (`start` + `run` en el
  mismo proceso): si el proceso muere, la saga queda en
  `running` hasta que alguien llama a `resume_all()`. No hay
  scheduler que la retome solo; el arranque de `retail-mcp`
  debería llamarlo (pendiente, Fase 9).
