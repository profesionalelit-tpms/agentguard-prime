# ADR-0045: Liberar la reserva de un pedido pagado y reembolsado + `RETAIL_MCP_URL` dentro del sandbox

- **Estado:** Aceptado
- **Fecha:** 2026-12-02
- **Fase:** 8
- **Relacionados:** ADR-0039 (saga durable, §5), ADR-0011 (sandbox
  Docker), ADR-0025 (modelo sandbox), ADR-0027 (egress allowlist),
  `retail/aggregate.py`, `retail/saga.py`,
  `gateway/sandbox/docker_runtime.py`, `docs/THREAT_MODEL.md` (R15)

## Contexto

Dos correcciones de la Fase 7, ambas decisiones de dominio y de
plataforma que quedaron documentadas como pendientes:

1. **La reserva retenida tras fallar la confirmación.**
   ADR-0039 §5 documentó el quirk: si `confirm_order` falla, la
   compensación LIFO es `refund` + `release_stock`; el reembolso
   se emitía, pero `release_stock` era no-op en `paid` y la
   reserva quedaba retenida (pedido `paid`, 2 unidades
   reservadas) hasta intervención manual. El propio ADR-0039
   decía que permitir liberar la reserva de un pedido pagado y
   reembolsado era una decisión de dominio con su propio ADR.
   Esta es esa decisión. Decisión del dueño: "cuando hay
   reembolso, la reserva se libera sola".
2. **El caveat R15: `RETAIL_MCP_URL` no entraba en el sandbox.**
   El runner lee `RETAIL_MCP_URL` del entorno para saber dónde
   está retail-mcp. Con `FakeRuntime` funciona (hereda el
   entorno del gateway); con `DockerRuntime` no: `build_command`
   solo pasaba `-e` para proxy, `SANDBOX_WORKDIR` y las
   credenciales del spec. Dentro del contenedor la variable no
   existía, el runner caía a `http://127.0.0.1:8082` — el propio
   contenedor — y `crear_pedido` fallaba con -32603 aunque
   retail-mcp estuviera sano.

## Decisión

### 1. Liberar la reserva cuando hay reembolso

- **Agregado** (`retail/aggregate.py`): la transición
  `release_stock` se abre desde `paid` (`"paid":
  {"confirm": "confirmed", "release_stock": "paid"}`).
  Liberar no cambia el `status`, igual que desde
  `stock_reserved` y `payment_failed`. Esto solo abre la
  transición en la máquina de estados; la regla de negocio
  vive en el servicio.
- **Servicio** (`RetailSagaServices.release_stock`): un pedido
  `paid` se libera **solo si en su historial ya existe un
  evento `PaymentRefunded`**. Un pedido `paid` SIN reembolso
  sigue siendo no-op: no se libera stock de un pedido pagado
  sin reembolsar, porque ese pedido aún se puede enviar y el
  cliente ya pagó por esas unidades.
- **El orden LIFO ya funciona:** la compensación de un fallo de
  confirmación ejecuta `refund` ANTES que `release_stock`, así
  que cuando `release_stock` corre, el `PaymentRefunded` ya
  está en el historial. No hizo falta reordenar nada.
- **Idempotencia intacta:** si ya hay un `StockReleased` en el
  historial, no se duplica (el guardado que ya existía se
  mantiene y cubre también el caso `paid` + reembolsado).

Resultado: una saga que falla en `confirm_order` queda
`compensated` con el dinero devuelto **y** el stock libre; el
pedido queda `paid` + reembolsado (el estado `paid` no cambia:
el reembolso es constancia en el historial, no un cambio de
estado del pedido, igual que antes).

### 2. Inyectar `RETAIL_MCP_URL` en el sandbox Docker

- **`DockerRuntime.build_command`**: añade `-e RETAIL_MCP_URL`
  (solo el nombre, sin valor — igual que las credenciales)
  **solo cuando el spec pide egress al host de retail-mcp**,
  es decir, cuando la `egress_allowlist` del spec contiene el
  host resuelto de `RETAIL_MCP_URL`. Sin egress a retail-mcp no
  se pasa nada: el runner no necesita saber dónde está un
  servicio al que no puede llamar.
- **`DockerRuntime.run`**: fija `env["RETAIL_MCP_URL"]` con el
  valor resuelto desde el entorno del gateway (misma resolución
  que `gateway.main._retail_mcp_url()`: `RETAIL_MCP_URL` o el
  default `http://retail-mcp:8082`). El valor viaja solo en el
  entorno del proceso hijo de `docker`, nunca en argv ni en
  logs — igual que las credenciales, aunque no sea un secreto.
- **La URL debe ser alcanzable DESDE el contenedor.**
  `127.0.0.1` no vale dentro del contenedor: es el propio
  contenedor, no el host ni el gateway. En Compose la URL es el
  nombre del servicio en la red de Compose, p. ej.
  `http://retail-mcp:8082` (ese es el default cuando el gateway
  no fija `RETAIL_MCP_URL`). Si el operador deja
  `RETAIL_MCP_URL=http://127.0.0.1:8082`, la inyección funciona
  pero las herramientas retail fallan con -32603 dentro del
  contenedor; es un error de configuración, no del runtime, y
  queda documentado aquí y en THREAT_MODEL R15.
- **`FakeRuntime`**: no necesitó cambios. Hereda el entorno del
  gateway (`sanitize_env_for_sandbox` solo quita variables de
  proxy), así que el runner ya ve `RETAIL_MCP_URL`; hay un test
  nuevo que lo fija contra un retail-mcp de mentira por HTTP.

## Alternativas descartadas

- **Liberar la reserva de cualquier pedido `paid`, con o sin
  reembolso.** Regalaría stock pagado: un pedido pagado sin
  reembolsar aún se puede enviar, y liberar su reserva dejaría
  el envío sin stock reservado. El reembolso es la señal de que
  el pedido ya no se va a cumplir; sin él, no hay liberación.
- **Cambiar el estado del pedido al liberar (`paid` ->
  `cancelled` o a un estado nuevo).** Liberar es un efecto
  sobre el stock, no un cambio de estado del pedido: el pedido
  pagado y reembolsado queda `paid` con el reembolso en el
  historial, igual que `PaymentRefunded` no tocaba el estado
  antes (ADR-0039). Inventar un estado nuevo rompería las
  proyecciones y el resto de transiciones sin aportar nada.
- **Reordenar la compensación LIFO (liberar antes de
  reembolsar).** Imposible con la regla nueva: liberar exige el
  reembolso previo. El orden actual (`refund` y luego
  `release_stock`) ya es el correcto; tocarlo rompería la
  invariante "el dinero no se mueve sin el resto de la
  deshecha" de ADR-0039 §5.
- **Pasar `RETAIL_MCP_URL` como credencial del spec en
  `gateway/main.py`.** Funcionaría, pero metería una URL de
  servicio en el mecanismo de secretos: se redactaría en logs
  como si fuera un secreto y quedaría acoplada a la lista de
  credenciales del spec en vez de a la condición real (egress
  a retail-mcp). La inyección vive en el runtime, donde está
  la decisión de qué entra en el contenedor.
- **Pasar `RETAIL_MCP_URL` siempre, haya egress o no.** Un
  sandbox sin egress a retail-mcp no debe saber dónde está el
  servicio: darle la URL no le da red (sigue con
  `--network none`), pero es información que no necesita y
  rompe el principio de mínimo necesario del sandbox.

## Consecuencias

- **Positivo:** el fallo de confirmación ya no deja trabajo
  manual ni stock retenido: la saga compensada devuelve el
  dinero y libera la reserva en el mismo camino.
- **Positivo:** el camino gateway -> sandbox Docker ->
  retail-mcp ya tiene la variable que le faltaba; el caveat
  R15 queda resuelto a nivel de código.
- **Negativo (residual):** la validación con Docker real sigue
  pendiente en una máquina con Docker (en este entorno no hay
  daemon): `build_command` y `run` se verifican con tests sin
  daemon y con un doble de `docker`, no contra un contenedor
  de verdad.
- **Negativo (residual):** si el operador configura
  `RETAIL_MCP_URL` con `127.0.0.1`, el sandbox Docker recibe
  una URL inalcanzable desde el contenedor. No hay validación
  en el runtime que lo impida: la URL es configuración del
  despliegue, no un valor que el gateway pueda corregir solo.
