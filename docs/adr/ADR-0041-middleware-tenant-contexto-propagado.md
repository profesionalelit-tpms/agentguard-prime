# ADR-0041: Middleware de tenant + contexto propagado (contextvars)

- **Estado:** Aceptado
- **Fecha:** 2026-12-02
- **Fase:** 8

## Contexto

El tenant verificado vive en el claim `tenant` del JWT
(`gateway/identity.py`, ADR-0012) y cada endpoint lo vuelve a leer
llamando a `identity.authenticate`. Eso funciona, pero el tenant
tenía que pasarse como argumento por todas las firmas para llegar a
la lógica que lo necesita (store, relay, auditoría), y nada
impedía que un endpoint tomara un `tenant` del cuerpo de la
petición y lo usara como si fuera el verificado. Hace falta un solo
lugar donde el tenant quede fijado tras autenticar y desde donde se
propague al resto de la petición, incluidos los jobs en background
que se lanzan desde ella.

## Decisión

1. **Nuevo módulo `gateway/tenant_context.py`** con
   `TenantContext` (dataclass inmutable: `tenant`, `agent_id`,
   `trace_id`) guardado en una `contextvars.ContextVar`.
   - `set_current_context()` / `reset_current_context()` (el
     middleware fija y resetea; el reset va en `finally`).
   - `get_current_tenant()` / `get_current_context()`: devuelven
     `None` fuera de una petición autenticada (fail-closed: sin
     contexto no se asume ningún tenant).
   - `run_with_tenant_context(ctx, func, ...)`: copia el contexto
     (`contextvars.copy_context`) y ejecuta `func` dentro de él.
     Es la forma de propagar el tenant a un job en background
     (hilo, `asyncio.to_thread`, tarea): los hilos no heredan
     `contextvars` solos, y sin la copia el job vería el contexto
     vacío. El contexto del llamador no se toca.
2. **Middleware HTTP `tenant_context_middleware`**, registrado en
   `gateway/main.py` ANTES que `trace_id_middleware` en el archivo
   (FastAPI ejecuta los middlewares en orden inverso al registro,
   así que corre DESPUÉS que él y puede leer el trace-id de
   `request.state`). Intenta `identity.authenticate(request)`; si
   tiene éxito fija el contexto y añade el header `X-Tenant` a la
   respuesta (el llamador ya conoce su tenant: viene de su propio
   JWT). Si la autenticación falla NO fija nada y deja que el
   endpoint devuelva su propio 401/403: el middleware no autentica,
   solo propaga la identidad ya verificada.
3. **El tenant nunca se toma del cuerpo.** En `POST /mcp`, tras
   autenticar, `body_tenant_mismatch(body, jwt_tenant)` revisa las
   claves `tenant` / `tenant_id` en el nivel superior del cuerpo y
   dentro de `params`: si alguna difiere del tenant del JWT, la
   petición se deniega con 403 (JSON-RPC `-32003`) y queda en el
   ledger como `auth_failed`. Un cuerpo sin tenant pasa: el tenant
   es el del JWT.
4. **El relay del outbox NO usa este contexto para decidir qué
   publicar.** Publica con el tenant de la fila del outbox
   (`retail/bus.py`: `subject_for(row["tenant"], ...)`), nunca con
   un tenant que venga del cuerpo ni de la petición que originó el
   evento. El contexto es para el gateway; el relay es para el dato
   guardado.

## Consecuencias

- **Positivo:** el tenant se fija una sola vez por petición y está
  disponible en todo el código que corre dentro de ella sin
  pasarlo por cada firma, y sin que una petición pueda ver el
  tenant de otra (cada tarea asyncio tiene su propio contexto).
- **Positivo:** el rechazo del tenant del cuerpo queda en un solo
  punto (`/mcp`), con su test, en vez de repartido por endpoints.
- **Negativo:** el middleware llama a `identity.authenticate` una
  vez más por petición (el endpoint vuelve a llamar): una
  verificación JWT extra por petición. Es barata (EdDSA local, sin
  red) y es lo que permite fijar el contexto antes de que el
  endpoint decida; se acepta.
- **Negativo:** `contextvars` no cruza procesos: un job en otro
  proceso (otro worker, otra réplica) no ve el contexto y debe
  recibir el tenant por su propio canal (el evento, la fila del
  outbox, el mensaje de NATS) — que es justo lo que ya hace el
  relay. Este módulo no es un sustituto de eso.
- **Pendiente:** cuando el gateway lance jobs en background de
  verdad (relay, reintentos), usar `run_with_tenant_context` en
  cada lanzamiento; hoy solo está el mecanismo y sus tests.

## Alternativas descartadas

- **Pasar `tenant` como argumento por todas las firmas:** explícito
  y sin magia, pero cada función nueva es una oportunidad de
  olvidar el parámetro o de pasar el tenant equivocado. El
  contexto centraliza el riesgo en un solo punto con tests.
- **Guardar el tenant en `request.state` y leerlo desde ahí:**
  funciona solo dentro del handler HTTP; no llega a los jobs en
  background ni al código que no recibe el `request`. Las
  `contextvars` llegan a ambos.
- **Variables globales / `threading.local`:** una global mezclaría
  tenants entre peticiones concurrentes; `threading.local` no
  funciona con asyncio (varias peticiones comparten hilo). Las
  `contextvars` son la primitiva correcta para asyncio.
- **Rechazar cualquier cuerpo que traiga `tenant`, aunque
  coincida:** más estricto, pero rompería clientes que reenvían el
  tenant por comodidad o por compatibilidad. Se deniega solo el
  conflicto; la coincidencia es inocua porque el tenant usado
  sigue siendo el del JWT.
- **Fijar el contexto dentro de cada endpoint tras autenticar:**
  dispersa la lógica en N endpoints y el primero que se olvide
  deja la petición sin contexto. El middleware lo hace una vez
  para todos.
