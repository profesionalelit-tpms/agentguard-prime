# ADR-0023: Aprobación humana para herramientas sensibles

- **Estado:** Aceptado
- **Fecha:** 2026-12-02
- **Fase:** 3
- **Decisión del dueño:** `read_file` es la primera herramienta con
  aprobación humana. Ningún agente la ejecuta solo, ni siquiera en
  modo observe, sin que un humano lo apruebe (en observe la llamada
  se ejecuta pero queda registrado que habría pedido aprobación).

## Contexto

Hay herramientas que un agente no debería ejecutar solo: `read_file`
lee archivos y es la primera marcada como sensible en el registro
(`registry.py`). La detección en capas (ADR-0018) y el principio de
mínimo privilegio (ADR-0004, ADR-0007) piden un freno humano antes
de ejecutarlas: que una persona revise qué se va a hacer y lo
autorice, en vez de que el agente decida solo. Ese freno tiene que
existir en el gateway, no en cada herramienta, y tiene que quedar
registrado.

## Decisión

1. **Una regla allow con `require_approval: true` no ejecuta: pide
   aprobación.** El evaluador devuelve `approval_required` y el
   gateway, en modo enforce, crea una aprobación pendiente
   (`gateway/approvals.py`, store en memoria) y responde
   `{"status": "approval_required", "approval_id": ..., "tool": ...,
   "reason": ...}` sin tocar el servidor MCP.
2. **El humano aprueba o rechaza por endpoint:**
   `POST /approvals/{id}/approve` y `POST /approvals/{id}/reject`
   (ambos exigen autenticación, como `/tools`). Solo un **admin del
   mismo tenant** de la aprobación puede decidir: el endpoint exige
   el rol `admin` (scope `admin` del token) Y que el tenant de
   quien aprueba coincida con el tenant de la aprobación; si no,
   403 (Fase 4: cierre del hueco que dejaba decidir a cualquier
   identidad autenticada). `GET /approvals` filtra al tenant del
   llamador (un no-admin solo ve su tenant; un admin ve el
   `?tenant=` pedido o todo si no lo pasa) y `GET /approvals/{id}`
   exige que el tenant coincida (el rol admin no abre tenants
   ajenos). 404 si no existe; 409 si ya no está pendiente.
   **Honestidad del laboratorio:** el emisor de laboratorio
   (`POST /auth/token`) acepta scopes arbitrarios, así que
   cualquiera puede pedirse un token con scope `admin`; el rol
   admin solo es fuerte con un IdP real en producción, donde los
   scopes los asigna el proveedor de identidad y no el propio
   agente.
3. **El cliente reenvía la MISMA llamada con el header
   `X-Approval-Id`.** El gateway comprueba que la aprobación
   existe, está en `approved` y coincide en tenant, agente y
   herramienta; si coincide la marca como `executed`, registra
   `approval_executed` y ejecuta saltándose la evaluación de
   aprobación (pero no el resto: registro, pin, idempotencia). Si
   no coincide o no está aprobada, error JSON-RPC -32602.
4. **Una aprobación es de un solo uso.** Tras ejecutarse pasa a
   `executed` y no se puede reutilizar; la repetición de la misma
   llamada funciona por `Idempotency-Key` (replay), no
   reutilizando la aprobación.
5. **El store es en memoria y se pierde al reiniciar.** Las
   aprobaciones pendientes tras un reinicio hay que pedirlas de
   nuevo (el cliente vuelve a llamar y se crea otra). Es el
   comportamiento seguro para el laboratorio.

## Alternativas descartadas

- **Aprobar por variable de entorno o lista fija:** no escala y no
  deja rastro por llamada; una aprobación genérica ("todo vale")
  anula el freno humano.
- **Auto-aprobar tras un tiempo (timeout):** convierte la
  aprobación en un retraso, no en una decisión; un ataque solo
  tendría que esperar.
- **Denegar siempre las herramientas sensibles:** seguro pero
  inútil: `read_file` dejaría de poder usarse aunque un humano
  quisiera autorizarla.
- **Persistir las aprobaciones en base de datos desde ya:** añade
  PostgreSQL a la Fase 3; la persistencia real llega con la
  auditoría (Fase 5). En memoria basta para el laboratorio y su
  pérdida al reiniciar es fail-closed.

## Consecuencias

- **Positivo:** el freno humano es explícito, auditable (decisión
  `pending_approval` / `approval_executed` en el registro) y por
  llamada, no por agente: se aprueba una ejecución concreta.
- **Positivo:** en modo observe el freno no bloquea pero queda
  registrado, así que se puede medir cuántas llamadas lo habrían
  necesitado antes de activar enforce.
- **Negativo:** cada ejecución sensible exige una acción humana; con
  muchas llamadas sensibles se vuelve un cuello de botella. Es el
  precio del freno; si hace falta, se amplía el esquema (por
  ejemplo, aprobar por recurso) en vez de saltárselo.
- **Negativo:** el store en memoria no sobrevive a un reinicio y no
  se replica: en producción hará falta persistencia (Fase 5).
- **Pendiente:** decidir si la aprobación debe coincidir también en
  los argumentos (hoy solo tenant, agente y herramienta).
- **Cerrado (Fase 4):** los endpoints de aprobación estaban abiertos
  a cualquier identidad autenticada; ahora exigen admin del mismo
  tenant (punto 2). Queda la honestidad de arriba: en el
  laboratorio el rol admin lo concede el propio emisor, así que la
  fuerza real del control depende del IdP de producción.
