# ADR-0032: Integración del ledger de auditoría en el gateway

- **Estado:** Aceptado
- **Fecha:** 2026-12-02
- **Fase:** 5
- **Relacionados:** ADR-0005 (diseño de la auditoría), ADR-0016
  (fail-closed), ADR-0023 (aprobación humana), ADR-0024 (modo
  observar/bloquear), ADR-0030/ADR-0031 (núcleo del ledger y
  verificador CLI)

## Contexto

El núcleo del ledger (``gateway/audit``: cadena SHA-256 por tenant,
firma Ed25519 por lotes, anclaje Rekor opcional) ya existe, pero
ninguna decisión del gateway llegaba a él. Había que conectar el
gateway al ledger sin tocar su núcleo y sin que la auditoría
pudiera romper peticiones legítimas.

## Decisión

### 1. Espejo en `observe.record_decision`

Toda decisión que pasa por ``observe.record_decision`` se espeja
en el ledger del tenant con ``action`` = herramienta o nombre del
endpoint (p. ej. ``echo``, ``policies/mode``), ``decision`` = la
misma decisión del registro en memoria y ``reason`` / ``trace_id``
tal cual. Esto cubre de una vez: política
(``allowed_observed`` / ``denied_observed`` / ``denied_policy`` /
``pending_approval``), sandbox (``sandbox_executed`` /
``sandbox_blocked`` / ``sandbox_timeout`` / ``sandbox_disabled``),
cambio de modo (``mode_changed``), aprobación ejecutada
(``approval_executed``) y rechazos (``rejected_unregistered`` /
``rejected_pin_mismatch``).

El espejo vive en ``gateway/observe.py`` (``audit_append``), no en
cada llamada de ``gateway/main.py``: así ningún punto de enganche
futuro se queda fuera del ledger por olvidar una línea.

### 2. Eventos que no pasan por `record_decision`

Se registran directamente con ``observe.audit_append``:

- ``POST /mcp``: ``auth_ok`` (``action="auth"``) en cada llamada
  autenticada; ``auth_failed`` con el motivo (``HTTP 401``/``403``)
  cuando ``identity.authenticate`` lanza. Sin identidad verificada
  no hay tenant ni agente: se usa el centinela ``"unknown"`` para
  ambos (un nombre de tenant válido para el ledger, fácil de
  buscar). El motivo nunca incluye el token ni secretos: el
  ``detail`` de ``identity`` solo describe el fallo (falta el
  header, token caducado, firma inválida).
- ``POST /auth/token``: ``token_issued`` con el ``agent_id`` y el
  ``tenant`` del body. El token nunca queda en el ledger.
- ``POST /approvals/{id}/approve`` y ``/reject``:
  ``approval_approved`` / ``approval_rejected`` con
  ``action="approvals/<id>"`` y el actor en el motivo. La
  ejecución (``mark_executed``) ya va por ``observe``
  (``approval_executed``) y no se duplica.
- ``POST /policies/reload``: ``policy_reloaded`` y
  ``policy_reload_failed`` con ``action="policies/reload"``. El
  cambio de modo ya va por ``observe`` (``mode_changed``) y no se
  duplica.

### 3. La auditoría es fail-open (nunca rompe una petición)

Si ``gateway/audit`` no es importable (entorno mínimo), el gateway
sigue funcionando con el registro en memoria y el log: la
importación es perezosa y tolerante (paquete ``gateway.audit`` o
módulo suelto ``audit`` en Docker), con un único warning en el
log. Si el append falla (error de E/S, archivo corrupto), se
registra con ``logger.error`` y la petición sigue su curso.

Esta es una excepción deliberada a ADR-0016 (fail-closed): un
fallo de auditoría no es un fallo de seguridad de la llamada en
sí, y convertir una llamada permitida en un 500 por no poder
escribir su registro sería peor que perder esa línea de
auditoría — además de dar a un atacante una forma de denegar el
servicio llenando o rompiendo el disco de auditoría. La pérdida
queda visible en el log (``logger.error``) y se detecta al
verificar la cadena (hueco en la secuencia).

### 4. Aviso FakeRuntime en el arranque

Decisión de la Fase 4 (ADR-0011/ADR-0026) que no estaba
implementada: solo existía el warning de ``get_runtime()`` en modo
``auto`` sin docker, que además no cubría el modo ``fake``
explícito y solo aparecía perezosamente en el primer
``tools/call``. Ahora:

- ``get_runtime()`` avisa también con ``AGENTGUARD_SANDBOX_RUNTIME=fake``.
- El gateway avisa en el arranque (handler ``lifespan`` de
  FastAPI) cuando el runtime resuelto es un FakeRuntime, con un
  mensaje claro de que NO hay aislamiento real. El arranque nunca
  falla por esto: si resolver el runtime da error, se registra el
  aviso y se sigue (el primer ``tools/call`` fallará fail-closed
  como siempre). Con el sandbox desactivado (``AGENTGUARD_SANDBOX=0``)
  no hay aviso aquí: cada llamada por el camino legacy ya queda
  como ``sandbox_disabled``.

## Consecuencias

- **Positivo:** toda decisión del gateway tiene su entrada
  encadenada por tenant, verificable con ``verify_chain``; el
  tenant A no ve entradas del tenant B (un archivo por tenant).
- **Positivo:** la auditoría no añade puntos de fallo a las
  peticiones: ni un ledger ausente ni un disco lleno convierten
  una llamada permitida en un 500.
- **Negativo:** si el ledger falla silenciosamente, las entradas
  se pierden sin que el llamador lo note (solo queda el
  ``logger.error`` y el hueco en la cadena al verificar).
- **Negativo:** ``auth_ok`` es una línea por llamada: ruidoso,
  pero la fase lo exige (todas las decisiones de autenticación).
