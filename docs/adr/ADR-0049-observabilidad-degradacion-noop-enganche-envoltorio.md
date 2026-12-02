# ADR-0049: Observabilidad — degradación no-op, enganche por envoltorio y propagación de traza

- **Estado:** Aceptado (Fase 9, 2026-12-02)
- **Fecha:** 2026-12-02
- **Fase:** 9

## Contexto

ADR-0014 decide OTel + Prometheus + logs JSON, pero no dice cómo
degrada el sistema sin colector, dónde se enganchan los contadores
sin acoplar el gateway a Prometheus, ni cómo viaja el trace-id del
gateway a retail-mcp (que corre en otro proceso y se alcanza a
través del sandbox). Además, ADR-0047 y ADR-0048 ya están ocupados
por otros trabajadores de la Fase 9 (PKs compuestas y retail-mcp
multi-tenant), así que las decisiones de instrumentación viven
aquí, en ADR-0049.

## Decisión

1. **Degradación no-op sin exportador (fail-open).** `init_tracing`
   devuelve `None` si `OTEL_EXPORTER_OTLP_ENDPOINT` está vacío, si
   `AGENTGUARD_OTEL_ENABLED=0` o si el SDK no está instalado; el
   middleware sigue resolviendo el trace-id con `gateway.tracing`
   (como antes de esta fase) y `GET /metrics` simplemente no se
   añade si falta `prometheus-client`. Ninguna función de registro
   lanza nunca: cada una traga sus excepciones. La observabilidad
   no puede tumbar ni una petición ni el arranque.
2. **Un solo trace-id por petición.** El middleware de
   observabilidad extrae el traceparent W3C, abre el span de
   servidor OTel y fija `request.state.trace_id` con el trace-id
   de OTel; `gateway.tracing.get_or_create_trace_id` reutiliza
   ese valor si ya está fijado, así el trace-id de los spans, el
   `X-Trace-Id` de respuesta, los logs JSON y el ledger son el
   MISMO. Sin traceparent, OTel genera el id y todo lo demás lo
   reutiliza (antes cada capa generaba el suyo).
3. **Enganche de métricas por envoltorio de `observe`, no por
   edición de `gateway/main.py`.** `install(app)` envuelve
   `observe.record_decision` y `observe.audit_append` (idempotente):
   cada decisión alimenta los contadores Prometheus y abre un span
   hijo con el nombre de su etapa (`policy.evaluate`,
   `detection.scan`, `sandbox.execute`, `audit.append`,
   `auth.authenticate`). El envoltorio se liga a las métricas y al
   tracer de la PRIMERA instalación; cada app instalada después usa
   las suyas solo en su middleware y su `/metrics`. La única
   edición en un módulo existente para métricas es el `_save` de
   la saga (`retail/saga.py`, una llamada fail-open con import
   perezoso), porque la saga corre en el proceso de retail-mcp y
   no pasa por `observe`.
4. **Propagación de la traza a través del sandbox.** El runner del
   sandbox (`gateway/sandbox/runner.py`) reenvía el trace-id del
   payload como header W3C `traceparent` (con un span-id aleatorio)
   en el POST a retail-mcp. El runner viaja solo al sandbox (solo
   librería estándar), así que construye el header a mano, sin
   depender de OTel. Sin trace-id válido no se envía nada: la
   llamada sigue igual, solo sin traza enlazada.
5. **Reparto de métricas entre servicios.** Los 9 nombres canónicos
   viven definidos en los dos servicios (`gateway/observability/metrics.py`
   y `retail-mcp/observability.py`, idénticos); cada uno registra
   solo lo que observa: el gateway, duración, política, detección,
   sandbox, facturación, errores HTTP y fallos de auditoría;
   retail-mcp, pedidos y estados de saga (la saga corre en su
   proceso). Los contadores de retail se definen también en el
   gateway (a 0) para que el nombre exista en ambos scrapes y el
   dashboard pueda sumar por job. `retail-mcp/observability.py`
   es autocontenido (su imagen Docker no copia el paquete
   `gateway`).
6. **Creación tolerante de métricas.** `get_metrics(registro)`
   reutiliza los colectores ya registrados en ese registro
   (get-or-create): en los tests, gateway y retail-mcp comparten
   proceso y registro global, y el segundo que llega no rompe con
   `ValueError: Duplicated timeseries`.

## Alternativas descartadas

- **Editar `gateway/main.py` en cada punto de evento** (tras la
  política, tras la detección, tras el sandbox...): acopla cada
  cambio de métricas al flujo del gateway y obliga a tocar el
  archivo más crítico en cada fase. El envoltorio de `observe`
  ya es el embudo por el que pasa cada decisión (ADR-0032 lo usa
  igual para auditoría y facturación).
- **Propagar la traza por variable de entorno del sandbox**
  (`OTEL_TRACEPARENT` en el entorno hijo): el runner es un
  proceso hijo efímero y el header HTTP es el mecanismo estándar
  de propagación; la variable habría exigido cambiar además el
  `docker_runtime` y el `fake` para inyectarla.
- **Un módulo de métricas compartido importado por retail-mcp
  desde `gateway`**: la imagen Docker de retail-mcp solo copia
  `retail-mcp/` y `retail/`; importar `gateway` rompería el
  despliegue. La duplicación de las 9 definiciones (con el
  comentario que marca la referencia canónica) es el coste
  aceptado.

## Consecuencias

- **Positivo:** el gateway arranca y sirve sin colector, sin SDK
  y sin `prometheus-client`; la instrumentación es invisible para
  el resto del código (un import y una llamada en `install`).
- **Positivo:** la traza es de punta a punta con un solo trace-id
  (verificado en `tests/test_observability.py::test_e2e_...`).
- **Negativo:** los spans de decisión son marcadores de etapa, no
  mediciones de duración de cada etapa (se crean cuando la
  decisión ya se registró); la latencia por etapa se mide con el
  histograma de duración de la petición.
- **Negativo:** con el proveedor OTel global, FastAPI 0.165 emite
  además sus spans nativos (`fastapi.dependencies`,
  `fastapi.endpoint`, `POST /mcp` de Starlette): más spans por
  petición, mismo trace-id; en los tests, los spans nativos del
  servidor retail caen en el exportador del gateway porque ambos
  comparten proceso (en producción son procesos separados).
- **Pendiente:** verificar con Docker que el exportador OTLP
  entrega spans al colector de otel-lgtm (en este entorno no hay
  Docker ni colector).
