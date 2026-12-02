# ADR-0021: Rate limiting fail-closed por tenant+agente (ventana deslizante en memoria)

- **Estado:** Aceptado (implementado en la Fase 2)
- **Fecha:** 2026-12-02
- **Fase:** 2

## Contexto

Sin límite, un agente (comprometido o con un bug en bucle) puede
ahogar el gateway y los servidores MCP con llamadas, y un tenant puede
acaparar el servicio de los demás. El límite tiene que ser por
tenant+agente (no global), y si el mecanismo de límite falla, la
respuesta segura es denegar, no dejar pasar (ADR-0016, fail-closed).

Referencias: ADR-0016 (fail-closed); patrón Breeze RMM (rate limiting
con sliding window en Redis y fail-closed si Redis cae).

## Decisión

- **Ventana deslizante en memoria** por clave (tenant, agente). Cada
  petición anota su marca de tiempo; se cuentan las de los últimos N
  segundos y se podan las antiguas. Sin Redis en esta fase.
- **Límite por defecto 60 peticiones/minuto** por tenant+agente,
  configurable con `AGENTGUARD_RATE_LIMIT_PER_MINUTE`.
- **Al superar el límite -> 429** con headers `Retry-After` (segundos
  hasta que la petición más antigua salga de la ventana) y
  `X-RateLimit-Remaining`. En `/mcp` el 429 se devuelve como error
  JSON-RPC `-32029` para no romper el protocolo.
- **Fail-closed:** cualquier excepción interna del limitador deniega la
  petición y registra el fallo; nunca se deja pasar por error.
- **El limitador no decide el estado HTTP:** devuelve
  `(allowed, remaining, reset_seconds)` y es el endpoint quien
  responde 429 con sus headers. Hay una instancia por defecto
  (`default_limiter`) y una función `check()` a nivel de módulo para
  que `main.py` no tenga que instanciar nada.

## Alternativas descartadas

- **Ventana fija (por ejemplo, por minuto de reloj):** más simple,
  pero permite el doble de tráfico en el borde entre dos ventanas
  (ráfaga al final de una y al principio de la siguiente). La ventana
  deslizante lo evita.
- **Token bucket:** más flexible (ráfagas controladas), pero más
  estado por clave y más parámetros que ajustar; se deja como mejora
  futura si el límite simple se queda corto.
- **Redis desde el primer día:** correcto con varias réplicas del
  gateway, pero añade un servicio al laboratorio para un problema que
  con una sola réplica se resuelve en memoria. Redis llega cuando el
  gateway se replique (fase de observabilidad/escalado).
- **Fail-open (dejar pasar si el limitador falla):** contradice
  ADR-0016 y convierte un fallo del limitador en una vía para saltarse
  el límite. Rechazado.

## Consecuencias

- **Positivo:** protege gateway y herramientas con pocas líneas y sin
  servicios nuevos; el comportamiento ante el límite es explícito y
  testeado (incluido el fallo interno simulado).
- **Positivo:** el límite es por tenant+agente, así que un agente
  desbocado no castiga a los demás.
- **Negativo:** el estado vive en memoria del proceso: al reiniciar el
  gateway los contadores se pierden, y con varias réplicas cada una
  llevaría su propio contador (el límite real sería N veces el
  configurado). Es una limitación documentada del laboratorio.
- **Negativo:** el límite es el mismo para lecturas y escrituras; en
  el futuro las escrituras sensibles pueden tener un límite propio más
  bajo.
- **Pendiente:** Redis con sliding window cuando el gateway se
  replique; métricas del limitador (rechazos por tenant/agente) en la
  fase de observabilidad.
