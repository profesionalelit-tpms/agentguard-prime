# ADR-0012: Identidad — OAuth 2.1 + JWT con alg pinning + resource binding, nunca pass-through

- **Estado:** Aceptado; **implementado en la Fase 2** (emisor de
  laboratorio + verificación con alg pinning y resource binding, ver
  ADR-0019). Quedan pendientes para producción: IdP real, refresh
  tokens con rotación y revocación.
- **Fecha:** 2026-12-02
- **Fase:** 1 (diseño) / 2 (implementación)

## Contexto

Cada agente necesita una identidad propia ("agente-ventas del tenant
acme") con permisos limitados, y el gateway debe verificarla en cada
llamada. El error clásico es el **pass-through**: el agente recibe el
token del usuario (o una credencial potente) y lo reenvía tal cual a
las herramientas, de modo que una herramienta comprometida o un agente
engañado acaba con acceso total. También es clásico aceptar JWT sin
comprobar el algoritmo (un atacante cambia `alg` a `none` o a un
algoritmo débil y el token "pasa").

Referencias: OAuth 2.1 (borrador que endurece OAuth 2.0), RFC 8707
(resource indicators), MCP Guardian (JWT con algorithm pinning).

## Decisión

- **OAuth 2.1** como protocolo de emisión de tokens: PKCE obligatorio,
  sin flujo implícito, tokens de acceso de **corta duración** y
  refresh tokens con rotación.
- **JWT con algorithm pinning:** el gateway solo acepta los algoritmos
  configurados (por ejemplo, EdDSA o RS256) y rechaza cualquier otro,
  incluido `none`. El algoritmo no se negocia desde el token: está
  fijado en la configuración del gateway.
- **Resource binding (RFC 8707):** cada token indica a qué recurso
  va dirigido (`resource` = la herramienta o el servicio concreto).
  Un token emitido para leer stock no sirve para llamar a la
  herramienta de pagos, aunque el agente lo reenvíe.
- **Nunca pass-through:** el agente nunca recibe ni reenvía las
  credenciales del usuario ni credenciales de servicio potentes. El
  gateway intercambia el token del agente por credenciales de alcance
  mínimo, solo dentro del sandbox (ADR-0011), y solo para esa
  ejecución.

## Alternativas descartadas

- **API keys estáticas por agente:** simples, pero no caducan, no
  indican recurso y si se filtran dan acceso hasta que alguien las
  revoque a mano. Se descartan como identidad principal (pueden
  existir como mecanismo de laboratorio, nunca en producción).
- **Pass-through del token del usuario:** lo más cómodo, pero
  convierte cada herramienta en un punto con acceso total del usuario;
  es justo el agujero que el gateway existe para cerrar.
- **JWT sin pinning (aceptar el `alg` que diga el token):** es el
  agujero clásico de confusión de algoritmos; se rechaza por diseño.
- **Sesiones con estado en el gateway:** obligan al gateway a guardar
  sesiones (rompe el "sin estado" del riesgo 1) y complican la
  replicación; los JWT verificables sin estado encajan mejor.

## Consecuencias

- **Positivo:** cada token tiene alcance mínimo, caducidad corta y
  destino fijo; robar un token sirve de poco y por poco tiempo.
- **Positivo:** el gateway sigue sin estado: verifica la firma y el
  `alg` sin consultar ninguna base de datos.
- **Negativo:** hay que operar un emisor de tokens (o integrarse con
  uno existente) y gestionar rotación de claves de firma.
- **Negativo:** los tokens de corta duración exigen renovación
  frecuente; el cliente del agente debe saber renovarlos.
- **Pendiente:** elegir el emisor en producción (IdP real que
  sustituya al emisor de laboratorio de ADR-0019), la duración de los
  tokens y el flujo de renovación con refresh tokens y revocación.
