# ADR-0019: Emisor de tokens local de laboratorio (Ed25519, corta duración, clave efímera)

- **Estado:** Aceptado (implementado en la Fase 2)
- **Fecha:** 2026-12-02
- **Fase:** 2

## Contexto

Para probar el gateway hace falta emitir tokens, y en el laboratorio no
hay un proveedor de identidad (IdP) real. El emisor tiene que ser lo
bastante real para que las pruebas valgan (firma Ed25519, expiración,
resource binding), pero imposible de confundir con un sistema de
producción: sin secretos en el repo, sin claves guardadas en disco y
con tokens que caducan en minutos.

Referencias: ADR-0012 (OAuth 2.1 + JWT con alg pinning + resource
binding RFC 8707); MCP Guardian (JWT con algorithm pinning).

## Decisión

- **Endpoint `POST /auth/token` en el propio gateway**, solo para el
  laboratorio. Recibe `{agent_id, tenant, resource, scopes}` y
  devuelve `{access_token, token_type: "Bearer", expires_in}`. Se
  desactiva con `AGENTGUARD_LAB_ISSUER=0`; en producción lo sustituye
  un IdP real (pendiente, ver ADR-0012).
- **Firma Ed25519 (algoritmo EdDSA) con alg pinning:** el verificador
  rechaza cualquier `alg` distinto de EdDSA, incluido `none` y HS256.
  La comprobación se hace en dos capas: primero se lee la cabecera sin
  verificar y se rechaza lo que no sea EdDSA, y además `jwt.decode`
  se llama con `algorithms=["EdDSA"]`.
- **Tokens de corta duración:** TTL por defecto 900 s (15 min),
  configurable con `AGENTGUARD_TOKEN_TTL_SECONDS`.
- **Clave de firma:** si existe `AGENTGUARD_ED25519_PRIVATE_KEY_PEM`
  (PEM por variable de entorno), se usa esa; si no, el gateway genera
  una clave Ed25519 **efímera en memoria** al arrancar y lo deja claro
  en un log de advertencia. La clave muere con el proceso y **nunca**
  se escribe en un archivo ni en el repo.
- **Resource binding (RFC 8707):** cada token lleva el `resource` al
  que va dirigido (p. ej. `mcp://mock/echo`); un token emitido para
  una herramienta no sirve para otra, aunque el agente lo reenvíe.
- **Llamadas internas sin proxy:** el cliente HTTP del gateway hacia
  los servicios internos (mock-mcp, y en el futuro OPA/OpenFGA) se
  crea con `trust_env=False`: nunca lee variables de proxy del host.
  En la integración de la Fase 2, un `NO_PROXY` con entradas IPv6
  entre corchetes hacía fallar al cliente httpx antes de enviar nada
  (500 en `tools/call`); las llamadas internas no deben depender del
  entorno de red del host.

## Alternativas descartadas

- **API keys estáticas por agente:** no caducan, no indican recurso y
  si se filtran dan acceso hasta revocación manual. Descartadas como
  identidad principal en ADR-0012.
- **IdP real desde el primer día (Keycloak, etc.):** correcto en
  producción, pero añade un servicio pesado al laboratorio y frena la
  iteración. Se deja como integración de producción, no de laboratorio.
- **HS256 con secreto compartido:** más simple, pero simétrico (quien
  verifica puede firmar) y propenso a confusión de algoritmos si el
  secreto se filtra. Ed25519 separa firmar de verificar.
- **Clave de firma guardada en un archivo del repo:** prohibido por
  las reglas del proyecto (sin secretos en el repo); la clave efímera
  en memoria es la opción segura para el laboratorio.

## Consecuencias

- **Positivo:** el flujo completo (emitir -> llamar -> verificar) se
  prueba sin servicios externos; los tokens robados sirven de poco y
  por poco tiempo.
- **Positivo:** la verificación es sin estado (firma + `alg`), el
  gateway sigue sin guardar sesiones.
- **Negativo:** al reiniciar el gateway, la clave efímera cambia y
  todos los tokens emitidos antes quedan inválidos; es el
  comportamiento esperado en laboratorio, no en producción.
- **Negativo:** el emisor de laboratorio no hace refresh tokens ni
  rotación; el cliente debe pedir un token nuevo al caducar.
- **Pendiente:** IdP real en producción, refresh tokens con rotación
  y revocación (lista de revocación o tokens aún más cortos).
