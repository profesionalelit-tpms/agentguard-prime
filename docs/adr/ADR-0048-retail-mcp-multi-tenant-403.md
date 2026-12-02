# ADR-0048: retail-mcp multi-tenant (un store por tenant) y denegación 403

- **Estado:** Aceptado
- **Fecha:** 2026-12-02
- **Fase:** 9
- **Relacionados:** ADR-0046 (H2, alternativa multi-tenant
  descartada en Fase 8), ADR-0041 (middleware de tenant),
  ADR-0045 (URL retail-mcp en Compose), `docs/THREAT_MODEL.md`
  (R16), `tests/test_retail_mcp.py`,
  `tests/test_isolation_attacks.py`, `tests/test_retail_gateway.py`

## Contexto

La Fase 8 cerró H2 con retail-mcp de UN tenant por instancia
(`RETAIL_TENANT`, por defecto `acme`): cualquier tenant distinto
recibía 401 y el gateway lo traducía a -32603. La alternativa
multi-tenant quedó descartada entonces como "trabajo futuro si
aparece una segunda tienda real" (ADR-0046). La segunda tienda
apareció: el laboratorio ya tiene dos tenants (`acme`, `globex`)
y el despliegue con dos instancias por tenant no escala. Además
la denegación llegaba como -32603 (error interno) en vez de un
403 limpio, y el cierre de Fase 8 encontró que una llamada
denegada en el sandbox ya facturaba el `tool_call` (ver
ADR-0044, sección 4).

## Decisión

### 1. Una sola instancia, un store por tenant

- `retail-mcp/main.py`: `_TenantStores` guarda un
  `_ServiceRunner` perezoso por tenant (bajo lock). El tenant
  por defecto sigue usando `RETAIL_DB_PATH` tal cual; los demás
  usan `<stem>-<tenant>.db` en el mismo directorio (en memoria
  si no hay ruta). `tools/call` resuelve el runner por el header
  `X-Retail-Tenant`; sin header o con un nombre de tenant
  inválido (`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`, sin
  `/` ni `..`, sin path traversal), 401. `tools/list` sigue sin
  exigir tenant (solo definiciones estáticas).
- El gateway ya propagaba el tenant del JWT como
  `X-Retail-Tenant` desde el sandbox (ADR-0046); el cableado no
  cambia. `RETAIL_TENANT` deja de ser el tenant servido: queda
  como tenant por defecto de la instancia (compatibilidad con
  despliegues que solo tienen una tienda).
- **Nunca se mezclan datos:** cada tenant lee y escribe solo su
  store. Un pedido de `acme` es invisible para `globex`
  (`consultar_pedido` responde "no encontrado" sin datos) y el
  stock es por tenant. Fijado en tests: pedido invisible
  cross-tenant, stock por tenant, creación en la tienda propia.

### 2. La denegación cross-tenant devuelve 403 limpio

- `gateway/sandbox/runner.py::_call_retail_mcp` reenvía tal cual
  el error JSON-RPC de retail-mcp cuando el HTTP trae cuerpo
  JSON-RPC (p. ej. 401 con -32001 "unauthorized:
  X-Retail-Tenant ..."), en vez de reescribirlo a -32603. Un
  fallo HTTP sin cuerpo legible o de red sigue siendo -32603.
- `gateway/main.py`: `_execute_in_sandbox` distingue el 401 de
  retail-mcp (`_is_retail_unauthorized`: mensaje
  `sandbox error -32001:` con `X-Retail-Tenant`) y lanza
  `_SandboxForbidden`; `mcp_gateway` lo traduce a
  `-32003` con HTTP 403 y mensaje claro ("Cross-tenant retail
  access denied: ..."). El 401 por falta de token interno no
  trae `X-Retail-Tenant` y sigue siendo -32603: es un error de
  configuración del gateway, no una denegación cross-tenant.
- La denegación queda en auditoría como `sandbox_failed` con el
  401 de retail-mcp en el motivo, en el ledger del llamante, y
  **no se factura** (no hubo ejecución; ver ADR-0044).

### 3. Compose

- La URL retail-mcp en Compose (`http://retail-mcp:8082`) es la
  definitiva para el laboratorio (ADR-0045, sin cambios). Una
  sola instancia de retail-mcp sirve a todos los tenants; ya no
  hace falta una instancia por tenant. El `docker-compose.yml`
  no se edita en esta fase: el cambio de modelo (una instancia
  multi-tenant en vez de `RETAIL_TENANT` por instancia) se
  valida con Docker en la siguiente ronda.

## Alternativas descartadas

- **Seguir con una instancia por tenant.** Es el modelo de Fase
  8: funciona, pero cada tenant nuevo exige otra instancia, otro
  puerto y otra variable; el gateway no enruta por tenant y el
  header ya llevaba el tenant hasta retail-mcp. Un store por
  tenant dentro de una instancia es el mismo aislamiento con
  menos piezas.
- **Un solo store compartido con filtro por tenant.** El store
  ya filtra por tenant (guarda de `retail/store.py`), pero un
  store compartido mezcla los datos en un mismo archivo y la
  separación pasa a depender solo del filtro; un store por
  tenant da aislamiento físico además del lógico.
- **Mantener el -32603 para la denegación.** Un -32603 dice
  "error interno" y esconde que la causa es acceso denegado;
  el cliente no puede distinguirlo de un fallo del sandbox. El
  403 con mensaje claro es el contrato correcto y ya existía el
  código RPC_FORBIDDEN (-32003).

## Consecuencias

- **Positivo:** un solo retail-mcp sirve a N tenants sin mezclar
  datos; la denegación es un 403 auditable y sin cargo.
- **Positivo:** los tests de aislamiento de Fase 8 que fijaban
  la denegación H2 pasan a fijar aislamiento (cada tenant ve
  solo lo suyo), no denegación.
- **Negativo:** los archivos `.db` por tenant viven en el mismo
  directorio; un tenant con nombre válido pero largo genera un
  nombre de archivo largo (limitado a 64 caracteres por la
  regex).
- **Pendiente:** validar con Docker que una sola instancia de
  retail-mcp en Compose sirve a dos tenants reales
  (`DockerRuntime` + `X-Retail-Tenant`); actualizar
  `docker-compose.yml` si el modelo de una instancia por tenant
  sigue documentado allí.
