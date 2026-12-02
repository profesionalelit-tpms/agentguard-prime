# ADR-0024: Modo observar/bloquear configurable por tenant

- **Estado:** Aceptado
- **Fecha:** 2026-12-02
- **Fase:** 3
- **Decisiones del dueño (Fase 2, ya registradas):** tokens de
  laboratorio de 15 min (900 s, ADR-0019) y rate limiting de 60
  llamadas/min por tenant+agente (ADR-0021). Este ADR registra
  cómo se apoya en ellas el modo de políticas: el modo no cambia
  la identidad ni el ritmo, solo si la decisión de política se
  aplica o solo se observa.

## Contexto

Activar el bloqueo por políticas de golpe es arriesgado: una regla
mal escrita puede denegar llamadas legítimas y parar a todos los
agentes de un tenant. La Fase 2 ya trabajó en modo "solo observar"
(registrar sin bloquear) y la Fase 6 prevé los modos
observar/bloquear para la detección. Hacía falta el mismo
mecanismo para las políticas, por tenant: un tenant puede probar
sus reglas en observe mientras otro ya bloquea en enforce, sin
redesplegar el gateway.

## Decisión

1. **El modo es por tenant y vive en el YAML
   (`PolicyFile.mode`: `observe` o `enforce`).** La semilla acme
   viene en `observe`. Si un tenant no tiene archivo de políticas,
   su modo es `AGENTGUARD_MODE` (por defecto `observe`).
2. **El evaluador NO ramifica por modo.** Decide `allow`, `deny` o
   `approval_required` igual en ambos modos; es el gateway quien
   decide si la decisión se aplica o solo se observa:
   - `deny` + enforce → error JSON-RPC -32004 (`Policy denied:
     <reason>`), no se reenvía al mock.
   - `deny` + observe → se registra `denied_observed` y se ejecuta.
   - `approval_required` + enforce → se crea la aprobación
     pendiente (ADR-0023) y no se ejecuta.
   - `approval_required` + observe → se registra
     `pending_approval` (con el motivo de que se habría pedido
     aprobación) y se ejecuta.
   - `allow` → se ejecuta; la decisión registrada es
     `allowed_observed`, como en Fase 2.
3. **Carga perezosa con caché y recarga por mtime.** El gateway
   lee `AGENTGUARD_POLICIES_DIR` (por defecto `policies`), carga
   el bundle en `app.state` y lo recarga cuando cambia el mtime
   del directorio o de sus YAML. `POST /policies/reload` fuerza
   la recarga (`200 {"reloaded": true, "tenants": [...]}`).
4. **Fail-closed en la carga (ADR-0016).** Si `load_policies`
   lanza `PolicyError` y no hay bundle válido en caché, la llamada
   se deniega con -32004 y el mensaje `policy load failed`, y la
   decisión queda registrada como `denied_policy`. Si había un
   bundle válido, se conserva: la recarga fallida responde 500 y
   la siguiente evaluación usa el bundle viejo válido (el estado
   roto queda marcado como visto para no reintentar la carga en
   cada llamada). Nunca se sirve con un bundle a medias ni se
   vacía la caché por un YAML roto.
5. **Simulación sin ejecutar.** `POST /policies/simulate` (body:
   tenant, agent_id, roles, tool, resource) devuelve
   `{"verdict", "rule_id", "reason", "mode"}` sin tocar el mock;
   400 si faltan tenant, agent_id o tool; 500 si las políticas no
   cargan.
6. **Cambio de modo en tiempo de ejecución (Fase 4).**
   `POST /policies/mode` (body: `{"tenant", "mode":
   "observe"|"enforce"}`) cambia el modo de un tenant sin tocar
   archivos ni reiniciar: el cambio es un override en memoria
   (`gateway/mode.py`: `set_mode`/`get_override`/`clear`) que
   manda sobre el YAML hasta que se borra o se reinicia el
   gateway; el YAML sigue siendo la fuente de verdad en el
   arranque. Solo un admin del mismo tenant puede cambiarlo (403
   si no); 400 si falta tenant o el modo no es observe/enforce.
   El cambio queda registrado en el log de observación como
   decisión `mode_changed` con el actor. `GET /policies/mode
   ?tenant=` devuelve el modo efectivo (override si existe, si no
   el del YAML, si no `AGENTGUARD_MODE`) con su `source`
   (`override`/`yaml`/`default`). El override es estado local del
   proceso: cada réplica tiene los suyos y no se replica.

## Alternativas descartadas

- **Un solo modo global para todos los tenants:** más simple, pero
  impide probar reglas en un tenant mientras otro ya bloquea; el
  multi-tenant (ADR-0007) pide configuración por tenant.
- **Modo en el evaluador (ramificar dentro de `evaluate`):**
  mezclaría la decisión con su aplicación y el evaluador dejaría
  de ser un espejo limpio del Rego (ADR-0022). La separación
  decisión/aplicación se mantiene.
- **Fail-open ante un YAML roto (servir sin políticas):** una
  errata dejaría pasar todo; se descarta por ADR-0016.
- **Vaciar la caché ante una recarga fallida:** la siguiente
  evaluación caería en default-deny total (todo denegado) hasta
  arreglar el YAML; conservar el bundle viejo válido es el
  comportamiento seguro y menos disruptivo, y el 500 de la
  recarga ya avisa del problema.

## Consecuencias

- **Positivo:** cada tenant migra de observe a enforce cuando sus
  reglas están probadas, sin tocar código ni reiniciar el gateway;
  en observe se mide el impacto antes de bloquear.
- **Positivo:** un YAML roto no tumba el gateway ni vacía las
  políticas: la recarga falla con 500, el tráfico sigue con el
  bundle viejo y la llamada que tropieza con la carga rota se
  deniega fail-closed.
- **Negativo:** en observe, una llamada denegada por política se
  ejecuta igualmente; el modo observe solo sirve si alguien lee
  el registro de decisiones.
- **Negativo:** la recarga por mtime no es instantánea ni
  transaccional entre réplicas: cada réplica recarga por su
  cuenta y puede haber una ventana con bundles distintos.
- **Negativo:** el override de modo por endpoint tampoco se
  replica ni sobrevive a un reinicio: tras reiniciar, el tenant
  vuelve al modo de su YAML. Es el precio de no tocar archivos;
  la persistencia del modo llega con la configuración por tenant
  de la Fase 8.
- **Pendiente:** validar el sidecar OPA con Docker (el servicio
  `opa` del compose no se ha validado aquí) y, cuando OPA sea el
  PDP, que el modo por tenant se aplique igual en la consulta a
  OPA.
