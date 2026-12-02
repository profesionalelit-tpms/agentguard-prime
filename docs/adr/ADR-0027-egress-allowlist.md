# ADR-0027: Egress por allowlist — lista vacía es cero egress

- **Estado:** Aceptado (implementado en la Fase 4; el proxy de
  egress no está validado con Docker real)
- **Fecha:** 2026-12-02
- **Fase:** 4

## Contexto

Un sandbox sin red no puede llamar a APIs externas, pero algunas
herramientas legítimas necesitarán salir (p. ej. consultar una
API). Dar red libre al contenedor anularía el aislamiento: un
agente comprometido podría exfiltrar datos o atacar otros
servicios desde dentro del sandbox. La salida tiene que ser por
allowlist de destinos, a través de un proxy controlado por el
gateway, y el entorno del hijo no puede heredar proxies del host
que la saltaran por la puerta de atrás.

## Decisión

1. **Sin red por defecto.** El contenedor se crea con
   `--network none` salvo que el spec pida egress
   (`SandboxSpec.egress_allowlist` no vacío). Sin egress pedido,
   no hay red ni proxy: nada que configurar para estar seguro.
2. **Allowlist por host exacto** (`gateway/sandbox/egress.py`,
   `EgressPolicy`): permitir `api.example.com` NO permite
   `sub.api.example.com` ni `evilapi.example.com`. La
   normalización quita mayúsculas, puerto, punto final y la ruta
   (`https://API.Example.com:8443/x` -> `api.example.com`).
3. **Techo del operador por entorno.**
   `AGENTGUARD_SANDBOX_EGRESS_ALLOWLIST` (coma-separado) es el
   techo sobre lo que pide el spec, y se aplica en
   `egress_blocked_reason()` antes de crear el contenedor:
   - Si la variable **no está definida**, no hay techo y manda
     lo que pide el spec (el gateway ya decidió).
   - Si está definida — **aunque sea vacía** — es el techo:
     lista vacía = cero egress, cualquier destino pedido se
     bloquea con `SandboxBlocked` (decisión `sandbox_blocked`,
     -32602) antes de arrancar nada.
   - Un host pedido fuera del techo bloquea la ejecución entera;
     no se ejecuta con el resto de destinos.
4. **Proxy controlado por el gateway.**
   `AGENTGUARD_SANDBOX_EGRESS_PROXY` es la URL del proxy por el
   que sale el tráfico permitido; vacío (por defecto) = sin
   proxy. Cuando hay egress permitido y proxy configurado, el
   runtime pasa `HTTP_PROXY`/`HTTPS_PROXY` (y minúsculas) al
   contenedor; sin egress, el contenedor no tiene red de todos
   modos.
5. **El entorno hijo se limpia de proxies heredados.**
   `sanitize_env_for_sandbox()` quita `HTTP_PROXY`,
   `HTTPS_PROXY`, `http_proxy` y `https_proxy` del entorno del
   gateway antes de pasarlo al hijo, salvo que haya egress
   permitido y proxy configurado, en cuyo caso las fija al proxy
   controlado. Así un sandbox sin egress no puede salir por un
   proxy heredado del entorno del gateway, y un sandbox con
   egress solo sale por el proxy que el operador fijó.
6. **Las credenciales de corta duración viajan solo dentro del
   sandbox** (`gateway/sandbox/credentials.py`): se pasan como
   `-e NOMBRE` sin valor (el valor va en el entorno del proceso
   hijo de `docker`, nunca en el comando) y `redact(text,
   secrets)` sustituye cada valor por `[REDACTED]` en stdout,
   stderr y líneas de log antes de devolverlos o registrarlos.
   Los secretos se ordenan por longitud descendente para que un
   secreto que contenga a otro se redacte entero. Hoy el gateway
   construye el spec con `credentials` vacío: la inyección de
   credenciales reales llega en otra fase; el mecanismo ya está.

## Alternativas descartadas

- **Red libre con `--network bridge` por defecto:** simple y
  totalmente inseguro para un sandbox; descartado sin discusión.
- **Allowlist por subdominio implícito (permitir `*.example.com`
  al pedir `example.com`):** amplía la superficie sin que el
  operador lo pida; un subdominio comprometido o creado por un
  atacante heredaría el permiso. Comparación exacta.
- **Bloquear solo los destinos no permitidos y ejecutar con el
  resto:** una ejecución a medias es difícil de razonar y de
  auditar; si un destino no está permitido, la ejecución entera
  se bloquea y el motivo queda registrado.
- **Heredar las variables de proxy del host tal cual:** el
  entorno del gateway no es de confianza para el sandbox: un
  `HTTP_PROXY` del host daría salida a un contenedor que debía
  no tenerla. Se limpia siempre y solo se fija el proxy
  controlado.
- **Pasar las credenciales en el comando (`-e NOMBRE=valor`) o
  en el JSON por stdin:** el valor quedaría en la línea de
  comandos (visible en `ps` y en logs) o mezclado con los
  argumentos; solo viaja en el entorno del hijo y se redacta en
  toda salida.

## Consecuencias

- **Positivo:** el valor por defecto es cero egress: hay que
  pedir explícitamente cada destino, y el operador puede cerrar
  la salida del todo con una allowlist vacía.
- **Positivo:** el bloqueo de egress ocurre antes de crear el
  contenedor: no se paga un arranque para denegar.
- **Positivo:** ni el proxy heredado ni las credenciales se
  filtran por el entorno o los logs: ambos se limpian o se
  redactan por construcción.
- **Negativo:** cada destino nuevo exige tocar el spec o la
  variable de entorno; no hay descubrimiento automático de
  destinos. Es el precio de la allowlist.
- **Negativo:** el proxy controlado todavía no existe como
  servicio: hoy `AGENTGUARD_SANDBOX_EGRESS_PROXY` apunta a un
  proxy que el operador debe proporcionar; sin él, el egress
  permitido sale por la red por defecto de Docker.
- **Pendiente:** validar con Docker real el egress con proxy
  (que el tráfico permitido sale por el proxy y el no permitido
  se bloquea), y decidir qué servicio de proxy se usa en
  producción. También queda la inyección de credenciales reales
  desde el gateway (hoy el spec lleva `credentials` vacío).
