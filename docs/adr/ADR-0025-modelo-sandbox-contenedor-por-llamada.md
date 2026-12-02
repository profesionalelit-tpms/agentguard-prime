# ADR-0025: Modelo de sandbox — un contenedor efímero por llamada

- **Estado:** Aceptado (implementado en la Fase 4)
- **Fecha:** 2026-12-02
- **Fase:** 4
- **Decisión del dueño:** la ejecución sandboxed es el camino por
  defecto de `POST /mcp` tras la política; el camino legacy por HTTP
  solo existe con `AGENTGUARD_SANDBOX=0` y queda registrado como
  `sandbox_disabled`.

## Contexto

ADR-0011 dejó el diseño del sandbox previsto para una fase posterior:
Docker endurecido, un contenedor desechable por ejecución, sin red
por defecto, credenciales solo dentro del sandbox. La Fase 4 tenía
que concretarlo sin romper el laboratorio sin Docker y sin que el
gateway dependiera de un daemon en tiempo de test: hacía falta un
contrato claro entre el gateway y la ejecución, un runtime real y un
doble para tests, y una forma de que la llamada aprobada se ejecutara
en el sandbox en vez de reenviarse por HTTP al servidor MCP.

## Decisión

1. **Contrato en `gateway/sandbox/`** (`__init__.py`):
   `SandboxSpec` (herramienta, argumentos, tenant, agente,
   trace-id; límites de timeout/CPU/memoria; egress por entorno;
   `credentials`, vacío por ahora; `workdir` `/work`; `command`
   opcional solo para laboratorio), `SandboxResult`
   (exit_code, stdout, stderr, timed_out, duración,
   blocked_reason), errores `SandboxError` / `SandboxBlocked` /
   `SandboxTimeout`, y las funciones `get_runtime()`,
   `reset_runtime_cache()` (solo tests) y `sandbox_enabled()`.
   Los límites del spec toman su valor por defecto de las
   variables de entorno en cada llamada, no en el import.
2. **Un contenedor efímero por llamada** (`DockerRuntime`,
   `docker_runtime.py`): `docker run --rm -i --name
   agentguard-sandbox-<12 hex> --user 10001:10001 --read-only
   --tmpfs /work --network none` por defecto, `--memory 256m
   --cpus 0.5 --pids-limit 64`, `--security-opt
   no-new-privileges`, `--security-opt seccomp=default` (perfil
   por defecto de Docker; no se inventa un perfil propio),
   `--cap-drop=ALL`, runner montado solo lectura en
   `/runner/runner.py`, comando `python /runner/runner.py` con el
   JSON de la llamada por stdin. Al cumplirse el timeout se hace
   `docker kill <nombre>` y se devuelve `timed_out=True` con
   exit_code 124.
3. **Runner dentro del sandbox** (`runner.py`): solo librería
   estándar, sin imports del paquete `gateway` (el archivo viaja
   solo al contenedor). Lee por stdin
   `{"tool", "arguments", "trace_id"}` y escribe por stdout
   `{"result": {...}}` o `{"error": {"code", "message"}}` con
   códigos JSON-RPC. Herramientas del laboratorio: `echo` y
   `read_file` (mismo formato que mock-mcp). Jail de rutas: un
   path absoluto se mapea dentro de `SANDBOX_WORKDIR` (por defecto
   `/work`) quitando la `/` inicial; cualquier `..` o enlace
   simbólico que escape se bloquea con -32602.
4. **`FakeRuntime` solo para tests y laboratorio sin Docker**
   (`fake.py`): ejecuta el runner como subproceso local en un
   tempdir con el mismo contrato. **No es aislamiento real** (sin
   contenedor, sin seccomp, sin cgroups, hereda la red del host);
   nunca se usa como aislamiento de seguridad. `get_runtime()`
   lo elige en modo `auto` solo si no hay `docker` en PATH, con un
   warning en el log ("sandbox fake: NO es aislamiento real").
   `AGENTGUARD_SANDBOX_RUNTIME` admite `auto` (por defecto),
   `docker` (error si no hay docker) o `fake`.
5. **El gateway ejecuta en el sandbox tras la política**
   (`gateway/main.py`): la llamada aprobada (o permitida sin
   aprobación) se ejecuta con el runtime síncrono en
   `asyncio.to_thread`; el pin-check (`tools/list`) sigue por
   HTTP como siempre y la respuesta del sandbox se cachea por
   `Idempotency-Key` igual que la del mock. Decisiones nuevas en
   el log de observación: `sandbox_executed` (corrió),
   `sandbox_blocked` (bloqueo del sandbox, -32602),
   `sandbox_timeout` (timeout, -32603) y `sandbox_disabled`
   (camino legacy); un error genérico del sandbox es -32603.
   Un error del sandbox es fail-closed: no se reenvía nada por
   HTTP como fallback.
6. **Camino legacy solo con `AGENTGUARD_SANDBOX=0`**: reenvío
   HTTP al mock como en las fases anteriores, registrado como
   `sandbox_disabled`. Es inseguro y solo para laboratorio; no hay
   forma de activarlo por llamada ni por tenant.

## Alternativas descartadas

- **Reutilizar contenedores (pool) entre llamadas:** más rápido,
  pero un contenedor reutilizado arrastra estado del agente
  anterior (archivos en /work, procesos, red); el sandbox
  desechable es la garantía de que cada ejecución empieza limpia.
  La latencia de arranque se mide (ADR-0014) y solo con datos se
  reconsidera un pool.
- **Ejecutar el runner en el proceso del gateway con un
  `subprocess` sin contenedor:** es exactamente lo que hace
  `FakeRuntime` para tests; como camino de producción no aísla
  nada. Descartado fuera del laboratorio.
- **Un runtime por herramienta con imágenes distintas desde ya:**
  una sola imagen (`python:3.12-slim`, configurable con
  `AGENTGUARD_SANDBOX_IMAGE`) basta para las herramientas del
  laboratorio; imágenes por herramienta llegan cuando haya
  herramientas reales con dependencias propias.
- **Perfil seccomp propio desde el primer día:** el perfil por
  defecto de Docker ya restringe las llamadas peligrosas; un
  perfil propio sin medir qué syscalls necesitan las
  herramientas reales es adivinar. Se deja para cuando el sandbox
  ejecute herramientas reales.

## Consecuencias

- **Positivo:** la ejecución queda fuera del proceso del gateway
  y fuera de su red: un agente comprometido ya no toca las
  credenciales del gateway ni otros servicios del host.
- **Positivo:** el contrato (`SandboxSpec`/`SandboxResult`) es
  independiente del runtime: cambiar a gVisor (ADR-0026) o a
  Firecracker no toca el gateway.
- **Positivo:** el camino legacy queda visible en el registro
  (`sandbox_disabled`), así que desactivar el sandbox no es
  silencioso.
- **Negativo:** cada llamada paga el arranque de un contenedor;
  se mide y se decide con datos (ADR-0014).
- **Negativo:** el gateway necesita el socket de Docker montado
  (riesgo R7 de `docs/THREAT_MODEL.md`): quien controla el socket
  controla el host. En producción el sandboxer debe ser un
  servicio aparte con un proxy de socket restringido.
- **Pendiente:** validar con Docker real (`docker compose up` con
  el sandbox activo, `DockerRuntime` contra un daemon, gVisor,
  egress con proxy, build de la imagen con docker.io) — ver la
  sección "Qué falta validar con Docker" del README. Los 5 tests
  del `DockerRuntime` real quedan como skipped sin Docker.
- **Pendiente:** inyección de credenciales reales de corta
  duración (hoy `credentials` va vacío desde el gateway; el
  mecanismo de inyección y redacción ya existe, ADR-0027 y
  `gateway/sandbox/credentials.py`).
