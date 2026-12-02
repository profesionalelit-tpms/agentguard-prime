# Sandbox de AgentGuard Prime (Fase 4)

Ejecución efímera por llamada de herramienta aprobada. Contrato
público en `gateway/sandbox/__init__.py` (`SandboxSpec`,
`SandboxResult`, `SandboxRuntime`, `get_runtime()`).

## Runtimes

| Runtime | Cuándo | Aislamiento |
|---|---|---|
| `DockerRuntime` (`docker_runtime.py`) | `AGENTGUARD_SANDBOX_RUNTIME=docker`, o `auto` con docker en PATH | Real: contenedor por llamada |
| `FakeRuntime` (`fake.py`) | `fake`, o `auto` sin docker (con warning en el log) | **Ninguno**: subproceso local en un tempdir. Solo tests y laboratorio |

## Endurecimiento Docker

`docker run --rm --user 10001:10001 --read-only --tmpfs /work
--network none --memory 256m --cpus 0.5 --pids-limit 64
--security-opt no-new-privileges --security-opt seccomp=default
--cap-drop=ALL`, runner montado solo lectura en
`/runner/runner.py`, comando `python /runner/runner.py`, stdin con
el JSON de la llamada. Cada contenedor lleva un `--name` único para
poder hacer `docker kill` al cumplirse el timeout.

- **Seccomp:** se usa el perfil por defecto de Docker
  (`seccomp=default`). No se inventa ningún perfil propio.
- **gVisor:** `AGENTGUARD_SANDBOX_GVISOR=1` añade
  `--runtime=runsc` (preferido donde el entorno lo soporte). Si el
  daemon no tiene `runsc`, el run falla con un error claro; nunca
  hay fallback silencioso a runc.
- **Imagen:** `AGENTGUARD_SANDBOX_IMAGE` (por defecto
  `python:3.12-slim`).

## Runner (`runner.py`)

Corre dentro del sandbox. Lee por stdin
`{"tool", "arguments", "trace_id"}` y escribe por stdout
`{"result": {...}}` o `{"error": {"code", "message"}}`.
Herramientas del lab: `echo` y `read_file` (mismo formato que
mock-mcp; contenido simulado si el archivo no existe dentro del
workdir, contenido real si existe). Jail de rutas: un path
absoluto se mapea dentro de `SANDBOX_WORKDIR` (por defecto
`/work`); cualquier `..` que escape se bloquea con -32602.

## Egress (`egress.py`)

Sin red por defecto. Solo se añade red/proxy cuando el spec pide
egress y el destino está permitido. Comparación exacta de host, sin
subdominios implícitos; lista vacía = cero egress.
`AGENTGUARD_SANDBOX_EGRESS_ALLOWLIST` (coma-separado) es el techo
del operador sobre lo que pide el spec; si no está definida, manda
el spec. `AGENTGUARD_SANDBOX_EGRESS_PROXY` es el proxy controlado
(vacío = sin proxy).

## Credenciales (`credentials.py`)

Las credenciales del spec solo se inyectan como variables de
entorno dentro del sandbox. El comando lleva `-e NOMBRE` sin valor
(el valor viaja en el entorno del proceso hijo) y nunca aparece en
logs ni en el resultado: `redact(text, secrets)` limpia stdout,
stderr y líneas de log.

## Límites

`AGENTGUARD_SANDBOX_CPUS` (0.5), `AGENTGUARD_SANDBOX_MEMORY_MB`
(256), `AGENTGUARD_SANDBOX_TIMEOUT_SECONDS` (10),
`AGENTGUARD_SANDBOX_PIDS` (64). `AGENTGUARD_SANDBOX=0` desactiva
el sandbox. `AGENTGUARD_SANDBOX_RUNTIME`: `auto` (por defecto),
`docker`, `fake`.

## Pendiente de validar con Docker

En este entorno no hay Docker: los tests de `DockerRuntime` real
quedan como skipped. Con Docker hay que validar el run real
(echo, read_file, timeout con `docker kill`, gVisor con runsc,
egress con proxy y la imagen `python:3.12-slim`).
