# ADR-0026: gVisor (runsc) como runtime preferido donde el entorno lo soporte

- **Estado:** Aceptado (implementado en la Fase 4; sin validar con
  Docker real)
- **Fecha:** 2026-12-02
- **Fase:** 4
- **Decisión del dueño (2026-12-02, ya registrada en ADR-0011):**
  donde el entorno lo soporte, se usa runsc por defecto; donde no,
  queda el Docker endurecido sin gVisor.

## Contexto

El contenedor endurecido (ADR-0025) sigue compartiendo el kernel
del host: un escape del contenedor llega al host (riesgo R3 de
`docs/THREAT_MODEL.md`). gVisor (runsc) añade un kernel en espacio
de usuario entre el contenedor y el kernel del host, de modo que
las syscalls del sandbox no llegan directas al kernel real. Es la
capa que más reduce el riesgo residual sin exigir KVM (que pide
Firecracker). Pero runsc no existe en todos los daemons de Docker:
si el runtime no está instalado, `docker run --runtime=runsc`
falla, y un fallback silencioso a runc dejaría al operador
creyendo que tiene gVisor cuando no lo tiene.

## Decisión

1. **`AGENTGUARD_SANDBOX_GVISOR=1` añade `--runtime=runsc` al
   `docker run` del sandbox** (`DockerRuntime.build_command`).
   Por defecto es `0`: sin gVisor, Docker endurecido con runc.
2. **Sin fallback silencioso a runc.** Antes de ejecutar,
   `DockerRuntime.check_gvisor()` corre `docker info --format
   "{{json .Runtimes}}"` y comprueba que el daemon anuncia el
   runtime `runsc`. Si `docker info` no corre, falla o no lista
   `runsc`, el run no se intenta: se lanza `SandboxError` con un
   mensaje claro ("the Docker daemon has no 'runsc' runtime;
   refusing silent fallback to runc"). El gateway lo registra
   como error del sandbox (-32603), fail-closed: la llamada no se
   ejecuta en runc "por mientras".
3. **La comprobación se hace en cada ejecución con gVisor
   pedido**, no solo al arrancar el gateway: el daemon puede
   cambiar (o el socket apuntar a otro daemon) sin reiniciar el
   gateway.
4. **Firecracker queda como escalón superior**, igual que en
   ADR-0011: microVM con kernel propio por ejecución, requiere
   KVM, no es el valor por defecto ni hay runtime para él en esta
   fase. Cuando haya KVM y un runtime Firecracker, se añade como
   tercer runtime detrás del mismo contrato (`SandboxRuntime`,
   ADR-0025), no como un camino aparte en el gateway.

## Alternativas descartadas

- **Fallback silencioso a runc si runsc no existe:** el operador
  pediría gVisor y recibiría runc sin saberlo; el riesgo R3
  volvería a ser el de un contenedor normal mientras el registro
  y la configuración dirían lo contrario. Descartado por
  deshonesto.
- **gVisor obligatorio siempre:** rompería cualquier entorno sin
  runsc instalado (incluido el laboratorio sin Docker); el
  endurecimiento sin gVisor sigue siendo mejor que no tener
  sandbox. Por eso es preferido, no obligatorio.
- **Firecracker como base desde ya:** el aislamiento más fuerte,
  pero exige KVM y más operación; en Linux ligero o virtualizado
  no siempre hay KVM. Se deja como escalón superior.
- **Comprobar runsc una sola vez al arrancar y cachearlo:** un
  daemon distinto tras el arranque (o un runsc desinstalado)
  dejaría la caché mintiendo. La comprobación por ejecución es
  barata frente al arranque de un contenedor.

## Consecuencias

- **Positivo:** con gVisor, el kernel compartido deja de ser la
  única línea de defensa: las syscalls pasan por el kernel de
  gVisor en espacio de usuario.
- **Positivo:** pedir gVisor sin tenerlo falla de forma visible
  y segura, nunca silenciosa.
- **Negativo:** `docker info` en cada ejecución con gVisor añade
  una llamada al daemon; es despreciable frente al arranque del
  contenedor, pero existe.
- **Negativo:** el riesgo residual del kernel compartido no
  desaparece del todo: gVisor reduce la superficie, no la
  elimina (riesgo R3, `docs/THREAT_MODEL.md`).
- **Pendiente:** validar con Docker real que `runsc` funciona en
  el daemon del despliegue (`AGENTGUARD_SANDBOX_GVISOR=1` con
  `docker compose up`) y medir su sobrecoste de arranque frente
  a runc. En este entorno no hay Docker: los tests de gVisor
  comprueban el comando construido y el rechazo sin runsc, no el
  run real.
