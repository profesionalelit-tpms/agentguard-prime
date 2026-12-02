# ADR-0011: Sandbox — Docker endurecido + gVisor opcional

- **Estado:** Aceptado (implementado en la Fase 4; el diseño
  previsto de la Fase 1 se concretó en ADR-0025, ADR-0026 y
  ADR-0027)
- **Fecha:** 2026-12-02
- **Fase:** 1 (diseño); implementación en la Fase 4
- **Decisión del dueño (2026-12-02):** el plan principal es **Docker
  endurecido + gVisor como runtime recomendado** (no solo opcional:
  donde el entorno lo soporte, se usa runsc por defecto). Firecracker
  queda documentado como escalón superior para cuando haya KVM.

## Contexto

Cuando el gateway permite que un agente ejecute código o una
herramienta con efectos (escribir un archivo, llamar a una API, correr
un script), esa ejecución no puede hacerse en el mismo proceso del
gateway ni con sus credenciales: un agente comprometido o engañado por
inyección de prompt (OWASP Top 10 for Agentic ASI05, ejecución de
código inesperada) podría robar secretos o atacar otros servicios.
Hace falta ejecutar en un entorno aislado, desechable y sin privilegios.

Referencias: NSA "MCP: Security Design Considerations" (may 2026) y
guía Five Eyes sobre MCP; gVisor (runtime de Google) y Firecracker
(microVMs de AWS).

## Decisión

La ejecución se hace en **Docker endurecido**, con **gVisor (runsc)
como runtime opcional**:

- Contenedor por ejecución (desechable), con:
  - **sin root** (`--user` no privilegiado) y **no-new-privileges**;
  - **sistema de archivos de solo lectura**, salvo un directorio de
    trabajo temporal;
  - **seccomp** (perfil por defecto de Docker, restringido);
  - **cgroups**: límites de CPU, memoria y número de procesos;
  - **sin red** por defecto; salida (egress) solo por allowlist de
    destinos, a través de un proxy;
  - **sin credenciales dentro**: las credenciales que una herramienta
    necesite se inyectan solo dentro del sandbox, con vida corta, y
    nunca se guardan en la imagen ni en variables del gateway.
- **gVisor (runsc)** como runtime recomendado: añade un kernel en espacio
  de usuario entre el contenedor y el kernel del host. Se usa por
  defecto donde el entorno lo soporte (decisión del dueño 2026-12-02);
  donde no, queda el Docker endurecido sin gVisor.
- **Firecracker** queda documentado como escalón superior (microVM
  con kernel propio por ejecución), pero **requiere KVM**, que no
  siempre está disponible en Linux ligero o virtualizado; no es el
  valor por defecto.

## Alternativas descartadas

- **Ejecutar en el proceso del gateway:** lo más simple y lo más
  peligroso; un solo escape o una sola herramienta maliciosa compromete
  todo el sistema. Descartado sin discusión.
- **Solo Docker sin endurecer:** un contenedor por defecto sigue
  compartiendo el kernel del host y puede tener red y root; el
  endurecimiento es lo que convierte "un contenedor" en "un sandbox".
- **Solo Firecracker:** el aislamiento más fuerte, pero exige KVM y
  más trabajo de operación; se deja como escalón superior, no como
  base.
- **Máquinas virtuales completas por ejecución:** aislamiento total,
  pero arranque lento y consumo alto; inviable para herramientas que
  se ejecutan decenas de veces por minuto.

## Consecuencias

- **Positivo:** varias capas de aislamiento (contenedor + seccomp +
  cgroups + sin red + gVisor opcional) en lugar de una sola.
- **Positivo:** el sandbox es desechable: cada ejecución empieza
  limpia, sin estado del agente anterior.
- **Negativo:** un escape de sandbox sigue siendo posible sin KVM
  (riesgo 3 de `docs/THREAT_MODEL.md`): el riesgo residual es el
  kernel compartido, y se documenta como tal, sin prometer aislamiento
  perfecto.
- **Negativo:** el endurecimiento añade latencia de arranque por
  ejecución; se mide (ADR-0014) y se decide con datos si hace falta
  reutilizar sandboxes (pool) en vez de crear uno por ejecución.
- **Pendiente (resuelto en la Fase 4):** la imagen base del
  sandbox es `python:3.12-slim` (configurable con
  `AGENTGUARD_SANDBOX_IMAGE`); el perfil seccomp es el perfil por
  defecto de Docker (no se inventa uno propio); la allowlist de
  egress y el modo de inyección de credenciales se definieron en
  ADR-0027. **Pendiente (sin validar):** validar todo lo anterior
  con Docker real — ver la sección "Qué falta validar con Docker"
  del README.
