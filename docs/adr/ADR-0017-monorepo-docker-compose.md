# ADR-0017: Estructura — monorepo + `docker compose up` como única forma de arranque

- **Estado:** Aceptado
- **Fecha:** 2026-12-02
- **Fase:** 1

## Contexto

AgentGuard Prime tiene muchos componentes (gateway, mock MCP, OPA,
OpenFGA, NATS, PostgreSQL, observabilidad, núcleo retail, SaaS) que
deben evolucionar juntos y arrancarse juntos. Si cada componente vive
en su propio repo, cada cambio que cruza dos componentes exige
coordinar versiones entre repos; y si cada componente se arranca a
mano, nadie consigue levantar el sistema completo igual dos veces.

## Decisión

- **Monorepo:** todo el proyecto vive en un solo repositorio
  (`agentguard-prime`), con una carpeta por servicio o módulo
  (`gateway/`, `mock-mcp/`, `policies/`, `docs/adr/`, …). Los cambios
  que tocan varios componentes van en un solo commit y se revisan
  juntos.
- **`docker compose up` es la única forma de arranque soportada.**
  El `docker-compose.yml` de la raíz define todos los servicios, sus
  puertos, sus variables y sus healthchecks. Arrancar servicios sueltos
  a mano (uvicorn directo, Postgres local, etc.) solo se admite para
  depurar un servicio concreto, no como forma de usar el sistema.
- Los perfiles de compose separan lo opcional: la observabilidad
  (otel-lgtm, ADR-0014) y los perfiles pesados (Temporal, Firecracker)
  van detrás de `--profile`, para que el arranque básico siga siendo
  ligero.

## Alternativas descartadas

- **Multi-repo (un repo por servicio):** más independencia por equipo,
  pero aquí el equipo es de una persona y los cambios cruzan servicios
  constantemente; el coste de coordinar versiones supera el beneficio.
- **Arranque con scripts sueltos por servicio:** funciona en una
  máquina concreta, pero cada máquina queda distinta y el "quickstart"
  del README se vuelve una lista de 15 pasos frágiles.
- **Kubernetes como forma de arranque:** ver ADR-0003; es el paso
  siguiente si el proyecto crece, no el arranque de desarrollo.

## Consecuencias

- **Positivo:** un solo clon, un solo comando, un solo sistema
  levantado igual en cualquier máquina.
- **Positivo:** los cambios transversales (por ejemplo, cambiar el
  esquema de eventos) se hacen en un solo commit.
- **Negativo:** el repo crece y la CI tiene que ser selectiva (solo
  probar lo que cambió) para no tardar demasiado.
- **Negativo:** un `docker-compose.yml` grande se vuelve difícil de
  leer; se mitiga con perfiles y con archivos de compose por dominio
  incluidos desde el principal.
- **Pendiente:** cuando se añadan OPA, OpenFGA, NATS y PostgreSQL al
  compose (fases 2–6), mantener el arranque básico ligero con perfiles.
