# ADR-0003: Despliegue con Docker Compose

- **Estado:** Aceptado
- **Fecha:** 2026-12-02
- **Fase:** 1

## Contexto

AgentGuard Prime tiene varios servicios que deben arrancar juntos
(gateway, servidores MCP, y más adelante base de datos de eventos,
observabilidad con Prometheus/Grafana y el núcleo retail). El dueño
trabaja en un Linux ligero y el proyecto debe levantarse con un solo
comando, igual en su máquina que en cualquier otra, sin instalar cada
dependencia a mano.

## Decisión

El despliegue local y de desarrollo es **Docker Compose**: un
`docker-compose.yml` en la raíz define cada servicio con su imagen,
sus puertos, sus variables de entorno y sus healthchecks. El arranque
es `docker compose up --build`. Cada servicio lleva su propio
`Dockerfile` en su carpeta.

## Alternativas descartadas

- **Kubernetes:** es el estándar para producción a gran escala, pero
  exige un clúster, manifiestos por servicio y mucho aprendizaje; para
  un proyecto de una persona en Linux ligero es sobreingeniería. Si
  algún día hace falta, los Dockerfiles ya existen y se puede migrar.
- **systemd / servicios instalados a mano en el host:** funciona sin
  Docker, pero cada máquina queda distinta (versiones de Python,
  puertos ocupados, dependencias del sistema) y "en mi máquina sí
  funciona" aparece enseguida.
- **Un solo contenedor con todo dentro:** más simple al principio,
  pero impide escalar o reiniciar un servicio por separado y mezcla
  responsabilidades que el proyecto quiere mantener separadas.

## Consecuencias

- **Positivo:** `docker compose up` levanta todo el sistema; un
  colaborador nuevo no necesita instalar Python ni las dependencias.
- **Positivo:** cada servicio es independiente: se puede parar,
  reconstruir o escalar uno sin tocar los demás.
- **Negativo:** Docker consume más RAM/disco que correr los procesos
  sueltos; en máquinas muy justas puede notarse. Se mitiga con
  imágenes `python:3.12-slim` (sin herramientas innecesarias).
- **Negativo:** en este entorno de construcción no hay Docker
  disponible, así que la verificación del compose se hace en un Linux
  real; el gateway se verifica mientras tanto corriendo directo con
  Uvicorn (ver README).
- **Pendiente:** en fases posteriores se añadirán al compose la base
  de datos de eventos, Prometheus, OpenTelemetry Collector y Grafana.
- **Relación:** ADR-0017 convierte este despliegue en la **única**
  forma de arranque soportada y fija el monorepo como estructura.
