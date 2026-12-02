# ADR-0002: Gateway en Python 3 + FastAPI (frente a Go)

- **Estado:** Aceptado
- **Fecha:** 2026-12-02
- **Fase:** 1
- **Revisión:** 2026-12-02 — se añade el compromiso de medir y publicar
  la latencia (ver Consecuencias).

## Contexto

El gateway es el corazón de AgentGuard Prime: recibe cada llamada de
los agentes a las herramientas MCP, la valida contra las políticas, la
registra en la auditoría y solo entonces la ejecuta. Necesita ser rápido
de desarrollar, fácil de leer para un estudiante de Python, con buen
soporte de APIs HTTP y validación de datos, y correr bien en un Linux
ligero sin dependencias de pago.

El competidor de referencia, MCP Guardian
(github.com/rudraneel93/mcp-guardian, v4.1.8, MIT, TypeScript), usa
TypeScript y tiene sus funciones "Pro" cerradas. AgentGuard Prime
apuesta por ser 100% abierto y en Python (ver ADR-0006).

## Decisión

El gateway se escribe en **Python 3.12 + FastAPI**, con validación de
datos con Pydantic (incluido en FastAPI) y servidor **Uvicorn**.
Versiones fijadas en `gateway/requirements.txt`.

## Alternativas descartadas

- **Go:** más rápido en ejecución y con binarios pequeños, y es el
  lenguaje habitual de herramientas como OPA. Se descarta porque el
  dueño programa en Python, no en Go; aprender un lenguaje nuevo a la
  vez que se construye el sistema más complejo del proyecto ralentiza
  todas las fases. El rendimiento de Python es suficiente para el
  volumen previsto (decenas de llamadas por segundo, no miles).
- **Node.js / TypeScript:** buen ecosistema HTTP, pero el dueño no lo
  domina y el resto del proyecto (retail, SaaS, scripts de datos) ya
  es Python; mezclar lenguajes duplica el mantenimiento. Es además el
  lenguaje del competidor (MCP Guardian); elegir Python es también
  una diferencia deliberada de posicionamiento.
- **Rust:** máximo rendimiento y seguridad de memoria, pero la curva
  de aprendizaje es la más alta de todas y el desarrollo sería mucho
  más lento para un equipo de una persona.
- **Django / Flask:** Django trae demasiada maquinaria para un gateway
  (ORM, admin, plantillas) y Flask exige montar a mano lo que FastAPI
  ya trae (validación, documentación OpenAPI automática, async).

## Consecuencias

- **Positivo:** el dueño puede leer y modificar el gateway desde el
  día uno; FastAPI genera documentación interactiva (`/docs`) gratis.
- **Positivo:** el ecosistema Python cubre todo lo que viene después:
  YAML, hashing para la auditoría, OpenTelemetry y clientes MCP.
- **Negativo:** Python es más lento que Go/Rust por llamada; si el
  gateway llega a ser cuello de botella, la mitigación es escalar con
  más réplicas detrás del mismo compose, no reescribirlo.
- **Negativo:** el tipado de Python es opcional; se compensa con
  Pydantic y con tests en cada fase.
- **Compromiso de honestidad:** la latencia del gateway **se mide y se
  publica** (p50/p95/p99 con y sin gateway, ver ADR-0014 y el riesgo 1
  de `docs/THREAT_MODEL.md`). No se afirma que Python "es suficiente"
  sin números: si la medición muestra que el gateway es el cuello de
  botella, se documenta y se decide con datos (réplicas, short-circuit
  en detección, o componente en Go solo donde mida).
- **Pendiente:** los componentes en Go que sí se usan (OPA como
  sidecar, ver ADR-0004) no cambian este ADR — el gateway sigue siendo
  Python y habla con ellos por HTTP.
