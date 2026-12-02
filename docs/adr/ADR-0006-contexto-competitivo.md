# ADR-0006: Contexto competitivo — superar a MCP Guardian siendo 100% abierto, en Python, multi-tenant y con dominio real

- **Estado:** Aceptado
- **Fecha:** 2026-12-02
- **Fase:** 1

## Contexto

El proyecto de referencia directa es **MCP Guardian**
(github.com/rudraneel93/mcp-guardian, v4.1.8, licencia MIT, 4 estrellas):
un gateway de seguridad para MCP escrito en TypeScript, con motor de
detección en capas (regex de 38 patrones → esquema/AST → veredicto LLM),
policy engine YAML con hot-reload, más de 50 patrones de secretos con
entropía de Shannon, JWT con algorithm pinning, análisis STRIDE y
adversarial harness. Es un buen producto, pero tiene huecos que
AgentGuard Prime explota deliberadamente.

## Decisión

AgentGuard Prime se posiciona contra MCP Guardian en cuatro ejes, y
cada eje tiene su propio ADR técnico:

| Eje | MCP Guardian | AgentGuard Prime |
|---|---|---|
| Apertura | MIT, pero funciones "Pro" cerradas | **100% abierto**: todo el código, sin tier cerrado (ADR-0015, firma y SBOM públicos) |
| Lenguaje | TypeScript | **Python** (ADR-0002), el lenguaje del dueño y del resto del proyecto |
| Multi-tenant | No es su foco (un despliegue, un operador) | **SaaS multi-tenant desde el diseño**: tenants aislados, RBAC, rate limiting por tenant, ledger de auditoría por tenant (ADR-0007, ADR-0009, ADR-0005) |
| Dominio real | Solo seguridad MCP | **Seguridad + un dominio real detrás**: núcleo retail (pedidos/stock/envíos) que usa el gateway y demuestra que el sistema aguanta carga y fallos de verdad (ADR-0008, ADR-0009, ADR-0010) |

Además se adoptan las lecciones de su motor de detección (ver ADR-0018):
regex → esquema → clasificador local → LLM, pero sin depender de
veredicto LLM en la nube como única capa.

## Alternativas descartadas

- **Clonar MCP Guardian en Python:** copiar su arquitectura tal cual
  no aporta nada; el valor está en los cuatro ejes de diferencia, no en
  reescribir lo mismo en otro lenguaje.
- **Competir solo en detección (más patrones, mejor LLM):** es una
  carrera sin fin contra quien tenga más recursos; la diferencia
  sostenible es la plataforma completa (multi-tenant + dominio real +
  todo abierto).
- **Ignorar al competidor:** no documentar contra qué se mide deja al
  proyecto sin criterio para decidir qué construir primero.

## Consecuencias

- **Positivo:** cada decisión nueva se puede juzgar con una pregunta:
  ¿nos acerca a uno de los cuatro ejes o es solo más de lo mismo?
- **Positivo:** el roadmap de fases tiene un orden natural: primero el
  gateway que iguala al competidor, luego lo que él no tiene.
- **Negativo:** el alcance es mayor que "un gateway MCP"; hay que
  vigilar que el núcleo retail y el SaaS no retrasen el plano de
  seguridad, que es el corazón.
- **Pendiente:** cuando el gateway esté completo, medirlo contra el
  adversarial harness de MCP Guardian (su propio benchmark público) y
  publicar los resultados, buenos o malos.
