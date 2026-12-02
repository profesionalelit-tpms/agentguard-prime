# ADR-0001: Usar Architecture Decision Records (ADRs)

- **Estado:** Aceptado
- **Fecha:** 2026-12-02
- **Fase:** 1

## Contexto

AgentGuard Prime combina tres sistemas grandes (plano de seguridad MCP,
núcleo distribuido retail y SaaS multi-tenant) y se construye por fases,
con varios agentes trabajando en paralelo y un dueño que está aprendiendo.
Las decisiones importantes (lenguaje, despliegue, formato de políticas,
diseño de auditoría) se olvidan o se discuten dos veces si no quedan
escritas en un solo lugar, con su motivo y sus alternativas.

## Decisión

Toda decisión de arquitectura relevante se registra como un ADR en
`docs/adr/`, con nombre `ADR-NNNN-titulo-corto.md` y esta estructura fija:

1. **Contexto** — qué problema se resolvía y en qué situación.
2. **Decisión** — qué se eligió.
3. **Alternativas descartadas** — qué otras opciones se barajaron y por
   qué no se eligieron.
4. **Consecuencias** — qué se gana, qué se pierde y qué queda pendiente.

Un ADR aceptado no se borra ni se reescribe: si una decisión cambia, se
crea un ADR nuevo que **reemplaza** al anterior (el viejo queda marcado
como "Reemplazado por ADR-NNNN"). Así queda el historial de por qué se
hizo cada cosa.

## Alternativas descartadas

- **Decisiones solo en el README o en comentarios del código:** se
  dispersan, no guardan las alternativas ni el motivo, y nadie las
  encuentra cuando hace falta revisarlas.
- **Wiki externa o documento aparte:** añade una herramienta más y se
  desincroniza del código; los ADRs viven en el mismo repo y viajan con
  cada cambio.
- **No documentar nada hasta el final:** en un proyecto por fases es
  cuando más se pierde el contexto entre una fase y otra.

## Consecuencias

- **Positivo:** cada fase nueva puede leer por qué existe cada pieza
  antes de tocarla; las revisiones de la investigación externa (Fase 1
  en adelante) tienen un lugar concreto donde anotarse.
- **Positivo:** el dueño puede repasar las decisiones como material de
  estudio: cada ADR explica el "por qué", no solo el "qué".
- **Negativo:** escribir un ADR cuesta unos minutos por decisión; se
  compensa porque evita discusiones repetidas.
- **Pendiente:** si la investigación de referencias (OPA/Rego, gVisor,
  Sigstore, etc.) contradice alguna decisión, se abrirá un ADR nuevo
  que la reemplace, no se editará este.
