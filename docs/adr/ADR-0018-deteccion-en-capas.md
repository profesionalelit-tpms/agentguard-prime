# ADR-0018: Detección de inyección de prompt en capas (defensa en profundidad)

- **Estado:** Aceptado (implementado en la Fase 6; ver la nota de
  actualización más abajo)
- **Fecha:** 2026-12-02
- **Fase:** 1 (diseño); 6 (implementación)

> **Actualización Fase 6 (2026-12-02):** el diseño previsto aquí
> está implementado en `gateway/detection/` y en su integración
> en `gateway/main.py` (51 patrones regex, validación de esquema,
> 52 patrones de secretos/PII + entropía de Shannon, clasificador
> opcional apagado por defecto; error JSON-RPC `-32005`; modos
> observe/enforce por tenant; kill-switch
> `AGENTGUARD_DETECTION=0`). Los detalles de la implementación,
> sus desviaciones respecto a este diseño y sus decisiones propias
> están en ADR-0033 (capas y orden), ADR-0034 (clasificador
> opcional) y ADR-0035 (enmascarado de secretos y PII). Desviaciones
> principales: la capa de secretos es la capa 3 (aquí no era una
> capa numerada); el veredicto LLM y el análisis de trazas quedan
> para fases posteriores; el motor no hace short-circuit interno
> (optimización futura documentada en ADR-0033).

## Contexto

La inyección de prompt (un texto malicioso dentro de un documento, una
página web o el **resultado de una herramienta** que convence al agente
de hacer algo que el usuario no pidió) no se puede bloquear al 100%
con una sola técnica: los ataques evolucionan y cada capa tiene falsos
negativos. La respuesta es poner varias capas independientes y asumir
que alguna fallará, compensándolo con least privilege, sandbox y
aprobación humana (riesgo 2 de `docs/THREAT_MODEL.md`).

Referencias:
- McpGuard (muhammetsafak.com/labs/mcpguard-lab/): escanea también
  los **resultados** de las herramientas, no solo las peticiones;
  enmascara PII; pinning de herramientas anti rug-pull; modo "solo
  observar" por defecto.
- Invariant Labs (github.com/invariantlabs-ai/invariant): mcp-scan
  (tool poisoning, rug pulls), Invariant Analyzer (violaciones en
  **trazas** completas, no en llamadas sueltas), AgentDojo (benchmark
  de prompt injection, NeurIPS 2024).
- Meta PurpleLlama (github.com/meta-llama/PurpleLlama): PromptGuard 2,
  clasificador local de 22M de parámetros (~97,5% de detección en el
  set interno de Meta).
- OWASP MCP Top 10 (MCP03 tool poisoning) y OWASP Top 10 for Agentic
  (ASI01 goal hijack, ASI02 tool misuse, ASI05 unexpected code
  execution). NSA "MCP: Security Design Considerations" (may 2026).

## Decisión

La detección es una **cadena de capas**, en este orden, y una llamada
pasa solo si supera todas las que le corresponden:

1. **Regex (patrones conocidos):** ~38+ patrones como los de MCP
   Guardian (órdenes incrustadas, intentos de exfiltración, marcadores
   de tool poisoning). Rápido y sin coste; caza lo conocido.
2. **Esquema / AST:** la llamada debe ajustarse al esquema de la
   herramienta (tipos, rangos, valores permitidos); lo que no encaja
   se rechaza antes de evaluar nada más.
3. **Clasificador local (PromptGuard 2, opcional):** modelo local de
   22M de parámetros que marca inyecciones; corre en CPU, sin nube ni
   coste por llamada. Es una capa, no el veredicto final.
4. **Veredicto LLM (opcional, solo para acciones sensibles):** un
   modelo juzga el contenido en contexto; caro y lento, así que solo
   se usa donde el riesgo lo justifica.
5. **Escaneo de resultados:** lo que **devuelve** una herramienta se
   escanea igual que lo que pide el agente (lección de McpGuard): un
   resultado puede traer la inyección que convence al agente en el
   siguiente paso. Además, pinning de herramientas anti rug-pull: si
   una herramienta cambia su descripción o sus permisos después de
   haber sido aprobada, se vuelve a pedir aprobación.
6. **Análisis de trazas:** Invariant Analyzer revisa **cadenas de
   acciones** completas, no llamadas sueltas: una secuencia de pasos
   inocentes por separado puede ser un ataque en conjunto.
7. **Modo "solo observar" por defecto:** al conectar una herramienta
   nueva, el gateway primero solo observa y registra (sin bloquear),
   para medir falsos positivos antes de activar el bloqueo.

Además, el patrón **action-selector**: el modelo solo traduce la
petición del usuario a **una acción de un conjunto cerrado**, nunca
planifica libremente qué hacer; las acciones posibles las define el
sistema, no el modelo.

Y la medición: la tasa de bloqueo se mide con **AgentDojo**
(benchmark público de prompt injection) y se **publica**; nunca se
promete un 100% de bloqueo.

## Alternativas descartadas

- **Una sola capa (solo regex o solo LLM):** el regex no caza ataques
  nuevos y el LLM es caro, lento y también falla; una sola capa es un
  solo punto de fallo.
- **Depender de librerías de guardrails archivadas:** LLM Guard fue
  archivado en julio de 2026 y Rebuff en mayo de 2025. No se construye
  sobre proyectos abandonados; las capas usan proyectos activos
  (PromptGuard 2, Invariant) o código propio pequeño (regex, esquema).
- **Veredicto LLM en la nube como única capa:** coste por llamada,
  latencia y dependencia de un proveedor externo; además el propio LLM
  puede ser engañado. Queda como capa opcional, nunca como única.
- **Bloquear desde el primer día sin modo observar:** genera falsos
  positivos que bloquean trabajo legítimo y el usuario acaba
  desactivando la protección; el modo observar primero mide antes de
  bloquear.

## Consecuencias

- **Positivo:** varias capas independientes: que falle una no abre la
  puerta; el análisis de trazas caza ataques que ninguna llamada
  suelta revela.
- **Positivo:** el escaneo de resultados cierra el agujero más
  olvidado (la inyección que entra por la respuesta de la herramienta).
- **Negativo:** más latencia por llamada (cada capa suma); se mitiga
  con short-circuit (si una capa rechaza, no se evalúan las demás) y
  midiendo p50/p95/p99 (ADR-0014).
- **Negativo:** falsos positivos: hay que medirlos en modo observar y
  ajustar patrones antes de bloquear.
- **Pendiente:** definir los patrones regex iniciales, el umbral de
  PromptGuard 2, el benchmark AgentDojo en CI y el flujo de aprobación
  humana para escrituras sensibles, en la fase del motor de detección.
  *(Fase 6: los patrones regex iniciales — 51 — y el umbral 0.9 están
  definidos en ADR-0033/ADR-0034; el flujo de aprobación humana ya
  existe desde la Fase 3, ADR-0023. Sigue pendiente el benchmark
  AgentDojo en CI.)*
