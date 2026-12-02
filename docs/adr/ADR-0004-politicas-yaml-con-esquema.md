# ADR-0004: Políticas como código — YAML legible que compila a Rego, motor OPA

- **Estado:** Aceptado (refina la versión inicial de 2026-12-02)
- **Fecha:** 2026-12-02
- **Fase:** 1
- **Revisión:** 2026-12-02 — la investigación de referencias mundiales
  resolvió la duda que la versión inicial dejaba abierta: el motor es
  **OPA/Rego estándar**; el YAML sigue siendo la cara legible, pero ya
  no es un dialecto propio sin motor detrás. La versión inicial
  descartaba Rego "por ahora"; esta revisión la adopta y deja constancia
  del cambio en vez de reescribir la historia.
- **Decisión del dueño (2026-12-02):** el YAML cubre el **100% de los
  casos** y Rego queda escondido. Rego es solo el destino de la
  compilación por debajo; la interfaz para escribir políticas es solo
  YAML. No hay escape de "escribir Rego a mano" como vía prevista: si
  el esquema YAML no expresa algo, se amplía el esquema, no se baja a
  Rego. El Rego generado sigue siendo auditable por quien quiera
  leerlo, pero no es parte de la interfaz.

## Contexto

El motor de políticas es lo que decide si un agente puede llamar a una
herramienta MCP o no ("el agente X puede leer archivos, pero no
escribirlos; nunca puede ejecutar comandos de shell"). Esas reglas
tienen que poder leerse, revisarse en Git y cambiarse sin recompilar el
gateway. También tienen que ser imposibles de romper por un error de
escritura: una política mal formada no debe dejar pasar llamadas ni
tumbar el gateway.

Referencias: OPA (Open Policy Agent) es el estándar de facto de
políticas como código; su lenguaje es Rego. El competidor MCP Guardian
usa su propio policy engine YAML con hot-reload — nosotros usamos un
motor estándar en lugar de inventar uno.

## Decisión

1. **La cara legible es YAML** (`policies/*.yaml`, versionado en Git).
   El esquema define, como mínimo: agente al que aplica, herramienta,
   acción permitida/denegada y límites (por ejemplo, llamadas por minuto).
2. **El YAML compila a Rego.** Un compilador propio (pequeño y con
   tests) traduce cada archivo YAML a un módulo Rego. No se inventa un
   motor de evaluación propio: la evaluación la hace OPA.
3. **El motor de decisión (PDP) es OPA como sidecar.** El gateway
   pregunta a OPA por HTTP (`POST /v1/data/agentguard/allow`) y OPA
   responde permitir/denegar con el motivo. OPA corre como servicio en
   el mismo `docker-compose.yml`.
4. **Validación en dos niveles:** el YAML se valida contra su esquema
   (Pydantic) antes de compilar, y el Rego generado se valida con
   `opa check` antes de cargarse. Si algo falla, el gateway sigue en
   modo seguro (deniega todo, ver ADR-0016) y registra el error.
5. **Hot-reload:** al cambiar un YAML, se recompila y se recarga la
   política en OPA sin reiniciar el gateway.

## Alternativas descartadas

- **Dialecto YAML propio con motor de evaluación propio:** era la idea
  inicial. Se descarta porque un motor propio no tiene el ecosistema de
  OPA (tests de políticas con `opa test`, herramientas, documentación,
  auditoría de la comunidad) y cualquier regla compleja acabaría
  reinventando Rego, peor.
- **Rego escrito a mano (sin YAML):** más potente, pero Rego es un
  lenguaje nuevo para el dueño y las políticas se vuelven difíciles de
  leer y revisar. El YAML compilado da legibilidad sin perder el motor
  estándar; quien quiera puede leer el Rego generado.
- **Políticas en base de datos (tabla de permisos):** permite cambiar
  reglas sin tocar archivos, pero se pierde el historial en Git, la
  revisión por pares y la posibilidad de probarlas en local antes de
  aplicarlas.
- **Políticas en código Python (if/else en el gateway):** cada cambio
  de regla exige tocar código, recompilar y redesplegar, y las reglas
  quedan mezcladas con la lógica del gateway.
- **JSON en lugar de YAML:** más verboso y sin comentarios; YAML se lee
  mejor y es el formato habitual de políticas y de Compose en este
  proyecto.

## Consecuencias

- **Positivo:** motor estándar y probado (OPA/Rego) con la legibilidad
  de YAML; las políticas se revisan como código (PR, diff, Git).
- **Positivo:** `opa test` permite probar las políticas compiladas
  antes de desplegarlas; el Rego generado es auditable.
- **Negativo:** hay que escribir y mantener el compilador YAML → Rego;
  su alcance es todo lo que el esquema YAML expresa. Si aparece un caso
  que el esquema no cubre, se amplía el esquema (decisión del dueño
  2026-12-02: Rego queda escondido, no es vía de escape).
- **Negativo:** un servicio más (OPA sidecar) en el compose; si OPA no
  responde, se deniega todo (fail-closed, ADR-0016).
- **Negativo:** YAML tiene sus trampas (indentación, tipos implícitos
  como `yes`/`no`); el esquema y los tests de políticas deben cubrirlo.
- **Pendiente:** definir el esquema YAML exacto, el compilador y el
  primer juego de políticas en la fase del motor de políticas.
