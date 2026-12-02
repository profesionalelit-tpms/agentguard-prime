# ADR-0022: Evaluador Python espejo de Rego (el gateway decide sin OPA en el laboratorio)

- **Estado:** Aceptado
- **Fecha:** 2026-12-02
- **Fase:** 3

## Contexto

ADR-0004 decidió que el motor de decisión (PDP) es OPA con Rego
generado desde YAML, y que el YAML cubre el 100% de los casos. Pero
en el entorno de construcción no hay Docker y por tanto no hay
sidecar OPA: sin un evaluador que corra en el mismo proceso, la
semántica de las políticas (deny gana sobre allow, allow con
aprobación, default-deny) no se podría probar ni usar en el
laboratorio, y el gateway quedaría sin motor de políticas hasta
tener Docker.

El núcleo de políticas ya trae un compilador YAML → Rego
(`gateway/policies/rego.py`) con tests que fijan el Rego generado.
Lo que faltaba era decidir cómo evalúa el gateway cuando OPA no
está disponible, sin inventar una segunda semántica distinta.

## Decisión

1. **El gateway evalúa con el evaluador Python
   (`gateway/policies/evaluator.py`), que es el espejo en Python de
   la semántica que el compilador genera en Rego.** Ambos deben
   decidir lo mismo para los mismos datos de entrada: solo reglas
   del tenant; deny gana sobre allow; allow con `require_approval`
   da `approval_required`; sin regla que case, deny
   (default-deny). El evaluador Python existe para poder probar la
   semántica sin OPA y como referencia de lo que el Rego generado
   tiene que codificar.
2. **Rego sigue siendo el PDP de producción (ADR-0004).** El
   evaluador Python no lo reemplaza: lo espeja. Si ambos discrepan
   en algún caso, es un bug — del evaluador o del compilador — y se
   corrige para que vuelvan a coincidir; no se "ajusta" la
   semántica en un lado solo.
3. **El YAML semilla no trae regla catch-all deny `*`/`*`/`*`.**
   Con deny-wins, esa regla haría sombra a los allows y denegaría
   también `echo` y `read_file`: dejaría de ser redundante y
   pasaría a denegarlo todo. El default-deny del evaluador (y del
   Rego generado: `default allow = false`) ya cubre "todo lo
   demás". Hay un test que fija esta decisión
   (`test_deny_catch_all_haria_sombra_a_los_allow`).

## Alternativas descartadas

- **Solo OPA, sin evaluador Python:** es lo que dice ADR-0004 para
  producción, pero deja el laboratorio sin motor de políticas y sin
  forma de probar la semántica sin Docker. Se descarta como única
  vía; OPA sigue siendo el PDP de producción.
- **Solo Python, abandonar Rego/OPA:** más simple a corto plazo,
  pero pierde el ecosistema de OPA (`opa test`, herramientas,
  auditoría de la comunidad) y contradice ADR-0004 sin motivo.
- **Dos semánticas distintas (una en Python, otra en Rego):** cada
  lado decidiría a su manera y las políticas se comportarían
  distinto en laboratorio y en producción. Se descarta: una sola
  semántica, dos implementaciones que deben coincidir.
- **Evaluar preguntando a OPA por HTTP con fallback a Python:**
  añade una dependencia de red y un modo de fallo más (OPA caído)
  en el laboratorio; el espejo Python ya cubre el laboratorio sin
  red.

## Consecuencias

- **Positivo:** el motor de políticas se prueba y se usa sin Docker
  ni OPA; los 112 tests de Fase 2 siguen pasando y la Fase 3 añade
  sus propios tests de integración sobre el gateway.
- **Positivo:** la semántica queda fijada en dos sitios que se
  vigilan mutuamente (evaluador y Rego generado); una divergencia
  es detectable por tests.
- **Negativo:** hay que mantener dos implementaciones de la misma
  semántica; cada cambio de semántica exige tocar el evaluador, el
  compilador y sus tests a la vez.
- **Negativo:** el evaluador Python no es OPA: no tiene `opa test`
  ni el rendimiento de un motor compilado. Es una pieza de
  laboratorio y referencia, no el PDP final.
- **Pendiente:** validar el sidecar OPA con Docker (servicio `opa`
  en `docker-compose.yml`, sin validar aquí) y comprobar que OPA y
  el evaluador Python deciden igual sobre el mismo bundle.
