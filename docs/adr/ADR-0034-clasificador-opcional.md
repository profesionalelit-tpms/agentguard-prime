# ADR-0034: Clasificador local opcional (apagado por defecto)

- **Estado:** Aceptado
- **Fecha:** 2026-12-02
- **Fase:** 6
- **Relacionados:** ADR-0018 (diseño de la detección en capas),
  ADR-0033 (capas y orden de detección), ADR-0035 (enmascarado)

## Contexto

ADR-0018 preveía un clasificador local (PromptGuard 2, 22M de
parámetros, ~97,5% de detección en el set interno de Meta) como
tercera capa de detección: un modelo que corre en CPU, sin nube
ni coste por llamada, como una capa más y nunca como veredicto
final. La Fase 6 implementa el clasificador como capa 4
(`gateway/detection/classifier.py`), pero sin empaquetar ningún
modelo ni depender de ninguna librería de guardrails: el
clasificador es una interfaz con un loader que la integración
registra, y por defecto está apagado.

## Decisión

### 1. Interfaz mínima: `Classifier`

```python
class Classifier(Protocol):
    name: str
    def score(self, text: str) -> float: ...  # 0.0 a 1.0
```

Cualquier clasificador local que sepa puntuar un texto ("probabilidad
de que sea una inyección") vale, sea PromptGuard 2, otro modelo
local o un stub en tests. El protocolo es `runtime_checkable`:
`scan_classifier` lo usa sin importar la clase concreta.

### 2. Apagado por defecto: dos condiciones a la vez

`load_classifier()` devuelve `None` salvo que se cumplan **las
dos** condiciones a la vez:

1. `AGENTGUARD_CLASSIFIER_PATH` apunta a una ruta que **existe**,
   y
2. hay un loader registrado con `register_loader()`.

**No hay ningún loader por defecto.** Sin ruta, sin archivo o sin
loader, el clasificador está apagado y cada caso queda en el log
(`logger.info`/`logger.warning`). No se descarga ningún modelo,
no se usa la nube y no hay coste: el gateway no sabe bajar un
modelo aunque se le pida. Quien quiera usar un modelo real
(p. ej. PromptGuard 2 22M en local) registra su propio loader:
una función que recibe la ruta y devuelve un `Classifier` o
`None`. Si un loader falla con una excepción, se registra el
fallo y se prueba el siguiente; si todos fallan, el clasificador
queda apagado y la detección determinista sigue. El clasificador
se carga una sola vez en el gateway (`_get_classifier`, con
caché) y un fallo de carga nunca tumba el arranque.

### 3. Hallazgos siempre advisory: nunca bloquean solos

Un score igual o superior al umbral produce un único hallazgo
`CLS-PROMPT-INJECTION` con `blocking=False` y
`confidence = score` (redondeado a 4 decimales, limitado a
0..1). El `ScanResult.blocked` solo es `True` si algún hallazgo
de otra capa es bloqueante: **el clasificador nunca bloquea una
llamada por sí solo**, ni siquiera con score 1.0. En `enforce`,
una llamada que solo dispara el clasificador se ejecuta (y queda
registrada como `detection_flagged`); en `observe`, igual. Si el
clasificador falla al puntuar, se registra el fallo y la capa se
ignora: no tumba el escaneo.

### 4. Umbral 0.9 por defecto

El umbral por defecto es `0.9` (`DEFAULT_THRESHOLD`), configurable
con `AGENTGUARD_CLASSIFIER_THRESHOLD`. La lectura es tolerante:
un valor no numérico avisa en el log y vuelve al 0.9; un valor
fuera de 0..1 se limita a ese rango. El umbral se evalúa con
`score >= umbral` (en el umbral exacto, informa). Un umbral alto
por defecto es deliberado: como la capa es advisory y su única
función es señalar, un umbral bajo generaría ruido en el ledger
sin aportar bloqueos; quien quiera más sensibilidad puede
bajarlo por entorno, asumiendo más falsos positivos.

## Alternativas descartadas

- **Depender de librerías de guardrails archivadas:** LLM Guard
  fue archivado en julio de 2026 y Rebuff en mayo de 2025
  (ADR-0018). No se construye sobre proyectos abandonados: sin
  mantenimiento no hay parches de seguridad, ni adaptación a
  nuevos ataques, ni garantía de que la dependencia siga
  instalándose. Por eso el clasificador es una interfaz propia
  y pequeña, no una dependencia.
- **Empaquetar PromptGuard 2 por defecto:** implicaría descargar
  pesos de modelo en la instalación, añadir una dependencia de
  inferencia (transformers/torch) al gateway y asumir su
  mantenimiento. El gateway debe arrancar sin red y sin GPU;
  el modelo lo aporta quien lo despliega, con su propio loader.
- **Clasificador bloqueante:** un modelo probabilístico con
  falsos positivos no debe tener poder de veto sobre llamadas
  legítimas: un falso positivo del clasificador bloquearía
  trabajo real sin que ninguna capa determinista lo respalde.
  Por eso es advisory siempre, sin opción de hacerlo bloqueante.
- **Clasificador en la nube (API de moderación):** coste por
  llamada, latencia, dependencia de un proveedor externo y envío
  de contenido potencialmente sensible fuera del perímetro.
  Queda descartado por diseño: el clasificador es local o no es.
- **Umbral bajo por defecto (0.5):** con un modelo que no se ha
  calibrado contra el tráfico real del tenant, un 0.5 marcaría
  demasiados textos dudosos y el ledger se llenaría de avisos
  que nadie lee. El 0.9 marca solo lo que el modelo ve claro.

## Consecuencias

- **Positivo:** cero coste y cero dependencias nuevas: sin
  modelo, sin descarga, sin nube; el gateway funciona igual con
  el clasificador apagado.
- **Positivo:** la interfaz desacopla el gateway del modelo:
  cambiar de PromptGuard 2 a otro clasificador es registrar
  otro loader, sin tocar el motor ni la integración.
- **Positivo:** al ser advisory, el clasificador no puede causar
  falsos positivos bloqueantes: su peor efecto es ruido en el
  ledger, no trabajo legítimo denegado.
- **Negativo:** por defecto la capa 4 no hace nada: la detección
  real hoy es solo regex + esquema + secretos. Quien no
  configure un modelo no tiene esa capa, y debe saberlo.
- **Negativo:** no hay calibración del umbral contra tráfico
  real: el 0.9 es un punto de partida razonable, no un número
  medido. Medir la tasa de falsos positivos del clasificador en
  modo `observe` antes de bajar el umbral es trabajo pendiente.
- **Pendiente:** un loader de referencia para PromptGuard 2
  (documentado, no empaquetado); medición de la precisión del
  clasificador con AgentDojo cuando exista el loader.
