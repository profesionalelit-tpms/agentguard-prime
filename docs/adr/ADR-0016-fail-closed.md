# ADR-0016: Fail-closed en todos los puntos de decisión

- **Estado:** Aceptado
- **Fecha:** 2026-12-02
- **Fase:** 1

## Contexto

El gateway depende de varios servicios para decidir: OPA (políticas,
ADR-0004), OpenFGA (autorización, ADR-0007), Redis/caché si lo hay y
el propio motor de detección (ADR-0018). Cada uno de ellos puede caer,
tardar demasiado o responder algo raro. La pregunta es qué hace el
gateway cuando no puede decidir con certeza: ¿deja pasar la llamada
(porque "probablemente esté bien") o la deniega?

En seguridad, la respuesta es siempre la misma, y hay que escribirla
para que ningún desarrollador futuro la invierta por comodidad.

## Decisión

**Fail-closed en todos los puntos de decisión:**

- Si **OPA** no responde, responde con error o tarda más que el
  timeout: **denegar** y alertar.
- Si **OpenFGA** no responde o da error: **denegar** y alertar.
- Si el **motor de detección** falla o no puede clasificar: tratar el
  contenido como sospechoso (**denegar o pedir aprobación humana**,
  según la sensibilidad de la acción; nunca permitir por defecto).
- Si la **caché de decisiones** está vacía o caducada y no se puede
  volver a preguntar: **denegar**, no servir una decisión vieja.
- Cada denegación por fallo se **registra en la auditoría**
  (ADR-0005) con el motivo `decision-service-unavailable` y genera
  una **alerta** (métrica + log) para que un fallo sostenido no pase
  desapercibido como "todo denegado, nadie se queja".

## Alternativas descartadas

- **Fail-open (permitir cuando no se puede decidir):** mantiene el
  sistema funcionando durante un fallo, pero convierte cada caída de
  OPA/OpenFGA en un agujero de seguridad total: un atacante solo tiene
  que tumbar el servicio de políticas para que todo pase. Descartado.
- **Fail-open solo para acciones de lectura:** parece un compromiso
  razonable, pero una lectura puede filtrar datos sensibles de otro
  tenant; la lectura también se deniega si no se puede decidir.
- **Reintentar indefinidamente hasta decidir:** una llamada bloqueada
  para siempre es una denegación de servicio encubierta; se reintenta
  con límite y luego se deniega y se alerta.

## Consecuencias

- **Positivo:** un fallo de infraestructura nunca se convierte en un
  agujero de seguridad; el peor caso es denegar de más, que es visible
  y se arregla.
- **Negativo:** un fallo sostenido de OPA/OpenFGA deja el sistema
  inutilizable (todo denegado); se mitiga con alta disponibilidad de
  esos servicios y con alertas rápidas, no con fail-open.
- **Negativo:** hay que probar el fail-closed de verdad: Toxiproxy
  (ADR-0014) corta cada dependencia en laboratorio y los tests
  comprueban que la respuesta es denegar + alertar.
- **Pendiente:** definir los timeouts por servicio y el formato de la
  alerta en la fase del motor de políticas.
