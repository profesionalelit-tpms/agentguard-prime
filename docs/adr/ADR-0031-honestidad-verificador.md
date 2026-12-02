# ADR-0031: Honestidad del verificador — OK / PARTIAL / FAIL / INCOMPLETE

- **Estado:** Aceptado
- **Fecha:** 2026-12-02
- **Fase:** 5

## Contexto

El verificador de auditoría (`python -m gateway.audit verify`) es la
pieza que dice si el registro de decisiones del gateway es de fiar.
Si su respuesta es ambigua o demasiado generosa, todo lo demás
(cadena, firmas, anclajes) deja de valer: un operador podría enseñar
un "verificado" que en realidad solo comprobó la mitad de las cosas.

ADR-0005 ya fijó la cláusula de honestidad — "un check parcial nunca
se presenta como verificación total" — y tres resultados (VERIFIED /
PARTIAL / INCOMPLETE). En la implementación (Fase 5) hizo falta un
cuarto resultado para distinguir "no se pudo comprobar" de
"manipulación detectada", y precisar qué exige cada uno. Este ADR fija
esa semántica.

## Decisión

El verificador devuelve exactamente uno de estos cuatro resultados,
con su código de salida, y nunca los confunde:

| Resultado | Código | Significado |
|---|---|---|
| `OK` | 0 | Cadena recomputada bien, sin huecos, todas las firmas de lote verifican con la clave pública de confianza, **y los anclajes que existen se comprobaron bien contra Rekor**. |
| `PARTIAL` | 0 | Cadena y firmas bien, pero el anclaje está apagado (sin anclaje externo que comprobar). Garantía solo local: protege contra terceros, **NO contra el operador**. |
| `FAIL` | 1 | Manipulación detectada: hash que no recomputa, hueco en la secuencia, firma de lote inválida, o `prev_hash` que no coincide. No confiar en ese ledger. |
| `INCOMPLETE` | 2 | No se pudo comprobar algo: hay firmas de lote pero no se dio clave pública de confianza; hay registros de anclaje que no se pueden comprobar (sin acceso a Rekor o sin clave del log); archivo ilegible o ausente; lote completo sin firmar. |

Reglas que se derivan de la tabla:

1. **Un check parcial nunca se presenta como verificación total.**
   `OK` exige anclajes comprobados: si el anclaje está apagado, no
   hay anclajes que comprobar o se pidió `--no-anchors`, el mejor
   resultado posible es `PARTIAL`, aunque la cadena y las firmas
   estén perfectas.
2. **Todo `PARTIAL` dice explícitamente su límite.** El mensaje es
   siempre: "Garantía solo local: protege contra terceros, NO contra
   el operador. Sin anclaje externo, quien controla el servidor y las
   claves puede reescribir toda la cadena y firmarla de nuevo."
3. **`FAIL` gana a `INCOMPLETE`, e `INCOMPLETE` gana a `PARTIAL`.**
   Si hay manipulación y además falta una clave, el resultado es
   `FAIL`: la manipulación es el hecho más grave y no se esconde
   detrás de un "no se pudo comprobar".
4. **`INCOMPLETE` no es un aprobado.** Un archivo ausente, una línea
   JSON corrupta o una firma sin clave de confianza no son "todo
   bien": son "no se sabe", y se devuelven con código 2 para que
   ningún script los confunda con un 0.
5. **El verificador no inventa datos.** Una entrada sin los campos
   obligatorios o una línea que no es JSON válido hacen el archivo
   ilegible (`INCOMPLETE`); una entrada con `seq` fuera de orden es
   un hueco (`FAIL`). En ningún caso se salta la entrada rota y se
   sigue como si nada.
6. **Lote completo sin firmar es `INCOMPLETE`, no `OK`.** Si el
   último lote cerrado (seq múltiplo del tamaño de lote, 10 por
   defecto) no tiene su línea de firma, la cadena no se puede dar por
   verificada hasta ese punto, aunque los hashes recomputen bien.

## Alternativas descartadas

- **Tres resultados (sin `FAIL` separado):** ADR-0005 hablaba de
  VERIFIED / PARTIAL / INCOMPLETE. Sin un resultado propio para la
  manipulación, un hash alterado caería en el mismo saco que "falta
  la clave", y un operador podría presentar una manipulación como un
  simple problema de configuración. `FAIL` (código 1) separa lo
  grave de lo incompleto.
- **Un solo código de salida con texto libre:** los scripts y el CI
  necesitan decidir por código, no parseando texto. OK y PARTIAL
  comparten el 0 (la cadena está bien en ambos casos); FAIL es 1 e
  INCOMPLETE es 2, para que `set -e` y los pipelines no los
  confundan.
- **`OK` cuando no hay anclajes ("no hay nada que comprobar, luego
  todo bien"):** es la lectura literal de "los anclajes que existan
  se comprobaron bien", pero vacía de contenido a `PARTIAL` y
  presenta una cadena sin anclar como verificación total, justo lo
  que prohíbe la cláusula de honestidad. Por eso `OK` exige al
  menos un anclaje comprobado.
- **Tratar `--no-anchors` como `OK`:** el usuario pide saltarse una
  comprobación; el resultado debe reflejar que esa comprobación no
  se hizo. Con `--no-anchors` el techo es `PARTIAL`.

## Consecuencias

- **Positivo:** quien lee un resultado sabe exactamente qué se
  comprobó y qué no; un `OK` significa cadena + firmas + anclajes,
  sin letra pequeña.
- **Positivo:** los códigos de salida permiten automatizar: 0 es
  "la cadena está bien" (con o sin anclaje), 1 es "manipulación" y
  2 es "no se sabe, hay que mirar".
- **Negativo:** un despliegue sin anclaje nunca verá un `OK`, solo
  `PARTIAL`. Es deliberado: el `OK` es el premio por anclar, no el
  estado por defecto.
- **Negativo:** `INCOMPLETE` puede aparecer por causas operativas
  (falta la `.pub`, Rekor caído, lote sin firmar por un fallo de
  firma) y hay que distinguirlo de `FAIL` al operar: `FAIL` es
  incidente de seguridad, `INCOMPLETE` es "arreglar la comprobación
  y volver a verificar".
