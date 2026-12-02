# ADR-0056: Subir pyjwt de 2.10.1 a 2.15.1 (22 vulnerabilidades cerradas)

- **Estado:** Aceptado (Fase 12, 2026-12-02)
- **Fecha:** 2026-12-02
- **Fase:** 12 (cierre final)

## Contexto

La Fase 11 dejó documentada en `.github/workflows/ci.yml` (job
`pip-audit`) una deuda abierta: `pyjwt 2.10.1`
(`gateway/requirements.txt`) acumulaba **22 hallazgos** de
pip-audit (PYSEC-2025-183, PYSEC-2026-120,
PYSEC-2026-175/176/177/178/179, PYSEC-2026-4140/4141/4144/4145/
4147/4148/4149/4152/4183, GHSA-pxh4-856f-4h89), todos corregibles
subiendo a `pyjwt>=2.15.0`. Por eso el job de pip-audit era
informativo (`continue-on-error: true`): el fallo quedaba visible
pero no bloqueaba el merge mientras la deuda siguiera abierta.

El gateway usa pyjwt para verificar los JWT de laboratorio
(`gateway/tokens.py`); una librería de tokens con vulnerabilidades
conocidas es justo el tipo de deuda que no se deja para después del
cierre.

## Decisión

- Subir el pin en `gateway/requirements.txt` de `pyjwt==2.10.1` a
  **`pyjwt==2.15.1`** (la versión instalada por pip al pedir
  `pyjwt>=2.15.0`; el pin se fija a la exacta instalada, como el
  resto del archivo).
- Instalarla en el venv del repo
  (`.venv/bin/python -m pip install -r gateway/requirements.txt`).
- Verificar con pip-audit y con la suite completa como la corre CI
  (`pytest tests/ -q --cov=gateway --cov-report=term-missing
  --cov-fail-under=80`) más `ruff check`.

## Alternativas descartadas

- **Quedarse en 2.10.1 con la deuda documentada:** era la situación
  de la Fase 11, aceptable como paso intermedio pero no como cierre:
  22 hallazgos en la librería que verifica los tokens del gateway.
- **Subir solo a 2.15.0 exacto sin instalar primero:** el pin se fija
  a la versión que realmente se instala y se verifica (2.15.1), no
  a una supuesta; así el requirements refleja el entorno probado.
- **Quitar `continue-on-error` del job pip-audit en este mismo
  cambio:** la subida lo hace posible (ver Consecuencias), pero es
  un cambio de comportamiento de la CI, no de la dependencia; queda
  como paso siguiente a confirmar, no se mezcla con la subida.

## Consecuencias

- **Verificación (2026-12-02, venv del repo):**
  - `pip-audit -r gateway/requirements.txt -r
    requirements-dev.txt` (pip-audit 2.10.1): **sin hallazgos**
    ("No known vulnerabilities found"). Los 22 de 2.10.1 quedan
    cerrados.
  - Suite completa: **989 passed, 5 skipped, 11 xfailed, 0
    failed**, cobertura **85,87%** sobre `gateway/` (umbral CI
    80% superado). La subida no rompió nada: los mismos números
    que al cierre de la Fase 10 (989/5/11, 86%).
  - `ruff check .` (ruff 0.17.6): **sin errores**.
- **Positivo:** la deuda de dependencias más grande del repo queda
  cerrada; el job pip-audit puede volver a ser bloqueante.
- **Pendiente:** quitar `continue-on-error: true` del job
  `pip-audit` en `.github/workflows/ci.yml` para que el escaneo
  vuelva a bloquear el merge (el propio comentario del workflow lo
  preveía para el día en que pyjwt subiera a >=2.15.0; ese día es
  hoy). El comentario del job se actualizó en este cambio para
  reflejar el nuevo estado; el `continue-on-error` sigue puesto
  hasta que se confirme ese paso.
- **Pendiente:** el README no menciona ninguna versión de pyjwt
  (solo el nombre en el árbol de archivos), así que no hubo nada
  que actualizar allí.
