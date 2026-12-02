# ADR-0054: Pipeline de CI/CD en GitHub Actions — lint, tests con umbral de cobertura, scan de dependencias, SBOM y firma desactivada

- **Estado:** Aceptado (Fase 11, 2026-12-02)
- **Fecha:** 2026-12-02
- **Fase:** 11 (CI/CD)

## Contexto

ADR-0015 (Fase 1) diseñó la CI/CD — GitHub Actions con lint,
tests, scan de dependencias, SBOM y firma — pero la dejó como
"diseño previsto; la implementación llega en una fase posterior".
La Fase 11 la implementa: el workflow vive en
`.github/workflows/ci.yml` y corre en cada push y en cada PR.

El repo llega a la CI con dos realidades que el pipeline tiene
que respetar sin maquillarlas: la suite completa está en 989
passed, 5 skipped y **11 failed** — los 11 huecos de deuda de la
Fase 10 (ADR-0053) — y la cobertura está en el 86% sobre
`gateway/`. Si la CI exigiera "todo verde" sin más, el primer
push fallaría por deuda documentada; si la CI ignorara los 11
fallos, dejarían de verse. La solución es la de ADR-0055: los 11
tests van como xfail estricto, y la CI falla si uno pasa a verde
sin cambio documentado (XPASS).

## Decisión

El pipeline (`ci.yml`, un solo workflow, jobs en paralelo donde
se puede) es:

### 1. Lint (ruff)

- `ruff check` y `ruff format --check` sobre `gateway/`,
  `retail/`, `retail-mcp/`, `mock-mcp/` y `tests/`.
- Falla el build si hay un error de lint o un archivo sin
  formatear. El formateo no se arregla solo en CI: se corrige en
  local y se vuelve a pushear.

### 2. Tests con umbral de cobertura del 80%

- `pytest tests/ -q --cov=gateway --cov=retail
  --cov-fail-under=80`: la suite completa con cobertura global
  sobre `gateway/` + `retail/`, y el build falla si la cobertura
  baja del **80%**.
- El umbral es el mismo que fijó ADR-0052 (cobertura mínima 80%,
  cumplida con 86% al cierre de la Fase 10). No se sube al 86%
  actual para pasar justo: el 80% es el suelo, no el objetivo; si
  la cobertura cae por debajo, algo se ha dejado sin probar.
- Los 5 tests del `DockerRuntime` real se saltan sin Docker
  (skipped, no failed): en el runner de GitHub tampoco hay
  daemon Docker para el sandbox, igual que en el laboratorio.
- Los 11 tests de deuda van como xfail estricto (ADR-0055): se
  esperan en rojo; un XPASS (uno que pasa a verde) falla el
  build.

### 3. Scan de dependencias (pip-audit)

- `pip-audit` sobre `gateway/requirements.txt`,
  `requirements-dev.txt` y los requirements de `retail-mcp/` y
  `mock-mcp/`: si aparece una vulnerabilidad conocida en una
  dependencia, la CI falla.
- Una vulnerabilidad en una dependencia que no se puede actualizar
  todavía no se silencia con un comentario: se registra como
  excepción documentada (con su CVE y su motivo) en
  `docs/FALLOS-CONOCIDOS.md` o en un ADR, igual que la deuda de
  ataques. Sin registro, no hay excepción.

### 4. SBOM con Syft

- Cada imagen del compose (`gateway`, `retail-mcp`, `mock-mcp`)
  genera su SBOM en formato SPDX con Syft
  (`syft <imagen> -o spdx-json`), publicada como artefacto del
  workflow. La SBOM dice exactamente qué contiene cada imagen:
  sin ella, una vulnerabilidad en una dependencia transitiva no
  se puede rastrear hasta la imagen que la lleva.
- La SBOM se genera sobre la imagen construida en CI, no sobre
  el código fuente: lo que se firma y se distribuye es la
  imagen, y la SBOM tiene que describir esa imagen.

### 5. Firma con cosign — DESACTIVADA (`if: false`)

- El job de firma existe en el workflow pero está desactivado
  con `if: false`: no firma nada, no toca Rekor y no exige
  permisos OIDC. La firma con cosign/Sigstore (ADR-0015 §4)
  queda como paso previsto, no como paso activo.
- **Por qué desactivada:** firmar sin un proceso de release
  definido (qué se firma, cuándo, con qué identidad de GitHub)
  daría firmas sin significado: cualquiera podría firmar
  cualquier imagen de cualquier rama y el registro en Rekor no
  distinguiría una release de un push de trabajo. La firma solo
  tiene valor ligada a un release.
- **Cómo activarla:** cuando haya un flujo de release (p. ej.
  tags `v*`):
  1. Cambiar el `if: false` del job de firma por la condición
     de release (p. ej. `if: startsWith(github.ref, 'refs/tags/v')`).
  2. Conceder al job el permiso `id-token: write` (OIDC para la
     identidad keyless de Sigstore) y `contents: read`.
  3. Firmar cada imagen y cada SBOM con cosign
     (`cosign sign --yes <imagen>` y la SBOM como artefacto
     adjunto); la firma queda registrada en Rekor.
  4. Documentar la activación en este ADR (los ADR aceptados no
     se reescriben: se abre un ADR nuevo que registre el cambio
     de estado, ver ADR-0001) y verificar que `cosign verify`
     comprueba una imagen de release.

### 6. Job de fallos conocidos

- Un job aparte corre solo los 11 tests de deuda y publica su
  resultado como artefacto: la lista de los 11 xfail con su
  estado (`xfailed` esperado). Si alguno aparece como `xpassed`,
  el job falla (lo mismo que el job de tests: el XPASS estricto
  ya falla el build, este job solo lo hace visible con nombre
  propio).
- El job no es un cajón donde esconder fallos: solo contiene los
  11 tests listados en `docs/FALLOS-CONOCIDOS.md` y ADR-0055.
  Añadir un test a este job exige añadirlo a esos dos documentos
  primero.

### Qué NO corre en CI (todavía)

- **Carga con k6** (ADR-0014/ADR-0015 §5): el harness de carga
  necesita 200 peticiones por escenario y tiempos estables; en
  un runner compartido los números no son comparables con los
  del laboratorio (ADR-0052). Queda para una máquina dedicada o
  para thresholds laxos que solo detecten regresiones groseras.
- **AgentDojo:** sin clave de API no hay medición (ADR-0052 §3);
  la CI no inventa cifras.
- **DockerRuntime real / `docker compose up`:** sin daemon Docker
  en el runner, los 5 tests quedan skipped como en local.

## Consecuencias

- Cada push y cada PR se verifica igual: lint, tests con
  cobertura mínima, scan de dependencias y SBOM. Lo que no está
  en CI no existe (ADR-0015).
- La deuda de la Fase 10 sigue visible en cada corrida: 11 xfail
  esperados, no 11 fallos ignorados ni 11 silencios.
- La firma queda desactivada de forma explícita y reversible,
  con el procedimiento de activación escrito: no es un "ya lo
  haremos" sin dueño, es un `if: false` con su checklist.
- La CI añade minutos a cada push; se compensa con cachés
  (dependencias de pip) y con los jobs en paralelo.
