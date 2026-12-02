# ADR-0057: Cierre de la Fase 12 — verificación final y lista para subir

- **Estado:** Aceptado (Fase 12, 2026-12-02)
- **Fecha:** 2026-12-02
- **Fase:** 12 (cierre final)

## Contexto

La Fase 12 es el cierre del proyecto: verificar todo de punta a
punta y dejar el repo listo para subir a GitHub, sin Docker en
este laboratorio. La verificación final (suite, cobertura, ruff,
secretos, YAMLs, ADRs, enlaces, `.gitignore` y lista de subida)
la hizo el trabajador de verificación de la Fase 12 el
2026-12-02, con los números exactos abajo. Todo lo que sigue son
decisiones materiales tomadas en ese cierre, no trabajo nuevo de
producto: ningún cambio de comportamiento del gateway, ningún
test nuevo, ningún hueco cerrado.

## Decisión

- **pip-audit vuelve a ser bloqueante.** Se quita
  `continue-on-error: true` del job `pip-audit` en
  `.github/workflows/ci.yml`. El job escanea exactamente
  `gateway/requirements.txt` y `requirements-dev.txt`, los dos
  archivos ya verificados limpios en local con pip-audit 2.10.1
  ("No known vulnerabilities found", pyjwt 2.15.1, ADR-0056).
  El comentario del job se actualizó para registrar que el día
  de la subida llegó y que un hallazgo futuro rompe el build
  hasta cerrarse o documentarse. Si el job escanease más
  archivos, no se habría quitado; escanea solo esos dos.
- **`.gitignore` completa los generados que faltaban.** Se
  añaden `.ruff_cache/`, `billing-data/`, `*.db` y los
  generados de la demo (`demo/frames/`, `demo/audit-data/`,
  `demo/audit-keys/`, `demo/retail-data.db`, `demo/*.log`).
  Varios ya quedaban cubiertos por patrones genéricos
  (`audit-keys/`, `*.log`, `retail-data.db` coinciden en
  cualquier nivel), pero la lista explícita deja claro qué
  queda fuera de la subida y por qué. La clave Ed25519 de
  laboratorio de `demo/audit-keys/acme.pem` (generada por la
  demo, modo 600) queda excluida y NO entra en la lista de
  subida.
- **`docs/FALLOS-CONOCIDOS.md` pasa a Fase 12.** El encabezado
  decía "Fase 11 (CI/CD)" y la regla de lectura "989 passed, 5
  skipped, 11 failed" como foto de la Fase 10. Ahora dice
  "Fase 12 (cierre)" y "989 passed, 5 skipped, 11 xfailed (0
  failed)", con la nota de que al cierre de la Fase 10 los 11
  eran `failed` y en la Fase 11 pasaron a xfail estricto
  (ADR-0055). El resto del contenido histórico no se reescribe.
- **`ENTREVISTA.md`, pregunta 29, actualizada.** Ya reflejaba
  pyjwt 2.15.1 cerrado (ADR-0056); ahora también refleja que
  quitar el `continue-on-error` quedó hecho en este cierre, y
  que lo único abierto de CI es la firma cosign/Sigstore
  (`if: false` hasta que haya flujo de release).
- **Manifiesto de subida.** La lista final de archivos a subir
  (todos los del repo menos lo ignorado y menos el binario
  `demo/demo.mp4`, que se sube a mano) se guarda como
  manifiesto NUL-delimitado de rutas relativas en
  `/tmp/agentguard-prime-final-paths`. Cada archivo listado se
  verificó UTF-8 válido, como exige la API de subida.

## Alternativas descartadas

- **Dejar `continue-on-error` puesto "por si acaso":** era la
  situación de la Fase 11, con la deuda de pyjwt abierta. Con
  la deuda cerrada (ADR-0056) y el escaneo limpio en los mismos
  dos archivos que escanea CI, dejarlo informativo solo
  escondería el próximo hallazgo.
- **Subir `demo/demo.mp4` por git:** es un binario de 540 KB
  (H.264, 1280×720, 31 s) que se sube a mano al repo; no va en
  la lista de subida por API.
- **Reescribir `docs/FALLOS-CONOCIDOS.md`:** no es un documento
  de estado corriente que se reescriba en cada fase; solo se
  actualizan el encabezado y la foto de la suite, y se conserva
  el contenido histórico (los 11 huecos, SLO, Docker sin
  validar, AgentDojo, workers, roadmap).

## Consecuencias

- **Verificación final (2026-12-02, venv del repo):**
  - Suite como la corre CI (`pytest tests/ -q --cov=gateway
    --cov-report=term-missing --cov-fail-under=80`):
    **989 passed, 5 skipped, 11 xfailed, 0 failed**,
    cobertura **85,87%** sobre `gateway/` (umbral 80%
    superado). Exactamente los números esperados.
  - `ruff check .` (ruff 0.17.6): **sin errores**.
  - `pip-audit -r gateway/requirements.txt -r
    requirements-dev.txt` (pip-audit 2.10.1): **sin
    hallazgos**.
  - Secretos: **limpio**. `gitleaks` no está instalado en
    este laboratorio; la auditoría se hizo con grep sobre todo
    el repo (sin `.venv`, `__pycache__`, `.hypothesis`,
    `.pytest_cache`, `.ruff_cache`): ningún `BEGIN ... PRIVATE
    KEY` real fuera de `demo/audit-keys/acme.pem` (clave de
    laboratorio, excluida por `.gitignore`); ningún
    `api_key`/`password` con valor real (solo parámetros,
    placeholders y fixtures); ningún `sk-live`, `ghp_`,
    `AKIA...` ni webhook de Slack literal — todas las fixtures
    de `tests/test_detection_secrets.py` y
    `tests/attack_harness.py` se construyen por concatenación,
    incluida la URL `hooks.slack.com/services/`.
  - YAML: `docker-compose.yml` y `.github/workflows/ci.yml`
    parsean como YAML válido.
  - ADRs: **56 archivos, 0001–0056, sin huecos ni
    duplicados** (este ADR es el 0057).
  - README: **sin enlaces internos rotos** (enlaces relativos
    y rutas en backticks verificados; el único falso positivo
    fue `` `(1/0),` ``, un valor de variable, no una ruta).
  - `docs/arquitectura.svg`: XML bien formado.
  - `demo/demo.mp4`: existe, H.264, 1280×720, 31,04 s
    (ffprobe).
  - `ENTREVISTA.md`: 30 preguntas numeradas (1–30).
- **Positivo:** el repo queda listo para subir con la CI
  bloqueante en dependencias, sin secretos reales y con el
  estado de cierre documentado en un solo lugar (este ADR).
- **Pendiente (fuera de esta máquina, con Docker):** lo de
  siempre, documentado en `docs/FALLOS-CONOCIDOS.md` y en el
  README ("Qué falta validar con Docker"): `docker compose
  up --build`, `DockerRuntime` real, gVisor, egress con proxy,
  imagen del gateway con CLI de Docker, DDL de Postgres con
  RLS real, sidecar OpenFGA, spans OTLP a otel-lgtm y Grafana,
  latencia con sandbox/Postgres/NATS reales y `uvicorn
  --workers N`.
