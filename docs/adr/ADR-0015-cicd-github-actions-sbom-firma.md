# ADR-0015: CI/CD — GitHub Actions con lint, tests, scan de dependencias, SBOM y firma

- **Estado:** Aceptado (diseño previsto; la implementación llega en una fase posterior)
- **Fecha:** 2026-12-02
- **Fase:** 1

## Contexto

Un proyecto de seguridad que se distribuye como código abierto tiene
que demostrar que lo que se descarga es lo que se revisó: que los
tests pasan, que las dependencias no tienen vulnerabilidades conocidas,
que se sabe exactamente qué contiene cada imagen (SBOM) y que cada
artefacto está firmado por el proyecto y no por un impostor. Todo eso
tiene que ocurrir automáticamente en cada cambio, no a mano.

Referencia: Sigstore (cosign para firma, Rekor para transparencia);
Syft para SBOM. El competidor MCP Guardian publica su adversarial
harness; nosotros publicamos además la cadena de suministro.

## Decisión

La CI/CD es **GitHub Actions**, con este pipeline en cada push y PR:

1. **Lint** (ruff) y **tests** (pytest), incluido el smoke test de la
   Fase 1 y la suite de ataques de aislamiento entre tenants
   (riesgo 5 de `docs/THREAT_MODEL.md`).
2. **Scan de dependencias** (pip-audit o equivalente): si aparece una
   vulnerabilidad conocida en una dependencia, la CI falla.
3. **SBOM con Syft:** cada imagen genera su lista de componentes
   (software bill of materials) en formato SPDX/CycloneDX.
4. **Firma con cosign / Sigstore:** cada imagen y cada SBOM se firman;
   la firma queda registrada en Rekor, así cualquiera puede comprobar
   que la imagen que descarga es la que firmó el proyecto.
5. **Carga con k6** (ADR-0014) con thresholds: si la latencia o los
   errores empeoran, la CI falla.

## Alternativas descartadas

- **Sin CI (tests solo en local):** depende de que alguien se acuerde
  de correrlos; en un proyecto por fases, lo que no está en CI no
  existe.
- **Jenkins / GitLab CI autohospedado:** más control, pero hay que
  operar el servidor; GitHub Actions ya viene con el repo y es
  gratuito para proyectos abiertos.
- **Firma con claves PGP propias:** funciona, pero exige gestionar y
  distribuir claves; Sigstore/cosign da firma sin claves que guardar
  (identidad de GitHub) y transparencia pública en Rekor.

## Consecuencias

- **Positivo:** cada cambio se verifica igual; cada artefacto lleva
  su SBOM y su firma comprobable por cualquiera.
- **Positivo:** la suite de aislamiento entre tenants corre en cada
  cambio, no solo cuando alguien se acuerda.
- **Negativo:** la CI añade minutos a cada push; se compensa con
  cachés y con trabajos en paralelo.
- **Pendiente:** escribir los workflows (`.github/workflows/`) en la
  fase de CI/CD, empezando por lint + tests + scan de dependencias.
