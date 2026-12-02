"""Hace que la raíz del repo esté en sys.path para los tests."""

import os
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))

# Sin exportador OTLP en los tests: importar gateway.main instala
# la observabilidad (Fase 9, cableado en gateway/main.py) y, con
# el endpoint por defecto (http://localhost:4317),
# init_tracing construiría un proveedor OTLP real y lo fijaría
# como global, robándole el sitio al proveedor en memoria del
# fixture de observabilidad (que es el que recoge los spans de
# los tests) y dejando un hilo de exportación contra un colector
# que no existe. Los tests que necesitan OTLP fijan la variable
# ellos mismos con monkeypatch (ver tests/test_observability.py).
os.environ["OTEL_EXPORTER_OTLP_ENDPOINT"] = ""


@pytest.fixture(autouse=True)
def _isolate_audit_dir(tmp_path, monkeypatch):
    """Aísla el ledger de auditoría por test (Fase 5).

    Sin esto, los tests del gateway que llaman a /auth/token o /mcp
    escriben en el dir de auditoría por defecto y recrean
    ``audit-data/`` en el repo en cada ejecución. Cada test escribe
    en su propio tmp; los tests de auditoría que fijan
    AGENTGUARD_AUDIT_DIR ellos mismos siguen mandando.

    Fase 8 (ADR-0044): lo mismo para el ledger de uso — cada
    ``record_decision`` de una llamada gobernada escribe en
    ``AGENTGUARD_BILLING_DB_PATH``; sin aislarlo, la suite recrearía
    ``billing-data/`` en el repo. Los tests de facturación que fijan
    la variable ellos mismos siguen mandando.
    """
    monkeypatch.setenv(
        "AGENTGUARD_AUDIT_DIR", str(tmp_path / "audit-data")
    )
    monkeypatch.setenv(
        "AGENTGUARD_BILLING_DB_PATH",
        str(tmp_path / "billing-data" / "usage.db"),
    )

