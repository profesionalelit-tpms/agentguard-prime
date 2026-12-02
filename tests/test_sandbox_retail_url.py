"""Tests de la inyección de `RETAIL_MCP_URL` en el sandbox (Fase 8, ADR-0045).

- `DockerRuntime.build_command`: añade `-e RETAIL_MCP_URL` (solo el
  nombre, sin valor) cuando el spec pide egress al host de
  retail-mcp, y NO lo añade en ningún otro caso.
- `DockerRuntime.run`: pasa el valor resuelto en el entorno del
  proceso hijo (con un doble de `docker`, sin daemon).
- `FakeRuntime`: el runner hereda el entorno del gateway y por
  tanto ya ve `RETAIL_MCP_URL` (contra un retail-mcp de mentira
  por HTTP); el runner resuelve la URL del entorno.

En este entorno NO hay Docker: los tests de `DockerRuntime.run`
usan un script `docker` de mentira en PATH, no el daemon.
"""

from __future__ import annotations

import http.server
import importlib.util
import json
import os
import threading
from pathlib import Path

import pytest

from gateway.sandbox import SandboxSpec
from gateway.sandbox.docker_runtime import DockerRuntime
from gateway.sandbox.fake import FakeRuntime

REPO_ROOT = Path(__file__).resolve().parent.parent
RUNNER_PATH = REPO_ROOT / "gateway" / "sandbox" / "runner.py"


@pytest.fixture(autouse=True)
def _clean_sandbox_env(monkeypatch):
    """Cada test parte sin variables de entorno del sandbox."""
    for var in (
        "AGENTGUARD_SANDBOX_EGRESS_ALLOWLIST",
        "AGENTGUARD_SANDBOX_EGRESS_PROXY",
        "AGENTGUARD_SANDBOX_GVISOR",
        "RETAIL_MCP_URL",
    ):
        monkeypatch.delenv(var, raising=False)
    yield


def _spec(**overrides) -> SandboxSpec:
    base = {
        "tool": "echo",
        "arguments": {"text": "hola"},
        "tenant": "acme",
        "agent_id": "agente-ventas",
        "trace_id": "trace-test-1",
    }
    base.update(overrides)
    return SandboxSpec(**base)


def _env_flags(cmd: list[str]) -> list[str]:
    """Valores que siguen a cada `-e` del comando."""
    return [cmd[i + 1] for i in range(len(cmd) - 1) if cmd[i] == "-e"]


def _load_runner():
    spec = importlib.util.spec_from_file_location(
        "agentguard_sandbox_runner_url", RUNNER_PATH
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


# ---------------------------------------------------------------------------
# build_command
# ---------------------------------------------------------------------------


def test_build_command_includes_retail_url_with_retail_egress(monkeypatch):
    """Egress a retail-mcp -> `-e RETAIL_MCP_URL` (solo el nombre)."""
    monkeypatch.setenv("RETAIL_MCP_URL", "http://retail-mcp:8082")
    cmd = DockerRuntime().build_command(
        _spec(egress_allowlist=["retail-mcp"]), container_name="test-c"
    )
    assert "RETAIL_MCP_URL" in _env_flags(cmd)
    # Sin valor en argv: el valor viaja en el entorno hijo (ver run()).
    assert not any(
        arg.startswith("RETAIL_MCP_URL=") for arg in cmd
    )


def test_build_command_excludes_retail_url_without_retail_egress(monkeypatch):
    """Sin egress a retail-mcp -> ni rastro de la variable."""
    monkeypatch.setenv("RETAIL_MCP_URL", "http://retail-mcp:8082")
    for allowlist in ([], ["api.example.com"]):
        cmd = DockerRuntime().build_command(
            _spec(egress_allowlist=allowlist), container_name="test-c"
        )
        assert "RETAIL_MCP_URL" not in _env_flags(cmd)


def test_build_command_matches_resolved_retail_host(monkeypatch):
    """El host que manda es el de RETAIL_MCP_URL, no un fijo.

    Con RETAIL_MCP_URL=http://mcp-interno:9090, pedir egress a
    `mcp-interno` inyecta la variable y pedirlo a `retail-mcp`
    (el default) ya no.
    """
    monkeypatch.setenv("RETAIL_MCP_URL", "http://mcp-interno:9090")
    with_host = DockerRuntime().build_command(
        _spec(egress_allowlist=["mcp-interno"]), container_name="test-c"
    )
    assert "RETAIL_MCP_URL" in _env_flags(with_host)
    without_host = DockerRuntime().build_command(
        _spec(egress_allowlist=["retail-mcp"]), container_name="test-c"
    )
    assert "RETAIL_MCP_URL" not in _env_flags(without_host)


def test_build_command_default_retail_host_is_compose_service():
    """Sin RETAIL_MCP_URL en el entorno, el host es `retail-mcp`."""
    cmd = DockerRuntime().build_command(
        _spec(egress_allowlist=["retail-mcp"]), container_name="test-c"
    )
    assert "RETAIL_MCP_URL" in _env_flags(cmd)


# ---------------------------------------------------------------------------
# run() con un doble de `docker`
# ---------------------------------------------------------------------------


def _docker_stub(tmp_path: Path) -> Path:
    """Script `docker` de mentira: imprime lo que ve en su entorno."""
    stub = tmp_path / "docker"
    stub.write_text(
        "#!/bin/sh\n"
        'echo "RETAIL_MCP_URL=${RETAIL_MCP_URL:-<vacia>}"\n',
        encoding="utf-8",
    )
    stub.chmod(0o755)
    return stub


def test_run_passes_resolved_default_url_to_child(monkeypatch, tmp_path):
    """Sin RETAIL_MCP_URL en el gateway, el hijo ve el default."""
    _docker_stub(tmp_path)
    monkeypatch.setenv(
        "PATH", f"{tmp_path}{os.pathsep}{os.environ['PATH']}"
    )
    result = DockerRuntime().run(_spec(egress_allowlist=["retail-mcp"]))
    assert result.exit_code == 0, result.stderr
    assert "RETAIL_MCP_URL=http://retail-mcp:8082" in result.stdout


def test_run_passes_env_url_to_child(monkeypatch, tmp_path):
    """Con RETAIL_MCP_URL fijado, el hijo ve ese valor."""
    _docker_stub(tmp_path)
    monkeypatch.setenv(
        "PATH", f"{tmp_path}{os.pathsep}{os.environ['PATH']}"
    )
    monkeypatch.setenv("RETAIL_MCP_URL", "http://mcp-interno:9090")
    result = DockerRuntime().run(_spec(egress_allowlist=["mcp-interno"]))
    assert result.exit_code == 0, result.stderr
    assert "RETAIL_MCP_URL=http://mcp-interno:9090" in result.stdout


def test_run_without_retail_egress_does_not_set_url(monkeypatch, tmp_path):
    """Sin egress a retail-mcp, run() no fija la variable en el hijo."""
    _docker_stub(tmp_path)
    monkeypatch.setenv(
        "PATH", f"{tmp_path}{os.pathsep}{os.environ['PATH']}"
    )
    result = DockerRuntime().run(_spec(egress_allowlist=[]))
    assert result.exit_code == 0, result.stderr
    assert "RETAIL_MCP_URL=<vacia>" in result.stdout


# ---------------------------------------------------------------------------
# El runner resuelve la URL del entorno
# ---------------------------------------------------------------------------


def test_runner_resolves_retail_url_from_env(monkeypatch):
    """El runner lee RETAIL_MCP_URL del entorno (o su default local)."""
    runner = _load_runner()
    monkeypatch.setenv("RETAIL_MCP_URL", "http://retail-mcp:8082")
    assert runner._retail_mcp_url() == "http://retail-mcp:8082"
    monkeypatch.delenv("RETAIL_MCP_URL")
    assert runner._retail_mcp_url() == "http://127.0.0.1:8082"


# ---------------------------------------------------------------------------
# FakeRuntime hereda el entorno (y por tanto RETAIL_MCP_URL)
# ---------------------------------------------------------------------------


class _RetailStubHandler(http.server.BaseHTTPRequestHandler):
    """retail-mcp de mentira: responde un stock fijo a tools/call."""

    def do_POST(self):  # noqa: N802 - nombre del stdlib
        length = int(self.headers.get("Content-Length", "0"))
        self.rfile.read(length)
        body = json.dumps(
            {
                "jsonrpc": "2.0",
                "id": "sandbox",
                "result": {"sku": "ARROZ-5KG", "available": 40},
            }
        ).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):  # noqa: D102 - silenciar el log
        pass


@pytest.fixture()
def _retail_stub():
    server = http.server.HTTPServer(("127.0.0.1", 0), _RetailStubHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield server
    server.shutdown()
    server.server_close()


def test_fake_runtime_runner_sees_retail_mcp_url(monkeypatch, _retail_stub):
    """El runner bajo FakeRuntime llega al retail-mcp del entorno.

    Si FakeRuntime no heredara RETAIL_MCP_URL, el runner caería a
    su default local (127.0.0.1:8082, sin nada escuchando) y la
    herramienta retail fallaría con -32603.
    """
    port = _retail_stub.server_address[1]
    monkeypatch.setenv("RETAIL_MCP_URL", f"http://127.0.0.1:{port}")
    spec = _spec(
        tool="consultar_stock",
        arguments={"sku": "ARROZ-5KG"},
        egress_allowlist=["127.0.0.1"],
        credentials={"RETAIL_INTERNAL_TOKEN": "tok-test"},
    )
    result = FakeRuntime().run(spec)
    assert result.exit_code == 0, result.stderr
    assert result.result_dict() == {"sku": "ARROZ-5KG", "available": 40}
