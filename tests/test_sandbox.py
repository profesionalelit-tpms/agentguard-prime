"""Tests del sandbox (Fase 4).

- Unitarias: comando docker endurecido, selección de runtime,
  allowlist de egress, redacción de credenciales, contrato
  SandboxResult, runner directo.
- FakeRuntime: echo/read_file, jail de rutas, timeout real,
  bloqueo de lectura fuera del workdir, credenciales.
- DockerRuntime real: marcados con skipif si no hay `docker` en
  PATH. En este entorno NO hay Docker: quedan como skipped, no
  como fallos; la validación real queda pendiente en una máquina
  con Docker (ver README del paquete).
"""

from __future__ import annotations

import json
import logging
import os
import shutil
import stat
import subprocess
import sys
from pathlib import Path

import pytest

from gateway.sandbox import (
    SandboxBlocked,
    SandboxError,
    SandboxResult,
    SandboxSpec,
    SandboxTimeout,
    get_runtime,
    reset_runtime_cache,
    sandbox_enabled,
)
from gateway.sandbox.credentials import redact
from gateway.sandbox.docker_runtime import DockerRuntime
from gateway.sandbox.egress import EgressPolicy, egress_blocked_reason
from gateway.sandbox.fake import FakeRuntime

REPO_ROOT = Path(__file__).resolve().parent.parent
RUNNER_PATH = REPO_ROOT / "gateway" / "sandbox" / "runner.py"

REQUIRES_DOCKER = pytest.mark.skipif(
    shutil.which("docker") is None, reason="no hay docker en este entorno"
)

SECRET = "sk-test-secreto-12345"


@pytest.fixture(autouse=True)
def _reset_cache_and_env(monkeypatch):
    """Cada test parte sin caché de runtime y sin variables sandbox."""
    reset_runtime_cache()
    for var in (
        "AGENTGUARD_SANDBOX",
        "AGENTGUARD_SANDBOX_RUNTIME",
        "AGENTGUARD_SANDBOX_IMAGE",
        "AGENTGUARD_SANDBOX_GVISOR",
        "AGENTGUARD_SANDBOX_CPUS",
        "AGENTGUARD_SANDBOX_MEMORY_MB",
        "AGENTGUARD_SANDBOX_TIMEOUT_SECONDS",
        "AGENTGUARD_SANDBOX_PIDS",
        "AGENTGUARD_SANDBOX_EGRESS_ALLOWLIST",
        "AGENTGUARD_SANDBOX_EGRESS_PROXY",
    ):
        monkeypatch.delenv(var, raising=False)
    yield
    reset_runtime_cache()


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


def _pairs(cmd: list[str]) -> set[tuple[str, str]]:
    """Pares (flag, valor) consecutivos del comando."""
    return {(cmd[i], cmd[i + 1]) for i in range(len(cmd) - 1)}


# ---------------------------------------------------------------------------
# Contrato: SandboxResult.result_dict
# ---------------------------------------------------------------------------


def test_result_dict_returns_result():
    result = SandboxResult(
        exit_code=0,
        stdout=json.dumps({"result": {"text": "hola"}}),
        stderr="",
        timed_out=False,
        duration_seconds=0.1,
    )
    assert result.result_dict() == {"text": "hola"}


def test_result_dict_error_payload_raises_sandbox_error():
    result = SandboxResult(
        exit_code=0,
        stdout=json.dumps({"error": {"code": -32602, "message": "Unknown tool: x"}}),
        stderr="",
        timed_out=False,
        duration_seconds=0.1,
    )
    with pytest.raises(SandboxError, match="Unknown tool"):
        result.result_dict()


def test_result_dict_invalid_json_raises():
    result = SandboxResult(
        exit_code=0,
        stdout="esto no es json",
        stderr="",
        timed_out=False,
        duration_seconds=0.1,
    )
    with pytest.raises(SandboxError, match="not valid JSON"):
        result.result_dict()


def test_result_dict_missing_result_raises():
    result = SandboxResult(
        exit_code=0,
        stdout=json.dumps({"otra": "cosa"}),
        stderr="",
        timed_out=False,
        duration_seconds=0.1,
    )
    with pytest.raises(SandboxError, match="missing 'result'"):
        result.result_dict()


def test_result_dict_blocked_raises_blocked():
    result = SandboxResult(
        exit_code=1,
        stdout="",
        stderr="blocked: egress",
        timed_out=False,
        duration_seconds=0.1,
        blocked_reason="egress to 'evil.example.com' not allowed",
    )
    with pytest.raises(SandboxBlocked):
        result.result_dict()


def test_result_dict_timed_out_raises_timeout():
    result = SandboxResult(
        exit_code=124,
        stdout="",
        stderr="",
        timed_out=True,
        duration_seconds=1.0,
    )
    with pytest.raises(SandboxTimeout):
        result.result_dict()


# ---------------------------------------------------------------------------
# sandbox_enabled y límites por entorno
# ---------------------------------------------------------------------------


def test_sandbox_enabled_default_true(monkeypatch):
    assert sandbox_enabled() is True


def test_sandbox_enabled_zero_disables(monkeypatch):
    monkeypatch.setenv("AGENTGUARD_SANDBOX", "0")
    assert sandbox_enabled() is False


def test_spec_defaults_follow_env_limits(monkeypatch):
    monkeypatch.setenv("AGENTGUARD_SANDBOX_CPUS", "1.25")
    monkeypatch.setenv("AGENTGUARD_SANDBOX_MEMORY_MB", "512")
    monkeypatch.setenv("AGENTGUARD_SANDBOX_TIMEOUT_SECONDS", "30")
    spec = _spec()
    assert spec.cpu == 1.25
    assert spec.memory_mb == 512
    assert spec.timeout_seconds == 30.0


def test_spec_explicit_limits_win_over_env(monkeypatch):
    monkeypatch.setenv("AGENTGUARD_SANDBOX_CPUS", "1.25")
    spec = _spec(cpu=2.0, memory_mb=1024, timeout_seconds=5.0)
    assert spec.cpu == 2.0
    assert spec.memory_mb == 1024
    assert spec.timeout_seconds == 5.0


def test_spec_invalid_limits_rejected():
    with pytest.raises(ValueError):
        _spec(timeout_seconds=0)
    with pytest.raises(ValueError):
        _spec(cpu=0)
    with pytest.raises(ValueError):
        _spec(memory_mb=-1)


# ---------------------------------------------------------------------------
# EgressPolicy
# ---------------------------------------------------------------------------


def test_egress_allows_exact_host():
    policy = EgressPolicy(["api.example.com"])
    assert policy.is_allowed("api.example.com") is True
    assert policy.is_allowed("https://api.example.com:8443/v1") is True
    assert policy.is_allowed("API.Example.COM") is True


def test_egress_no_implicit_subdomains():
    policy = EgressPolicy(["api.example.com"])
    assert policy.is_allowed("sub.api.example.com") is False
    assert policy.is_allowed("evilapi.example.com") is False
    assert policy.is_allowed("example.com") is False
    assert policy.is_allowed("api.example.com.evil.com") is False


def test_egress_empty_list_allows_nothing():
    policy = EgressPolicy([])
    assert policy.is_allowed("api.example.com") is False
    assert policy.is_allowed("") is False


def test_egress_from_env(monkeypatch):
    monkeypatch.setenv(
        "AGENTGUARD_SANDBOX_EGRESS_ALLOWLIST", "api.example.com, datos.test.org"
    )
    policy = EgressPolicy.from_env()
    assert policy.is_allowed("api.example.com") is True
    assert policy.is_allowed("datos.test.org") is True
    assert policy.is_allowed("otro.test.org") is False


def test_egress_blocked_reason_no_ceiling_when_env_unset():
    # Sin AGENTGUARD_SANDBOX_EGRESS_ALLOWLIST manda lo que pide el spec.
    assert egress_blocked_reason(_spec(egress_allowlist=["api.example.com"])) is None
    assert egress_blocked_reason(_spec()) is None


def test_egress_blocked_reason_with_ceiling(monkeypatch):
    monkeypatch.setenv("AGENTGUARD_SANDBOX_EGRESS_ALLOWLIST", "api.example.com")
    assert (
        egress_blocked_reason(_spec(egress_allowlist=["api.example.com"])) is None
    )
    reason = egress_blocked_reason(_spec(egress_allowlist=["evil.example.com"]))
    assert reason is not None and "evil.example.com" in reason


def test_egress_blocked_reason_empty_ceiling_blocks_all(monkeypatch):
    monkeypatch.setenv("AGENTGUARD_SANDBOX_EGRESS_ALLOWLIST", "")
    reason = egress_blocked_reason(_spec(egress_allowlist=["api.example.com"]))
    assert reason is not None


# ---------------------------------------------------------------------------
# Credenciales: redact
# ---------------------------------------------------------------------------


def test_redact_removes_secret_value():
    assert redact(f"token {SECRET} aquí", [SECRET]) == "token [REDACTED] aquí"
    assert SECRET not in redact(f"token {SECRET}", {"API_KEY": SECRET})


def test_redact_single_string_and_dict():
    assert redact(f"a {SECRET} b", SECRET) == "a [REDACTED] b"
    assert redact("sin secretos", [SECRET]) == "sin secretos"
    assert redact("vacío", [""]) == "vacío"
    assert redact(None, [SECRET]) == ""


def test_redact_longest_secret_first():
    text = "valor secreto-largo"
    assert redact(text, ["secreto", "secreto-largo"]) == "valor [REDACTED]"


# ---------------------------------------------------------------------------
# DockerRuntime: comando endurecido
# ---------------------------------------------------------------------------


def test_docker_command_has_all_hardening_flags():
    cmd = DockerRuntime().build_command(_spec(), container_name="test-c")
    pairs = _pairs(cmd)
    assert cmd[:3] == ["docker", "run", "--rm"]
    assert ("--user", "10001:10001") in pairs  # sin root
    assert "--read-only" in cmd
    assert ("--tmpfs", "/work") in pairs  # único dir escribible
    assert ("--network", "none") in pairs  # sin red por defecto
    assert ("--memory", "256m") in pairs
    assert ("--cpus", "0.5") in pairs
    assert ("--pids-limit", "64") in pairs
    assert ("--security-opt", "no-new-privileges") in pairs
    assert ("--security-opt", "seccomp=default") in pairs
    assert ("--cap-drop", "ALL") in pairs
    assert ("--name", "test-c") in pairs
    assert cmd[-2:] == ["python", "/runner/runner.py"]
    assert "python:3.12-slim" in cmd
    assert "--privileged" not in cmd
    assert ("--user", "0:0") not in pairs
    assert ("--user", "root") not in pairs
    # El runner va montado solo lectura.
    assert any(
        arg.endswith(":/runner/runner.py:ro") and str(RUNNER_PATH) in arg
        for arg in cmd
    )


def test_docker_command_respects_spec_limits_and_workdir():
    cmd = DockerRuntime().build_command(
        _spec(cpu=2.0, memory_mb=512, workdir="/trabajo"),
        container_name="test-c",
    )
    pairs = _pairs(cmd)
    assert ("--memory", "512m") in pairs
    assert ("--cpus", "2.0") in pairs
    assert ("--tmpfs", "/trabajo") in pairs
    assert ("-e", "SANDBOX_WORKDIR=/trabajo") in pairs


def test_docker_command_pids_limit_from_env(monkeypatch):
    monkeypatch.setenv("AGENTGUARD_SANDBOX_PIDS", "32")
    cmd = DockerRuntime().build_command(_spec(), container_name="test-c")
    assert ("--pids-limit", "32") in _pairs(cmd)
    monkeypatch.setenv("AGENTGUARD_SANDBOX_PIDS", "no-es-un-numero")
    cmd = DockerRuntime().build_command(_spec(), container_name="test-c")
    assert ("--pids-limit", "64") in _pairs(cmd)


def test_docker_command_image_from_env(monkeypatch):
    monkeypatch.setenv("AGENTGUARD_SANDBOX_IMAGE", "python:3.11-slim")
    cmd = DockerRuntime().build_command(_spec(), container_name="test-c")
    assert "python:3.11-slim" in cmd
    assert "python:3.12-slim" not in cmd


def test_docker_command_gvisor_only_with_env(monkeypatch):
    cmd = DockerRuntime().build_command(_spec(), container_name="test-c")
    assert "--runtime=runsc" not in cmd
    monkeypatch.setenv("AGENTGUARD_SANDBOX_GVISOR", "1")
    cmd = DockerRuntime().build_command(_spec(), container_name="test-c")
    assert ("--runtime", "runsc") in _pairs(cmd)
    monkeypatch.setenv("AGENTGUARD_SANDBOX_GVISOR", "0")
    cmd = DockerRuntime().build_command(_spec(), container_name="test-c")
    assert "--runtime=runsc" not in cmd


def test_docker_command_egress_adds_network_and_proxy(monkeypatch):
    monkeypatch.setenv(
        "AGENTGUARD_SANDBOX_EGRESS_PROXY", "http://proxy.internal:8080"
    )
    cmd = DockerRuntime().build_command(
        _spec(egress_allowlist=["api.example.com"]), container_name="test-c"
    )
    assert "--network" not in cmd  # con egress permitido hay red
    assert ("-e", "HTTP_PROXY") in _pairs(cmd)
    assert ("-e", "HTTPS_PROXY") in _pairs(cmd)
    assert "http://proxy.internal:8080" not in " ".join(cmd)


def test_docker_command_credentials_never_in_argv():
    spec = _spec(credentials={"API_KEY": SECRET, "TOKEN": "otro-secreto"})
    cmd = DockerRuntime().build_command(spec, container_name="test-c")
    joined = " ".join(cmd)
    assert SECRET not in joined
    assert "otro-secreto" not in joined
    assert redact(joined, spec.credentials.values()) == joined
    # Las claves sí van (sin valor): el valor viaja en el entorno hijo.
    assert ("-e", "API_KEY") in _pairs(cmd)
    assert ("-e", "TOKEN") in _pairs(cmd)


def test_docker_command_generic_command_mode():
    cmd = DockerRuntime().build_command(
        _spec(command=["sleep", "30"]), container_name="test-c"
    )
    assert cmd[-2:] == ["sleep", "30"]
    assert "/runner/runner.py" not in cmd


def test_docker_available_matches_path():
    assert DockerRuntime().available() == (shutil.which("docker") is not None)


def test_docker_run_without_docker_raises(monkeypatch, tmp_path):
    monkeypatch.setenv("PATH", str(tmp_path))  # PATH sin docker
    assert DockerRuntime().available() is False
    with pytest.raises(SandboxError, match="not available"):
        DockerRuntime().run(_spec())


def test_docker_check_gvisor_without_runsc_raises(monkeypatch, tmp_path):
    monkeypatch.setenv("PATH", str(tmp_path))  # sin docker: no se puede comprobar
    with pytest.raises(SandboxError, match="gVisor"):
        DockerRuntime().check_gvisor()


# ---------------------------------------------------------------------------
# get_runtime: selección por entorno
# ---------------------------------------------------------------------------


def _install_docker_stub(monkeypatch, tmp_path) -> None:
    stub = tmp_path / "docker"
    stub.write_text("#!/bin/sh\nexit 0\n")
    stub.chmod(stub.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    monkeypatch.setenv("PATH", f"{tmp_path}{os.pathsep}{os.environ.get('PATH', '')}")


def test_get_runtime_fake_explicit(monkeypatch):
    monkeypatch.setenv("AGENTGUARD_SANDBOX_RUNTIME", "fake")
    runtime = get_runtime()
    assert isinstance(runtime, FakeRuntime)
    assert runtime.available() is True
    assert get_runtime() is runtime  # caché
    reset_runtime_cache()
    assert get_runtime() is not runtime


def test_get_runtime_auto_without_docker_is_fake_with_warning(
    monkeypatch, tmp_path, caplog
):
    monkeypatch.setenv("PATH", str(tmp_path))  # PATH sin docker
    monkeypatch.setenv("AGENTGUARD_SANDBOX_RUNTIME", "auto")
    with caplog.at_level(logging.WARNING, logger="agentguard.sandbox"):
        runtime = get_runtime()
    assert isinstance(runtime, FakeRuntime)
    assert "NO es aislamiento real" in caplog.text


def test_get_runtime_docker_without_docker_raises(monkeypatch, tmp_path):
    monkeypatch.setenv("PATH", str(tmp_path))
    monkeypatch.setenv("AGENTGUARD_SANDBOX_RUNTIME", "docker")
    with pytest.raises(SandboxError, match="not available"):
        get_runtime()


def test_get_runtime_docker_with_stub(monkeypatch, tmp_path):
    _install_docker_stub(monkeypatch, tmp_path)
    monkeypatch.setenv("AGENTGUARD_SANDBOX_RUNTIME", "docker")
    runtime = get_runtime()
    assert isinstance(runtime, DockerRuntime)
    assert runtime.available() is True


def test_get_runtime_auto_with_stub_prefers_docker(monkeypatch, tmp_path):
    _install_docker_stub(monkeypatch, tmp_path)
    monkeypatch.setenv("AGENTGUARD_SANDBOX_RUNTIME", "auto")
    assert isinstance(get_runtime(), DockerRuntime)


def test_get_runtime_unknown_mode_raises(monkeypatch):
    monkeypatch.setenv("AGENTGUARD_SANDBOX_RUNTIME", "firecracker")
    with pytest.raises(SandboxError, match="unknown"):
        get_runtime()


# ---------------------------------------------------------------------------
# Runner directo (subproceso, sin runtime)
# ---------------------------------------------------------------------------


def _run_runner(payload: dict | bytes, workdir: Path, extra_env=None) -> dict:
    env = dict(os.environ)
    env["SANDBOX_WORKDIR"] = str(workdir)
    if extra_env:
        env.update(extra_env)
    data = payload if isinstance(payload, bytes) else json.dumps(payload).encode()
    proc = subprocess.run(
        [sys.executable, str(RUNNER_PATH)],
        input=data,
        capture_output=True,
        env=env,
        timeout=10,
    )
    assert proc.returncode == 0, proc.stderr.decode()
    return json.loads(proc.stdout.decode())


def test_runner_echo(tmp_path):
    out = _run_runner(
        {"tool": "echo", "arguments": {"text": "hola mundo"}, "trace_id": "t1"},
        tmp_path,
    )
    assert out == {"result": {"text": "hola mundo"}}


def test_runner_read_file_simulated(tmp_path):
    out = _run_runner(
        {"tool": "read_file", "arguments": {"path": "/tmp/notas.txt"}, "trace_id": "t1"},
        tmp_path,
    )
    assert out == {
        "result": {
            "path": "/tmp/notas.txt",
            "content": "contenido simulado de /tmp/notas.txt (mock)",
        }
    }


def test_runner_read_file_real_inside_workdir(tmp_path):
    (tmp_path / "datos").mkdir()
    (tmp_path / "datos" / "nota.txt").write_text("contenido real", encoding="utf-8")
    out = _run_runner(
        {"tool": "read_file", "arguments": {"path": "/datos/nota.txt"}, "trace_id": "t1"},
        tmp_path,
    )
    assert out["result"]["content"] == "contenido real"
    out = _run_runner(
        {"tool": "read_file", "arguments": {"path": "datos/nota.txt"}, "trace_id": "t1"},
        tmp_path,
    )
    assert out["result"]["content"] == "contenido real"


def test_runner_read_file_escape_blocked(tmp_path):
    for path in ("../../etc/passwd", "/../../etc/passwd", "../secreto.txt"):
        out = _run_runner(
            {"tool": "read_file", "arguments": {"path": path}, "trace_id": "t1"},
            tmp_path,
        )
        assert out["error"]["code"] == -32602, path
        assert "escapes" in out["error"]["message"]


def test_runner_unknown_tool(tmp_path):
    out = _run_runner(
        {"tool": "borrar_todo", "arguments": {}, "trace_id": "t1"}, tmp_path
    )
    assert out["error"]["code"] == -32602
    assert "Unknown tool" in out["error"]["message"]


def test_runner_malformed_stdin(tmp_path):
    out = _run_runner(b"esto no es json", tmp_path)
    assert out["error"]["code"] == -32700


# ---------------------------------------------------------------------------
# FakeRuntime: herramientas
# ---------------------------------------------------------------------------


def test_fake_echo():
    result = FakeRuntime().run(_spec())
    assert result.exit_code == 0
    assert result.timed_out is False
    assert result.result_dict() == {"text": "hola"}


def test_fake_read_file_simulated_old_test_path():
    # El path que usan los tests viejos del gateway.
    result = FakeRuntime().run(
        _spec(tool="read_file", arguments={"path": "/tmp/notas.txt"})
    )
    assert result.result_dict() == {
        "path": "/tmp/notas.txt",
        "content": "contenido simulado de /tmp/notas.txt (mock)",
    }


def test_fake_read_file_escape_blocked():
    for path in ("../../etc/passwd", "/../../etc/passwd", ".."):
        result = FakeRuntime().run(
            _spec(tool="read_file", arguments={"path": path})
        )
        assert result.exit_code == 0  # el runner responde error JSON-RPC
        payload = json.loads(result.stdout)
        assert payload["error"]["code"] == -32602, path
        with pytest.raises(SandboxError):
            result.result_dict()


def test_fake_unknown_tool_is_sandbox_error():
    result = FakeRuntime().run(_spec(tool="no_existe", arguments={}))
    with pytest.raises(SandboxError, match="Unknown tool"):
        result.result_dict()


def test_fake_timeout_kills_process():
    result = FakeRuntime().run(
        _spec(command=["sleep", "29"], timeout_seconds=1.0)
    )
    assert result.timed_out is True
    assert result.exit_code == 124
    assert result.duration_seconds < 10
    assert result.duration_seconds >= 0.9
    # El proceso tiene que estar muerto, no abandonado.
    found = subprocess.run(
        ["pgrep", "-f", "sleep 29"], capture_output=True
    )
    assert found.returncode != 0, "el sleep 29 sigue vivo tras el timeout"


def test_fake_command_reading_host_sentinel_blocked(tmp_path):
    sentinel = tmp_path / "sentinel.txt"
    sentinel.write_text("SECRETO-DEL-HOST", encoding="utf-8")
    result = FakeRuntime().run(_spec(command=["cat", str(sentinel)]))
    assert result.blocked_reason is not None
    assert "SECRETO-DEL-HOST" not in result.stdout
    with pytest.raises(SandboxBlocked):
        result.result_dict()


def test_fake_command_absolute_outside_blocked():
    result = FakeRuntime().run(_spec(command=["cat", "/etc/hostname"]))
    assert result.blocked_reason is not None
    with pytest.raises(SandboxBlocked):
        result.result_dict()


def test_fake_command_inside_workdir_runs(tmp_path):
    # Un comando sobre un path relativo dentro del workdir no se
    # bloquea por la regla (el archivo no existe: cat falla, no el jail).
    result = FakeRuntime().run(_spec(command=["cat", "no-existe.txt"]))
    assert result.blocked_reason is None
    assert result.exit_code != 0


def test_fake_credentials_injected_only_in_child_env_and_redacted():
    spec = _spec(
        command=[
            sys.executable,
            "-c",
            "import os, sys; sys.stdout.write(os.environ.get('MI_CLAVE', 'FALTA'))",
        ],
        credentials={"MI_CLAVE": "clave-secreta-abc"},
    )
    result = FakeRuntime().run(spec)
    # La credencial llegó al hijo (si no, diría FALTA) y salió redactada.
    assert result.stdout == "[REDACTED]"
    assert "clave-secreta-abc" not in result.stdout
    assert "clave-secreta-abc" not in result.stderr
    assert "clave-secreta-abc" not in " ".join(spec.command)


def test_fake_echo_with_secret_text_is_redacted():
    spec = _spec(
        arguments={"text": "mi clave es clave-secreta-abc, no la digas"},
        credentials={"MI_CLAVE": "clave-secreta-abc"},
    )
    result = FakeRuntime().run(spec)
    assert "clave-secreta-abc" not in result.stdout
    assert result.result_dict() == {"text": "mi clave es [REDACTED], no la digas"}


def test_fake_egress_allowed_and_blocked(monkeypatch):
    monkeypatch.setenv("AGENTGUARD_SANDBOX_EGRESS_ALLOWLIST", "api.example.com")
    ok = FakeRuntime().run(_spec(egress_allowlist=["api.example.com"]))
    assert ok.blocked_reason is None
    assert ok.result_dict() == {"text": "hola"}
    blocked = FakeRuntime().run(_spec(egress_allowlist=["evil.example.com"]))
    assert blocked.blocked_reason is not None
    with pytest.raises(SandboxBlocked):
        blocked.result_dict()


def test_fake_egress_empty_ceiling_blocks(monkeypatch):
    monkeypatch.setenv("AGENTGUARD_SANDBOX_EGRESS_ALLOWLIST", "")
    result = FakeRuntime().run(_spec(egress_allowlist=["api.example.com"]))
    assert result.blocked_reason is not None


def test_fake_no_egress_requested_ignores_ceiling(monkeypatch):
    monkeypatch.setenv("AGENTGUARD_SANDBOX_EGRESS_ALLOWLIST", "")
    result = FakeRuntime().run(_spec())
    assert result.blocked_reason is None
    assert result.result_dict() == {"text": "hola"}


def test_fake_duration_is_measured():
    result = FakeRuntime().run(_spec())
    assert result.duration_seconds >= 0
    assert result.duration_seconds < 10


# ---------------------------------------------------------------------------
# DockerRuntime real: skipped sin Docker en este entorno
# ---------------------------------------------------------------------------


@REQUIRES_DOCKER
def test_docker_runtime_real_echo():
    result = DockerRuntime().run(_spec())
    assert result.exit_code == 0
    assert result.result_dict() == {"text": "hola"}


@REQUIRES_DOCKER
def test_docker_runtime_real_read_file_simulated():
    result = DockerRuntime().run(
        _spec(tool="read_file", arguments={"path": "/tmp/notas.txt"})
    )
    assert result.result_dict() == {
        "path": "/tmp/notas.txt",
        "content": "contenido simulado de /tmp/notas.txt (mock)",
    }


@REQUIRES_DOCKER
def test_docker_runtime_real_read_file_escape_blocked():
    result = DockerRuntime().run(
        _spec(tool="read_file", arguments={"path": "../../etc/passwd"})
    )
    with pytest.raises(SandboxError):
        result.result_dict()


@REQUIRES_DOCKER
def test_docker_runtime_real_timeout():
    result = DockerRuntime().run(
        _spec(command=["sleep", "30"], timeout_seconds=2.0)
    )
    assert result.timed_out is True
    assert result.exit_code == 124


@REQUIRES_DOCKER
def test_docker_runtime_real_no_host_file_visible(tmp_path):
    sentinel = tmp_path / "sentinel.txt"
    sentinel.write_text("SECRETO-DEL-HOST", encoding="utf-8")
    result = DockerRuntime().run(_spec(command=["cat", str(sentinel)]))
    assert "SECRETO-DEL-HOST" not in result.stdout
    assert result.exit_code != 0
