"""Runtime Docker del sandbox (Fase 4, ADR-0011).

Un contenedor desechable por llamada, con TODOS estos
endurecimientos (ver :meth:`DockerRuntime.build_command`):

- ``--rm`` (desechable), ``--user 10001:10001`` (sin root),
  ``--read-only`` (sistema de archivos de solo lectura),
  ``--tmpfs <workdir>`` (único directorio escribible),
  ``--network none`` por defecto (sin red),
  ``--memory`` / ``--cpus`` / ``--pids-limit 64`` (cgroups),
  ``--security-opt no-new-privileges``,
  ``--security-opt seccomp=default`` (perfil por defecto de Docker;
  NO se inventa un perfil seccomp propio),
  ``--cap-drop=ALL`` (sin capabilities),
  el runner montado solo lectura en ``/runner/runner.py``,
  comando ``python /runner/runner.py`` con el JSON por stdin.

Credenciales: se pasan con ``-e NOMBRE`` (sin valor) y el valor
viaja solo en el entorno del proceso hijo de ``docker``; el valor
nunca aparece en el comando ni en los logs (ver
``gateway.sandbox.credentials``).

``RETAIL_MCP_URL``: cuando el spec pide egress al host de
retail-mcp, se pasa al contenedor con ``-e RETAIL_MCP_URL`` (solo
el nombre) y el valor resuelto viaja en el entorno del proceso
hijo (ver :meth:`run`). La URL debe ser alcanzable DESDE el
contenedor: ``127.0.0.1`` no vale ahí (es el propio contenedor);
en Compose es el nombre del servicio, p. ej.
``http://retail-mcp:8082`` (ver ADR-0045 y THREAT_MODEL R15).

gVisor: si ``AGENTGUARD_SANDBOX_GVISOR=1`` se añade
``--runtime=runsc`` (preferido donde el entorno lo soporte). Si el
daemon no tiene el runtime ``runsc``, el run falla con un error
claro; nunca hay fallback silencioso a runc.

Timeout: al cumplirse se hace ``docker kill <nombre>`` (cada
contenedor lleva un ``--name`` único) y se devuelve
``timed_out=True`` con ``exit_code`` 124.

Sin ``docker`` en PATH, :meth:`DockerRuntime.available` es False y
:func:`gateway.sandbox.get_runtime` no lo elige en modo ``auto``.
"""

from __future__ import annotations

import json
import logging
import os
import shutil
import subprocess
import time
import uuid
from pathlib import Path
from urllib.parse import urlparse

from . import (
    DEFAULT_PIDS_LIMIT,
    SandboxError,
    SandboxResult,
    SandboxSpec,
)
from ._process import run_with_timeout
from .credentials import redact
from .egress import (
    egress_blocked_reason,
    egress_proxy_from_env,
    normalize_host,
    sanitize_env_for_sandbox,
)

logger = logging.getLogger("agentguard.sandbox")

DEFAULT_IMAGE = "python:3.12-slim"
SANDBOX_USER = "10001:10001"
RUNNER_CONTAINER_PATH = "/runner/runner.py"
TIMEOUT_EXIT_CODE = 124

# URL de retail-mcp cuando el gateway no la fija por entorno: el
# nombre del servicio en la red de Compose, alcanzable desde el
# contenedor (misma resolución que ``gateway.main._retail_mcp_url``;
# el runner usa ``http://127.0.0.1:8082`` como default local, que
# dentro del contenedor es el propio contenedor y NO vale).
DEFAULT_RETAIL_MCP_URL = "http://retail-mcp:8082"
RETAIL_MCP_URL_ENV = "RETAIL_MCP_URL"


def _retail_mcp_url() -> str:
    """URL base de retail-mcp (entorno o default de Compose)."""
    return (
        os.environ.get(RETAIL_MCP_URL_ENV, "") or DEFAULT_RETAIL_MCP_URL
    ).rstrip("/")


def _retail_mcp_host() -> str:
    """Host de RETAIL_MCP_URL, para comparar con la egress_allowlist."""
    try:
        return urlparse(_retail_mcp_url()).hostname or ""
    except ValueError:
        return ""


def _spec_needs_retail_url(spec: SandboxSpec) -> bool:
    """True si el spec pide egress al host de retail-mcp.

    Comparación por host normalizado (sin puerto ni mayúsculas),
    igual que la allowlist de egress: que el spec pida
    ``retail-mcp`` no implica que pida ``sub.retail-mcp``.
    """
    host = _retail_mcp_host()
    if not host:
        return False
    wanted = normalize_host(host)
    return any(
        normalize_host(allowed) == wanted
        for allowed in (spec.egress_allowlist or [])
    )


def _env_int(name: str, default: int) -> int:
    raw = os.environ.get(name)
    if raw is None:
        return default
    try:
        value = int(raw)
    except ValueError:
        return default
    return value if value > 0 else default


class DockerRuntime:
    """Ejecuta cada spec en un contenedor Docker endurecido."""

    name = "docker"

    def __init__(
        self,
        image: str | None = None,
        runner_path: str | Path | None = None,
    ):
        self._image_override = image
        self._runner_path_override = (
            Path(runner_path) if runner_path is not None else None
        )

    # ------------------------------------------------------------------
    # Configuración (se lee en cada llamada, no en el import)
    # ------------------------------------------------------------------

    def image(self) -> str:
        """Imagen del sandbox (``AGENTGUARD_SANDBOX_IMAGE`` o el default)."""
        if self._image_override:
            return self._image_override
        return (
            os.environ.get("AGENTGUARD_SANDBOX_IMAGE", "").strip()
            or DEFAULT_IMAGE
        )

    def runner_path(self) -> Path:
        """Ruta del runner en el host (se monta solo lectura)."""
        if self._runner_path_override is not None:
            return self._runner_path_override
        return Path(__file__).resolve().parent / "runner.py"

    def pids_limit(self) -> int:
        """Límite de procesos (``AGENTGUARD_SANDBOX_PIDS``, por defecto 64)."""
        return _env_int("AGENTGUARD_SANDBOX_PIDS", DEFAULT_PIDS_LIMIT)

    def gvisor_requested(self) -> bool:
        """True si ``AGENTGUARD_SANDBOX_GVISOR=1``."""
        return os.environ.get("AGENTGUARD_SANDBOX_GVISOR", "").strip() == "1"

    def available(self) -> bool:
        """True si hay un binario ``docker`` en PATH."""
        return shutil.which("docker") is not None

    def new_container_name(self) -> str:
        """Nombre único por ejecución (para poder hacer ``docker kill``)."""
        return f"agentguard-sandbox-{uuid.uuid4().hex[:12]}"

    # ------------------------------------------------------------------
    # gVisor
    # ------------------------------------------------------------------

    def check_gvisor(self) -> None:
        """Verifica que el daemon tenga el runtime ``runsc``.

        Lanza :class:`SandboxError` con un mensaje claro si no lo
        tiene o si no se puede comprobar: nunca se cae en silencio
        a runc.
        """
        try:
            proc = subprocess.run(
                ["docker", "info", "--format", "{{json .Runtimes}}"],
                capture_output=True,
                text=True,
                timeout=10,
            )
        except OSError as exc:
            raise SandboxError(
                "gVisor requested (AGENTGUARD_SANDBOX_GVISOR=1) but "
                f"'docker info' could not run: {exc}"
            ) from exc
        if proc.returncode != 0:
            raise SandboxError(
                "gVisor requested (AGENTGUARD_SANDBOX_GVISOR=1) but "
                "'docker info' failed; cannot confirm the 'runsc' "
                f"runtime is available: {proc.stderr.strip()}"
            )
        try:
            runtimes = json.loads(proc.stdout)
        except ValueError as exc:
            raise SandboxError(
                "gVisor requested (AGENTGUARD_SANDBOX_GVISOR=1) but "
                f"'docker info' returned unparsable output: {exc}"
            ) from exc
        if not isinstance(runtimes, dict) or "runsc" not in runtimes:
            raise SandboxError(
                "gVisor requested (AGENTGUARD_SANDBOX_GVISOR=1) but "
                "the Docker daemon has no 'runsc' runtime; refusing "
                "silent fallback to runc"
            )

    # ------------------------------------------------------------------
    # Construcción del comando (testeable sin Docker)
    # ------------------------------------------------------------------

    def build_command(
        self, spec: SandboxSpec, container_name: str | None = None
    ) -> list[str]:
        """Comando ``docker run`` completo para el spec.

        El comando nunca contiene valores de credenciales: cada
        credencial va como ``-e NOMBRE`` (sin valor) y el valor viaja
        en el entorno del proceso hijo (ver :meth:`run`). Lo mismo
        vale para ``RETAIL_MCP_URL`` cuando el spec pide egress al
        host de retail-mcp: va como ``-e RETAIL_MCP_URL`` (sin
        valor) y el valor resuelto lo fija :meth:`run` en el
        entorno hijo. Sin egress a retail-mcp no se pasa: el
        runner caería a su default local, que dentro del
        contenedor no apunta a ningún sitio.
        """
        if spec.command is not None and (
            not spec.command or not all(isinstance(p, str) for p in spec.command)
        ):
            raise SandboxError("command debe ser una lista no vacía de textos")
        name = container_name or self.new_container_name()
        runner = self.runner_path()
        egress_allowed = bool(spec.egress_allowlist)
        proxy = egress_proxy_from_env() if egress_allowed else ""

        cmd: list[str] = [
            "docker",
            "run",
            "--rm",
            "-i",
            "--name",
            name,
            "--user",
            SANDBOX_USER,
            "--read-only",
            "--tmpfs",
            spec.workdir,
            "--memory",
            f"{spec.memory_mb}m",
            "--cpus",
            str(spec.cpu),
            "--pids-limit",
            str(self.pids_limit()),
            "--security-opt",
            "no-new-privileges",
            "--security-opt",
            "seccomp=default",
            "--cap-drop",
            "ALL",
            "-w",
            spec.workdir,
            "-e",
            f"SANDBOX_WORKDIR={spec.workdir}",
            "-v",
            f"{runner}:/runner/runner.py:ro",
        ]
        if egress_allowed:
            # Red solo cuando el spec pide egress y el destino está
            # permitido (la comprobación se hace en run()); sin
            # --network none el contenedor usa la red por defecto de
            # Docker, y el tráfico sale por el proxy controlado si lo
            # hay (las variables se pasan por entorno, no en argv).
            if proxy:
                for var in (
                    "HTTP_PROXY",
                    "HTTPS_PROXY",
                    "http_proxy",
                    "https_proxy",
                ):
                    cmd += ["-e", var]
        else:
            cmd += ["--network", "none"]
        if self.gvisor_requested():
            cmd += ["--runtime", "runsc"]
        for key in spec.credentials:
            cmd += ["-e", key]
        if _spec_needs_retail_url(spec):
            # Solo el nombre: el valor viaja en el entorno del
            # proceso hijo (ver run()). Es una URL de servicio, no
            # un secreto: no se redacta, pero tampoco se escribe su
            # valor en argv.
            cmd += ["-e", RETAIL_MCP_URL_ENV]
        cmd.append(self.image())
        if spec.command is not None:
            cmd += list(spec.command)
        else:
            cmd += ["python", RUNNER_CONTAINER_PATH]
        return cmd

    # ------------------------------------------------------------------
    # Ejecución
    # ------------------------------------------------------------------

    def run(self, spec: SandboxSpec) -> SandboxResult:
        """Ejecuta el spec en un contenedor y devuelve el resultado."""
        started = time.monotonic()
        if not self.available():
            raise SandboxError(
                "docker runtime requested but 'docker' "
                "is not available in PATH"
            )
        if self.gvisor_requested():
            self.check_gvisor()
        blocked = egress_blocked_reason(spec)
        if blocked is not None:
            return SandboxResult(
                exit_code=1,
                stdout="",
                stderr=f"blocked: {blocked}",
                timed_out=False,
                duration_seconds=time.monotonic() - started,
                blocked_reason=blocked,
            )
        runner = self.runner_path()
        if spec.command is None and not runner.is_file():
            raise SandboxError(f"sandbox runner not found: {runner}")

        name = self.new_container_name()
        cmd = self.build_command(spec, container_name=name)
        env = sanitize_env_for_sandbox(
            dict(os.environ),
            egress_allowed=bool(spec.egress_allowlist),
            proxy=egress_proxy_from_env(),
        )
        env.update(spec.credentials)  # valores SOLO en el entorno hijo
        if _spec_needs_retail_url(spec):
            # La URL que ve el runner dentro del contenedor: la
            # resuelta desde el entorno del gateway (o el default
            # de Compose). OJO: si el operador deja
            # RETAIL_MCP_URL=http://127.0.0.1:8082, dentro del
            # contenedor eso es el propio contenedor y las
            # herramientas retail fallan con -32603; la URL debe
            # ser alcanzable desde el contenedor (ver ADR-0045).
            env[RETAIL_MCP_URL_ENV] = _retail_mcp_url()
        if bool(spec.egress_allowlist) and egress_proxy_from_env():
            for var in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"):
                env[var] = egress_proxy_from_env()
        payload: bytes | None = None
        if spec.command is None:
            payload = json.dumps(
                {
                    "tool": spec.tool,
                    "arguments": spec.arguments,
                    "trace_id": spec.trace_id,
                    # Tenant verificado del JWT (Fase 8, ADR-0046):
                    # igual que en FakeRuntime, el runner lo reenvía
                    # a retail-mcp como header X-Retail-Tenant.
                    "tenant": spec.tenant,
                }
            ).encode("utf-8")
        logger.info(
            "sandbox docker run: %s",
            redact(" ".join(cmd), spec.credentials.values()),
        )

        def _kill_container() -> None:
            subprocess.run(
                ["docker", "kill", name],
                capture_output=True,
                timeout=5,
            )

        try:
            returncode, stdout_b, stderr_b, timed_out = run_with_timeout(
                cmd,
                input_data=payload,
                timeout=spec.timeout_seconds,
                env=env,
                on_timeout=_kill_container,
            )
        except FileNotFoundError as exc:
            raise SandboxError(f"docker binary not found: {exc}") from exc
        except OSError as exc:
            raise SandboxError(f"failed to start docker: {exc}") from exc
        duration = time.monotonic() - started
        return SandboxResult(
            exit_code=TIMEOUT_EXIT_CODE if timed_out else (returncode or 0),
            stdout=redact(stdout_b.decode("utf-8", errors="replace"), spec.credentials.values()),
            stderr=redact(stderr_b.decode("utf-8", errors="replace"), spec.credentials.values()),
            timed_out=timed_out,
            duration_seconds=duration,
        )
