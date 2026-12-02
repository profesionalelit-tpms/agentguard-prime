"""Runtime falso del sandbox (Fase 4) — SOLO tests y laboratorio sin Docker.

:class:`FakeRuntime` implementa el mismo contrato que
:class:`DockerRuntime` ejecutando el runner como subproceso local en
un tempdir nuevo por llamada, con timeout real (mata el grupo de
procesos) y las mismas reglas de jail de rutas, egress y
credenciales. **NO es aislamiento real**: el subproceso corre con
los permisos del usuario del gateway y sin contenedor, seccomp ni
límites de cgroups. Nunca usarlo como aislamiento de seguridad;
existe para que los tests y el laboratorio funcionen sin Docker
(``get_runtime()`` lo elige en modo ``auto`` solo cuando no hay
docker, avisándolo con un warning en el log).

Límites de este modelo, documentados a propósito:

- El jail de rutas lo aplica el runner (``SANDBOX_WORKDIR`` es el
  tempdir); un comando genérico (``spec.command``) no pasa por el
  runner, así que sus argumentos de ruta se revisan antes de
  ejecutarlo: cualquier path absoluto (o relativo con ``..``) fuera
  del tempdir se bloquea. Las cadenas de shell (``sh -c "..."``) NO
  se analizan: un comando que construya el path dentro de la shell
  no se ve. Eso es una limitación del fake, no una garantía.
- Sin red real que cortar: el egress se valida (allowlist) pero el
  subproceso hereda la red del host; sin proxy no hay nada que
  imponer. Por eso el fake nunca es un sustituto del DockerRuntime.
- Sin límites de CPU/memoria/PIDs: los valores del spec se aceptan
  y se ignoran (se registran en el log).
"""

from __future__ import annotations

import json
import logging
import os
import sys
import tempfile
import time
from pathlib import Path

from . import SandboxError, SandboxResult, SandboxSpec
from ._process import run_with_timeout
from .credentials import redact
from .egress import (
    egress_blocked_reason,
    egress_proxy_from_env,
    sanitize_env_for_sandbox,
)

logger = logging.getLogger("agentguard.sandbox")

TIMEOUT_EXIT_CODE = 124


def _command_path_blocked(command: list[str], workdir: str) -> str | None:
    """Motivo de bloqueo si un argumento de ruta escapa del workdir.

    Revisa los argumentos (salvo argv[0], el ejecutable, que se
    resuelve por PATH) que parecen rutas: absolutos, ``~`` o
    relativos con ``/`` o ``..``. También revisa el valor tras un
    ``=`` (``--file=/tmp/x``). Devuelve None si nada escapa.
    """
    root = Path(workdir).resolve()
    for arg in list(command)[1:]:
        if not arg or arg.startswith("-"):
            continue
        candidates = [arg]
        if "=" in arg:
            candidates.append(arg.split("=", 1)[1])
        for candidate in candidates:
            if not candidate:
                continue
            if candidate.startswith("~"):
                candidate = os.path.expanduser(candidate)
            if (
                candidate.startswith("/")
                or "/" in candidate
                or candidate in (".", "..")
                or candidate.startswith("..")
            ):
                if os.path.isabs(candidate):
                    target = Path(candidate).resolve()
                else:
                    target = (root / candidate).resolve()
                if target != root and root not in target.parents:
                    return (
                        f"command argument {arg!r} escapes sandbox "
                        f"workdir {workdir}"
                    )
    return None


class FakeRuntime:
    """Modelo en proceso del contrato del sandbox (sin aislamiento real)."""

    name = "fake"

    def __init__(self, runner_path: str | Path | None = None):
        self._runner_path_override = (
            Path(runner_path) if runner_path is not None else None
        )

    def runner_path(self) -> Path:
        """Ruta del runner (el mismo archivo que monta Docker)."""
        if self._runner_path_override is not None:
            return self._runner_path_override
        return Path(__file__).resolve().parent / "runner.py"

    def available(self) -> bool:
        """Siempre True: no necesita nada instalado."""
        return True

    def run(self, spec: SandboxSpec) -> SandboxResult:
        """Ejecuta el spec en un tempdir local y devuelve el resultado."""
        started = time.monotonic()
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
        if spec.command is not None and (
            not spec.command or not all(isinstance(p, str) for p in spec.command)
        ):
            raise SandboxError("command debe ser una lista no vacía de textos")
        runner = self.runner_path()
        if spec.command is None and not runner.is_file():
            raise SandboxError(f"sandbox runner not found: {runner}")

        with tempfile.TemporaryDirectory(prefix="agentguard-sandbox-") as workdir:
            if spec.command is not None:
                path_blocked = _command_path_blocked(list(spec.command), workdir)
                if path_blocked is not None:
                    return SandboxResult(
                        exit_code=1,
                        stdout="",
                        stderr=f"blocked: {path_blocked}",
                        timed_out=False,
                        duration_seconds=time.monotonic() - started,
                        blocked_reason=path_blocked,
                    )
                argv = list(spec.command)
                payload: bytes | None = None
            else:
                argv = [sys.executable, str(runner)]
                payload = json.dumps(
                    {
                        "tool": spec.tool,
                        "arguments": spec.arguments,
                        "trace_id": spec.trace_id,
                        # Tenant verificado del JWT (Fase 8, ADR-0046):
                        # el runner lo reenvía a retail-mcp como
                        # header X-Retail-Tenant y retail-mcp solo
                        # sirve a su propio tenant. Sin él, el tenant
                        # se perdía en el límite del sandbox y un
                        # tenant podía leer pedidos de otro.
                        "tenant": spec.tenant,
                    }
                ).encode("utf-8")
            env = sanitize_env_for_sandbox(
                dict(os.environ),
                egress_allowed=bool(spec.egress_allowlist),
                proxy=egress_proxy_from_env(),
            )
            env["SANDBOX_WORKDIR"] = workdir
            env.update(spec.credentials)  # valores SOLO en el entorno hijo
            logger.info(
                "sandbox fake run (NO es aislamiento real): "
                "tool=%s command=%s workdir=%s cpu=%s memory_mb=%s",
                spec.tool,
                redact(" ".join(argv), spec.credentials.values()),
                workdir,
                spec.cpu,
                spec.memory_mb,
            )
            try:
                returncode, stdout_b, stderr_b, timed_out = run_with_timeout(
                    argv,
                    input_data=payload,
                    timeout=spec.timeout_seconds,
                    env=env,
                    cwd=workdir,
                )
            except FileNotFoundError as exc:
                raise SandboxError(
                    f"fake sandbox could not start {argv[0]!r}: {exc}"
                ) from exc
            except OSError as exc:
                raise SandboxError(f"fake sandbox failed to start: {exc}") from exc
            duration = time.monotonic() - started
            return SandboxResult(
                exit_code=TIMEOUT_EXIT_CODE if timed_out else (returncode or 0),
                stdout=redact(
                    stdout_b.decode("utf-8", errors="replace"),
                    spec.credentials.values(),
                ),
                stderr=redact(
                    stderr_b.decode("utf-8", errors="replace"),
                    spec.credentials.values(),
                ),
                timed_out=timed_out,
                duration_seconds=duration,
            )
