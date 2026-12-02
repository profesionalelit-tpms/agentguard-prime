"""Sandbox de ejecución de AgentGuard Prime (Fase 4).

Contrato público del paquete ``gateway.sandbox``. El gateway reenvía
aquí cada llamada de herramienta aprobada y el sandbox la ejecuta en
un entorno efímero y desechable, en vez de en el proceso del gateway
o contra un servidor MCP por HTTP.

Runtimes:

- :class:`DockerRuntime` (``gateway.sandbox.docker_runtime``):
  un contenedor Docker por llamada, endurecido (sin root, solo
  lectura, sin red por defecto, seccomp por defecto, sin
  capabilities, límites de CPU/memoria/PIDs, gVisor opcional).
- :class:`FakeRuntime` (``gateway.sandbox.fake``): modelo en proceso
  del mismo contrato, SOLO para tests y laboratorio sin Docker.
  **NO es aislamiento real**: ejecuta el runner como subproceso
  local en un tempdir. Nunca usarlo como aislamiento de seguridad.

Reglas que cumplen ambos runtimes:

- Las credenciales del spec solo se inyectan como variables de
  entorno DENTRO del sandbox. Nunca van en el comando, en los logs
  ni en el resultado (ver ``gateway.sandbox.credentials.redact``).
- Egress solo si el spec lo pide y el destino está permitido
  (ver ``gateway.sandbox.egress``); por defecto no hay red.
- Seccomp: se usa el perfil por defecto de Docker
  (``--security-opt seccomp=default``). No se inventa ningún perfil
  propio (ADR-0011, pendiente resuelto así a propósito).

Variables de entorno (se leen en cada llamada, no en el import):

- ``AGENTGUARD_SANDBOX``: ``"0"`` desactiva el sandbox; cualquier
  otro valor o ausente lo activa (ver :func:`sandbox_enabled`).
- ``AGENTGUARD_SANDBOX_RUNTIME``: ``auto`` (por defecto), ``docker``
  o ``fake``.
- ``AGENTGUARD_SANDBOX_IMAGE``: imagen del sandbox
  (por defecto ``python:3.12-slim``).
- ``AGENTGUARD_SANDBOX_GVISOR``: ``"1"`` añade ``--runtime=runsc``.
  Si runsc no existe en el daemon, el run falla con un error claro;
  nunca hay fallback silencioso a runc.
- ``AGENTGUARD_SANDBOX_CPUS`` (0.5), ``AGENTGUARD_SANDBOX_MEMORY_MB``
  (256), ``AGENTGUARD_SANDBOX_TIMEOUT_SECONDS`` (10),
  ``AGENTGUARD_SANDBOX_PIDS`` (64): límites por defecto.
- ``AGENTGUARD_SANDBOX_EGRESS_ALLOWLIST``: hosts permitidos,
  separados por comas; es el techo que el runtime aplica sobre lo
  que pide el spec (ver ``egress.egress_blocked_reason``).
- ``AGENTGUARD_SANDBOX_EGRESS_PROXY``: URL del proxy controlado por
  el gateway; vacío (por defecto) = sin proxy.
"""

from __future__ import annotations

import json
import logging
import os
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Protocol

if TYPE_CHECKING:  # solo para anotaciones; evita import circular
    from gateway.sandbox.docker_runtime import DockerRuntime
    from gateway.sandbox.fake import FakeRuntime

logger = logging.getLogger("agentguard.sandbox")

__all__ = [
    "SandboxSpec",
    "SandboxResult",
    "SandboxError",
    "SandboxBlocked",
    "SandboxTimeout",
    "SandboxRuntime",
    "DockerRuntime",
    "FakeRuntime",
    "EgressPolicy",
    "redact",
    "get_runtime",
    "reset_runtime_cache",
    "sandbox_enabled",
    "DEFAULT_TIMEOUT_SECONDS",
    "DEFAULT_CPU",
    "DEFAULT_MEMORY_MB",
    "DEFAULT_PIDS_LIMIT",
]

DEFAULT_TIMEOUT_SECONDS = 10.0
DEFAULT_CPU = 0.5
DEFAULT_MEMORY_MB = 256
DEFAULT_PIDS_LIMIT = 64


def _env_float(name: str, default: float) -> float:
    """Float de entorno o el default si falta o no es válido."""
    raw = os.environ.get(name)
    if raw is None:
        return default
    try:
        value = float(raw)
    except ValueError:
        return default
    return value if value > 0 else default


def _env_int(name: str, default: int) -> int:
    """Int de entorno o el default si falta o no es válido."""
    raw = os.environ.get(name)
    if raw is None:
        return default
    try:
        value = int(raw)
    except ValueError:
        return default
    return value if value > 0 else default


class SandboxError(Exception):
    """Error genérico del sandbox (salida inválida, runtime no disponible...)."""


class SandboxBlocked(SandboxError):
    """Bloqueado por una regla del sandbox (escape, egress no permitido)."""


class SandboxTimeout(SandboxError):
    """La ejecución superó el timeout y fue matada."""


@dataclass
class SandboxSpec:
    """Una ejecución en el sandbox.

    Los límites (``timeout_seconds``, ``cpu``, ``memory_mb``) toman
    su valor por defecto de las variables de entorno
    ``AGENTGUARD_SANDBOX_TIMEOUT_SECONDS`` / ``_CPUS`` /
    ``_MEMORY_MB`` cuando el llamador no los fija explícitamente
    (es decir, cuando quedan en el default de aquí); un valor
    explícito distinto del default siempre manda.

    ``command`` es una extensión de laboratorio: si viene fijado
    (lista de argv, p. ej. ``["sleep", "30"]``), el runtime ejecuta
    ese comando genérico dentro del sandbox en vez de una
    herramienta. Lo usan los tests (p. ej. el de timeout); el
    gateway no lo usa para herramientas MCP.
    """

    tool: str
    arguments: dict
    tenant: str
    agent_id: str
    trace_id: str
    timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS
    cpu: float = DEFAULT_CPU
    memory_mb: int = DEFAULT_MEMORY_MB
    egress_allowlist: list[str] = field(default_factory=list)
    credentials: dict[str, str] = field(default_factory=dict)
    workdir: str = "/work"
    command: list[str] | None = None

    def __post_init__(self) -> None:
        if self.timeout_seconds == DEFAULT_TIMEOUT_SECONDS:
            self.timeout_seconds = _env_float(
                "AGENTGUARD_SANDBOX_TIMEOUT_SECONDS", DEFAULT_TIMEOUT_SECONDS
            )
        if self.cpu == DEFAULT_CPU:
            self.cpu = _env_float("AGENTGUARD_SANDBOX_CPUS", DEFAULT_CPU)
        if self.memory_mb == DEFAULT_MEMORY_MB:
            self.memory_mb = _env_int(
                "AGENTGUARD_SANDBOX_MEMORY_MB", DEFAULT_MEMORY_MB
            )
        if self.timeout_seconds <= 0:
            raise ValueError("timeout_seconds debe ser > 0")
        if self.cpu <= 0:
            raise ValueError("cpu debe ser > 0")
        if self.memory_mb <= 0:
            raise ValueError("memory_mb debe ser > 0")
        if self.command is not None:
            if isinstance(self.command, tuple):
                self.command = list(self.command)
            if (
                not self.command
                or not isinstance(self.command, list)
                or not all(isinstance(part, str) for part in self.command)
            ):
                raise ValueError("command debe ser una lista no vacía de textos")


@dataclass
class SandboxResult:
    """Resultado de una ejecución en el sandbox."""

    exit_code: int
    stdout: str
    stderr: str
    timed_out: bool
    duration_seconds: float
    blocked_reason: str | None = None

    def result_dict(self) -> dict:
        """El ``{"result": {...}}`` del stdout, o lanza SandboxError.

        - ``blocked_reason`` fijado -> :class:`SandboxBlocked`.
        - ``timed_out`` -> :class:`SandboxTimeout`.
        - stdout no es JSON, no trae ``"result"`` o trae
          ``{"error": {...}}`` -> :class:`SandboxError` con el
          mensaje (y código) del error.
        """
        if self.blocked_reason is not None:
            raise SandboxBlocked(self.blocked_reason)
        if self.timed_out:
            raise SandboxTimeout(
                f"sandbox timed out after {self.duration_seconds:.2f}s"
            )
        try:
            payload = json.loads(self.stdout)
        except (ValueError, TypeError) as exc:
            raise SandboxError(
                f"invalid sandbox output: stdout is not valid JSON: {exc}"
            ) from exc
        if not isinstance(payload, dict):
            raise SandboxError("invalid sandbox output: expected a JSON object")
        if "result" in payload:
            result = payload["result"]
            if not isinstance(result, dict):
                raise SandboxError(
                    "invalid sandbox output: 'result' must be an object"
                )
            return result
        if "error" in payload:
            error = payload["error"]
            if isinstance(error, dict):
                code = error.get("code", -32603)
                message = error.get("message", "sandbox error")
                raise SandboxError(f"sandbox error {code}: {message}")
            raise SandboxError(f"sandbox error: {error}")
        raise SandboxError("invalid sandbox output: missing 'result'")


class SandboxRuntime(Protocol):
    """Protocolo que cumple cualquier runtime del sandbox."""

    name: str

    def available(self) -> bool:
        """True si el runtime puede ejecutar en este entorno."""
        ...

    def run(self, spec: SandboxSpec) -> SandboxResult:
        """Ejecuta el spec y devuelve el resultado (no lanza por timeout)."""
        ...


def __getattr__(name: str):  # PEP 562: import perezoso, sin ciclos
    if name == "DockerRuntime":
        from gateway.sandbox.docker_runtime import DockerRuntime

        return DockerRuntime
    if name == "FakeRuntime":
        from gateway.sandbox.fake import FakeRuntime

        return FakeRuntime
    if name == "EgressPolicy":
        from gateway.sandbox.egress import EgressPolicy

        return EgressPolicy
    if name == "redact":
        from gateway.sandbox.credentials import redact

        return redact
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def sandbox_enabled() -> bool:
    """True salvo que ``AGENTGUARD_SANDBOX`` sea ``"0"`` (por defecto activado)."""
    return os.environ.get("AGENTGUARD_SANDBOX", "1") != "0"


_cached_runtime: SandboxRuntime | None = None


def get_runtime() -> SandboxRuntime:
    """Runtime según ``AGENTGUARD_SANDBOX_RUNTIME`` (con caché).

    - ``auto`` (por defecto): DockerRuntime si ``docker`` existe en
      PATH; si no, FakeRuntime con un warning en el log
      ("sandbox fake: NO es aislamiento real").
    - ``docker``: DockerRuntime; error si no hay docker.
    - ``fake``: FakeRuntime.
    - Otro valor: :class:`SandboxError`.
    """
    global _cached_runtime
    if _cached_runtime is not None:
        return _cached_runtime
    mode = (
        os.environ.get("AGENTGUARD_SANDBOX_RUNTIME", "auto") or "auto"
    ).strip().lower()
    if mode == "docker":
        from gateway.sandbox.docker_runtime import DockerRuntime

        runtime: SandboxRuntime = DockerRuntime()
        if not runtime.available():
            raise SandboxError(
                "AGENTGUARD_SANDBOX_RUNTIME=docker but 'docker' "
                "is not available in PATH"
            )
        _cached_runtime = runtime
    elif mode == "fake":
        from gateway.sandbox.fake import FakeRuntime

        # Igual que en `auto` sin docker: el modo explícito también
        # avisa (Fase 5, ADR-0032). Sin este warning, arrancar con
        # AGENTGUARD_SANDBOX_RUNTIME=fake no dejaba constancia en
        # el log de que no hay aislamiento real.
        logger.warning(
            "sandbox fake: NO es aislamiento real "
            "(AGENTGUARD_SANDBOX_RUNTIME=fake, usando FakeRuntime solo "
            "para laboratorio/tests)"
        )
        _cached_runtime = FakeRuntime()
    elif mode == "auto":
        from gateway.sandbox.docker_runtime import DockerRuntime
        from gateway.sandbox.fake import FakeRuntime

        docker = DockerRuntime()
        if docker.available():
            _cached_runtime = docker
        else:
            logger.warning(
                "sandbox fake: NO es aislamiento real "
                "(sin docker en PATH, usando FakeRuntime solo "
                "para laboratorio/tests)"
            )
            _cached_runtime = FakeRuntime()
    else:
        raise SandboxError(
            f"unknown AGENTGUARD_SANDBOX_RUNTIME={mode!r} "
            "(expected 'auto', 'docker' or 'fake')"
        )
    return _cached_runtime


def reset_runtime_cache() -> None:
    """Vacía la caché de :func:`get_runtime` (solo para tests)."""
    global _cached_runtime
    _cached_runtime = None
