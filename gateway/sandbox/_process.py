"""Subproceso con timeout real, compartido por los runtimes (Fase 4).

Solo librería estándar. Mata el grupo de procesos entero al
cumplirse el timeout (``start_new_session=True`` + ``killpg``),
para que no queden nietos vivos: un ``sleep 30`` con timeout 1
muere de verdad, no solo se abandona.
"""

from __future__ import annotations

import os
import signal
import subprocess
from collections.abc import Callable


def run_with_timeout(
    argv: list[str],
    *,
    input_data: bytes | None = None,
    timeout: float,
    env: dict[str, str] | None = None,
    cwd: str | None = None,
    on_timeout: Callable[[], None] | None = None,
) -> tuple[int | None, bytes, bytes, bool]:
    """Ejecuta ``argv`` con timeout.

    Devuelve ``(returncode, stdout, stderr, timed_out)``. Al
    cumplirse el timeout se llama a ``on_timeout`` (p. ej. para
    hacer ``docker kill`` del contenedor) y después se mata el
    grupo de procesos entero; ``returncode`` es entonces el del
    proceso tras ser matado (normalmente -9) y ``timed_out`` True.

    Lanza ``FileNotFoundError`` si el ejecutable no existe y
    ``OSError`` si el proceso no se puede arrancar: quien llama
    los convierte en :class:`SandboxError`.
    """
    proc = subprocess.Popen(
        argv,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=env,
        cwd=cwd,
        start_new_session=True,
    )
    try:
        stdout, stderr = proc.communicate(input=input_data, timeout=timeout)
        return proc.returncode, stdout, stderr, False
    except subprocess.TimeoutExpired:
        if on_timeout is not None:
            try:
                on_timeout()
            except Exception:  # noqa: BLE001 - matar es lo que importa
                pass
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError, OSError):
            try:
                proc.kill()
            except OSError:
                pass
        try:
            stdout, stderr = proc.communicate(timeout=5)
        except Exception:  # noqa: BLE001 - devolver lo que haya
            stdout, stderr = b"", b""
        return proc.returncode, stdout, stderr, True
