"""Doble de pruebas del runtime del sandbox (gateway.sandbox).

Este módulo NO sustituye al paquete real ``gateway/sandbox/``: solo
aporta el doble que usan los tests de integración del gateway para
sustituir ``gateway.sandbox.get_runtime`` (vía monkeypatch) por un
runtime que ejecuta el mock-mcp en proceso y registra el payload
``tools/call`` en la misma lista que el transporte HTTP falso, de
modo que los conteos de llamadas existentes no cambian.

El doble usa las clases reales del contrato (``SandboxResult``,
``SandboxBlocked``, ``SandboxTimeout``, ``SandboxError``) importadas
de ``gateway.sandbox``, así que el gateway las reconoce con sus
``except``. El mock-mcp es async: el doble lo corre con
``asyncio.run``, que es seguro porque el gateway llama a ``run()``
en ``asyncio.to_thread`` (sin loop en ese hilo); no llamar al doble
directamente desde un hilo con un loop en marcha.
"""

from __future__ import annotations

import asyncio
import json

from gateway.sandbox import (
    SandboxBlocked,
    SandboxError,
    SandboxResult,
    SandboxTimeout,
)


class FakeSandboxRuntime:
    """Runtime falso: ejecuta el mock en proceso y registra el payload.

    Parámetros de fallo (solo para los tests de integración):
    - ``block_traversal``: ``read_file`` con ``..`` en el path lanza
      ``SandboxBlocked`` (como haría el runtime real ante un escape
      del workdir).
    - ``timeout_tools``: herramientas que lanzan ``SandboxTimeout``.
    - ``error_tools``: herramientas que lanzan ``SandboxError``.
    """

    name = "fake-test"

    def __init__(
        self,
        mock_mcp,
        calls: list[dict],
        *,
        block_traversal: bool = False,
        timeout_tools: tuple[str, ...] = (),
        error_tools: tuple[str, ...] = (),
    ):
        self.mock_mcp = mock_mcp
        self.calls = calls
        self.block_traversal = block_traversal
        self.timeout_tools = set(timeout_tools)
        self.error_tools = set(error_tools)
        self.specs: list = []

    def available(self) -> bool:
        return True

    def run(self, spec) -> SandboxResult:
        """Ejecuta el spec contra el mock en proceso."""
        self.specs.append(spec)
        payload = {
            "jsonrpc": "2.0",
            "id": spec.trace_id,
            "method": "tools/call",
            "params": {"name": spec.tool, "arguments": dict(spec.arguments)},
        }
        self.calls.append(payload)
        if spec.tool in self.timeout_tools:
            raise SandboxTimeout(
                f"sandbox timed out after {spec.timeout_seconds}s"
            )
        if spec.tool in self.error_tools:
            raise SandboxError(f"sandbox error en {spec.tool}")
        if (
            self.block_traversal
            and spec.tool == "read_file"
            and ".." in str(spec.arguments.get("path", ""))
        ):
            raise SandboxBlocked(
                f"path escapes sandbox workdir: "
                f"{spec.arguments.get('path')!r}"
            )
        response = asyncio.run(self.mock_mcp.mcp(payload))
        body = json.loads(response.body.decode("utf-8"))
        if "error" in body:
            # El mock devolvió un error JSON-RPC: el sandbox lo
            # refleja como salida {"error": ...} (el gateway lo
            # traduce a -32603 vía result_dict()).
            stdout = json.dumps({"error": body["error"]})
        else:
            stdout = json.dumps({"result": body["result"]})
        return SandboxResult(
            exit_code=0,
            stdout=stdout,
            stderr="",
            timed_out=False,
            duration_seconds=0.0,
        )


def patch_sandbox_runtime(monkeypatch, mock_mcp, calls: list[dict], **kwargs):
    """Sustituye ``gateway.sandbox.get_runtime`` por el doble.

    Devuelve el runtime falso (con ``.specs`` para inspeccionar los
    SandboxSpec que recibió el gateway).
    """
    runtime = FakeSandboxRuntime(mock_mcp, calls, **kwargs)
    monkeypatch.setattr("gateway.sandbox.get_runtime", lambda: runtime)
    return runtime
