"""Programa que corre DENTRO del sandbox (Fase 4).

Se ejecuta como ``python /runner/runner.py`` dentro del contenedor
(montado solo lectura en ``/runner/runner.py``) o como subproceso
local por :class:`FakeRuntime`. Solo librería estándar y sin imports
del paquete ``gateway``: el archivo viaja solo al sandbox.

Protocolo por stdin/stdout (JSON, una línea de objetos):

- Entrada: ``{"tool": str, "arguments": dict, "trace_id": str,
  "tenant": str}``. El ``tenant`` es el verificado del JWT por el
  gateway (Fase 8, ADR-0046): el runner lo reenvía a retail-mcp
  como header ``X-Retail-Tenant`` y retail-mcp resuelve el store
  de ese tenant (Fase 9, ADR-0048: un store por tenant). Sin tenant
  (o vacío) las herramientas retail no se ejecutan: fail-closed,
  sin llamar a retail-mcp.
- Salida: ``{"result": {...}}`` o
  ``{"error": {"code": int, "message": str}}`` (códigos JSON-RPC).

Herramientas del lab:

- ``echo``: devuelve ``{"text": ...}`` (mismo formato que mock-mcp).
- ``read_file``: devuelve ``{"path": ..., "content": ...}`` con el
  mismo formato que mock-mcp:
  ``"contenido simulado de <path> (mock)"`` cuando el archivo no
  existe dentro del workdir; si existe de verdad, su contenido real.
- Herramientas retail (``crear_pedido``, ``consultar_stock``,
  ``consultar_pedido``, ``enviar_pedido``): se reenvían por HTTP a
  retail-mcp (``RETAIL_MCP_URL``, por defecto
  ``http://127.0.0.1:8082``) con el header
  ``X-Retail-Internal-Token`` tomado de la variable de entorno
  ``RETAIL_INTERNAL_TOKEN`` (que el gateway inyecta en el sandbox
  como credencial) y el header ``X-Retail-Tenant`` con el tenant
  del payload del sandbox (el verificado del JWT; Fase 8,
  ADR-0046). retail-mcp sirve un store por tenant (Fase 9,
  ADR-0048) y rechaza con 401 un header ausente o con un nombre de
  tenant inválido. Fase 9 (ADR-0049): el
  ``trace_id`` del payload viaja además como header W3C
  ``traceparent`` para que la traza del gateway continúe en
  retail-mcp con el mismo trace-id. El proxy, si lo hay en el entorno
  (``HTTP_PROXY``/``HTTPS_PROXY``), lo aplica urllib por defecto;
  sin variables de proxy, directo. La respuesta de retail-mcp se
  devuelve tal cual (``result`` o ``error``).

Jail de rutas: el workdir es ``SANDBOX_WORKDIR`` (por defecto
``/work``). Un path absoluto se mapea dentro del workdir quitando
la ``/`` inicial (``/tmp/notas.txt`` -> ``/work/tmp/notas.txt``);
un path relativo se resuelve dentro del workdir. Cualquier ``..``
(o enlace simbólico) que escape del workdir se bloquea con el
error JSON-RPC -32602. Herramienta desconocida -> error -32602.
"""

from __future__ import annotations

import json
import os
import re
import secrets
import sys
import urllib.error
import urllib.request
from pathlib import Path

RPC_PARSE_ERROR = -32700
RPC_INVALID_PARAMS = -32602
RPC_INTERNAL_ERROR = -32603

DEFAULT_WORKDIR = "/work"

# Herramientas que se ejecutan en retail-mcp, no en local.
RETAIL_TOOLS = frozenset(
    {"crear_pedido", "consultar_stock", "consultar_pedido", "enviar_pedido"}
)

DEFAULT_RETAIL_MCP_URL = "http://127.0.0.1:8082"


def _retail_mcp_url() -> str:
    """URL base de retail-mcp (entorno o default local)."""
    return (os.environ.get("RETAIL_MCP_URL") or DEFAULT_RETAIL_MCP_URL).rstrip("/")


def _traceparent_for(trace_id: str | None) -> str | None:
    """Header W3C traceparent para el trace-id del payload, o None.

    El runner viaja solo al sandbox (solo librería estándar, sin
    OTel): construye el header a mano con el trace-id que el
    gateway ya puso en el payload y un span-id aleatorio. Así la
    traza del gateway continúa en retail-mcp con el MISMO trace-id
    (Fase 9, ADR-0049). Sin trace-id válido no se envía nada: la
    llamada sigue igual, solo sin traza enlazada.
    """
    if not isinstance(trace_id, str):
        return None
    trace_id = trace_id.strip().lower()
    if not re.fullmatch(r"[0-9a-f]{32}", trace_id) or trace_id == "0" * 32:
        return None
    return f"00-{trace_id}-{secrets.token_hex(8)}-01"


def _call_retail_mcp(
    tool: str, arguments: dict, tenant: str | None, trace_id: str | None = None
) -> dict:
    """Reenvía un tools/call a retail-mcp y devuelve su respuesta tal cual.

    POST JSON-RPC a ``{RETAIL_MCP_URL}/mcp`` con el header
    ``X-Retail-Internal-Token`` desde el entorno (el gateway lo
    inyecta como credencial del sandbox) y ``X-Retail-Tenant`` con
    el tenant del payload del sandbox (el verificado del JWT por el
    gateway; Fase 8, ADR-0046). Sin tenant no se llama: fail-closed
    (-32603), porque retail-mcp no podría saber a qué tenant sirve
    y serviría al suyo por defecto. urllib aplica las
    variables de proxy del entorno si existen (``HTTP_PROXY`` /
    ``HTTPS_PROXY`` con su ``NO_PROXY``) y si no, conecta directo.
    Devuelve ``{"result": ...}`` o ``{"error": ...}`` de retail-mcp
    sin tocarlos; un fallo HTTP con cuerpo JSON-RPC reenvía ese
    error tal cual (Fase 9: el 401 de retail-mcp llega al gateway
    como -32001 y se traduce a 403 limpio, no a -32603); un fallo
    HTTP sin cuerpo legible o de red es -32603 (el gateway lo
    traduce a "Sandbox error").
    """
    if not tenant or not isinstance(tenant, str):
        return _error(
            RPC_INTERNAL_ERROR,
            "retail-mcp: falta el tenant en el payload del sandbox",
        )
    payload = {
        "jsonrpc": "2.0",
        "id": "sandbox",
        "method": "tools/call",
        "params": {"name": tool, "arguments": arguments},
    }
    headers = {
        "Content-Type": "application/json",
        "X-Retail-Internal-Token": os.environ.get(
            "RETAIL_INTERNAL_TOKEN", ""
        ),
        "X-Retail-Tenant": tenant,
    }
    # Propagación de la traza (Fase 9): el trace-id del payload
    # viaja como traceparent W3C para que retail-mcp se sume a la
    # misma traza que el gateway (mismo trace-id de punta a punta).
    traceparent = _traceparent_for(trace_id)
    if traceparent is not None:
        headers["traceparent"] = traceparent
    request = urllib.request.Request(
        f"{_retail_mcp_url()}/mcp",
        data=json.dumps(payload).encode("utf-8"),
        headers=headers,
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=10) as response:
            data = json.loads(response.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        # retail-mcp responde con un error JSON-RPC (p. ej. 401 con
        # -32001 "unauthorized: X-Retail-Tenant ..."): se reenvía
        # TAL CUAL, sin reescribirlo a -32603, para que el gateway
        # distinga una denegación de acceso (403 limpio, Fase 9)
        # de un fallo interno del sandbox. Si el cuerpo no es un
        # error JSON-RPC legible, -32603 como antes.
        try:
            data = json.loads(exc.read().decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            data = None
        if isinstance(data, dict) and isinstance(data.get("error"), dict):
            return {"error": data["error"]}
        return _error(
            RPC_INTERNAL_ERROR, f"retail-mcp HTTP {exc.code}"
        )
    except (urllib.error.URLError, OSError, ValueError) as exc:
        return _error(
            RPC_INTERNAL_ERROR, f"retail-mcp no disponible: {exc}"
        )
    if isinstance(data, dict) and "result" in data:
        return {"result": data["result"]}
    if isinstance(data, dict) and "error" in data:
        error = data["error"]
        if isinstance(error, dict):
            return {"error": error}
    return _error(
        RPC_INTERNAL_ERROR, "retail-mcp devolvió una respuesta inválida"
    )


def _error(code: int, message: str) -> dict:
    """Respuesta de error JSON-RPC."""
    return {"error": {"code": code, "message": message}}


def resolve_sandbox_path(workdir: str, requested: str) -> Path:
    """Mapea un path pedido a un path dentro del workdir.

    - Absoluto (``/tmp/notas.txt``): se quita la ``/`` inicial y se
      cuelga del workdir (``<workdir>/tmp/notas.txt``).
    - Relativo (``notas.txt``, ``sub/nota.txt``): dentro del workdir.
    - Si el resultado (tras normalizar ``..`` y resolver enlaces
      simbólicos) escapa del workdir, lanza ``ValueError``.
    """
    if not isinstance(requested, str) or not requested:
        raise ValueError("missing path")
    base = Path(workdir).resolve()
    if os.path.isabs(requested):
        target = (base / requested.lstrip("/")).resolve()
    else:
        target = (base / requested).resolve()
    if target != base and base not in target.parents:
        raise ValueError(f"path escapes sandbox workdir: {requested!r}")
    return target


def handle_call(payload: object) -> dict:
    """Ejecuta una llamada y devuelve ``{"result": ...}`` o ``{"error": ...}``."""
    if not isinstance(payload, dict):
        return _error(RPC_INVALID_PARAMS, "invalid request: expected a JSON object")
    tool = payload.get("tool")
    arguments = payload.get("arguments") or {}
    if not isinstance(arguments, dict):
        return _error(RPC_INVALID_PARAMS, "invalid arguments: expected an object")

    if tool == "echo":
        return {"result": {"text": arguments.get("text", "")}}

    if tool in RETAIL_TOOLS:
        return _call_retail_mcp(
            tool, arguments, payload.get("tenant"), payload.get("trace_id")
        )

    if tool == "read_file":
        path = arguments.get("path", "")
        if not isinstance(path, str) or not path:
            return _error(
                RPC_INVALID_PARAMS, "read_file requires a string 'path'"
            )
        workdir = os.environ.get("SANDBOX_WORKDIR", DEFAULT_WORKDIR)
        try:
            target = resolve_sandbox_path(workdir, path)
        except ValueError as exc:
            return _error(RPC_INVALID_PARAMS, str(exc))
        if target.is_dir():
            return _error(RPC_INVALID_PARAMS, f"path is a directory: {path!r}")
        if target.is_file():
            try:
                content = target.read_text(encoding="utf-8", errors="replace")
            except OSError as exc:
                return _error(
                    RPC_INTERNAL_ERROR, f"cannot read {path!r}: {exc}"
                )
            return {"result": {"path": path, "content": content}}
        # El archivo no existe dentro del workdir: contenido simulado,
        # mismo formato que mock-mcp.
        return {
            "result": {
                "path": path,
                "content": f"contenido simulado de {path} (mock)",
            }
        }

    return _error(RPC_INVALID_PARAMS, f"Unknown tool: {tool}")


def main() -> int:
    """Lee el JSON por stdin, ejecuta y escribe el JSON por stdout."""
    try:
        raw = sys.stdin.read()
    except OSError as exc:
        print(json.dumps(_error(RPC_INTERNAL_ERROR, f"cannot read stdin: {exc}")))
        return 1
    try:
        payload = json.loads(raw) if raw.strip() else {}
    except ValueError:
        print(json.dumps(_error(RPC_PARSE_ERROR, "Parse error")))
        return 0
    try:
        response = handle_call(payload)
    except Exception as exc:  # noqa: BLE001 - el runner nunca debe morir sin JSON
        print(
            json.dumps(
                _error(RPC_INTERNAL_ERROR, f"internal runner error: {exc}")
            )
        )
        return 1
    print(json.dumps(response))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
