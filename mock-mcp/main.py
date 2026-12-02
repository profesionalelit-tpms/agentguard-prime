"""Mock MCP tool server (stub de desarrollo).

Simula un servidor de herramientas MCP mínimo para probar el gateway
sin depender de un servidor real. En fases posteriores el gateway
reenviará aquí las llamadas autorizadas y este stub será sustituido
por servidores MCP reales.

Endpoints:
- GET  /health     -> {"status": "ok"}
- POST /mcp        -> responde a tools/list con las herramientas falsas
                      disponibles y a tools/call con resultados
                      simulados; método desconocido -> error -32601,
                      herramienta desconocida -> error -32602.
"""

import os

from fastapi import FastAPI
from fastapi.responses import JSONResponse

APP_NAME = "agentguard-prime-mock-mcp"
APP_VERSION = os.environ.get("AGENTGUARD_VERSION", "0.1.0")

app = FastAPI(title=APP_NAME, version=APP_VERSION)

# Herramientas falsas: solo existen para que el gateway tenga algo que
# listar y autorizar en las pruebas de integración de fases posteriores.
TOOLS = [
    {
        "name": "echo",
        "description": "Devuelve el texto recibido. Solo para pruebas.",
        "inputSchema": {
            "type": "object",
            "properties": {"text": {"type": "string"}},
        },
    },
    {
        "name": "read_file",
        "description": "Lee un archivo (simulado). Herramienta sensible.",
        "inputSchema": {
            "type": "object",
            "properties": {"path": {"type": "string"}},
        },
    },
]


@app.get("/health")
def health() -> dict:
    return {"status": "ok"}


@app.post("/mcp")
async def mcp(payload: dict) -> JSONResponse:
    """Mini endpoint JSON-RPC: tools/list y tools/call (simulados)."""
    method = payload.get("method")
    request_id = payload.get("id")

    if method == "tools/list":
        return JSONResponse(
            {
                "jsonrpc": "2.0",
                "id": request_id,
                "result": {"tools": TOOLS},
            }
        )

    if method == "tools/call":
        params = payload.get("params") or {}
        name = params.get("name") if isinstance(params, dict) else None
        arguments = params.get("arguments") or {}

        if name == "echo":
            return JSONResponse(
                {
                    "jsonrpc": "2.0",
                    "id": request_id,
                    "result": {"text": arguments.get("text", "")},
                }
            )
        if name == "read_file":
            path = arguments.get("path", "")
            return JSONResponse(
                {
                    "jsonrpc": "2.0",
                    "id": request_id,
                    "result": {
                        "path": path,
                        "content": f"contenido simulado de {path} (mock)",
                    },
                }
            )
        return JSONResponse(
            {
                "jsonrpc": "2.0",
                "id": request_id,
                "error": {"code": -32602, "message": f"Unknown tool: {name}"},
            },
            status_code=200,
        )

    return JSONResponse(
        {
            "jsonrpc": "2.0",
            "id": request_id,
            "error": {"code": -32601, "message": "Method not found"},
        },
        status_code=200,
    )
