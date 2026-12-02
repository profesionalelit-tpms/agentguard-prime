"""Test de regresión: el reenvío gateway -> mock por socket real.

Cubre el fallo encontrado en la integración de la Fase 2: el cliente
httpx del gateway leía las variables de proxy del entorno del host
(`NO_PROXY` con entradas IPv6 entre corchetes, `HTTP_PROXY` apuntando
a un proxy de salida) y fallaba al construirse, antes de enviar nada.
La llamada interna gateway -> mock nunca debe pasar por un proxy
(`trust_env=False` en ``gateway.main._post_to_mock``).

El mock se levanta de verdad con uvicorn en un hilo, en un puerto
efímero, y el gateway lo alcanza por socket con las variables de
proxy envenenadas.

CAMINO LEGACY (Fase 4): este test prueba el reenvío HTTP directo
gateway -> mock, así que fija ``AGENTGUARD_SANDBOX=0`` explícito.
Con el sandbox activo (por defecto) las llamadas ``tools/call`` ya
no salen por HTTP al mock: se ejecutan en su sandbox efímero (ver
``tests/test_sandbox_integration.py``). El pin-check (``tools/list``)
sigue por HTTP en ambos caminos.
"""

import socket
import threading
import time

import pytest
import uvicorn
from fastapi.testclient import TestClient

from gateway import idempotency, observe, rate_limit
from gateway.main import app

from tests.test_gateway import mock_mcp  # reutiliza el mock real

client = TestClient(app)


def _free_port() -> int:
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    return port


@pytest.fixture(scope="module")
def live_mock_port():
    """Levanta el mock-mcp real en un puerto efímero."""
    port = _free_port()
    config = uvicorn.Config(
        mock_mcp.app, host="127.0.0.1", port=port, log_level="error"
    )
    server = uvicorn.Server(config)
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    for _ in range(100):
        if server.started:
            break
        time.sleep(0.05)
    assert server.started, "el mock no arrancó"
    yield port
    server.should_exit = True
    thread.join(timeout=5)


@pytest.fixture(autouse=True)
def _reset_state():
    observe.clear_decisions()
    rate_limit.default_limiter.reset()
    idempotency.default_store.clear()
    yield
    observe.clear_decisions()
    rate_limit.default_limiter.reset()
    idempotency.default_store.clear()


def test_forward_real_socket_ignores_proxy_env(monkeypatch, live_mock_port):
    """Con NO_PROXY/HTTP_PROXY envenenados, tools/call llega al mock."""
    monkeypatch.setenv("MOCK_MCP_URL", f"http://127.0.0.1:{live_mock_port}")
    # Camino legacy: sandbox desactivado para probar el reenvío HTTP.
    monkeypatch.setenv("AGENTGUARD_SANDBOX", "0")
    # Variables que rompían la construcción del cliente httpx.
    monkeypatch.setenv("NO_PROXY", "[::1],localhost,127.0.0.1")
    monkeypatch.setenv("no_proxy", "[::1],localhost,127.0.0.1")
    monkeypatch.setenv("HTTP_PROXY", "http://proxy-inexistente:3128")
    monkeypatch.setenv("http_proxy", "http://proxy-inexistente:3128")
    monkeypatch.setenv("HTTPS_PROXY", "http://proxy-inexistente:3128")
    monkeypatch.setenv("ALL_PROXY", "http://proxy-inexistente:3128")

    token = client.post(
        "/auth/token",
        json={"agent_id": "agente-ventas", "tenant": "acme"},
    ).json()["access_token"]

    response = client.post(
        "/mcp",
        headers={
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/json",
            "Idempotency-Key": "socket-001",
        },
        json={
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": "echo", "arguments": {"text": "hola socket"}},
        },
    )
    assert response.status_code == 200, response.text
    assert "X-Trace-Id" in response.headers
    body = response.json()
    assert body["result"]["text"] == "hola socket"
