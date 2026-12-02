#!/usr/bin/env python3
"""Corrida de caos de laboratorio (Fase 9, ADR-0014).

Verifica con ejecuciones REALES (no con Toxiproxy real, que no
puede correr sin Docker: se usa el shim de chaos/lab_shim.py,
sustituto de laboratorio documentado como tal):

  1. latencia +500 ms en el cobro -> la saga completa (mas lenta).
  2. caida transitoria del cobro (1a conexion cortada) + reintento
     del cliente -> la saga completa y el cobro NO se duplica
     (idempotencia: 2 intentos TCP, 1 solo PAYMENT_RECEIVED).
  3. caida permanente del cobro -> la saga compensa (stock liberado,
     saga `compensated`, 0 cobros).
  4. fail-closed del gateway: con el mock-mcp caido tras el shim,
     tools/call devuelve error 502/-32603, nunca un exito inventado;
     y una herramienta no registrada se deniega (-32602) sin
     ejecutar nada.

El "cobro" es un servidor TCP falso (protocolo de linea
``CHARGE <order_id>`` -> ``OK``) al que el servicio `charge` de la
saga llama a traves del shim; el resto de pasos usa los servicios
reales de retail/ sobre un EventStore sqlite en tmp.

Uso:
  .venv/bin/python chaos/run_chaos_lab.py

Escribe el informe JSON en chaos/results/ y lo imprime.
"""

from __future__ import annotations

import asyncio
import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

import httpx

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO))

from chaos.lab_shim import TcpShim  # noqa: E402
from retail import EventStore, StockProjection, seed_store  # noqa: E402
from retail.bus import InMemoryBus  # noqa: E402
from retail.events import PAYMENT_RECEIVED, SAGA_COMPENSATED  # noqa: E402
from retail.saga import PaymentError, RetailSagaServices, SagaOrchestrator  # noqa: E402

PAYMENT_PORT = 18101
SHIM_PORT = 18102
MOCK_PORT = 18181
GW_PORT = 18180

ITEMS = [
    {"sku": "ARROZ-5KG", "qty": 2, "price_cents": 2850},
    {"sku": "ACEITE-1L", "qty": 1, "price_cents": 1200},
]


class FakePaymentServer:
    """Servidor TCP falso: `CHARGE <order_id>` -> `OK`. Cuenta intentos."""

    def __init__(self, port: int):
        self.port = port
        self.attempts = 0
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind(("127.0.0.1", port))
        self._sock.listen(16)
        self._sock.settimeout(0.5)
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._serve, daemon=True)

    def start(self) -> None:
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        self._thread.join(timeout=5)
        self._sock.close()

    def _serve(self) -> None:
        while not self._stop.is_set():
            try:
                conn, _ = self._sock.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            with conn:
                try:
                    data = conn.recv(1024)
                except OSError:
                    continue
                if data.startswith(b"CHARGE "):
                    self.attempts += 1
                    conn.sendall(b"OK\n")


def _charge_via_tcp(order: dict, *, retries: int = 3) -> None:
    """Llama al servidor de pago por TCP (a traves del shim).

    Reintenta hasta `retries` veces: un fallo transitorio de red no
    debe tumbar la saga si el cobro aun no se hizo.
    """
    last_exc: Exception | None = None
    for _ in range(retries):
        try:
            with socket.create_connection(("127.0.0.1", SHIM_PORT), timeout=5) as sock:
                sock.sendall(f"CHARGE {order['order_id']}\n".encode())
                reply = sock.recv(64)
            if reply.strip() == b"OK":
                return
            raise PaymentError(f"pago rechazado por el servidor: {reply!r}")
        except (OSError, PaymentError) as exc:
            last_exc = exc
            time.sleep(0.05)
    raise PaymentError(f"cobro no disponible tras {retries} intentos: {last_exc}")


def _run_one_saga(tmp: Path, order_id: str, *, charge_retries: int = 3) -> dict:
    """Una saga completa en el hilo que llama (la conexion sqlite es
    del hilo que la crea: todo — store, orquestador, run y cierre —
    ocurre aqui dentro, nunca repartido entre hilos)."""
    store, orch = _make_orchestrator(tmp)
    order = {"order_id": order_id, "tenant": "acme",
             "customer": "Cliente 1", "items": [dict(i) for i in ITEMS],
             "total_cents": 6900}
    stock_before = _stock_available(store, "ARROZ-5KG")
    t0 = time.monotonic()
    saga_id = orch.start(order)
    final = orch.run(saga_id)
    elapsed_ms = (time.monotonic() - t0) * 1000
    result = {
        "final_status": final["status"],
        "failed_step": final.get("failed_step"),
        "compensations_done": final.get("compensations_done"),
        "duration_ms": round(elapsed_ms, 1),
        "payment_received_events": _count(store, PAYMENT_RECEIVED),
        "compensated_events": _count(store, SAGA_COMPENSATED),
        "stock_arroz_before": stock_before,
        "stock_arroz_after": _stock_available(store, "ARROZ-5KG"),
    }
    store.close()
    return result


def _make_orchestrator(tmp: Path, *, charge_retries: int = 3):
    store = EventStore(tmp / "saga.db")
    seed_store(store)
    real = RetailSagaServices(store)

    def charge(order: dict) -> None:
        _charge_via_tcp(order, retries=charge_retries)
        real.charge(order)

    services = real.as_dict()
    services["charge"] = charge
    return store, SagaOrchestrator(store, InMemoryBus(), services)


def _count(store: EventStore, event_type: str) -> int:
    return sum(1 for e in store.all_events() if e.type == event_type)


def _stock_available(store: EventStore, sku: str) -> int | None:
    projection = StockProjection()
    projection.rebuild(store)
    level = projection.get(sku)
    return level["available"] if level else None


async def _wait_healthy(url: str, timeout: float = 30.0) -> None:
    deadline = time.monotonic() + timeout
    async with httpx.AsyncClient(timeout=5.0, trust_env=False) as client:
        while time.monotonic() < deadline:
            try:
                if (await client.get(f"{url}/health")).status_code == 200:
                    return
            except httpx.HTTPError:
                pass
            await asyncio.sleep(0.5)
    raise RuntimeError(f"sin /health en {url}")


async def _gateway_fail_closed() -> dict:
    """Experimento 4: gateway con el mock caido tras el shim."""
    tmp = Path(tempfile.mkdtemp(prefix="agentguard-chaos-gw-"))
    env = dict(os.environ)
    env.update(
        {
            "AGENTGUARD_SANDBOX": "0",
            "AGENTGUARD_LAB_ISSUER": "1",
            "AGENTGUARD_RATE_LIMIT_PER_MINUTE": "100000",
            "AGENTGUARD_TENANT_RATE_LIMIT_PER_MINUTE": "100000",
            "AGENTGUARD_AUDIT_DIR": str(tmp / "audit-data"),
            "AGENTGUARD_BILLING_DB_PATH": str(tmp / "billing-data" / "usage.db"),
            "MOCK_MCP_URL": f"http://127.0.0.1:{SHIM_PORT}",
            "RETAIL_MCP_URL": "http://127.0.0.1:9",
        }
    )
    py = str(REPO / ".venv" / "bin" / "python")
    mock = subprocess.Popen(
        [py, "-m", "uvicorn", "main:app", "--host", "127.0.0.1",
         "--port", str(MOCK_PORT), "--log-level", "warning"],
        cwd=str(REPO / "mock-mcp"), env=env,
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    gw = subprocess.Popen(
        [py, "-m", "uvicorn", "gateway.main:app", "--host", "127.0.0.1",
         "--port", str(GW_PORT), "--log-level", "warning"],
        cwd=str(REPO), env=env,
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    shim = TcpShim(SHIM_PORT, "127.0.0.1", MOCK_PORT)
    try:
        await shim.start()
        await _wait_healthy(f"http://127.0.0.1:{MOCK_PORT}")
        await _wait_healthy(f"http://127.0.0.1:{GW_PORT}")
        async with httpx.AsyncClient(timeout=30.0, trust_env=False) as client:
            token = (
                await client.post(
                    f"http://127.0.0.1:{GW_PORT}/auth/token",
                    json={"agent_id": "agente-ventas", "tenant": "acme"},
                )
            ).json()["access_token"]
            headers = {"Authorization": f"Bearer {token}"}

            def call(tool: str) -> dict:
                return client.post(
                    f"http://127.0.0.1:{GW_PORT}/mcp",
                    json={"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                          "params": {"name": tool, "arguments": {"text": "ping"}}},
                    headers=headers,
                )

            # (a) mock caido: debe fallar cerrado, sin exito inventado.
            shim.toxic = "drop"
            resp_down = await call("echo")
            down_body = resp_down.json()
            down_ok = (
                resp_down.status_code == 502
                and "error" in down_body
                and down_body["error"]["code"] == -32603
                and "result" not in down_body
            )
            # (b) herramienta no registrada: denegada sin ejecutar.
            resp_unreg = await call("delete_all")
            unreg_body = resp_unreg.json()
            unreg_ok = (
                "error" in unreg_body
                and unreg_body["error"]["code"] == -32602
                and "result" not in unreg_body
            )
            # (c) mock sano: el mismo camino funciona.
            shim.toxic = "pass"
            resp_up = await call("echo")
            up_ok = resp_up.json().get("result", {}).get("text") == "ping"
        return {
            "mock_down_returns_502_fail_closed": down_ok,
            "mock_down_status": resp_down.status_code,
            "mock_down_error_code": down_body.get("error", {}).get("code"),
            "unregistered_tool_denied_32602": unreg_ok,
            "mock_up_echo_ok": up_ok,
        }
    finally:
        await shim.stop()
        gw.terminate()
        mock.terminate()
        gw.wait(timeout=10)
        mock.wait(timeout=10)


async def main_async() -> dict:
    results: dict = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "tool": "chaos/run_chaos_lab.py (shim de laboratorio, NO Toxiproxy real)",
        "experiments": {},
    }
    payment = FakePaymentServer(PAYMENT_PORT)
    payment.start()
    shim = TcpShim(SHIM_PORT, "127.0.0.1", PAYMENT_PORT)
    await shim.start()
    try:
        # --- Exp. 1: latencia +500 ms en el cobro -------------------
        shim.toxic = "latency"
        shim.latency_ms = 500
        tmp = Path(tempfile.mkdtemp(prefix="agentguard-chaos-1-"))
        attempts_before = payment.attempts
        run = await asyncio.to_thread(_run_one_saga, tmp, "order-lat-1")
        results["experiments"]["latency_500ms"] = {
            **run,
            "payment_attempts_tcp": payment.attempts - attempts_before,
            "passed": run["final_status"] == "completed" and run["duration_ms"] >= 500,
        }

        # --- Exp. 2: caida transitoria + reintento ------------------
        shim.toxic = "pass"
        shim.drop_first_n = 1
        attempts_before = payment.attempts
        connections_before = shim.connections
        tmp = Path(tempfile.mkdtemp(prefix="agentguard-chaos-2-"))
        run = await asyncio.to_thread(_run_one_saga, tmp, "order-retry-1")
        results["experiments"]["transient_drop_with_retry"] = {
            **run,
            # Conexiones TCP totales (1 cortada por el shim + 1 que
            # llego al servidor) frente a intentos que el servidor
            # vio (1): el reintento del cliente funciono y el cobro
            # no se duplico (1 solo PAYMENT_RECEIVED).
            "tcp_connections_this_run": shim.connections - connections_before,
            "payment_server_attempts_this_run": payment.attempts - attempts_before,
            "passed": (
                run["final_status"] == "completed"
                and run["payment_received_events"] == 1
            ),
        }

        # --- Exp. 3: caida permanente del cobro -> compensa --------
        shim.toxic = "drop"
        shim.drop_first_n = 0
        tmp = Path(tempfile.mkdtemp(prefix="agentguard-chaos-3-"))
        run = await asyncio.to_thread(_run_one_saga, tmp, "order-down-1")
        results["experiments"]["permanent_drop_compensates"] = {
            **run,
            "passed": (
                run["final_status"] == "compensated"
                and run["payment_received_events"] == 0
                and run["stock_arroz_after"] == run["stock_arroz_before"]
            ),
        }

        # --- Exp. 4: fail-closed del gateway ------------------------
        # El shim del cobro ya no hace falta: se para antes de que
        # el experimento 4 levante su propio shim en el mismo puerto.
        await shim.stop()
        results["experiments"]["gateway_fail_closed"] = await _gateway_fail_closed()
        gw_exp = results["experiments"]["gateway_fail_closed"]
        gw_exp["passed"] = (
            gw_exp["mock_down_returns_502_fail_closed"]
            and gw_exp["unregistered_tool_denied_32602"]
            and gw_exp["mock_up_echo_ok"]
        )
    finally:
        await shim.stop()
        payment.stop()
    results["all_passed"] = all(
        exp.get("passed", False) for exp in results["experiments"].values()
    )
    return results


def main() -> int:
    report = asyncio.run(main_async())
    out_dir = REPO / "chaos" / "results"
    out_dir.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    out_path = out_dir / f"lab-chaos-{stamp}.json"
    out_path.write_text(json.dumps(report, indent=2))
    print(json.dumps(report, indent=2))
    print(f"\nInforme guardado en {out_path}")
    return 0 if report["all_passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
