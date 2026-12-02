#!/usr/bin/env python3
"""Harness de carga de laboratorio (Fase 9, ADR-0014).

Sustituto de laboratorio de ``load/gateway-load.js`` (k6): k6 no esta
instalado en este entorno y no hay Docker, asi que este script mide
lo mismo con httpx + asyncio del ``.venv`` y servidores uvicorn
reales (gateway + mock-mcp en procesos aparte, por socket, no en
proceso).

Escenarios:
  1. direct:  POST /mcp tools/call echo directamente al mock-mcp.
  2. gateway: POST /mcp tools/call echo a traves del gateway
              (auth + pin-check + politica + reenvio HTTP al mock,
              con AGENTGUARD_SANDBOX=0 porque el sandbox Docker no
              existe en este entorno).

Uso:
  .venv/bin/python load/harness.py [--requests 200] [--concurrency 10]

Escribe un JSON con los percentiles en load/results/ y lo imprime.
Los numeros son reales y honestos: si algo sale mal (errores,
timeouts), queda registrado en el informe, no se oculta.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import statistics
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path

import httpx

REPO = Path(__file__).resolve().parent.parent
MOCK_PORT = 18081
GW_PORT = 18000
MOCK_URL = f"http://127.0.0.1:{MOCK_PORT}"
GW_URL = f"http://127.0.0.1:{GW_PORT}"


def _percentile(values: list[float], pct: float) -> float:
    if not values:
        return float("nan")
    ordered = sorted(values)
    rank = (pct / 100) * (len(ordered) - 1)
    lo = int(rank)
    hi = min(lo + 1, len(ordered) - 1)
    frac = rank - lo
    return ordered[lo] * (1 - frac) + ordered[hi] * frac


def _summarize(name: str, latencies_ms: list[float], errors: list[str]) -> dict:
    total = len(latencies_ms) + len(errors)
    return {
        "scenario": name,
        "requests": total,
        "ok": len(latencies_ms),
        "errors": len(errors),
        "error_rate": (len(errors) / total) if total else 0.0,
        "error_samples": errors[:5],
        "latency_ms": {
            "mean": round(statistics.mean(latencies_ms), 2) if latencies_ms else None,
            "p50": round(_percentile(latencies_ms, 50), 2) if latencies_ms else None,
            "p95": round(_percentile(latencies_ms, 95), 2) if latencies_ms else None,
            "p99": round(_percentile(latencies_ms, 99), 2) if latencies_ms else None,
            "min": round(min(latencies_ms), 2) if latencies_ms else None,
            "max": round(max(latencies_ms), 2) if latencies_ms else None,
        },
    }


async def _wait_healthy(url: str, timeout: float = 30.0) -> None:
    deadline = time.monotonic() + timeout
    async with httpx.AsyncClient(timeout=5.0, trust_env=False) as client:
        while time.monotonic() < deadline:
            try:
                resp = await client.get(f"{url}/health")
                if resp.status_code == 200:
                    return
            except httpx.HTTPError:
                pass
            await asyncio.sleep(0.5)
    raise RuntimeError(f"sin /health en {url} tras {timeout}s")


async def _run_scenario(
    client: httpx.AsyncClient,
    url: str,
    token: str | None,
    n: int,
    concurrency: int,
) -> tuple[list[float], list[str]]:
    latencies: list[float] = []
    errors: list[str] = []
    sem = asyncio.Semaphore(concurrency)

    async def one(i: int) -> None:
        headers = {"Content-Type": "application/json"}
        if token:
            headers["Authorization"] = f"Bearer {token}"
        payload = {
            "jsonrpc": "2.0",
            "id": i,
            "method": "tools/call",
            "params": {"name": "echo", "arguments": {"text": "ping"}},
        }
        async with sem:
            start = time.perf_counter()
            try:
                resp = await client.post(f"{url}/mcp", json=payload, headers=headers)
                elapsed_ms = (time.perf_counter() - start) * 1000
                body = resp.json()
                if resp.status_code == 200 and body.get("result", {}).get("text") == "ping":
                    latencies.append(elapsed_ms)
                else:
                    errors.append(f"HTTP {resp.status_code}: {str(body)[:120]}")
            except Exception as exc:  # noqa: BLE001 - registrar y seguir
                errors.append(f"{type(exc).__name__}: {exc}")

    await asyncio.gather(*(one(i) for i in range(n)))
    return latencies, errors


async def main_async(n: int, concurrency: int) -> dict:
    async with httpx.AsyncClient(timeout=30.0, trust_env=False) as client:
        await _wait_healthy(MOCK_URL)
        await _wait_healthy(GW_URL)
        token_resp = await client.post(
            f"{GW_URL}/auth/token",
            json={"agent_id": "agente-ventas", "tenant": "acme"},
        )
        assert token_resp.status_code == 200, token_resp.text
        token = token_resp.json()["access_token"]

        t0 = time.monotonic()
        direct_lat, direct_err = await _run_scenario(client, MOCK_URL, None, n, concurrency)
        direct_secs = time.monotonic() - t0
        t0 = time.monotonic()
        gw_lat, gw_err = await _run_scenario(client, GW_URL, token, n, concurrency)
        gw_secs = time.monotonic() - t0

    direct = _summarize("direct", direct_lat, direct_err)
    gateway = _summarize("gateway", gw_lat, gw_err)
    direct["rps"] = round(n / direct_secs, 1)
    gateway["rps"] = round(n / gw_secs, 1)
    overhead = None
    if gateway["latency_ms"]["p95"] is not None and direct["latency_ms"]["p95"] is not None:
        overhead = round(gateway["latency_ms"]["p95"] - direct["latency_ms"]["p95"], 2)
    return {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "tool": "load/harness.py (httpx+asyncio, sustituto de laboratorio de k6)",
        "environment": {
            "sandbox": "AGENTGUARD_SANDBOX=0 (sin Docker en el laboratorio)",
            "gateway": GW_URL,
            "mock_mcp": MOCK_URL,
            "requests_per_scenario": n,
            "concurrency": concurrency,
        },
        "scenarios": [direct, gateway],
        "gateway_overhead_ms_p95": overhead,
        "slo_gateway_p95_lt_200ms": (
            gateway["latency_ms"]["p95"] < 200 if gateway["latency_ms"]["p95"] is not None else False
        ),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--requests", type=int, default=200)
    parser.add_argument("--concurrency", type=int, default=10)
    args = parser.parse_args()

    tmp = Path(tempfile.mkdtemp(prefix="agentguard-load-"))
    env = dict(os.environ)
    env.update(
        {
            "AGENTGUARD_SANDBOX": "0",
            "AGENTGUARD_LAB_ISSUER": "1",
            "AGENTGUARD_RATE_LIMIT_PER_MINUTE": "100000",
            "AGENTGUARD_TENANT_RATE_LIMIT_PER_MINUTE": "100000",
            "AGENTGUARD_AUDIT_DIR": str(tmp / "audit-data"),
            "AGENTGUARD_BILLING_DB_PATH": str(tmp / "billing-data" / "usage.db"),
            "MOCK_MCP_URL": MOCK_URL,
        }
    )
    venv_python = str(REPO / ".venv" / "bin" / "python")
    mock_proc = subprocess.Popen(
        [venv_python, "-m", "uvicorn", "main:app", "--host", "127.0.0.1",
         "--port", str(MOCK_PORT), "--log-level", "warning"],
        cwd=str(REPO / "mock-mcp"), env=env,
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    gw_proc = subprocess.Popen(
        [venv_python, "-m", "uvicorn", "gateway.main:app", "--host", "127.0.0.1",
         "--port", str(GW_PORT), "--log-level", "warning"],
        cwd=str(REPO), env=env,
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    try:
        report = asyncio.run(main_async(args.requests, args.concurrency))
    finally:
        gw_proc.terminate()
        mock_proc.terminate()
        gw_proc.wait(timeout=10)
        mock_proc.wait(timeout=10)
    out_dir = REPO / "load" / "results"
    out_dir.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    out_path = out_dir / f"lab-load-{stamp}.json"
    out_path.write_text(json.dumps(report, indent=2))
    print(json.dumps(report, indent=2))
    print(f"\nInforme guardado en {out_path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
