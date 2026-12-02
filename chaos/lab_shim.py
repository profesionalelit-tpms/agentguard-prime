#!/usr/bin/env python3
"""Proxy TCP shim de laboratorio (Fase 9, ADR-0014).

SUSTITUTO DE LABORATORIO de Toxiproxy, no Toxiproxy real: sin
Docker no puede correr el binario de Toxiproxy, asi que este shim
de Python stdlib (asyncio) inyecta latencia y fallos de forma
equivalente en un proxy TCP entre un cliente y un upstream.

Toxics:
  - pass:     reenvia sin tocar nada.
  - latency:  retarda cada sentido en ``latency_ms`` (+ jitter).
  - drop:     acepta la conexion y la cierra de inmediato (el
              upstream parece caido).
  - blackhole: acepta la conexion y no responde nunca (prueba los
               timeouts del cliente).

Uso como libreria (lo usa chaos/run_chaos_lab.py):
    shim = TcpShim(listen_port=18091, upstream_host="127.0.0.1",
                   upstream_port=18081)
    await shim.start()
    shim.toxic = "latency"; shim.latency_ms = 500
    ...
    await shim.stop()

Uso manual:
    python chaos/lab_shim.py --listen 18091 --upstream 127.0.0.1:18081 \\
        --toxic latency --latency-ms 500
"""

from __future__ import annotations

import argparse
import asyncio
import random


class TcpShim:
    """Proxy TCP asyncio con un toxic global conmutable en caliente."""

    def __init__(self, listen_port: int, upstream_host: str, upstream_port: int):
        self.listen_port = listen_port
        self.upstream_host = upstream_host
        self.upstream_port = upstream_port
        self.toxic: str = "pass"
        self.latency_ms: int = 500
        self.jitter_ms: int = 50
        # Fallo transitorio: las N primeras conexiones se cierran y
        # las siguientes pasan. Sirve para probar reintentos.
        self.drop_first_n: int = 0
        self.connections: int = 0
        self.bytes_forwarded: int = 0
        self._server: asyncio.AbstractServer | None = None

    async def start(self) -> None:
        self._server = await asyncio.start_server(
            self._handle, "127.0.0.1", self.listen_port
        )

    async def stop(self) -> None:
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()
            self._server = None

    async def _handle(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        self.connections += 1
        if self.drop_first_n > 0:
            self.drop_first_n -= 1
            writer.close()
            await writer.wait_closed()
            return
        if self.toxic == "drop":
            writer.close()
            await writer.wait_closed()
            return
        if self.toxic == "blackhole":
            # Aceptar y no hacer nada: el cliente agota su timeout.
            await asyncio.sleep(3600)
            return
        try:
            upstream_reader, upstream_writer = await asyncio.open_connection(
                self.upstream_host, self.upstream_port
            )
        except OSError:
            writer.close()
            await writer.wait_closed()
            return
        delay = 0.0
        if self.toxic == "latency":
            delay = (self.latency_ms + random.uniform(-self.jitter_ms, self.jitter_ms)) / 1000
            delay = max(0.0, delay)
        await asyncio.gather(
            self._pump(reader, upstream_writer, delay),
            self._pump(upstream_reader, writer, delay),
        )

    async def _pump(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        delay: float,
    ) -> None:
        try:
            while True:
                chunk = await reader.read(65536)
                if not chunk:
                    break
                if delay:
                    await asyncio.sleep(delay)
                self.bytes_forwarded += len(chunk)
                writer.write(chunk)
                await writer.drain()
        except (ConnectionResetError, BrokenPipeError, asyncio.IncompleteRead):
            pass
        finally:
            try:
                writer.close()
            except Exception:
                pass


async def _main_async(args: argparse.Namespace) -> None:
    host, port = args.upstream.rsplit(":", 1)
    shim = TcpShim(args.listen, host, int(port))
    shim.toxic = args.toxic
    shim.latency_ms = args.latency_ms
    await shim.start()
    print(
        f"shim escuchando en 127.0.0.1:{args.listen} -> {args.upstream} "
        f"[toxic={args.toxic} latency_ms={args.latency_ms}] (Ctrl-C para parar)"
    )
    try:
        await asyncio.sleep(3600 * 24)
    except asyncio.CancelledError:
        pass
    finally:
        await shim.stop()


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--listen", type=int, required=True)
    parser.add_argument("--upstream", required=True, help="host:puerto")
    parser.add_argument(
        "--toxic", default="pass", choices=["pass", "latency", "drop", "blackhole"]
    )
    parser.add_argument("--latency-ms", type=int, default=500)
    args = parser.parse_args()
    asyncio.run(_main_async(args))


if __name__ == "__main__":
    main()
