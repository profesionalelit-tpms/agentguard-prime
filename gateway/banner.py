"""Banner de arranque del gateway (estilo Matrix, by Buendia).

Se imprime una sola vez al arrancar el gateway (lifespan de FastAPI),
en la terminal y en los logs de ``docker compose up``: el nombre en
ASCII art verde Matrix, la versión y la firma. No es un log
estructurado ni parte de la API: es la identidad visual del proyecto
al ejecutar, la misma del banner del README (``docs/banner-matrix.jpg``).
"""

from __future__ import annotations

_GREEN = "\033[1;32m"
_RESET = "\033[0m"

_ART = r"""
    _    ____ _____ _   _ _____ ____ _   _   _    ____  ____
   / \  / ___| ____| \ | |_   _/ ___| | | | / \  |  _ \|  _ \
  / _ \| |  _|  _| |  \| | | || |  _| | | |/ _ \ | |_) | | | |
 / ___ \ |_| | |___| |\  | | || |_| | |_| / ___ \|  _ <| |_| |
/_/   \_\____|_____|_| \_| |_| \____|\___/_/   \_\_| \_\____/

 ____  ____  ___ __  __ _____
|  _ \|  _ \|_ _|  \/  | ____|
| |_) | |_) || || |\/| |  _|
|  __/|  _ < | || |  | | |___
|_|   |_| \_\___|_|  |_|_____|
"""


def banner_text(version: str) -> str:
    """Texto del banner, con la versión y la firma."""
    lines = [
        _GREEN + _ART.strip("\n") + _RESET,
        _GREEN + "  Security control plane for AI agents" + _RESET,
        _GREEN + f"  v{version}  ·  by Buendia  ·  El guardián está activo." + _RESET,
    ]
    return "\n".join(lines)


def print_banner(version: str) -> None:
    """Imprime el banner en la terminal (arranque del gateway)."""
    print(banner_text(version), flush=True)
