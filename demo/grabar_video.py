#!/usr/bin/env python3
"""Graba la demo end-to-end en vídeo (Fase 12).

No hay servidor X en este entorno, así que no se graba la pantalla:
el guion ejecuta la demo REAL (``demo/demo.py``), guarda su salida
tal cual en ``demo/transcripcion.txt`` y genera los fotogramas a
partir de esa transcripción (terminal con la salida real, sin texto
inventado), que luego ensambla con ffmpeg en ``demo/demo.mp4``.

Uso:
    python3 demo/grabar_video.py

Salida:
    demo/transcripcion.txt   salida completa y real de demo.py
    demo/demo.mp4            vídeo 1280x720 (H.264), ~30 s
    demo/frames/             fotogramas PNG intermedios (se pueden borrar)

Si la demo falla en vivo, el vídeo muestra el fallo igualmente y
este guion sale con código 1: el vídeo nunca esconde errores.
"""

from __future__ import annotations

import shutil
import subprocess
import sys
import textwrap
from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

REPO = Path(__file__).resolve().parents[1]
DEMO = REPO / "demo"
PYTHON = REPO / ".venv" / "bin" / "python"
if not PYTHON.exists():
    PYTHON = Path(sys.executable)

TRANSCRIPCION = DEMO / "transcripcion.txt"
VIDEO = DEMO / "demo.mp4"
FRAMES_DIR = DEMO / "frames"

ANCHO, ALTO = 1280, 720
FONDO = (30, 30, 46)        # terminal oscuro
CABECERA = (24, 24, 37)
TEXTO = (205, 214, 244)
TENUE = (148, 163, 184)
VERDE = (166, 227, 161)
AMARILLO = (249, 226, 175)
CIAN = (137, 220, 235)
ROJO = (243, 139, 168)
ACENTO = (203, 166, 247)

FUENTE = "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf"
FUENTE_NEGRITA = "/usr/share/fonts/truetype/dejavu/DejaVuSansMono-Bold.ttf"
TAM_FUENTE = 19
INTERLINEADO = 25
MARGEN_X = 28
MARGEN_Y = 62
LINEAS_POR_FOTOGRAMA = 24
ANCHO_TEXTO = 102  # caracteres por línea (fuente 19 en 1280 px)

# Duraciones en fotogramas a 2 fps (1 fotograma = 0,5 s).
DUR_TITULO = 4    # 2 s
DUR_CONTENIDO = 6  # 3 s por pantalla de terminal
DUR_FINAL = 6     # 3 s


def cargar_fuente(negrita: bool = False) -> ImageFont.FreeTypeFont:
    ruta = FUENTE_NEGRITA if negrita else FUENTE
    return ImageFont.truetype(ruta, TAM_FUENTE)


def clasificar(linea: str) -> tuple[tuple[int, int, int], bool]:
    """Color y negrita según el tipo de línea de la transcripción."""
    if linea.startswith("=== PASO") or linea.startswith("=== RESUMEN"):
        return AMARILLO, True
    if linea.startswith("[OK ]"):
        return VERDE, True
    if linea.startswith("[FALLO]"):
        return ROJO, True
    if linea.startswith("$ "):
        return CIAN, True
    if linea.startswith("Demo terminada"):
        return VERDE, True
    if linea.startswith("AgentGuard Prime"):
        return ACENTO, True
    return TEXTO, False


def dibujar_fotograma(lineas: list[str], titulo: str,
                      pie: str) -> Image.Image:
    """Un fotograma 1280x720 con barra de título y líneas de terminal."""
    imagen = Image.new("RGB", (ANCHO, ALTO), FONDO)
    dib = ImageDraw.Draw(imagen)
    dib.rectangle([0, 0, ANCHO, 44], fill=CABECERA)
    dib.text((MARGEN_X, 11), titulo, font=cargar_fuente(True),
             fill=ACENTO)
    dib.text((MARGEN_X, ALTO - 32), pie, font=cargar_fuente(),
             fill=TENUE)
    y = MARGEN_Y
    for linea in lineas:
        color, negrita = clasificar(linea)
        dib.text((MARGEN_X, y), linea, font=cargar_fuente(negrita),
                 fill=color)
        y += INTERLINEADO
    return imagen


def envolver(lineas: list[str]) -> list[str]:
    """Parte las líneas largas como haría un terminal (sin cortar
    palabras a mitad salvo que no quepan)."""
    envueltas: list[str] = []
    for linea in lineas:
        if len(linea) <= ANCHO_TEXTO:
            envueltas.append(linea)
        else:
            envueltas.extend(
                textwrap.wrap(linea, width=ANCHO_TEXTO,
                              break_long_words=True,
                              break_on_hyphens=False)
                or [""])
    return envueltas


def main() -> int:
    print("== Grabación de la demo (ejecución real, sin pantalla) ==")
    # 1. Ejecutar la demo de verdad y guardar su salida tal cual.
    proc = subprocess.run(
        [str(PYTHON), str(DEMO / "demo.py")],
        cwd=REPO, capture_output=True, text=True, timeout=300,
    )
    salida = proc.stdout
    if proc.stderr.strip():
        salida += "\n[stderr de demo.py]\n" + proc.stderr
    TRANSCRIPCION.write_text(salida, encoding="utf-8")
    print(f"Transcripción real guardada: {TRANSCRIPCION} "
          f"({len(salida.splitlines())} líneas, "
          f"código de salida de demo.py: {proc.returncode})")

    lineas = envolver(salida.splitlines())
    paginas = [lineas[i:i + LINEAS_POR_FOTOGRAMA]
               for i in range(0, len(lineas), LINEAS_POR_FOTOGRAMA)]
    print(f"Fotogramas de terminal: {len(paginas)} "
          f"({len(lineas)} líneas envueltas)")

    # 2. Generar los fotogramas PNG.
    if FRAMES_DIR.exists():
        shutil.rmtree(FRAMES_DIR)
    FRAMES_DIR.mkdir(parents=True)
    fotogramas: list[tuple[Path, int]] = []  # (png, repeticiones a 2 fps)

    def guardar(imagen: Image.Image, repeticiones: int) -> None:
        n = len(fotogramas) + 1
        ruta = FRAMES_DIR / f"frame_{n:03d}.png"
        imagen.save(ruta)
        fotogramas.append((ruta, repeticiones))

    # Portada.
    portada = Image.new("RGB", (ANCHO, ALTO), FONDO)
    dib = ImageDraw.Draw(portada)
    dib.rectangle([0, 0, ANCHO, 44], fill=CABECERA)
    dib.text((MARGEN_X, 11), "AgentGuard Prime — demo en vivo",
             font=cargar_fuente(True), fill=ACENTO)
    titulo = ImageFont.truetype(FUENTE_NEGRITA, 44)
    dib.text((MARGEN_X, 150), "AgentGuard Prime", font=titulo, fill=TEXTO)
    subtitulo = ImageFont.truetype(FUENTE, 26)
    dib.text((MARGEN_X, 220), "Demo end-to-end en vivo (sin Docker)",
             font=subtitulo, fill=VERDE)
    dib.text((MARGEN_X, 290),
             "token → crear_pedido → cobro → envío → notificación",
             font=cargar_fuente(), fill=TEXTO)
    dib.text((MARGEN_X, 320),
             "inyección bloqueada (-32005) → auditoría PARTIAL",
             font=cargar_fuente(), fill=TEXTO)
    dib.text((MARGEN_X, 390),
             "Laboratorio local: gateway :8000 · mock :8081 · "
             "retail-mcp :8082 · FakeRuntime",
             font=cargar_fuente(), fill=TENUE)
    dib.text((MARGEN_X, 430),
             "La salida que se ve es la transcripción real de la",
             font=cargar_fuente(), fill=TENUE)
    dib.text((MARGEN_X, 460),
             "ejecución (demo/transcripcion.txt).",
             font=cargar_fuente(), fill=TENUE)
    guardar(portada, DUR_TITULO)

    # Páginas de terminal con la salida real.
    total = len(paginas)
    for i, pagina in enumerate(paginas, start=1):
        guardar(dibujar_fotograma(
            pagina,
            "AgentGuard Prime — demo en vivo  ·  $ python3 demo/demo.py",
            f"transcripción real · pantalla {i}/{total}"),
            DUR_CONTENIDO)

    # Cierre.
    cierre = Image.new("RGB", (ANCHO, ALTO), FONDO)
    dib = ImageDraw.Draw(cierre)
    dib.rectangle([0, 0, ANCHO, 44], fill=CABECERA)
    dib.text((MARGEN_X, 11), "AgentGuard Prime — demo en vivo",
             font=cargar_fuente(True), fill=ACENTO)
    estado = ("Demo terminada sin fallos" if proc.returncode == 0
              else "Demo terminada CON FALLOS (ver transcripción)")
    color_estado = VERDE if proc.returncode == 0 else ROJO
    dib.text((MARGEN_X, 200), estado,
             font=ImageFont.truetype(FUENTE_NEGRITA, 34), fill=color_estado)
    dib.text((MARGEN_X, 280),
             "Pedido completado · inyección bloqueada (-32005) ·",
             font=cargar_fuente(), fill=TEXTO)
    dib.text((MARGEN_X, 310),
             "read_file con aprobación · auditoría PARTIAL",
             font=cargar_fuente(), fill=TEXTO)
    dib.text((MARGEN_X, 380),
             "Cómo correrla: python3 demo/demo.py",
             font=cargar_fuente(), fill=TENUE)
    dib.text((MARGEN_X, 410),
             "Transcripción completa: demo/transcripcion.txt",
             font=cargar_fuente(), fill=TENUE)
    guardar(cierre, DUR_FINAL)

    # 3. Ensamblar con ffmpeg: el demuxer concat honra la duración
    #    de cada fotograma (el último se repite: su duration se ignora).
    lista = DEMO / "frames" / "lista.txt"
    duraciones = [DUR_TITULO / 2] + [DUR_CONTENIDO / 2] * (
        len(fotogramas) - 2) + [DUR_FINAL / 2]
    with open(lista, "w", encoding="utf-8") as f:
        for (ruta, _), dur in zip(fotogramas, duraciones):
            f.write(f"file '{ruta.name}'\n")
            f.write(f"duration {dur}\n")
        f.write(f"file '{fotogramas[-1][0].name}'\n")
    duracion = sum(duraciones)
    print(f"Ensamblando {len(fotogramas)} fotogramas "
          f"(~{duracion:.0f} s) con ffmpeg...")
    ff = subprocess.run(
        ["ffmpeg", "-y", "-v", "error", "-f", "concat", "-safe", "0",
         "-i", str(lista), "-vsync", "vfr",
         "-c:v", "libx264", "-pix_fmt", "yuv420p",
         "-movflags", "+faststart", str(VIDEO)],
        cwd=FRAMES_DIR, capture_output=True, text=True, timeout=300,
    )
    if ff.returncode != 0:
        print(f"ffmpeg falló:\n{ff.stderr}")
        return 1
    tamano = VIDEO.stat().st_size
    print(f"Vídeo guardado: {VIDEO} "
          f"({tamano / 1024:.0f} KiB, 1280x720, ~{duracion:.0f} s)")
    if proc.returncode != 0:
        print("ATENCIÓN: demo.py terminó con fallos; el vídeo los "
              "muestra tal cual (no se ocultó nada).")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
