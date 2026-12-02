"""Banner de arranque del gateway (estilo Matrix, by Buendia).

El banner se imprime una sola vez al arrancar: nombre en ASCII art,
versión y firma. El arte ASCII no contiene el literal "AGENTGUARD"
(lo dibuja), así que se comprueba por la firma, la versión y el
subtítulo, no por el nombre en texto plano.
"""

from gateway.banner import banner_text, print_banner


def test_banner_text_contiene_version_firma_y_subtitulo():
    text = banner_text("0.1.0")
    assert "v0.1.0" in text
    assert "by Buendia" in text
    assert "Security control plane for AI agents" in text
    assert "El guardián está activo" in text
    assert "\033[1;32m" in text  # verde Matrix (ANSI)


def test_print_banner_escribe_en_stdout(capsys):
    print_banner("0.1.0")
    out = capsys.readouterr().out
    assert "by Buendia" in out
    assert "v0.1.0" in out
