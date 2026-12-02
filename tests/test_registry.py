"""Tests del registro de herramientas con pinning (Fase 2)."""

import copy

from gateway import registry


def test_echo_registrada_y_permitida():
    assert registry.is_allowed("acme", "agente-ventas", "echo") is True
    tool = registry.get_tool("acme", "agente-ventas", "echo")
    assert tool is not None
    assert tool["name"] == "echo"
    assert "text" in tool["inputSchema"]["properties"]


def test_read_file_permitida_y_marcada_sensible():
    assert registry.is_allowed("acme", "agente-ventas", "read_file") is True
    assert registry.is_sensitive("acme", "agente-ventas", "read_file") is True
    assert registry.is_sensitive("acme", "agente-ventas", "echo") is False


def test_list_tools_devuelve_las_permitidas():
    names = [t["name"] for t in registry.list_tools("acme", "agente-ventas")]
    assert sorted(names) == [
        "consultar_pedido",
        "consultar_stock",
        "crear_pedido",
        "echo",
        "enviar_pedido",
        "read_file",
    ]


def test_herramienta_no_registrada_denegada():
    assert registry.is_allowed("acme", "agente-ventas", "delete_all") is False
    assert registry.get_tool("acme", "agente-ventas", "delete_all") is None
    names = [t["name"] for t in registry.list_tools("acme", "agente-ventas")]
    assert "delete_all" not in names


def test_pin_correcto_verifica():
    for name in ("echo", "read_file"):
        definition = registry.get_tool("acme", "agente-ventas", name)
        assert registry.verify_pin(name, definition) is True


def test_definicion_manipulada_no_verifica():
    # Cambiar una sola letra de la descripción rompe el pin (rug-pull).
    definition = registry.get_tool("acme", "agente-ventas", "echo")
    tampered = copy.deepcopy(definition)
    tampered["description"] = tampered["description"].replace("texto", "textoo")
    assert tampered["description"] != definition["description"]
    assert registry.verify_pin("echo", tampered) is False


def test_definicion_de_otra_herramienta_no_verifica():
    read_file = registry.get_tool("acme", "agente-ventas", "read_file")
    assert registry.verify_pin("echo", read_file) is False


def test_herramienta_sin_registro_no_verifica():
    assert registry.verify_pin("delete_all", {"name": "delete_all"}) is False


def test_tenant_distinto_no_ve_las_herramientas():
    assert registry.list_tools("otro-tenant", "agente-ventas") == []
    assert registry.is_allowed("otro-tenant", "agente-ventas", "echo") is False
    assert registry.get_tool("otro-tenant", "agente-ventas", "echo") is None


def test_agente_distinto_no_ve_las_herramientas():
    assert registry.list_tools("acme", "otro-agente") == []
    assert registry.is_allowed("acme", "otro-agente", "echo") is False


def test_list_tools_devuelve_copias():
    tools = registry.list_tools("acme", "agente-ventas")
    tools[0]["description"] = "MANIPULADA"
    original = registry.get_tool("acme", "agente-ventas", tools[0]["name"])
    assert original["description"] != "MANIPULADA"
