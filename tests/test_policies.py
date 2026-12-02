"""Tests del esquema, el cargador y el evaluador de políticas (Fase 3)."""

from pathlib import Path

import pytest
from pydantic import ValidationError

from gateway.policies import (
    Decision,
    PolicyError,
    PolicyRule,
    evaluate,
    load_policies,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
SEED_DIR = REPO_ROOT / "policies"

VALID_YAML = """\
version: 1
tenant: tienda
mode: observe
rules:
  - id: eco-libre
    agent: vendedor
    tool: echo
    resource: "*"
    effect: allow
  - id: leer-con-aprobacion
    agent: vendedor
    tool: read_file
    resource: "*"
    effect: allow
    require_approval: true
"""


def _write(tmp_path: Path, name: str, text: str) -> Path:
    path = tmp_path / name
    path.write_text(text, encoding="utf-8")
    return path


def _bundle(tmp_path: Path, text: str = VALID_YAML, name: str = "a.yaml"):
    _write(tmp_path, name, text)
    return load_policies(tmp_path)


# ---------------------------------------------------------------------------
# Esquema y cargador
# ---------------------------------------------------------------------------

def test_yaml_valido_carga_con_sus_campos(tmp_path):
    bundle = _bundle(tmp_path)
    assert bundle.version == 1
    policy = bundle.files["tienda"]
    assert policy.mode == "observe"
    assert [r.id for r in policy.rules] == [
        "eco-libre",
        "leer-con-aprobacion",
    ]
    assert policy.rules[1].require_approval is True


def test_semilla_acme_carga(tmp_path):
    # La semilla real del repo carga sin errores.
    bundle = load_policies(SEED_DIR)
    assert bundle.files["acme"].version == 1
    assert [r.id for r in bundle.files["acme"].rules] == [
        "ventas-echo",
        "ventas-readfile-aprobacion",
        "ventas-crear-pedido",
        "ventas-consultar-stock",
        "ventas-consultar-pedido",
        "ventas-enviar-pedido",
    ]


def test_effect_invalido_rechazado(tmp_path):
    bad = VALID_YAML.replace("effect: allow", "effect: maybe", 1)
    with pytest.raises(PolicyError):
        _bundle(tmp_path, bad)


def test_effect_invalido_es_validation_error_en_el_esquema():
    with pytest.raises(ValidationError):
        PolicyRule(
            id="x", agent="a", tool="echo", resource="*", effect="maybe"
        )


def test_require_approval_en_deny_rechazado(tmp_path):
    bad = VALID_YAML.replace(
        "effect: allow\n    require_approval: true",
        "effect: deny\n    require_approval: true",
    )
    with pytest.raises(PolicyError):
        _bundle(tmp_path, bad)


def test_require_approval_en_deny_es_validation_error_en_el_esquema():
    with pytest.raises(ValidationError):
        PolicyRule(
            id="x",
            agent="a",
            tool="echo",
            resource="*",
            effect="deny",
            require_approval=True,
        )


def test_ids_duplicados_rechazados(tmp_path):
    bad = VALID_YAML + (
        "  - id: eco-libre\n"
        "    agent: otro\n"
        "    tool: echo\n"
        "    resource: '*'\n"
        "    effect: allow\n"
    )
    with pytest.raises(PolicyError):
        _bundle(tmp_path, bad)


def test_version_0_rechazada(tmp_path):
    with pytest.raises(PolicyError):
        _bundle(tmp_path, VALID_YAML.replace("version: 1", "version: 0"))


def test_yaml_roto_rechazado(tmp_path):
    with pytest.raises(PolicyError):
        _bundle(tmp_path, "version: [1,\ntenant: {")


def test_documento_no_objeto_rechazado(tmp_path):
    with pytest.raises(PolicyError):
        _bundle(tmp_path, "- a\n- b\n")


def test_archivo_vacio_rechazado(tmp_path):
    with pytest.raises(PolicyError):
        _bundle(tmp_path, "")


def test_campo_desconocido_rechazado(tmp_path):
    # Un campo con errata no se ignora en silencio (extra="forbid").
    bad = VALID_YAML.replace("effect: allow", "efect: allow", 1)
    with pytest.raises(PolicyError):
        _bundle(tmp_path, bad)


def test_agent_o_tool_vacios_rechazados(tmp_path):
    with pytest.raises(PolicyError):
        _bundle(tmp_path, VALID_YAML.replace("agent: vendedor", "agent: ''"))
    with pytest.raises(PolicyError):
        _bundle(tmp_path, VALID_YAML.replace("tool: echo", "tool: ''"))


def test_dos_archivos_mismo_tenant_rechazados(tmp_path):
    _write(tmp_path, "a.yaml", VALID_YAML)
    _write(tmp_path, "b.yml", VALID_YAML)
    with pytest.raises(PolicyError):
        load_policies(tmp_path)


def test_directorio_vacio_e_inexistente_dan_bundle_vacio(tmp_path):
    assert load_policies(tmp_path).files == {}
    assert load_policies(tmp_path / "no-existe").files == {}
    assert load_policies(tmp_path / "no-existe").version == 0


def test_version_del_bundle_es_la_maxima(tmp_path):
    _write(tmp_path, "a.yaml", VALID_YAML)
    _write(tmp_path, "b.yaml", VALID_YAML.replace("tenant: tienda", "tenant: otro").replace("version: 1", "version: 3"))
    assert load_policies(tmp_path).version == 3


# ---------------------------------------------------------------------------
# Evaluador
# ---------------------------------------------------------------------------

def test_evaluador_echo_permitido_y_read_file_con_aprobacion(tmp_path):
    bundle = _bundle(tmp_path)
    decision = evaluate(bundle, "tienda", "vendedor", [], "echo")
    assert decision == Decision(
        verdict="allow", rule_id="eco-libre",
        reason="permitido por la regla 'eco-libre'",
    )
    decision = evaluate(bundle, "tienda", "vendedor", [], "read_file")
    assert decision.verdict == "approval_required"
    assert decision.rule_id == "leer-con-aprobacion"


def test_evaluador_semilla_acme():
    bundle = load_policies(SEED_DIR)
    assert evaluate(bundle, "acme", "agente-ventas", [], "echo").verdict == "allow"
    assert (
        evaluate(bundle, "acme", "agente-ventas", [], "read_file").verdict
        == "approval_required"
    )
    # Todo lo demás queda denegado por defecto (sin regla que case:
    # la semilla no lleva deny explícito, ver la nota en acme-v1.yaml).
    decision = evaluate(bundle, "acme", "agente-ventas", [], "borrar_todo")
    assert decision.verdict == "deny"
    assert decision.rule_id is None
    assert "denegación por defecto" in decision.reason


def test_evaluador_herramienta_desconocida_denegada(tmp_path):
    bundle = _bundle(tmp_path)
    decision = evaluate(bundle, "tienda", "vendedor", [], "delete_all")
    assert decision.verdict == "deny"
    assert decision.rule_id is None
    assert "denegación por defecto" in decision.reason


def test_evaluador_tenant_sin_archivo_denegado(tmp_path):
    bundle = _bundle(tmp_path)
    decision = evaluate(bundle, "otro-tenant", "vendedor", [], "echo")
    assert decision.verdict == "deny"
    assert decision.rule_id is None
    assert "sin políticas para el tenant" in decision.reason


def test_evaluador_deny_gana_sobre_allow(tmp_path):
    yaml_text = """\
version: 1
tenant: tienda
rules:
  - id: permite-todo
    agent: "*"
    tool: "*"
    resource: "*"
    effect: allow
  - id: prohibe-borrar
    agent: "*"
    tool: delete_all
    resource: "*"
    effect: deny
"""
    bundle = _bundle(tmp_path, yaml_text)
    # Aunque el allow está primero en el archivo, el deny gana.
    decision = evaluate(bundle, "tienda", "cualquiera", [], "delete_all")
    assert decision.verdict == "deny"
    assert decision.rule_id == "prohibe-borrar"
    assert evaluate(bundle, "tienda", "cualquiera", [], "echo").verdict == "allow"


def test_deny_catch_all_haria_sombra_a_los_allow(tmp_path):
    # Fija la decisión de la semilla (ver la nota en acme-v1.yaml):
    # una regla deny con `*`/`*`/`*` casa con todo y, como deny gana,
    # denegaría también las llamadas que un allow específico permite.
    # Por eso la semilla no lleva ese cierre explícito: el default-deny
    # ya cubre lo demás sin hacer sombra a los allows.
    yaml_text = """\
version: 1
tenant: tienda
rules:
  - id: permite-echo
    agent: vendedor
    tool: echo
    resource: "*"
    effect: allow
  - id: denegar-lo-demas
    agent: "*"
    tool: "*"
    resource: "*"
    effect: deny
"""
    bundle = _bundle(tmp_path, yaml_text)
    decision = evaluate(bundle, "tienda", "vendedor", [], "echo")
    assert decision.verdict == "deny"
    assert decision.rule_id == "denegar-lo-demas"


def test_evaluador_recurso_con_prefijo(tmp_path):
    yaml_text = """\
version: 1
tenant: tienda
rules:
  - id: lee-docs
    agent: vendedor
    tool: read_file
    resource: "docs/*"
    effect: allow
"""
    bundle = _bundle(tmp_path, yaml_text)
    assert (
        evaluate(bundle, "tienda", "vendedor", [], "read_file", "docs/a.txt").verdict
        == "allow"
    )
    assert (
        evaluate(
            bundle, "tienda", "vendedor", [], "read_file", "otros/a.txt"
        ).verdict
        == "deny"
    )
    # El prefijo es literal: "docs2/a.txt" no empieza por "docs/".
    assert (
        evaluate(
            bundle, "tienda", "vendedor", [], "read_file", "docs2/a.txt"
        ).verdict
        == "deny"
    )


def test_evaluador_recurso_exacto(tmp_path):
    yaml_text = """\
version: 1
tenant: tienda
rules:
  - id: lee-manual
    agent: vendedor
    tool: read_file
    resource: "docs/manual.txt"
    effect: allow
"""
    bundle = _bundle(tmp_path, yaml_text)
    assert (
        evaluate(
            bundle, "tienda", "vendedor", [], "read_file", "docs/manual.txt"
        ).verdict
        == "allow"
    )
    assert (
        evaluate(
            bundle, "tienda", "vendedor", [], "read_file", "docs/otro.txt"
        ).verdict
        == "deny"
    )


def test_evaluador_roles(tmp_path):
    yaml_text = """\
version: 1
tenant: tienda
rules:
  - id: solo-admin
    agent: "*"
    roles: ["admin"]
    tool: read_file
    resource: "*"
    effect: allow
"""
    bundle = _bundle(tmp_path, yaml_text)
    # Sin el rol, la regla no casa: denegación por defecto.
    assert (
        evaluate(bundle, "tienda", "alguien", [], "read_file").verdict == "deny"
    )
    assert (
        evaluate(bundle, "tienda", "alguien", ["viewer"], "read_file").verdict
        == "deny"
    )
    # Con el rol (basta uno de los pedidos), casa.
    assert (
        evaluate(bundle, "tienda", "alguien", ["admin"], "read_file").verdict
        == "allow"
    )
    assert (
        evaluate(
            bundle, "tienda", "alguien", ["viewer", "admin"], "read_file"
        ).verdict
        == "allow"
    )


def test_evaluador_regla_sin_roles_casa_con_cualquier_rol(tmp_path):
    bundle = _bundle(tmp_path)
    assert (
        evaluate(bundle, "tienda", "vendedor", ["admin"], "echo").verdict
        == "allow"
    )


def test_evaluador_politicas_de_otro_tenant_no_afectan(tmp_path):
    bundle = _bundle(tmp_path)
    # "tienda" permite echo a vendedor; otro tenant no tiene archivo.
    assert evaluate(bundle, "otro", "vendedor", [], "echo").verdict == "deny"


def test_policyfile_directo_sin_reglas_deniega(tmp_path):
    bundle = _bundle(
        tmp_path,
        "version: 1\ntenant: vacio\nmode: observe\nrules: []\n",
    )
    decision = evaluate(bundle, "vacio", "alguien", [], "echo")
    assert decision.verdict == "deny"
