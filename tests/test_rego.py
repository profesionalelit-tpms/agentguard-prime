"""Tests del compilador YAML -> Rego y de su paridad con el evaluador.

NOTA SOBRE LA PARIDAD: sin Docker ni OPA en este entorno no se puede
ejecutar ``opa check`` ni ``opa test`` sobre el Rego generado. La
paridad se verifica por inspección estructural: un mini-analizador
(solo de tests) extrae las reglas del texto Rego generado, las evalúa
con la misma lógica de prioridades (deny > approval > allow > default
deny) y compara el veredicto con el del evaluador Python para una
tabla de casos. La validación real con OPA queda pendiente para
cuando haya Docker (ver el comentario en gateway/policies/rego.py).
"""

import json
import re
from pathlib import Path

import pytest

from gateway.policies import (
    compile_to_rego,
    evaluate,
    load_policies,
    write_compiled,
)
from gateway.policies.cli import main as cli_main

REPO_ROOT = Path(__file__).resolve().parent.parent
SEED_DIR = REPO_ROOT / "policies"

# Bundle sintético con prefijos de recurso y roles, para que la tabla
# de paridad ejercite todas las construcciones del Rego generado.
PARITY_YAML = """\
version: 1
tenant: tienda
rules:
  - id: admin-docs
    agent: "*"
    roles: ["admin"]
    tool: read_file
    resource: "docs/*"
    effect: allow
  - id: vendedor-docs
    agent: vendedor
    tool: read_file
    resource: "docs/*"
    effect: allow
    require_approval: true
  - id: denegar-secretos
    agent: "*"
    tool: read_file
    resource: "secretos/*"
    effect: deny
  - id: eco-todos
    agent: "*"
    tool: echo
    resource: "*"
    effect: allow
"""

# (tenant, agente, roles, herramienta, recurso)
PARITY_CASES = [
    ("acme", "agente-ventas", [], "echo", "*"),
    ("acme", "agente-ventas", [], "read_file", "*"),
    ("acme", "agente-ventas", [], "borrar_todo", "*"),
    ("acme", "otro-agente", [], "echo", "*"),
    ("acme", "agente-ventas", [], "echo", "docs/a.txt"),
    ("sin-tenant", "agente-ventas", [], "echo", "*"),
    ("tienda", "vendedor", [], "read_file", "docs/a.txt"),
    ("tienda", "jefe", ["admin"], "read_file", "docs/a.txt"),
    ("tienda", "jefe", ["admin"], "read_file", "secretos/x.txt"),
    ("tienda", "jefe", ["admin"], "read_file", "docs/secretos/x.txt"),
    ("tienda", "vendedor", [], "read_file", "secretos/x.txt"),
    ("tienda", "vendedor", ["admin"], "read_file", "docs/a.txt"),
    ("tienda", "nadie", [], "echo", "*"),
    ("tienda", "nadie", [], "borrar", "*"),
    ("tienda", "nadie", ["admin"], "read_file", "otros/a.txt"),
]


# ---------------------------------------------------------------------------
# Mini-analizador estructural del Rego generado (solo para tests)
# ---------------------------------------------------------------------------

_BLOCK_RE = re.compile(
    r"^# regla (\S+) \(([^)]+)\):[^\n]*\n(\w+) if \{(.*?)\n\}",
    re.MULTILINE | re.DOTALL,
)
_STR_RE = re.compile(r'"(?:[^"\\]|\\.)*"')


def _parse_rego_rules(rego: str) -> list[dict]:
    """Extrae las reglas del Rego: cabeza y condiciones de casamiento."""
    rules = []
    for rule_id, _kind, head, body in _BLOCK_RE.findall(rego):
        rule = {"id": rule_id, "head": head}
        for line in body.splitlines():
            line = line.strip()
            if not line:
                continue
            if line in ("not deny", "allow"):
                continue  # Prioridad: la aplica el evaluador de abajo.
            if match := re.match(r'input\.tenant == ("(?:[^"\\]|\\.)*")', line):
                rule["tenant"] = json.loads(match.group(1))
            elif match := re.match(r'input\.agent == ("(?:[^"\\]|\\.)*")', line):
                rule["agent"] = json.loads(match.group(1))
            elif match := re.match(r'input\.tool == ("(?:[^"\\]|\\.)*")', line):
                rule["tool"] = json.loads(match.group(1))
            elif match := re.match(
                r'input\.resource == ("(?:[^"\\]|\\.)*")', line
            ):
                rule["resource"] = json.loads(match.group(1))
            elif match := re.match(
                r'startswith\(input\.resource, ("(?:[^"\\]|\\.)*")\)', line
            ):
                rule["resource_prefix"] = json.loads(match.group(1))
            elif match := re.match(r"input\.roles\[_\] in \{(.*)\}", line):
                rule["roles"] = {
                    json.loads(s) for s in _STR_RE.findall(match.group(1))
                }
            else:
                raise AssertionError(f"condición Rego no reconocida: {line!r}")
        rules.append(rule)
    return rules


def _rego_matches(rule: dict, tenant, agent_id, roles, tool, resource) -> bool:
    if "tenant" in rule and rule["tenant"] != tenant:
        return False
    if "agent" in rule and rule["agent"] != agent_id:
        return False
    if "roles" in rule and not (rule["roles"] & set(roles)):
        return False
    if "tool" in rule and rule["tool"] != tool:
        return False
    if "resource" in rule and rule["resource"] != resource:
        return False
    if "resource_prefix" in rule and not resource.startswith(
        rule["resource_prefix"]
    ):
        return False
    return True


def _rego_verdict(rules, tenant, agent_id, roles, tool, resource) -> str:
    """Veredicto que el Rego codifica, con sus mismas prioridades."""
    matching = [
        r
        for r in rules
        if _rego_matches(r, tenant, agent_id, roles, tool, resource)
    ]
    if any(r["head"] == "deny" for r in matching):
        return "deny"
    allowed = any(r["head"] == "allow" for r in matching)
    if not allowed:
        return "deny"
    if any(r["head"] == "require_approval" for r in matching):
        return "approval_required"
    return "allow"


# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------

def test_rego_contiene_paquete_defaults_e_ids(tmp_path):
    bundle = load_policies(SEED_DIR)
    rego = compile_to_rego(bundle)
    assert "package agentguard" in rego
    assert "default allow = false" in rego
    assert "default deny = false" in rego
    assert "default require_approval = false" in rego
    for rule_id in (
        "ventas-echo",
        "ventas-readfile-aprobacion",
    ):
        assert rule_id in rego


def test_rego_deny_sobre_allow_estructural():
    bundle = load_policies(SEED_DIR)
    rego = compile_to_rego(bundle)
    # Cada allow consulta `not deny`: si una deny casa, ningún allow
    # se cumple. La aprobación cuelga de `allow`, así que tampoco se
    # cumple cuando hay un deny.
    assert rego.count("not deny") == 6  # seis reglas allow en la semilla
    assert "require_approval if {\n\tallow" in rego


def test_rego_bundle_vacio_solo_defaults():
    from gateway.policies.loader import PolicyBundle

    rego = compile_to_rego(PolicyBundle())
    assert "package agentguard" in rego
    assert "allow if" not in rego
    assert "deny if" not in rego


def test_write_compiled_escribe_y_devuelve_la_ruta(tmp_path):
    bundle = load_policies(SEED_DIR)
    path = write_compiled(bundle, tmp_path / "sub" / "agentguard.rego")
    assert path.exists()
    assert path.read_text(encoding="utf-8") == compile_to_rego(bundle)


@pytest.mark.parametrize("case", PARITY_CASES)
def test_paridad_python_rego(tmp_path, case):
    """El veredicto del evaluador Python coincide con el del Rego."""
    (tmp_path / "tienda.yaml").write_text(PARITY_YAML, encoding="utf-8")
    bundle = load_policies(tmp_path)
    # El bundle de paridad solo trae "tienda": se le suma la semilla
    # de acme para cubrir también esos casos.
    seed = load_policies(SEED_DIR)
    bundle.files.update(seed.files)
    rego = compile_to_rego(bundle)
    rules = _parse_rego_rules(rego)
    # El analizador debe encontrar todas las reglas generadas: una
    # por regla YAML, más un bloque extra por cada regla allow con
    # aprobación (el bloque `require_approval`).
    n_rules = sum(len(f.rules) for f in bundle.files.values())
    n_approval = sum(
        1
        for f in bundle.files.values()
        for r in f.rules
        if r.effect == "allow" and r.require_approval
    )
    assert len(rules) == n_rules + n_approval
    tenant, agent_id, roles, tool, resource = case
    esperado = evaluate(bundle, tenant, agent_id, roles, tool, resource)
    obtenido = _rego_verdict(rules, tenant, agent_id, roles, tool, resource)
    assert obtenido == esperado.verdict, (
        f"caso {case}: Python dice {esperado.verdict} "
        f"(regla {esperado.rule_id}), el Rego dice {obtenido}"
    )


def test_cli_genera_el_rego(tmp_path, monkeypatch):
    (tmp_path / "policies").mkdir()
    (tmp_path / "policies" / "a.yaml").write_text(PARITY_YAML, encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("AGENTGUARD_POLICIES_DIR", raising=False)
    assert cli_main() == 0
    output = tmp_path / "policies" / "agentguard.rego"
    assert output.exists()
    assert "package agentguard" in output.read_text(encoding="utf-8")
    assert "vendedor-docs" in output.read_text(encoding="utf-8")


def test_cli_respeta_agentguard_policies_dir(tmp_path, monkeypatch):
    policies = tmp_path / "mis-politicas"
    policies.mkdir()
    (policies / "a.yaml").write_text(PARITY_YAML, encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("AGENTGUARD_POLICIES_DIR", str(policies))
    assert cli_main() == 0
    assert (policies / "agentguard.rego").exists()


def test_cli_con_yaml_invalido_no_escribe_y_falla(tmp_path, monkeypatch):
    policies = tmp_path / "policies"
    policies.mkdir()
    (policies / "a.yaml").write_text("version: 0\ntenant: x\n", encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("AGENTGUARD_POLICIES_DIR", raising=False)
    assert cli_main() == 1
    assert not (policies / "agentguard.rego").exists()
