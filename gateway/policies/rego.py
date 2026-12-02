"""Compilador YAML -> Rego (AgentGuard Prime, Fase 3).

Genera UN módulo Rego ``package agentguard`` con la MISMA semántica
que el evaluador Python (``gateway/policies/evaluator.py``): deny gana
sobre allow, sin regla que case hay denegación por defecto, y un allow
con ``require_approval`` pide aprobación humana.

El Rego generado es legible y auditable a propósito: cada regla lleva
un comentario con su id YAML y su descripción, y las condiciones se
escriben una por línea. Rego queda escondido (ADR-0004): nadie escribe
Rego a mano, pero cualquiera puede leer lo que se generó.

Entrada que espera OPA (``input``): ``tenant``, ``agent``, ``roles``
(lista), ``tool`` y ``resource`` — las mismas dimensiones del
evaluador Python.

PENDIENTE DE VALIDAR CON DOCKER/OPA (no disponible en este entorno):
el Rego generado aún no pasó por ``opa check`` ni ``opa test``; la
paridad con el evaluador Python solo está verificada por inspección
estructural en ``tests/test_rego.py``.
"""

import json
from pathlib import Path

from gateway.policies.loader import PolicyBundle
from gateway.policies.schema import PolicyRule


def _q(value: str) -> str:
    """Literal de cadena Rego con escape seguro.

    ``json.dumps`` produce una cadena entre comillas dobles con los
    escapes correctos; JSON y Rego comparten esa sintaxis para
    cadenas, así que un id o recurso con comillas o barras no puede
    romper el módulo generado.
    """
    return json.dumps(value, ensure_ascii=False)


def _conditions(tenant: str, rule: PolicyRule) -> list[str]:
    """Condiciones de casamiento de una regla, una por línea Rego."""
    conditions = [f"input.tenant == {_q(tenant)}"]
    if rule.agent != "*":
        conditions.append(f"input.agent == {_q(rule.agent)}")
    if rule.roles:
        roles = ", ".join(_q(role) for role in sorted(set(rule.roles)))
        conditions.append(f"input.roles[_] in {{{roles}}}")
    if rule.tool != "*":
        conditions.append(f"input.tool == {_q(rule.tool)}")
    if rule.resource == "*":
        pass
    elif rule.resource.endswith("*"):
        conditions.append(
            f"startswith(input.resource, {_q(rule.resource[:-1])})"
        )
    else:
        conditions.append(f"input.resource == {_q(rule.resource)}")
    return conditions


def _rule_block(
    head: str,
    comment: str,
    conditions: list[str],
    extra_first: str | None = None,
) -> str:
    """Un bloque de regla Rego con su comentario identificador."""
    lines = [f"# {comment}"]
    lines.append(f"{head} if {{")
    if extra_first is not None:
        lines.append(f"\t{extra_first}")
    for condition in conditions:
        lines.append(f"\t{condition}")
    lines.append("}")
    return "\n".join(lines)


def compile_to_rego(bundle: PolicyBundle) -> str:
    """Genera el módulo Rego completo a partir del bundle."""
    chunks = [
        "# Generado automáticamente desde policies/*.yaml por "
        "gateway.policies.rego.",
        "# NO editar a mano: se regenera con "
        "`python -m gateway.policies.cli`.",
        "# Semántica: deny gana sobre allow; sin regla que case, "
        "denegación por defecto.",
        "# Entrada (input): tenant, agent, roles (lista), tool, resource.",
        "",
        "package agentguard",
        "",
        "default allow = false",
        "default deny = false",
        "default require_approval = false",
    ]
    for tenant in sorted(bundle.files):
        policy = bundle.files[tenant]
        chunks.append("")
        chunks.append(f'# tenant "{tenant}" (mode: {policy.mode})')
        for rule in policy.rules:
            conditions = _conditions(tenant, rule)
            what = (
                f"agente {rule.agent} / herramienta {rule.tool} / "
                f"recurso {rule.resource}"
            )
            if rule.roles:
                what += f" / roles {', '.join(rule.roles)}"
            if rule.description:
                what += f" — {rule.description}"
            chunks.append("")
            if rule.effect == "deny":
                # Las reglas deny no llevan `not deny`: son ellas las
                # que definen deny, y el allow las consulta.
                chunks.append(
                    _rule_block(
                        "deny", f"regla {rule.id} (deny): {what}", conditions
                    )
                )
            else:
                # `not deny` dentro del allow es lo que da prioridad
                # al deny: si alguna deny casa, ningún allow se cumple.
                chunks.append(
                    _rule_block(
                        "allow",
                        f"regla {rule.id} (allow): {what}",
                        conditions,
                        extra_first="not deny",
                    )
                )
                if rule.require_approval:
                    # La aprobación solo existe si el allow se cumple
                    # (y por tanto ningún deny casó): se cuelga de
                    # `allow` en vez de repetir las condiciones de
                    # deny, para no desincronizar ambas reglas.
                    chunks.append("")
                    chunks.append(
                        _rule_block(
                            "require_approval",
                            f"regla {rule.id} (requiere aprobación): {what}",
                            conditions,
                            extra_first="allow",
                        )
                    )
    return "\n".join(chunks) + "\n"


def write_compiled(bundle: PolicyBundle, path: Path) -> Path:
    """Escribe el Rego generado en ``path`` (crea el directorio si falta)."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(compile_to_rego(bundle), encoding="utf-8")
    return path
