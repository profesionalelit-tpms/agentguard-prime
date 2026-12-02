"""Evaluador de políticas en Python (AgentGuard Prime, Fase 3).

Es el espejo en Python de la semántica que el compilador genera en
Rego (``gateway/policies/rego.py``): ambos deben decidir lo mismo
para los mismos datos de entrada. El evaluador Python existe para
poder probar la semántica sin OPA y como referencia de lo que el Rego
generado tiene que codificar; en producción el PDP es OPA (ADR-0004).

Semántica (en este orden):
1. Sin archivo de políticas para el tenant -> deny.
2. Alguna regla deny que casa -> deny (deny gana sobre allow).
3. Alguna regla allow con require_approval que casa ->
   approval_required.
4. Alguna regla allow que casa -> allow.
5. Ninguna regla casa -> deny (denegación por defecto).

``reason`` siempre nombra el id de la regla decisiva o el motivo del
default-deny, para que la decisión quede explicada en el log de
auditoría.
"""

from dataclasses import dataclass
from typing import Literal

from gateway.policies.loader import PolicyBundle
from gateway.policies.schema import PolicyRule


@dataclass
class Decision:
    """El veredicto del evaluador para una llamada concreta."""

    verdict: Literal["allow", "deny", "approval_required"]
    rule_id: str | None
    reason: str


def _matches(
    rule: PolicyRule,
    agent_id: str,
    roles: list[str],
    tool: str,
    resource: str,
) -> bool:
    """True si la regla casa con la llamada (las cuatro dimensiones)."""
    if rule.agent != "*" and rule.agent != agent_id:
        return False
    # roles vacío = sin requisito; si la regla pide roles, basta con
    # que el agente tenga uno de ellos (intersección, no subconjunto).
    if rule.roles and not set(rule.roles) & set(roles):
        return False
    if rule.tool != "*" and rule.tool != tool:
        return False
    if rule.resource == "*":
        return True
    if rule.resource.endswith("*"):
        # Prefijo: "docs/*" casa con "docs/a.txt". El "*" final se
        # quita y el resto debe ser prefijo del recurso pedido.
        return resource.startswith(rule.resource[:-1])
    return rule.resource == resource


def evaluate(
    bundle: PolicyBundle,
    tenant: str,
    agent_id: str,
    roles: list[str],
    tool: str,
    resource: str = "*",
) -> Decision:
    """Decide si un agente puede llamar a una herramienta.

    Solo se consideran las reglas del archivo del tenant: las
    políticas de un tenant nunca afectan a otro.
    """
    policy = bundle.files.get(tenant)
    if policy is None:
        return Decision(
            verdict="deny",
            rule_id=None,
            reason=f"sin políticas para el tenant '{tenant}'",
        )
    matching = [
        rule
        for rule in policy.rules
        if _matches(rule, agent_id, roles, tool, resource)
    ]
    # Deny gana: se revisa antes que cualquier allow, da igual el
    # orden en que las reglas estén escritas en el YAML.
    for rule in matching:
        if rule.effect == "deny":
            return Decision(
                verdict="deny",
                rule_id=rule.id,
                reason=f"denegado por la regla '{rule.id}'",
            )
    for rule in matching:
        if rule.effect == "allow" and rule.require_approval:
            return Decision(
                verdict="approval_required",
                rule_id=rule.id,
                reason=(
                    f"la regla '{rule.id}' exige aprobación humana "
                    "antes de ejecutar la herramienta"
                ),
            )
    for rule in matching:
        if rule.effect == "allow":
            return Decision(
                verdict="allow",
                rule_id=rule.id,
                reason=f"permitido por la regla '{rule.id}'",
            )
    return Decision(
        verdict="deny",
        rule_id=None,
        reason="ninguna regla casa con la llamada (denegación por defecto)",
    )
