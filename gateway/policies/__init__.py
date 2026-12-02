"""Núcleo de políticas (AgentGuard Prime, Fase 3).

La cara pública del paquete: esquema YAML (``schema``), cargador
(``loader``), evaluador Python espejo (``evaluator``) y compilador
YAML -> Rego (``rego``). La integración con el gateway la hace otro
agente; estas firmas y nombres no se cambian sin coordinar.
"""

from gateway.policies.evaluator import Decision, evaluate
from gateway.policies.loader import PolicyBundle, PolicyError, load_policies
from gateway.policies.rego import compile_to_rego, write_compiled
from gateway.policies.schema import PolicyFile, PolicyRule

__all__ = [
    "Decision",
    "PolicyBundle",
    "PolicyError",
    "PolicyFile",
    "PolicyRule",
    "compile_to_rego",
    "evaluate",
    "load_policies",
    "write_compiled",
]
