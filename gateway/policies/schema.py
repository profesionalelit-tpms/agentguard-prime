"""Esquema de políticas YAML (AgentGuard Prime, Fase 3).

El YAML es la única cara para escribir políticas (ADR-0004): legible,
versionado en Git y validado con Pydantic antes de compilar a Rego.
Un archivo mal formado nunca se carga a medias: cualquier error de
validación hace que el cargador lance PolicyError y el gateway deniegue
todo (fail-closed, ADR-0016).

``extra="forbid"`` es deliberado: un campo con una errata (por ejemplo
``efect`` en lugar de ``effect``) no debe ignorarse en silencio, porque
una regla que parece permitir algo y en realidad no se aplica es peor
que un error visible al cargar.
"""

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator


class PolicyRule(BaseModel):
    """Una regla: quién (agente/roles) puede qué (herramienta/recurso).

    Los comodines: ``"*"`` casa con todo. En ``resource`` además vale
    el prefijo ``"prefijo*"`` (por ejemplo ``"docs/*"`` casa con
    ``"docs/a.txt"``). ``roles`` vacío significa "sin requisito de
    rol"; si no está vacío, los roles del agente deben intersectar.
    """

    model_config = ConfigDict(extra="forbid")

    id: str = Field(min_length=1)
    agent: str = Field(default="*", min_length=1)
    roles: list[str] = Field(default_factory=list)
    tool: str = Field(min_length=1)
    resource: str = Field(default="*", min_length=1)
    effect: Literal["allow", "deny"]
    require_approval: bool = False
    description: str = ""

    @model_validator(mode="after")
    def _approval_solo_con_allow(self) -> "PolicyRule":
        # Pedir aprobación humana sobre una denegación no tiene sentido:
        # una regla deny ya bloquea sin intervención de nadie. Si
        # aparece así en el YAML es casi seguro un error de escritura,
        # así que se rechaza en vez de ignorarlo en silencio.
        if self.effect == "deny" and self.require_approval:
            raise ValueError(
                f"la regla '{self.id}': require_approval solo tiene "
                "sentido con effect='allow', no con 'deny'"
            )
        return self


class PolicyFile(BaseModel):
    """Un archivo de políticas: un tenant, un modo y sus reglas."""

    model_config = ConfigDict(extra="forbid")

    version: int = Field(ge=1)
    tenant: str = Field(min_length=1)
    mode: Literal["observe", "enforce"] = "observe"
    rules: list[PolicyRule] = Field(default_factory=list)

    @model_validator(mode="after")
    def _ids_unicos(self) -> "PolicyFile":
        # Dos reglas con el mismo id harían ambiguo el motivo de una
        # decisión (y el Rego generado), así que se rechaza el archivo.
        vistos: set[str] = set()
        for rule in self.rules:
            if rule.id in vistos:
                raise ValueError(
                    f"el tenant '{self.tenant}' tiene la regla "
                    f"'{rule.id}' duplicada"
                )
            vistos.add(rule.id)
        return self
