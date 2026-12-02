# ADR-0042: RBAC por roles Owner / Admin / Member

- **Estado:** Aceptado
- **Fecha:** 2026-12-02
- **Fase:** 8

## Contexto

Hasta la Fase 7 el único mecanismo de autorización administrativa era
el scope `admin` del token (Fase 3): quien lo traía podía aprobar
decisiones humanas y cambiar el modo de políticas de su tenant. Eso
no distingue entre quien es dueño del tenant y quien solo lo
administra, ni expresa qué puede hacer un miembro normal. Con varios
tenants y agentes por tenant hace falta una jerarquía de roles
explícita, con el rol viajando en el token (claim `role`) y con
decisiones de administración que exijan el rol del mismo tenant.

## Decisión

Tres roles, jerarquía `owner > admin > member`, siempre dentro del
tenant del token (un rol nunca da permisos sobre otro tenant):

- **`owner`**: lo puede todo en su tenant. Es el único que puede
  cambiar cuotas de facturación y expulsar owners.
- **`admin`**: administra el tenant (aprobar/rechazar decisiones
  humanas, cambiar el modo observe/enforce, gestionar políticas).
  NO puede cambiar cuotas de facturación ni expulsar owners: esas
  dos acciones son exclusivas del owner.
- **`member`**: solo ejecuta herramientas permitidas por la política
  (OPA) y por la relación concreta (OpenFGA, ADR-0043). No administra
  nada.

Implementación (`gateway/rbac.py`, `gateway/tokens.py`,
`gateway/identity.py`):

- El token lleva el claim `role`. `issue_token(..., role="member")`
  valida el valor (rol inválido -> `TokenError`); `verify_token`
  acepta tokens sin claim `role` como `member` (compatibilidad con
  los tokens emitidos antes de esta fase) y rechaza roles
  desconocidos. `AgentIdentity` gana el campo `role` y
  `authenticate` lo rellena desde el claim.
- El emisor de laboratorio `POST /auth/token` acepta `role` en el
  body (default `member`); rol inválido -> 400.
- `rbac.is_admin(ctx)` (rol `admin` u `owner`), `rbac.can(ctx, action,
  resource)`, `rbac.require_role(ctx, *roles)` y
  `rbac.can_manage_billing` / `can_remove_owner` (solo owner).
  `_is_admin` en `main.py` delega en `rbac.is_admin`.
- Alias de transición: el scope `admin` heredado de la Fase 3 se
  sigue aceptando como equivalente al rol `admin` (documentado en
  `rbac.py`); el scope nunca equivale a `owner`. Se retira cuando el
  IdP real emita roles en todos los tokens.
- Las decisiones de aprobación y cambio de modo exigen admin u owner
  del mismo tenant (regla ya existente, ahora con roles).

## Alternativas descartadas

- **Solo scopes (`admin` / `owner` como scopes):** los scopes ya
  existen, pero mezclan permisos de herramienta con roles de
  administración y no expresan jerarquía; el claim `role` es
  explícito y auditable.
- **Roles por tenant en una tabla del gateway:** duplica lo que el
  IdP ya sabe (el token es la fuente de verdad de la identidad) y
  exige sincronizar altas y bajas; el rol viaja en el token.
- **Un solo rol `admin` con flags por acción:** con tres roles y dos
  acciones exclusivas del owner, los flags acaban siendo roles con
  otro nombre y peor legibilidad.
- **ABAC puro (atributos en vez de roles):** más expresivo, pero
  sobra para tres niveles de administración; el grano fino por
  recurso concreto lo cubre OpenFGA (ADR-0043), no el RBAC.

## Consecuencias

- **Positivo:** la administración queda modelada con tres roles
  claros y la diferencia owner/admin queda escrita y testeada.
- **Positivo:** los tokens viejos sin `role` siguen funcionando
  como `member` (no se rompe nada existente).
- **Negativo:** el alias del scope `admin` es deuda de transición:
  mientras exista, un token con scope `admin` administra aunque su
  rol sea `member`; el IdP real debe dejar de emitir ese scope.
- **Pendiente:** el endpoint de cuotas de facturación (cuando
  exista) debe exigir `can_manage_billing` (owner); hoy la regla
  está implementada y testeada pero sin endpoint que la use.
