# Alertas de AgentGuard Prime (Fase 9)

Reglas en `grafana/alerts/rules.yaml` (formato de provisioning de
unified alerting de Grafana). **Borrador de laboratorio**: las
alertas quedan registradas en Grafana, pero en el laboratorio NO
hay contact point configurado, asi que no avisan a nadie. En
produccion hay que anadir un contact point y una notification
policy; abajo se indica a quien avisaria cada una.

## Reglas

| Alerta | Umbral | Ventana | Severidad | A quien avisa en produccion |
|---|---|---|---|---|
| Gateway p95 alto | p95 de `agentguard_gateway_request_duration_seconds` > 200 ms | 5 min | warning | Equipo de plataforma (on-call) |
| Tasa de denegacion anomala | denegaciones / decisiones > 10% | 5 min | warning | Equipo de seguridad + plataforma |
| Fallo de auditoria | `increase(agentguard_audit_failures_total[5m]) > 0` | inmediata | critical | Equipo de seguridad (respuesta inmediata; posible ledger corrupto) |
| Saga atascada | se crean pedidos pero ninguna saga cambia de estado | 15 min | critical | Equipo de retail (on-call) |

## Por que estos umbrales

- **p95 > 200 ms**: el SLO del gateway sin sandbox es p95 < 200 ms
  (ver `load/README.md` y los numeros medidos en el laboratorio).
  5 min sostenidos evita disparar por un pico aislado.
- **Denegacion > 10%**: en operacion normal la mayoria de llamadas
  son legitimas; un salto sostenido por encima del 10% suele ser un
  ataque en curso, una politica rota tras un despliegue o un tenant
  mal configurado. El 10% es un punto de partida: calibrarlo con
  dos semanas de trafico real antes de subirlo a paging.
- **Auditoria > 0**: no hay umbral tolerable. Un solo fallo de
  auditoria puede significar una escritura perdida o un ledger
  corrupto; la regla dispara de inmediato y el runbook ordena
  verificar la hash-chain (Fase 5) antes de seguir operando.
- **Saga atascada**: si entran pedidos pero ninguna saga avanza en
  15 min, el orquestador esta caido o bloqueado. Desde el cierre
  de la Fase 9 la alerta usa el gauge `agentguard_saga_open`
  (sagas en `running` por tenant, ADR-0050): dispara cuando hay
  pedidos nuevos, ninguna transicion de saga y el gauge sigue
  por encima de 0.

## Supuestos que hay que confirmar

- Los valores del label `decision` para denegar son
  `denied_observed`, `denied_policy`, `denied_authorization`,
  `rejected_unregistered` y `rejected_pin_mismatch`, y el regex
  es `denied.*|rejected.*` (verificado en el cierre de la Fase 9,
  ADR-0050, contra `POLICY_DECISIONS` en
  `gateway/observability/metrics.py`). Los regex de Prometheus
  van anclados (coincidencia completa): el regex anterior
  (`deny|denied|reject.*|block.*`) no cazaba las tres primeras
  y la alerta era ciega a las denegaciones de política. Si se
  añade una decisión nueva que deniegue, hay que ampliar el
  regex en `rules.yaml` y en el dashboard `policy-decisions.json`.
- Los estados de saga del contrato son genericos (`state`); la
  alerta no filtra por estado concreto para no depender de nombres
  de estado que no estan en el contrato.
