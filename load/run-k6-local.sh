#!/bin/bash
# k6 en local, sin Docker (Fase 10, ADR-0051).
#
# Levanta mock-mcp (18081) y el gateway (18000) como load/harness.py
# (AGENTGUARD_SANDBOX=0, emisor de laboratorio, rate limits altos,
# auditoría y facturación en un tmp) y corre load/gateway-load.js con
# k6. Verificado en local el 2026-12-02 con k6 v0.55.0 (10 VUs, 20 s
# por escenario: directo p95 6,24 ms, gateway p95 163,52 ms, 0 errores).
#
# k6 no viene en el repo: se busca en PATH y en ~/bin/k6. Si no está:
#   curl -fsSL -o /tmp/k6.tar.gz \
#     https://github.com/grafana/k6/releases/download/v0.55.0/k6-v0.55.0-linux-amd64.tar.gz
#   tar xzf /tmp/k6.tar.gz -C /tmp
#   mkdir -p ~/bin && cp /tmp/k6-v0.55.0-linux-amd64/k6 ~/bin/k6
#
# Uso:
#   load/run-k6-local.sh [VUS] [DURATION]
#   load/run-k6-local.sh 10 20s
# El resumen JSON queda en load/results/k6-<fecha>.json.
set -euo pipefail

REPO="$(cd "$(dirname "$0")/.." && pwd)"
VUS="${1:-10}"
DURATION="${2:-20s}"

if command -v k6 >/dev/null 2>&1; then
  K6="$(command -v k6)"
elif [ -x "$HOME/bin/k6" ]; then
  K6="$HOME/bin/k6"
else
  echo "k6 no encontrado en PATH ni en ~/bin/k6 (ver la cabecera de este script)" >&2
  exit 1
fi

TMP="$(mktemp -d)"
OUT="$REPO/load/results/k6-$(date -u +%Y%m%d-%H%M%S).json"
export AGENTGUARD_SANDBOX=0 AGENTGUARD_LAB_ISSUER=1
export AGENTGUARD_RATE_LIMIT_PER_MINUTE=100000 AGENTGUARD_TENANT_RATE_LIMIT_PER_MINUTE=100000
export AGENTGUARD_AUDIT_DIR="$TMP/audit-data" AGENTGUARD_BILLING_DB_PATH="$TMP/billing-data/usage.db"
export MOCK_MCP_URL=http://127.0.0.1:18081

"$REPO/.venv/bin/python" -m uvicorn main:app --host 127.0.0.1 --port 18081 \
  --log-level warning --app-dir "$REPO/mock-mcp" >/dev/null 2>&1 &
MOCK_PID=$!
"$REPO/.venv/bin/python" -m uvicorn gateway.main:app --host 127.0.0.1 --port 18000 \
  --log-level warning --app-dir "$REPO" >/dev/null 2>&1 &
GW_PID=$!
trap 'kill $MOCK_PID $GW_PID 2>/dev/null; wait 2>/dev/null; true' EXIT
for _ in $(seq 1 60); do
  curl -fsS http://127.0.0.1:18081/health >/dev/null 2>&1 \
    && curl -fsS http://127.0.0.1:18000/health >/dev/null 2>&1 && break
  sleep 0.5
done
BASE_URL=http://127.0.0.1:18000 MOCK_URL=http://127.0.0.1:18081 \
  VUS="$VUS" DURATION="$DURATION" \
  "$K6" run --summary-export="$OUT" "$REPO/load/gateway-load.js"
echo "Resumen k6 guardado en $OUT"
