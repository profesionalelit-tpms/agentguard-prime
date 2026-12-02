#!/usr/bin/env bash
# Quita todos los toxics y borra los proxies de Toxiproxy.
# Uso: chaos/toxiproxy_down.sh
set -euo pipefail
API="${TOXIPROXY_URL:-http://localhost:8474}"

curl -sf "$API/proxies" >/dev/null || {
  echo "Toxiproxy no responde en $API (nada que limpiar)" >&2
  exit 1
}

for proxy in nats postgres retail-mcp; do
  curl -sf -X DELETE "$API/proxies/$proxy" >/dev/null 2>&1 \
    && echo "proxy $proxy borrado" \
    || echo "proxy $proxy no existia"
done
