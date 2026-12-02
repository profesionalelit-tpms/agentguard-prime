#!/usr/bin/env bash
# Levanta los proxies de Toxiproxy definidos en chaos/toxiproxy.json
# (Fase 9, ADR-0014). Requiere el servicio `toxiproxy` en marcha:
#   docker compose --profile chaos up -d toxiproxy
# Uso: chaos/toxiproxy_up.sh [TOXIC]
#   TOXIC opcional: latency-500ms | down | slow-timeout (se aplica
#   a los tres proxies; sin argumento solo crea los proxies limpios).
set -euo pipefail
API="${TOXIPROXY_URL:-http://localhost:8474}"
TOXIC="${1:-}"

curl -sf "$API/proxies" >/dev/null || {
  echo "Toxiproxy no responde en $API (levanta el servicio: docker compose --profile chaos up -d toxiproxy)" >&2
  exit 1
}

create_proxy() {
  local name="$1" listen="$2" upstream="$3"
  if curl -sf "$API/proxies/$name" >/dev/null 2>&1; then
    echo "proxy $name ya existe"
  else
    curl -sf -X POST "$API/proxies" \
      -H 'Content-Type: application/json' \
      -d "{\"name\":\"$name\",\"listen\":\"$listen\",\"upstream\":\"$upstream\",\"enabled\":true}" \
      >/dev/null
    echo "proxy $name creado ($listen -> $upstream)"
  fi
}

create_proxy nats "0.0.0.0:8475" "nats:4222"
create_proxy postgres "0.0.0.0:8476" "postgres:5432"
create_proxy retail-mcp "0.0.0.0:8477" "retail-mcp:8082"

if [ -n "$TOXIC" ]; then
  for proxy in nats postgres retail-mcp; do
    case "$TOXIC" in
      latency-500ms)
        curl -sf -X POST "$API/proxies/$proxy/toxics" \
          -H 'Content-Type: application/json' \
          -d '{"name":"latency-500ms","type":"latency","attributes":{"latency":500,"jitter":50}}' >/dev/null ;;
      down)
        curl -sf -X POST "$API/proxies/$proxy/toxics" \
          -H 'Content-Type: application/json' \
          -d '{"name":"down","type":"timeout","attributes":{"timeout":0}}' >/dev/null ;;
      slow-timeout)
        curl -sf -X POST "$API/proxies/$proxy/toxics" \
          -H 'Content-Type: application/json' \
          -d '{"name":"slow-timeout","type":"timeout","attributes":{"timeout":30000}}' >/dev/null ;;
      *)
        echo "toxic desconocido: $TOXIC (latency-500ms | down | slow-timeout)" >&2
        exit 1 ;;
    esac
    echo "toxic $TOXIC aplicado a $proxy"
  done
fi
