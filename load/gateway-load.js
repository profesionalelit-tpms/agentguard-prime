// Prueba de carga del gateway (Fase 9, ADR-0014).
//
// Mide el sobrecoste del gateway comparando dos escenarios:
//   1. direct:  POST /mcp tools/call echo directamente al mock-mcp.
//   2. gateway: POST /mcp tools/call echo a traves del gateway
//               (auth + pin-check + politica + sandbox desactivado
//               con AGENTGUARD_SANDBOX=0 en laboratorio).
//
// Uso (con Docker, donde vive k6):
//   docker compose --profile observability up -d
//   k6 run load/gateway-load.js
//
// Variables de entorno:
//   BASE_URL    gateway, por defecto http://localhost:8000
//   MOCK_URL    mock-mcp directo, por defecto http://localhost:8081
//   VUS         usuarios virtuales por escenario (por defecto 10)
//   DURATION    duracion por escenario (por defecto 30s)
//
// Umbrales (SLO, ADR-0014): el gateway sin sandbox debe mantener
// p95 < 200 ms y una tasa de error < 1%. Si un cambio rompe un
// umbral, la CI falla. El sobrecoste se publica como
// p95(gateway) - p95(directo).
//
// NOTA (Fase 10, ADR-0051): k6 YA corre en local en este laboratorio:
// k6 v0.55.0 instalado en ~/bin/k6 (binario oficial de GitHub, no hay
// Docker). Correr con load/run-k6-local.sh [VUS] [DURATION], que
// levanta mock+gateway como load/harness.py y guarda el resumen en
// load/results/k6-<fecha>.json. Verificado 2026-12-02 (10 VUs, 20 s:
// directo p95 6,24 ms, gateway p95 163,52 ms, 0 errores, umbrales OK).
// load/harness.py sigue siendo el método de referencia para la tabla
// antes/después por concurrencia (1/5/10/20) porque da p50/p95/p99
// de ambos escenarios en una sola corrida.

import http from 'k6/http';
import { check } from 'k6';

const BASE_URL = __ENV.BASE_URL || 'http://localhost:8000';
const MOCK_URL = __ENV.MOCK_URL || 'http://localhost:8081';
const VUS = parseInt(__ENV.VUS || '10', 10);
const DURATION = __ENV.DURATION || '30s';

export const options = {
  scenarios: {
    direct: {
      executor: 'constant-vus',
      vus: VUS,
      duration: DURATION,
      exec: 'direct',
      tags: { scenario: 'direct' },
    },
    gateway: {
      executor: 'constant-vus',
      vus: VUS,
      duration: DURATION,
      exec: 'viaGateway',
      tags: { scenario: 'gateway' },
      startTime: DURATION, // secuencial: primero directo, luego gateway
    },
  },
  thresholds: {
    // SLO del gateway sin sandbox (ADR-0014).
    'http_req_duration{scenario:gateway}': ['p(95)<200'],
    'http_req_duration{scenario:direct}': ['p(95)<100'],
    http_req_failed: ['rate<0.01'],
  },
};

function echoPayload(id) {
  return JSON.stringify({
    jsonrpc: '2.0',
    id: id,
    method: 'tools/call',
    params: { name: 'echo', arguments: { text: 'ping' } },
  });
}

export function direct() {
  const res = http.post(
    `${MOCK_URL}/mcp`,
    echoPayload(__VU * 100000 + __ITER),
    { headers: { 'Content-Type': 'application/json' } },
  );
  check(res, {
    'direct: 200': (r) => r.status === 200,
    'direct: echo ok': (r) => r.json('result.text') === 'ping',
  });
}

export function viaGateway() {
  // Token de laboratorio (AGENTGUARD_LAB_ISSUER=1). Un token por VU.
// El agente debe estar en el registro (registry.py): para el
// laboratorio es 'agente-ventas' del tenant 'acme'.
  if (!globalThis.__token) {
    const tok = http.post(
      `${BASE_URL}/auth/token`,
      JSON.stringify({ agent_id: 'agente-ventas', tenant: 'acme' }),
      { headers: { 'Content-Type': 'application/json' } },
    );
    check(tok, { 'gateway: token 200': (r) => r.status === 200 });
    globalThis.__token = tok.json('access_token');
  }
  const res = http.post(
    `${BASE_URL}/mcp`,
    echoPayload(__VU * 100000 + __ITER),
    {
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${globalThis.__token}`,
      },
    },
  );
  check(res, {
    'gateway: 200': (r) => r.status === 200,
    'gateway: echo ok': (r) => r.json('result.text') === 'ping',
  });
}
