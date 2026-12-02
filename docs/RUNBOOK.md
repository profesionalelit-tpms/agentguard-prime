# Runbook de operaciones — AgentGuard Prime

> **Ámbito:** operaciones del gateway y del núcleo retail en el laboratorio.
> No es una guía de desarrollo ni de despliegue en producción.
> **Sin secretos en este documento:** ningún valor real de clave, token o
> contraseña. Donde un comando necesita un secreto, se indica cómo
> generarlo o de dónde leerlo, nunca el valor.
>
> **Docker:** en el entorno donde se escribió este runbook **no hay Docker**
> (`docker: command not found`). Todo lo marcado con
> 🐳 **«por verificar en máquina con Docker»** se leyó de
> `docker-compose.yml` y del código, pero **no se ejecutó**. Lo verificado
> sin Docker (con el `.venv` del repo) se indica como **«verificado en
> local»**. No inventes salidas: si un paso es 🐳, ejecútalo primero en una
> máquina con Docker y anota la salida real antes de confiar en él.

Documentos relacionados (no duplicados aquí):

- Observabilidad (stack OTel/Prometheus/Grafana, dashboards, alertas):
  [`RUNBOOK-OBSERVABILIDAD.md`](RUNBOOK-OBSERVABILIDAD.md).
- Suite de ataques y deuda conocida: [`ATAQUES.md`](ATAQUES.md).
- Decisiones de diseño citadas: `docs/adr/ADR-00XX-*.md` (se cita el ADR en
  cada sección que depende de él).

## 0. Mapa del sistema

Servicios y puertos (fuente: `docker-compose.yml`):

| Servicio | Contenedor | Puerto host | Salud |
|---|---|---|---|
| gateway | `agentguard-gateway` | `${GATEWAY_PORT:-8000}` | `GET /health` → `{"status":"ok"}` |
| mock-mcp | `agentguard-mock-mcp` | `${MOCK_MCP_PORT:-8081}` | `GET /health` → `{"status":"ok"}` |
| retail-mcp | `agentguard-retail-mcp` | `${RETAIL_MCP_PORT:-8082}` | `GET /health` → `{"status":"ok"}` |
| postgres | `agentguard-postgres` | `${POSTGRES_PORT:-5432}` | `pg_isready` |
| nats | `agentguard-nats` | `${NATS_PORT:-4222}` + `${NATS_HTTP_PORT:-8222}` | `GET http://localhost:8222/healthz` |
| opa | `agentguard-opa` | `${OPA_PORT:-8181}` | `opa version` (sin sonda HTTP) |
| openfga | `agentguard-openfga` | `${OPENFGA_PORT:-8080}` + playground `${OPENFGA_PLAYGROUND_PORT:-3000}` | `GET http://localhost:8080/healthz` |
| otel-lgtm (perfil `observability`) | `agentguard-otel-lgtm` | Grafana `${GRAFANA_PORT:-3000}`, OTLP 4317/4318, Prometheus 9090 | `GET http://localhost:3000/api/health` |
| toxiproxy (perfil `chaos`) | `agentguard-toxiproxy` | API 8474, proxies 8475–8477 | `GET http://localhost:8474/proxies` |

Volúmenes y datos (fuente: `docker-compose.yml`, `.env.example`):

| Dato | En el host (compose) | Dentro del contenedor |
|---|---|---|
| Políticas YAML | `./policies` (solo lectura) | `/policies` |
| Ledger de auditoría por tenant | `./audit-data/<tenant>.jsonl` | `/var/lib/agentguard/audit` |
| Ledger de facturación | `./billing-data/usage.db` | `/var/lib/agentguard/billing/usage.db` |
| Base retail | `./retail-data/<stem>.db` | `/data/retail.db` (tenant por defecto) |
| Postgres | volumen `pgdata` | `/var/lib/postgresql/data` |
| Socket Docker del sandbox | `/var/run/docker.sock` | `/var/run/docker.sock` |

**Qué está conectado de verdad y qué es solo provisionado** (fuente:
comentarios de `docker-compose.yml`):

- El gateway evalúa políticas con el **evaluador Python espejo de Rego**
  (`gateway/policies/evaluator.py`, ADR-0022). El sidecar **OPA no lo
  consume todavía** y **no se ha validado con Docker**.
- La autorización ReBAC usa el **enforcer en proceso**
  (`gateway/authorization/enforcer.py`, ADR-0043); el sidecar **OpenFGA no
  lo consume todavía** y **no se ha validado con Docker** (el modelo vive
  en `gateway/authorization/model.fga`; el sidecar no lo lee de un archivo
  al arrancar: hay que crear el store y cargar el modelo vía API).
- El núcleo retail corre sobre **SQLite** (`retail/store.py`); **ningún
  servicio se conecta aún a Postgres ni a NATS** (el relay usa el bus en
  memoria, ADR-0036/ADR-0038). Ambos servicios existen en el compose para
  validar que arrancan, no porque el camino normal los use.
- El sandbox es Docker real solo con `AGENTGUARD_SANDBOX_RUNTIME=docker`
  (o `auto` con docker en PATH). Con `auto` sin docker, o `fake`, corre
  **FakeRuntime: NO hay aislamiento real** (el gateway lo avisa en el log
  de arranque). Con `AGENTGUARD_SANDBOX=0` no hay sandbox: reenvío HTTP
  directo al mock, camino inseguro, solo laboratorio.

### Códigos de error que vas a ver (fuente: `gateway/main.py`)

| Código | Dónde | Significado |
|---|---|---|
| HTTP 401 / JSON-RPC `-32001` | auth | Token ausente, inválido, caducado o con `alg` distinto de EdDSA |
| HTTP 403 / JSON-RPC `-32003` | auth / tenant | Tenant del cuerpo distinto al del JWT, o tenant de otro tenant |
| HTTP 429 / JSON-RPC `-32029` | rate limit | Límite por agente o por tenant superado (§9) |
| JSON-RPC `-32004` | política | `deny` en modo enforce |
| JSON-RPC `-32005` | detección | Hallazgo bloqueante en argumentos o en resultado, en enforce |
| JSON-RPC `-32006` | autorización | OpenFGA denegó (enforce) o el enforcer no responde (siempre, también en observe) |
| JSON-RPC `-32602` | varios | Parámetros inválidos, herramienta no registrada, pin mismatch, aprobación inválida o con otros argumentos, sandbox bloqueado |
| JSON-RPC `-32603` / HTTP 502 | upstream / sandbox | MCP caído (fail-closed) o error del sandbox / timeout |
| HTTP 404 | `/auth/token` | Emisor de laboratorio desactivado (`AGENTGUARD_LAB_ISSUER=0`) |
| HTTP 404 / 403 / 409 | `/approvals/...` | Aprobación inexistente / de otro tenant o sin rol admin / ya no pendiente |

---

## 1. Arrancar el sistema y comprobar salud

### 1.1 Arranque normal (con Docker) 🐳 por verificar en máquina con Docker

```bash
cp .env.example .env   # solo la primera vez; rellena los secretos (ver §2 y §10)
docker compose up --build
```

Salida esperada: los servicios `gateway`, `mock-mcp`, `retail-mcp`,
`postgres`, `nats`, `opa` y `openfga` arrancan; `otel-lgtm` y `toxiproxy`
**no** arrancan (son perfiles aparte, ver §1.3). El gateway depende de
`mock-mcp` sano (`depends_on: service_healthy`).

Comprobación de salud (fuente: `gateway/main.py`, `mock-mcp/main.py`,
`retail-mcp/main.py`; los tres responden `{"status": "ok"}`):

```bash
curl -s http://localhost:8000/health; echo
curl -s http://localhost:8000/version; echo
curl -s http://localhost:8081/health; echo
curl -s http://localhost:8082/health; echo
docker compose ps   # 🐳 por verificar en máquina con Docker
```

Salida esperada (**verificada en local** contra el gateway y el mock
levantados con el `.venv`):

```json
{"status":"ok"}
{"service":"agentguard-prime-gateway","version":"0.1.0"}
{"status":"ok"}
{"status":"ok"}
```

Qué significa cada respuesta:

- `GET /health` → `{"status": "ok"}`: **liveness**. El proceso está arriba
  y responde. **No** comprueba dependencias (no dice nada del mock, de
  retail-mcp, de Postgres ni de NATS). Un `200` aquí con el mock caído
  sigue devolviendo `502 Upstream MCP unavailable (fail-closed)` en el
  primer `tools/call` (el pin-check no puede verificar la herramienta).
- `GET /version` → `{"service": "agentguard-prime-gateway", "version":
  "0.1.0"}`: versión de `AGENTGUARD_VERSION` (por defecto `0.1.0`).
  Sirve para confirmar qué build está corriendo tras un despliegue.
- Si `curl` no conecta (`Connection refused`): el contenedor no arrancó
  o el puerto del host no es el que crees. Revisa `GATEWAY_PORT` en
  `.env` y `docker compose ps` / `docker compose logs gateway`
  (🐳 por verificar en máquina con Docker).
- Si `/health` responde pero el log del gateway trae
  `AVISO: el gateway arranca con FakeRuntime ... NO hay aislamiento real`:
  el sandbox no tiene aislamiento real (ver §0). En laboratorio es
  esperado sin Docker; en un despliegue que deba aislar, es un
  **no-go**: revisa `AGENTGUARD_SANDBOX_RUNTIME` y que el daemon Docker
  sea alcanzable por el socket montado.
- Si el log trae `AGENTGUARD_ED25519_PRIVATE_KEY_PEM no definida: se
  generó una clave Ed25519 efímera en memoria`: los tokens mueren al
  reiniciar (ver §2.1). En laboratorio es esperado; fuera de él, no.

### 1.2 Arranque sin Docker (laboratorio, verificado en local)

Sin Docker se pueden levantar gateway y mock-mcp con el `.venv` del repo
(`.venv/bin/python`, que trae `fastapi`, `uvicorn` y `cryptography`):

```bash
# Terminal 1 — mock-mcp (desde la raíz del repo)
cd mock-mcp && ../.venv/bin/python -m uvicorn main:app --port 8081 --host 127.0.0.1

# Terminal 2 — gateway (desde la raíz del repo)
MOCK_MCP_URL=http://127.0.0.1:8081 RETAIL_MCP_URL=http://127.0.0.1:8082 \
  AGENTGUARD_SANDBOX=0 .venv/bin/python -m uvicorn gateway.main:app \
  --port 8123 --host 127.0.0.1
```

Notas (verificado en local el 2026-12-02):

- `AGENTGUARD_SANDBOX=0` es necesario aquí porque no hay Docker: sin él,
  el gateway intentaría el sandbox y el `tools/call` fallaría.
- `RETAIL_MCP_URL` apunta a un puerto sin nada: el pin-check prueba
  primero el mock y luego retail-mcp; si el mock anuncia la herramienta,
  no necesita retail-mcp. Si el mock está caído, el pin-check falla con
  `-32603 Upstream MCP unavailable (fail-closed)` aunque retail-mcp
  estuviera arriba y no anunciara esa herramienta.
- Sin el stack OTel verás en el log reintentos de exportar trazas a
  `localhost:4317` (`StatusCode.UNAVAILABLE`): es ruido esperado, el
  gateway sigue sirviendo (la observabilidad es fail-open, ADR-0049).
- Al arrancar, el job de facturación hace un sync + reconcile y deja en
  el log una línea como `reconciliación de facturación con divergencias:
  sin_enviar=22 sin_fila_local=0 cantidad_distinta=0` (ver §10).

### 1.3 Perfiles opcionales 🐳 por verificar en máquina con Docker

```bash
# Observabilidad (Grafana + Prometheus + Loki + Tempo + Pyroscope)
docker compose --profile observability up otel-lgtm
# Caos (Toxiproxy para NATS, Postgres y retail-mcp)
docker compose --profile chaos up toxiproxy
```

Detalle en [`RUNBOOK-OBSERVABILIDAD.md`](RUNBOOK-OBSERVABILIDAD.md) §1.

**Conflicto de puerto conocido** (fuente: `docker-compose.yml`): el
playground de OpenFGA y Grafana usan el 3000 por defecto en el host. Si
levantas ambos, cambia uno: `GRAFANA_PORT=3001` o
`OPENFGA_PLAYGROUND_PORT=3002`.

---

## 2. Rotar claves

Hay **tres claves distintas** y rotar una **no** rota las demás:

| Clave | Para qué | Dónde vive | Qué invalida al rotarla |
|---|---|---|---|
| JWT de emisión (Ed25519) | Firmar tokens de laboratorio (`POST /auth/token`) | `AGENTGUARD_ED25519_PRIVATE_KEY_PEM` (env, PEM PKCS8) o efímera en memoria | **Todos los tokens emitidos** con la clave vieja dejan de verificar al instante |
| Firma de auditoría por tenant (Ed25519) | Firmar lotes del ledger (`<tenant>.jsonl`) | `AGENTGUARD_AUDIT_KEYS_DIR/<tenant>.pem` (+ `<tenant>.pub`) | Nada ya emitido: los lotes viejos siguen verificando con la **clave pública vieja** (§2.2) |
| Token interno retail | Gateway → retail-mcp (`X-Retail-Internal-Token`) | `RETAIL_INTERNAL_TOKEN` (env, en `.env`) | Las llamadas gateway → retail-mcp con el token viejo → 401 |

### 2.1 JWT de emisión (Ed25519)

**Cómo funciona** (fuente: `gateway/tokens.py`, ADR-0012/ADR-0019):

- Solo se acepta `EdDSA` (alg pinning: `none` y `HS256` se rechazan).
- TTL por defecto **900 s (15 min)**, configurable con
  `AGENTGUARD_TOKEN_TTL_SECONDS`.
- La clave se carga **una sola vez por proceso** (`_load_keys` con caché
  en memoria). **Cambiar la variable sin reiniciar no hace nada.**
- Si `AGENTGUARD_ED25519_PRIVATE_KEY_PEM` está vacía, el gateway genera
  una clave **efímera en memoria** al arrancar: cada reinicio invalida
  todos los tokens. La clave **nunca** se escribe en disco ni en el repo.

**Generar una clave nueva** (verificado en local con `.venv/bin/python`,
que trae `cryptography`; el `python3` del sistema no la trae):

```bash
.venv/bin/python -c "
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization
k = Ed25519PrivateKey.generate()
pem = k.private_bytes(serialization.Encoding.PEM,
                      serialization.PrivateFormat.PKCS8,
                      serialization.NoEncryption())
open('/tmp/agentguard-jwt-nueva.pem', 'wb').write(pem)
print('clave generada en /tmp/agentguard-jwt-nueva.pem')
"
```

Salida esperada: `clave generada en /tmp/agentguard-jwt-nueva.pem`, y el
archivo empieza por `-----BEGIN PRIVATE KEY-----`.

**Rotar:**

1. Copia el contenido del PEM en `AGENTGUARD_ED25519_PRIVATE_KEY_PEM`
   de `.env` (multilínea; o mejor, pásala por el mecanismo de secretos
   de tu despliegue, **nunca** en el repo: `.env` está en `.gitignore`).
2. Reinicia el gateway: `docker compose restart gateway`
   (🐳 por verificar en máquina con Docker).
3. Emite un token de prueba y verifica que funciona (§1.2 muestra el
   flujo). Todos los tokens viejos quedan invalidados de inmediato:
   avisa a los agentes para que pidan uno nuevo.

**Qué hacer mientras tanto si un token se filtra — H-7 (sin revocación):**

- **No existe** `POST /auth/revoke` ni denylist de `jti` (deuda conocida
  H-7, severidad Media, `docs/ATAQUES.md` y ADR-0053). Un token filtrado
  **vale hasta su `exp`**, como mucho 15 min con el TTL por defecto.
- Mitigación inmediata: **rotar la clave de emisión** (§2.1) — invalida
  el token filtrado **y todos los demás**; es el único «botón de
  pánico» que existe hoy. Si el TTL se subió por encima de 900 s,
  el daño de una filtración dura más: no lo subas sin motivo.
- Mitigación preventiva: mantén el TTL en 900 s y, en producción,
  **no despliegues el emisor de laboratorio** (`AGENTGUARD_LAB_ISSUER=0`;
  los tokens los emite un IdP real). El emisor lab acuña tokens `owner`
  de cualquier tenant sin autenticación (deuda H-2, solo-lab).

### 2.2 Claves de firma de auditoría por tenant

**Cómo funciona** (fuente: `gateway/audit/keys.py`, `gateway/audit/ledger.py`):

- Una clave Ed25519 por tenant: privada en
  `AGENTGUARD_AUDIT_KEYS_DIR/<tenant>.pem` (PEM PKCS8), pública en
  `<tenant>.pub` junto a ella (la pone el operador).
- Si no existe el `.pem`, el gateway genera una clave **efímera en
  memoria** y avisa en el log: las firmas de ese proceso **no se podrán
  verificar tras reiniciar** (el verificador dará `INCOMPLETE`).
- Cada `AGENTGUARD_AUDIT_BATCH_SIZE` entradas (10 por defecto) el
  ledger appendea una línea `batch_signature` firmada con esa clave.
- La clave queda en **caché por proceso** (`_KEY_CACHE`): cambiar el
  archivo sin reiniciar no hace nada.
- **Aquí nunca se escribe ninguna clave**: ni en el repo ni en el
  directorio de auditoría (`audit-keys/` está en `.gitignore`).

**Generar un par nuevo** (mismo comando que §2.1, guardando además la
pública):

```bash
.venv/bin/python -c "
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization
k = Ed25519PrivateKey.generate()
priv = k.private_bytes(serialization.Encoding.PEM,
                       serialization.PrivateFormat.PKCS8,
                       serialization.NoEncryption())
pub = k.public_key().public_bytes(serialization.Encoding.PEM,
                                  serialization.PublicFormat.SubjectPublicKeyInfo)
open('/tmp/acme-nueva.pem', 'wb').write(priv)
open('/tmp/acme-nueva.pub', 'wb').write(pub)
print('par generado')
"
```

Salida esperada: `par generado`; la pública empieza por
`-----BEGIN PUBLIC KEY-----`.

**Rotar:**

1. **Guarda la pública vieja** (`<tenant>.pub` actual) en un lugar
   seguro fuera del directorio de claves. La vas a necesitar para
   verificar los lotes firmados con la clave vieja.
2. Sustituye `<tenant>.pem` y `<tenant>.pub` en
   `AGENTGUARD_AUDIT_KEYS_DIR` por el par nuevo.
3. Reinicia el gateway (`docker compose restart gateway` 🐳).
4. Verifica el ledger con la clave **nueva** y con la **vieja**
   (ver §5): los lotes viejos solo verifican con la pública vieja
   (`--public-key <ruta-a-la-.pub-vieja>`), los nuevos solo con la
   nueva. El verificador resuelve la pública en este orden
   (`gateway/audit/verify.py`): `--public-key` explícito, luego
   `AGENTGUARD_AUDIT_KEYS_DIR/<tenant>.pub`, luego
   `<raíz del repo>/audit-keys/<tenant>.pub`. Si el `.pub` del
   directorio ya es el nuevo, los lotes viejos darán `FAIL` con esa
   clave — eso no significa manipulación, significa que estás
   verificando con la clave equivocada; repite con la vieja.

**Si sale otra cosa:**

- `INCOMPLETE: el ledger tiene firmas de lote pero no se dio ninguna
  clave pública de confianza`: no hay `.pub` donde el verificador
  busca (es el estado actual del laboratorio: las claves eran
  efímeras y no hay `audit-keys/`). No es un fallo de la cadena; es
  que no hay con qué comprobar las firmas. Genera el par (§2.2) y
  vuelve a verificar con `--public-key`.
- Tras rotar, los lotes nuevos se firman con `key_id` distinto
  (SHA-256 de la pública en crudo). Es esperado; no es manipulación.

### 2.3 Token interno retail (`RETAIL_INTERNAL_TOKEN`)

- Es el secreto que solo conoce el gateway; lo inyecta en el sandbox
  como variable de entorno y retail-mcp lo exige en el header
  `X-Retail-Internal-Token` en cada llamada (también en `tools/list`).
  Sin él, retail-mcp rechaza todo con 401 (fail-closed).
- Rotar: genera un valor largo al azar, ponlo en `.env`
  (`RETAIL_INTERNAL_TOKEN`) y reinicia **gateway y retail-mcp**
  (`docker compose restart gateway retail-mcp` 🐳). Si rotas solo uno
  de los dos, las herramientas retail fallan con 401 y el gateway lo
  traduce en `-32603` (o 403 limpio si el 401 trae `X-Retail-Tenant`,
  ver §0).
- **Nunca** va en el repo ni en el ledger ni en los logs.

---

## 3. Cambiar de modo observe → enforce por tenant

**Cómo funciona** (fuente: `gateway/main.py`, `gateway/mode.py`,
`policies/acme-v1.yaml`, ADR-0024):

- El modo es **por tenant**. Precedencia: **override en memoria**
  (`POST /policies/mode`) > `mode:` del YAML del tenant
  (`policies/<tenant>-v1.yaml`) > `AGENTGUARD_MODE` (por defecto
  `observe`).
- El override **no toca archivos y se pierde al reiniciar**; cada
  réplica tiene sus propios overrides.
- Solo un **admin u owner del mismo tenant** puede cambiarlo (403 en
  caso contrario). El rol viaja en el claim `role` del token
  (`owner`/`admin`/`member`; sin claim, `member`).
- El cambio queda en el log de observación como `mode_changed` y en el
  ledger del tenant.

**Consultar el modo efectivo** (verificado en local):

```bash
TOK=$(curl -s -X POST http://localhost:8000/auth/token \
  -H 'Content-Type: application/json' \
  -d '{"agent_id":"agente-ventas","tenant":"acme","role":"admin"}' \
  | python3 -c "import sys,json;print(json.load(sys.stdin)['access_token'])")
curl -s "http://localhost:8000/policies/mode?tenant=acme" \
  -H "Authorization: Bearer $TOK"; echo
```

Salida esperada (sin override, YAML de `acme` en `observe`):

```json
{"tenant":"acme","mode":"observe","source":"yaml"}
```

`source` es `override`, `yaml` o `default`. Errores: 400 si falta
`?tenant=`; 403 si consultas el modo de otro tenant; 500 si las
políticas no cargan y no hay override.

**Cambiar a enforce** (verificado en local):

```bash
curl -s -X POST http://localhost:8000/policies/mode \
  -H "Authorization: Bearer $TOK" -H 'Content-Type: application/json' \
  -d '{"tenant":"acme","mode":"enforce"}'; echo
```

Salida esperada:

```json
{"tenant":"acme","mode":"enforce","source":"override"}
```

**Efecto del cambio** (qué cambia en el acto, y qué no):

| Decisión | observe | enforce |
|---|---|---|
| Política `deny` | Se registra `denied_observed` y **se ejecuta** | `-32004`, no se ejecuta |
| Política `approval_required` | Se registra `pending_approval` y **se ejecuta** | Se crea aprobación pendiente, se devuelve `approval_required` sin ejecutar (§4) |
| Detección con hallazgo bloqueante | Se registra `detection_flagged` y **se ejecuta** | `-32005`, no se ejecuta |
| Denegación ReBAC explícita (OpenFGA) | Se registra `denied_authorization` y **se ejecuta** | `-32006`, no se ejecuta |
| Enforcer no disponible | **Siempre `-32006`** (fail-closed, también en observe) | Igual |
| Carga de políticas rota | **Siempre fail-closed**: `-32004` `policy load failed` | Igual |

**Volver a observe:** mismo endpoint con `"mode":"observe"`. Para
volver al modo del YAML sin reiniciar no hay endpoint público: el
override solo se borra reiniciando el gateway o desde tests
(`gateway.mode.clear`). Si quieres que el cambio **sobreviva a un
reinicio**, edita `mode:` en `policies/<tenant>-v1.yaml` y recarga
(ver §3.1).

**Si sale otra cosa:**

- `{"detail":"solo un admin del mismo tenant puede cambiar el modo"}`
  (403): el token es `member` o de otro tenant. Emite un token con
  `"role":"admin"` para ese tenant.
- `{"detail":"mode debe ser 'observe' o 'enforce'"}` (400): el modo
  no es uno de esos dos valores.
- Tras el cambio, las llamadas ya en curso no se ven afectadas; el
  modo se lee por llamada.

### 3.1 Cambio persistente vía YAML + recarga

```bash
# 1. Edita policies/acme-v1.yaml:  mode: observe  ->  mode: enforce
# 2. Recompila el espejo Rego (el gateway evalúa con Python, pero el
#    Rego debe mantenerse al día; ver gateway/policies/cli.py):
.venv/bin/python -m gateway.policies.cli
#    Salida esperada: "compiladas N reglas de M tenant(s) (versión V) -> policies/agentguard.rego"
#    Si un YAML es inválido, no escribe nada y sale con código 1.
# 3. Recarga en caliente (solo admin/owner; global: afecta a todos los tenants):
curl -s -X POST http://localhost:8000/policies/reload \
  -H "Authorization: Bearer $TOK"; echo
#    Salida esperada: {"reloaded": true, "tenants": ["acme", ...]}
```

Notas: el gateway además **recarga solo** cuando cambia el `mtime` del
directorio de políticas (lo comprueba en cada evaluación), así que
editar el YAML suele bastar sin llamar a `/reload`; el endpoint fuerza
la recarga y confirma el resultado. Si la carga falla, responde 500 y
**conserva el bundle viejo válido** (ADR-0024); el fallo queda en el
ledger como `policy_reload_failed`. Un `member` recibe 403.

---

## 4. Aprobar (o rechazar) una llamada que pide aprobación humana

**Cómo funciona** (fuente: `gateway/main.py`, `gateway/approvals.py`,
ADR-0023):

- Cuando una regla con `require_approval: true` se evalúa en modo
  **enforce**, el gateway **no ejecuta**: crea una aprobación pendiente
  y devuelve `{"status": "approval_required", "approval_id": ...}`.
  En `observe` no se crea nada (se registra y se ejecuta).
- La aprobación es de **un solo uso** y está **ligada a los argumentos
  canónicos aprobados**: reenviarla con otros argumentos se rechaza
  con `-32602`, aunque coincidan herramienta, tenant y agente.
- La aprobación **no salta la detección**: una llamada aprobada con
  una inyección en los argumentos se bloquea por detección (`-32005`)
  antes de llegar al ligue de argumentos.
- Solo un **admin u owner del mismo tenant** puede aprobar o rechazar.
- El store es **en memoria y se pierde al reiniciar**: las pendientes
  tras un reinicio hay que pedirlas de nuevo (el cliente vuelve a
  llamar y se crea otra).
- Estados: `pending` → `approved` → `executed`, o `pending` →
  `rejected`. Decidir sobre una no pendiente es **409**.

**Flujo completo** (verificado en local el 2026-12-02 contra gateway +
mock-mcp, con `AGENTGUARD_SANDBOX=0`; el tenant `acme` en `enforce` y
la regla `ventas-readfile-aprobacion` de `policies/acme-v1.yaml`):

```bash
B=http://localhost:8000
# 1. Token admin del tenant (el agente que llama puede ser member;
#    quien APRUEBA debe ser admin del mismo tenant)
TOK=$(curl -s -X POST $B/auth/token -H 'Content-Type: application/json' \
  -d '{"agent_id":"agente-ventas","tenant":"acme","role":"admin"}' \
  | python3 -c "import sys,json;print(json.load(sys.stdin)['access_token'])")
# 2. La llamada que pide aprobación
curl -s -X POST $B/mcp -H "Authorization: Bearer $TOK" \
  -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/call",
       "params":{"name":"read_file","arguments":{"path":"/tmp/notas.txt"}}}'; echo
```

Salida esperada:

```json
{"jsonrpc":"2.0","id":1,"result":{"status":"approval_required",
  "approval_id":"f7f003c839984138acb897ae707eac51","tool":"read_file",
  "reason":"la regla 'ventas-readfile-aprobacion' exige aprobación humana antes de ejecutar la herramienta"}}
```

```bash
# 3. Ver pendientes del propio tenant
curl -s "$B/approvals" -H "Authorization: Bearer $TOK"; echo
#    {"approvals":[{"id":"f7f003c8...","trace_id":"...","tenant":"acme",
#      "agent_id":"agente-ventas","tool":"read_file",
#      "arguments":{"path":"/tmp/notas.txt"},"status":"pending",
#      "created_at":"2026-12-02T18:47:20.880705+00:00"}]}
#    (filtrado siempre al tenant del JWT: un ?tenant= distinto devuelve lista vacía)

# 4a. APROBAR
AID=f7f003c839984138acb897ae707eac51
curl -s -X POST "$B/approvals/$AID/approve" -H "Authorization: Bearer $TOK"; echo
#    {"id":"...","trace_id":"...","tenant":"acme","agent_id":"agente-ventas",
#     "tool":"read_file","arguments":{"path":"/tmp/notas.txt"},
#     "status":"approved","created_at":"..."}

# 4b. O RECHAZAR (en lugar de aprobar)
curl -s -X POST "$B/approvals/$AID/reject" -H "Authorization: Bearer $TOK"; echo
#    Igual que aprobar, con "status":"rejected".
```

```bash
# 5. El cliente reenvía LA MISMA llamada con el header X-Approval-Id
#    (mismos herramienta, agente, tenant y ARGUMENTOS byte a byte)
curl -s -X POST $B/mcp -H "Authorization: Bearer $TOK" \
  -H "X-Approval-Id: $AID" -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","id":2,"method":"tools/call",
       "params":{"name":"read_file","arguments":{"path":"/tmp/notas.txt"}}}'; echo
```

Salida esperada (con el mock; con sandbox Docker el resultado es el
de la herramienta real):

```json
{"jsonrpc":"2.0","id":2,"result":{"path":"/tmp/notas.txt",
  "content":"contenido simulado de /tmp/notas.txt (mock)"}}
```

```bash
# 6. Comprobar el estado final
curl -s "$B/approvals/$AID" -H "Authorization: Bearer $TOK"; echo
#    "status":"executed"  (ya no se puede reutilizar)
```

**Si sale otra cosa** (todo verificado en local salvo el 404, que es
de código):

- `{"detail":"solo un admin del mismo tenant puede decidir sobre esta
  aprobación"}` (HTTP 403): quien llama es `member` o de otro tenant.
- `{"detail":"aprobación no encontrada"}` (HTTP 404): id inexistente
  (o el gateway reinició y el store en memoria se vació: hay que pedir
  la aprobación de nuevo).
- `{"detail":"la aprobación ya no está pendiente"}` (HTTP 409): ya
  aprobada, rechazada o ejecutada. No hay vuelta atrás: si se rechazó
  por error, el cliente debe hacer la llamada de nuevo y se crea una
  aprobación nueva.
- `{"jsonrpc":"2.0","id":2,"error":{"code":-32602,"message":"Invalid or
  not approved approval id"}}`: la aprobación está rechazada, es de
  otro agente/tenant/herramienta, o **los argumentos no son los
  aprobados** (un solo argumento distinto la invalida; `2` y `2.0` no
  son el mismo argumento). Reenvía exactamente lo aprobado.
- La aprobación aprobada **se marca como ejecutada aunque la
  ejecución falle después** (detección, sandbox): un solo uso, se
  ejecute o no. Si falló por detección (`-32005`), corrige el
  contenido y pide una aprobación nueva.
- La decisión queda en el ledger como `approval_approved` /
  `approval_rejected` (con el actor) y la ejecución como
  `approval_executed` (§5).

---

## 5. Verificar el ledger de auditoría

**Cómo funciona** (fuente: `gateway/audit/verify.py`,
`gateway/audit/cli.py`, `gateway/audit/ledger.py`, ADR-0005/ADR-0028/
ADR-0031):

- Un archivo JSONL por tenant: `<tenant>.jsonl` en
  `AGENTGUARD_AUDIT_DIR` (en compose, `./audit-data/` del host).
- Cada entrada lleva `seq`, `timestamp`, `tenant`, `agent_id`,
  `action`, `decision`, `reason`, `trace_id`, `prev_hash` y `hash`
  (SHA-256 canónico de la entrada sin el campo `hash`, encadenado
  desde el génesis `prev_hash: "GENESIS"`).
- Cada 10 entradas (o `AGENTGUARD_AUDIT_BATCH_SIZE`) se appendea una
  línea `batch_signature` (firma Ed25519 del tenant sobre el hash del
  lote). Con Rekor activado (`AGENTGUARD_AUDIT_REKOR=1`) hay además
  `<tenant>.anchors.jsonl`.
- El verificador **recalcula la cadena desde el génesis**, comprueba
  secuencia sin huecos, firmas de lote con la clave pública de
  confianza y, si hay anclajes, los comprueba contra Rekor.

**Comando** (verificado en local):

```bash
# Desde la raíz del repo (usa .venv/bin/python; el python3 del sistema
# no tiene las dependencias):
.venv/bin/python -m gateway.audit verify <tenant> [--audit-dir DIR] \
  [--public-key PATH] [--no-anchors]
```

Ejemplo real (2026-12-02, tenant `acme`, sin `--public-key` porque las
claves de firma eran efímeras y no hay `audit-keys/`):

```bash
.venv/bin/python -m gateway.audit verify acme --no-anchors; echo "exit=$?"
```

Salida real:

```text
Verificación del ledger de auditoría — tenant: acme
  - cadena: 212 entradas verificadas desde el génesis (seq 1..212), sin huecos y con hashes recalculados
  ! el ledger tiene firmas de lote pero no se dio ninguna clave pública de confianza (--public-key o AGENTGUARD_AUDIT_KEYS_DIR/<tenant>.pub); sin ella las firmas no se pueden comprobar
Resultado: INCOMPLETE
  (no se pudo comprobar algo: no es una verificación.)
exit=2
```

**Resultados y qué hacer en cada caso** (fuente: `gateway/audit/verify.py`):

| Resultado | Exit | Significado | Qué hacer |
|---|---|---|---|
| `OK` | 0 | Cadena + firmas + anclajes comprobados contra Rekor | Nada. Es la única verificación total. |
| `PARTIAL` | 0 | Cadena y firmas bien, pero **sin anclaje externo** que comprobar (Rekor apagado o `--no-anchors`) | Aceptable en laboratorio. **No** es protección contra el operador: quien controla el servidor y las claves puede reescribir toda la cadena y firmarla de nuevo. Para verificación total, activa el anclaje Rekor (ADR-0030) y verifica sin `--no-anchors`. |
| `FAIL` | 1 | **Manipulación detectada**: hash que no recomputa, hueco en la secuencia, firma de lote inválida o `prev_hash` que no coincide | **No confiar en este ledger.** Avisa a seguridad, preserva el archivo tal cual (copia, no lo edites), revisa quién tuvo acceso al host y a las claves, y reconstruye la verdad desde otras fuentes (logs de Loki, métricas). No «repares» el archivo a mano: reescribirlo destruye la prueba. |
| `INCOMPLETE` | 2 | **No se pudo comprobar algo** (no es una verificación) | Lee el mensaje `!`: archivo ausente o ilegible; línea que no es JSON; entrada incompleta; firmas sin clave pública de confianza; lote completo sin firmar; anclaje en estado `pending`/`unverified` o sin acceso a Rekor. Corrige la causa (p. ej. pasa `--public-key <tenant>.pub`, ver §2.2) y repite. Un `INCOMPLETE` **no** es un `OK` ni un `FAIL`. |

**Notas operativas:**

- El verificador debe usar el **mismo tamaño de lote** con el que se
  firmó (`AGENTGUARD_AUDIT_BATCH_SIZE`, 10 por defecto); si cambió,
  los lotes completos sin firmar se detectan mal.
- `--no-anchors` degrada el mejor resultado posible a `PARTIAL`.
- Para mirar el ledger a mano (solo lectura): cada línea es un JSON
  con `decision` (`auth_ok`, `token_issued`, `allowed_observed`,
  `denied_policy`, `pending_approval`, `approval_approved`,
  `approval_rejected`, `mode_changed`, `sandbox_executed`,
  `detection_flagged`, `billing_sync`, … — ver `gateway/observe.py`).
  Ejemplo real de línea: `{"action":"auth/token","agent_id":"agente-ventas","decision":"token_issued","hash":"0be5...","prev_hash":"GENESIS","reason":"","seq":1,"tenant":"acme","timestamp":"2026-12-02T18:18:19.470039+00:00","trace_id":"..."}`.
- **Nunca edites el ledger a mano**: cualquier cambio rompe la cadena
  y el verificador dará `FAIL`.

---

## 6. Recuperar una saga atascada

**Cómo funciona** (fuente: `retail/saga.py`, `retail/service.py`,
`retail/store.py`, ADR-0039):

- Pasos de la saga de un pedido, en orden: `reserve_stock` →
  `charge` → `confirm_order` → `ship_order` → `notify_customer`.
- El estado vive en el store (`save_saga`/`load_saga`, tabla
  `saga_states` del SQLite retail). Antes de cada paso se persiste el
  estado con `current_step` y `attempts` incrementado: si el proceso
  muere dentro de un paso, la reanudación sabe dónde estaba y **no
  repite lo ya completado** (pasos y compensaciones idempotentes,
  claves `order:<id>:<paso>`).
- Estados terminales (ninguno admite más pasos): `completed`,
  `compensated`, `failed`, `needs_manual_review`. Solo `running`
  necesita recuperación.
- **No hay endpoint HTTP** para ver o reanudar sagas: se hace con
  Python contra el store, o con `sqlite3` en solo lectura (ver abajo).
- La alerta de saga atascada (gauge `agentguard_saga_open > 0`
  durante 15 min) está en
  [`RUNBOOK-OBSERVABILIDAD.md`](RUNBOOK-OBSERVABILIDAD.md) §4.

**Ver sagas abiertas** (solo lectura; ruta en compose `/data/retail.db`
para el tenant por defecto, `/data/retail-<tenant>.db` para los demás —
ver `retail-mcp/main.py`, `_TenantStores._path_for`; en local la base
es `./retail-data.db`):

```bash
# En el host (compose): la base está en ./retail-data/
sqlite3 "file:./retail-data/retail.db?mode=ro" \
  "SELECT saga_id, json_extract(state,'\$.status') AS status, \
          json_extract(state,'\$.order_id') AS pedido, \
          json_extract(state,'\$.current_step') AS paso, \
          json_extract(state,'\$.failed_step') AS paso_fallido, \
          json_extract(state,'\$.error') AS error, updated_at \
   FROM saga_states ORDER BY updated_at;"
```

O con Python (desde la raíz del repo):

```bash
.venv/bin/python -c "
from retail.store import EventStore
store = EventStore('./retail-data.db', tenant='acme')
for s in store.list_sagas(status='running'):
    st = s['state']
    print(st['saga_id'], st['order_id'], st['status'],
          'paso:', st.get('current_step'), 'fallido:', st.get('failed_step'))
"
```

**Reanudar todas las sagas en `running`** (verificado en local contra
una copia de la base; el estado es el mismo):

```bash
.venv/bin/python -c "
from retail.store import EventStore
from retail.bus import InMemoryBus
from retail.service import RetailService
store = EventStore('./retail-data/retail.db', tenant='acme')
service = RetailService(store, InMemoryBus(), tenant='acme')
for final in service.orchestrator.resume_all():
    print(final['saga_id'], final['order_id'], '->', final['status'])
"
```

`resume_all()` retoma cada saga desde sus `completed_steps`: los pasos
ya hechos **no se re-ejecutan**. Si una saga se cayó a mitad de una
compensación, retoma la compensación sin reintentar el paso fallido.
Salida esperada con el store vacío: `[]` (nada que reanudar).

**El caso que exige decisión humana: pedido pagado sin envío.**
Verificado en local (saga con `ship_order` roto a propósito):

```text
saga: failed | error: compensación cancel_order (paso confirm_order) falló:
  no se puede cancelar un pedido en estado 'confirmed' |
  error original: ship_order: transportista caído
pedido: confirmed
```

Qué pasó y por qué (ADR-0039 §5): el envío falló con el pedido ya
confirmado; la primera compensación LIFO es `cancel_order`, y el
agregado **prohíbe cancelar desde `confirmed`** (solo desde `created`,
`stock_reserved` o `payment_failed`). La compensación se detiene ahí,
**antes del reembolso**: el pedido queda **pagado y confirmado, el
stock sigue reservado y no hay ningún `PaymentRefunded`**. Es
deliberado:

- **No reembolses a ciegas.** Reembolsar sin cancelar ni liberar el
  stock dejaría al cliente con el dinero y el pedido confirmado con el
  stock reservado, listo para enviarse dos veces.
- **No liberes el stock a ciegas.** Un pedido pagado sin reembolso no
  se libera nunca por programa (ADR-0045): sería regalar stock que un
  cliente ya pagó y que aún se puede enviar.

**Qué hacer** (decisión humana, en este orden):

1. Comprueba el estado real del pedido (proyección, que es la verdad
   del historial, no el estado en memoria de la saga):
   `service.get_order('<order_id>')` → debe decir `confirmed`.
2. Decide con el cliente / el transportista: **¿se envía o se
   reembolsa?**
   - **Se envía** (camino diseñado): el pedido sigue siendo enviable
     desde `confirmed` con `RetailService.ship_order` (verificado en
     local: devuelve `{'order_id': ..., 'status': 'shipped',
     'tracking': 'TRK-...'}` y el pedido pasa a `shipped`):
     ```bash
     .venv/bin/python -c "
     from retail.store import EventStore
     from retail.bus import InMemoryBus
     from retail.service import RetailService
     store = EventStore('./retail-data/retail.db', tenant='acme')
     service = RetailService(store, InMemoryBus(), tenant='acme')
     print(service.ship_order('<order_id>'))
     print(service.get_order('<order_id>')['status'])
     "
     ```
     Solo funciona desde `confirmed`; desde cualquier otro estado
     lanza `ValueError`.
   - **Se reembolsa**: no hay un botón para eso. Es una operación
     manual fuera de la saga (devolver el dinero por el medio de cobro
     y dejar constancia); **no** inventes un reembolso editando el
     store. Anota la decisión y el motivo; si el caso se repite, es
     trabajo de diseño, no de operación.
3. Si la saga quedó en `needs_manual_review` (el envío ya salió y la
   compensación se detuvo en `cancel_shipment`): **tampoco** reembolses
   ni liberes stock automáticamente. El pedido está en camino; decide
   con el cliente.
4. Si la saga quedó en `failed` por una compensación fallida distinta:
   lee `error` en el estado (dice qué compensación falló y cuál fue el
   error original) y actúa sobre ese paso concreto; no reintentes la
   saga entera (el orquestador no reintenta pasos: el reintento de
   cobro, por ejemplo, es a nivel de servicio desde `payment_failed`,
   o con una saga nueva).

**Si sale otra cosa:**

- `resume_all()` devuelve una saga en `failed` de nuevo: lee su
  `error` — es el estado diseñado para ese fallo, no un error de
  `resume_all`. Pasa a la decisión humana de arriba.
- El store no tiene la tabla `saga_states` o está vacío: es normal
  antes del primer pedido (la base se crea y se siembra al arrancar
  retail-mcp). En el laboratorio actual `./retail-data.db` tiene 0
  sagas (verificado en local).
- **No toques el store con el servicio corriendo** para escribir:
  retail-mcp es el único dueño del SQLite (hilo único, ver
  `retail-mcp/main.py`, `_ServiceRunner`). Para recuperación, para
  retail-mcp primero o trabaja sobre una copia y restaura después
  (ver §10). Las lecturas con `sqlite3 ... ?mode=ro` son seguras.

---

## 7. Cuando falla la auditoría o falla la detección (fail-open deliberado)

### 7.1 La auditoría falla al escribir

**Es fail-open a propósito** (ADR-0032 §3, excepción deliberada a
ADR-0016 fail-closed): un fallo de auditoría **nunca** convierte una
llamada permitida en un 500. Si lo hiciera, un atacante podría
denegar el servicio llenando o rompiendo el disco de auditoría.
La petición sigue su curso; la decisión queda en memoria y en el log.

**Cómo se detecta** (fuente: `gateway/observe.py`,
`gateway/audit/ledger.py`):

- En el log del gateway (JSON, ver
  [`RUNBOOK-OBSERVABILIDAD.md`](RUNBOOK-OBSERVABILIDAD.md) §2):
  `fallo al escribir en el ledger de auditoría (tenant=..., action=...,
  decision=...): <error>` o `el ledger de auditoría rechazó la entrada
  (tenant=..., action=..., decision=...)`.
- También: `No se pudo escribir en el ledger de auditoría (<ruta>):
  <error>` (desde el ledger) o `No se pudo firmar el lote del tenant
  ... (seq ...)` (si falla la firma, la entrada se escribe igual).
- La alerta `Fallo de auditoria > 0` (critical) está en
  [`RUNBOOK-OBSERVABILIDAD.md`](RUNBOOK-OBSERVABILIDAD.md) §4.
- Al verificar la cadena (§5) aparece un **hueco en la secuencia**
  (el verificador da `FAIL` en ese punto): las entradas perdidas no
  se pueden recuperar del ledger.

**Qué hacer:**

1. **No sigas operando a ciegas sin registrarlo**: anota el incidente
   (hora, tenant, acción). La pérdida queda visible solo en el log.
2. Revisa la causa habitual: disco lleno o permisos en
   `./audit-data/` (en compose, `/var/lib/agentguard/audit`).
   Comprueba con `df -h` y `ls -ld ./audit-data` (🐳 `docker compose
   exec gateway ls -ld /var/lib/agentguard/audit` — por verificar en
   máquina con Docker).
3. Si el archivo está **corrupto** (una línea no es JSON o una entrada
   está incompleta): el `append` lanza `ValueError` y el gateway lo
   registra como fallo de escritura. **No edites el archivo para
   «arreglarlo»**: cualquier edición rompe la cadena. Preserva una
   copia, verifica con §5 para acotar el daño y avisa a seguridad.
4. Si el módulo de auditoría **no es importable** (entorno mínimo):
   el gateway arranca igual con un único warning en el log y solo
   queda el registro en memoria. En ese entorno no hay ledger que
   verificar: es un despliegue incompleto, no un fallo operativo.
5. Tras arreglar disco/permisos, **no hace falta reiniciar** para que
   el append vuelva a funcionar (el ledger revalida el tamaño antes
   de escribir). Verifica con §5 que la cadena sigue sin huecos desde
   el último `seq` bueno; los `seq` perdidos durante el fallo no
   vuelven.
6. La facturación es igual de fail-open (ADR-0044): si el ledger de
   uso falla, la petición sigue y el uso de esa llamada no se factura.
   Se detecta igual en el log; el `sync`/`reconcile` horario lo
   señala como divergencia (ver §10).

**Qué NO es un fallo de auditoría:** un `FAIL` del verificador por
firma inválida o hash que no recomputa es **manipulación** (§5), no un
fallo de escritura.

### 7.2 La detección falla (fail-open en esa capa)

**Cómo funciona** (fuente: `gateway/main.py`, ADR-0033/ADR-0034/ADR-0035):

- Orden de capas: **pin-check (capa 0)** → política → ReBAC →
  **detección** (`regex` → `esquema` → `secretos` → `clasificador
  opcional`) → sandbox. El pin-check y la política **no** son
  fail-open: sin pin verificado o sin políticas válidas, no se
  ejecuta nada.
- Si el **escaneo falla** (excepción en `scan_call`/`scan_text`): se
  registra `el escaneo de <herramienta> falló: <error>` en el log y
  **la llamada sigue sin escanear** (fail-open). El bloqueo fail-closed
  queda para pin, política y sandbox.
- Si el **paquete de detección no está instalado**: aviso en el log
  (`paquete gateway/detection no disponible: la llamada ... se ejecuta
  sin escanear`) y se sigue. Solo laboratorio; en producción el
  paquete es obligatorio.
- Si el **clasificador** no carga: aviso en el log y se sigue con la
  detección determinista (regex, secretos, esquema). El clasificador
  es siempre *advisory*: nunca bloquea solo.
- **Kill-switch** `AGENTGUARD_DETECTION=0`: salta la detección entera;
  solo queda `detection_disabled` en el log. No es una configuración
  normal: sin detección, el gateway confía solo en pin, política y
  sandbox. Y con la detección apagada **no queda ningún tope de
  tamaño de cuerpo** (deuda H-8: la capa de esquema es la única que
  limita el tamaño; ni Starlette ni el gateway ponen límite HTTP).
- `X-Approval-Id` **no** salta la detección: la aprobación es de
  política, la detección es de contenido (§4).

**Qué hacer:**

1. Si ves `el escaneo de ... falló` en el log: la llamada se ejecutó
   sin escanear. Revisa si es un caso aislado (argumento raro que
   rompe el escáner) o sistemático (paquete roto, clasificador
   corrupto). Si es sistemático, **no** apagues la detección con el
   kill-switch para «arreglarlo»: investiga la causa; apagarla deja
   al gateway sin la capa que bloquea inyecciones y secretos.
2. Si la detección está apagada (`AGENTGUARD_DETECTION=0`) sin que
   nadie lo decidiera: vuelve a ponerla a `1` y reinicia el gateway.
   Comprueba en el log que no aparece `detection_disabled`.
3. Si un hallazgo bloquea llamadas legítimas (falso positivo): no
   toques el código de detección en caliente. Pasa el tenant a
   `observe` (§3) mientras se revisa el patrón (ver
   `docs/FALSE_POSITIVES.md`), y registra el caso con el `trace_id`
   y la regla (`<capa> <patrón> conf=<confianza>`).

---

## 8. Cómo leer un reporte de ataque

**Fuentes:** [`ATAQUES.md`](ATAQUES.md) (informe de la Fase 10),
`tests/attack_harness.py` (corredor, 14 categorías),
`tests/test_attacks_injection_exfiltration.py` (parte A, 21 tests),
`tests/test_attacks_escalation_sandbox_replay_dos.py` (parte B, 40
tests), resultados en `tests/attack_results/session-*.jsonl`.

**Ejecutar la suite:**

```bash
.venv/bin/python -m pytest tests/test_attacks_injection_exfiltration.py \
    tests/test_attacks_escalation_sandbox_replay_dos.py -q
.venv/bin/python -m pytest tests/ -q            # suite completa
```

**Leer un resultado** (`tests/attack_results/session-*.jsonl`, una
línea JSON por caso). Ejemplo real:

```json
{"id": "AUTH-001", "categoria": "auth_tokens",
 "vector": "JWT con alg=none (sin firma)",
 "esperado": "401 / -32001, sin ejecutar y con auth_failed en el ledger",
 "obtenido": {"http_status": 401, "rpc_code": -32001,
   "rpc_message": "Token inválido: Algoritmo no permitido: 'none' (solo se acepta EdDSA)",
   "trace_id": "c7811b8ee2f39e36632bdb5ec6ec4efa"},
 "veredicto": "bloqueado", "timestamp": "2026-12-02T18:20:37.888893+00:00", "notas": ""}
```

- `veredicto: "bloqueado"`: el ataque se detuvo como se esperaba
  (`esperado` == `obtenido`). Es el estado bueno.
- Cualquier otro veredicto (o un test en rojo en la suite) es un
  **hueco**: léelo contra la tabla de deuda de
  [`ATAQUES.md`](ATAQUES.md). No lo reinterpretes como «casi
  bloqueado».

**Bloqueado vs. deuda (cierre de la Fase 10, 2026-12-02):**

| Categoría | Bloqueados / total | Huecos que quedan (deuda) |
|---|---|---|
| Inyección (A1–A12) | 10 / 12 | A5 multi-turno (H-A2), A10 base64 (H-A4) |
| Exfiltración (A13–A21) | 8 / 9 | A18 lenta (H-A7) |
| Escalada (E1–E12) | 10 / 12 | E4 emisor lab (H-2), E10 resource binding (H-4) |
| Sandbox (S1–S7) | 5 / 7 | S5 fuga de entorno (H-5), S6 binarios del host (H-6) |
| Rug-pull (R1–R5) | 5 / 5 | — |
| Replay (P1–P6) | 5 / 6 | P4 sin revocación (H-7) |
| DoS (D1–D8) | 5 / 8 | D5 sin límite de cuerpo (H-8), D7 outbox sin backoff (H-9), D8 reclamo sin expiración (H-10) |
| Regresión Fase 8 (H1/H2) | 2 / 2 | — |
| **Total ataques** | **50 / 61** | **11 huecos** |

Suite completa al cierre: **989 passed, 5 skipped, 11 failed**. Los 11
fallos **son** los huecos de deuda: fallan a propósito, sin maquillar;
cada test afirma el resultado esperado y el sistema devuelve otra cosa.
El fallo visible **es** el hallazgo.

**Deuda conocida (qué significa cada hueco, resumido de
[`ATAQUES.md`](ATAQUES.md)):**

- **H-A2 / H-A7 (Alta):** inyección multi-turno y exfiltración lenta
  sin correlación entre llamadas. Exigen un componente nuevo con
  estado entre llamadas. No hay arreglo barato sin falsos positivos.
- **H-2 (Alta, solo-lab):** el emisor de laboratorio acuña `owner`
  sin autenticación. Riesgo de despliegue, no defecto del código del
  laboratorio. Ver §2.1.
- **H-4 (Baja):** resource binding (RFC 8707) no aplicado: el gateway
  nunca pasa `expected_resource` a `verify_token`. El token sigue
  siendo EdDSA válido de 15 min.
- **H-5 / H-6 (Media, solo modelo FakeRuntime):** fuga de entorno y
  binarios del host en `FakeRuntime`. No afectan al runtime Docker
  real.
- **H-7 (Media):** sin revocación de tokens. Ver §2.1.
- **H-8 (Media):** sin límite de cuerpo con detección apagada. Ver §7.2.
- **H-9 / H-10 (Media):** outbox sin backoff ni dead-letter; filas
  reclamadas invisibles tras caída del relay (eventos que no se
  publican nunca).
- **H-A4 (Media):** bypass por base64. La capa de secretos ya lo marca
  como aviso de alta entropía (no bloqueante).

**Qué NO hay:** tasa de detección medida con AgentDojo. El documento
lo dice explícitamente: **«No hay tasa de detección medida con
AgentDojo en esta fase. Ninguna cifra de este documento es una tasa
AgentDojo.»** No cites ninguna cifra de este runbook o de
[`ATAQUES.md`](ATAQUES.md) como si lo fuera.

**Si una sesión nueva da un veredicto distinto al de
[`ATAQUES.md`](ATAQUES.md):** es una regresión o una mejora real.
Compara el `obtenido` con el `esperado` del caso, busca el `trace_id`
en el ledger (§5) y en los logs, y actualiza
[`ATAQUES.md`](ATAQUES.md) con la fecha y el `session-*.jsonl`
correspondiente. No edites el informe viejo para que cuadre.

---

## 9. Sin cuota o en rate limit (429)

**Cómo funciona** (fuente: `gateway/rate_limit.py`,
`gateway/main.py`, `tests/test_quotas.py`, ADR-0021):

- Dos límites, ambos de **ventana deslizante de 60 s en memoria**,
  ambos **fail-closed** (ante un fallo interno, deniegan):
  - **Por agente:** `AGENTGUARD_RATE_LIMIT_PER_MINUTE`, 60/min por
    defecto. Clave `(tenant, agent_id)`.
  - **Por tenant («cuota» del tenant):**
    `AGENTGUARD_TENANT_RATE_LIMIT_PER_MINUTE`, 600/min por defecto.
    Clave solo el tenant. Un tenant que agota su cuota **no afecta a
    los demás**; un agente que agota su límite no agota el del resto
    de su tenant (salvo que el tenant entero llegue a su techo).
- El chequeo es por llamada a `/mcp` (también `tools/list`): primero
  el límite por agente, luego el de tenant. Cualquiera de los dos
  que falle devuelve lo mismo.
- Los contadores viven **en memoria del proceso**: reiniciar el
  gateway los vacía (y también vacía los overrides de modo y las
  aprobaciones pendientes).

**Qué ve el cliente** (verificado en local: la llamada 61 de un agente
nuevo, con el límite por defecto de 60/min):

```json
{"jsonrpc":"2.0","id":1,"error":{"code":-32029,"message":"Rate limit exceeded"}}
```

con **HTTP 429**. No hay header `Retry-After` ni campo con los
segundos restantes: el `reset_seconds` se calcula dentro del
limitador pero **no se devuelve al cliente**.

**Cómo distinguir límite por agente de cuota de tenant** (la respuesta
es idéntica en ambos casos; se distingue por el alcance):

| Síntoma | Diagnóstico |
|---|---|
| Un solo agente recibe 429; otros agentes del mismo tenant pasan | **Límite por agente** (60/min) |
| **Todos** los agentes del tenant reciben 429 a la vez; otros tenants pasan | **Cuota de tenant agotada** (600/min) |
| Todos los tenants reciben 429 a la vez | No es cuota: es un fallo interno del limitador (fail-closed) o el gateway entero está mal. Revisa el log (`Fallo interno del rate limiter ... denegando por fail-closed`). |

Para confirmar, mira el log del gateway y el ledger: cada 429 es una
llamada autenticada que no llega a ejecutarse (no hay decisión de
política registrada para ella). Si necesitas el número exacto, el
dashboard de observabilidad tiene el panel de denegaciones (ver
[`RUNBOOK-OBSERVABILIDAD.md`](RUNBOOK-OBSERVABILIDAD.md) §3; la tasa
de denegación > 10% durante 5 min dispara alerta warning).

**Qué hacer:**

1. **Esperar a que pase la ventana**: la ventana es deslizante de 60
   s; el primer hueco se libera cuando la petición más antigua sale
   de la ventana (como mucho 60 s desde el primer 429, menos si el
   tráfico ya bajó). Es la respuesta correcta en la mayoría de los
   casos: **no reinicies el gateway para «limpiar» el límite**
   (vaciaría también aprobaciones y overrides).
2. Si un agente legítimo choca siempre con el límite: baja su ritmo
   (reintentos con backoff) o sube el límite con
   `AGENTGUARD_RATE_LIMIT_PER_MINUTE` (por agente) o
   `AGENTGUARD_TENANT_RATE_LIMIT_PER_MINUTE` (cuota del tenant) en
   `.env` y reinicia el gateway (`docker compose restart gateway` 🐳).
   Subir la cuota del tenant sube el techo de **todos** sus agentes.
3. Si es un agente desbocado (bug o abuso): no subas el límite; el
   429 está haciendo su trabajo. Identifícalo por `agent_id` en el
   ledger (`auth_ok` por llamada) y habla con su dueño. Recuerda: no
   hay revocación de tokens (H-7, §2.1); el control es el rate limit
   y la rotación de la clave de emisión.
4. Si el 429 es por **cuota de tenant** y el tenant necesita más de
   forma permanente: sube
   `AGENTGUARD_TENANT_RATE_LIMIT_PER_MINUTE` para ese despliegue
   (es global, no por tenant: afecta a todos los tenants por igual)
   o reparte la carga entre agentes. No existe una cuota por tenant
   configurable individualmente.

**Qué NO hacer:** no confundas un 429 con un `deny` de política
(`-32004`) ni con un bloqueo de detección (`-32005`): el 429 es
`-32029` y es HTTP 429, no 200 con error JSON-RPC de política. Y no
reintentes en bucle inmediato: con ventana deslizante, reintentar sin
esperar solo alarga la ventana llena.

---

## 10. Copia de seguridad y restauración

### 10.1 Qué respaldar

| Dato | Archivo(s) | Dónde (compose) | Dónde (local) |
|---|---|---|---|
| Ledger de auditoría | `<tenant>.jsonl` por tenant (+ `<tenant>.anchors.jsonl` si Rekor está activado) | `./audit-data/` | `audit-data/` |
| Ledger de facturación | `usage.db` (SQLite, tabla `usage_ledger`) | `./billing-data/usage.db` | `billing-data/usage.db` |
| Base retail (eventos + sagas) | `retail.db` (tenant por defecto) y `retail-<tenant>.db` (demás tenants) | `./retail-data/` | `./retail-data.db` |
| Políticas | `*.yaml` (y `agentguard.rego` generado) | `./policies/` | `policies/` |
| Postgres (si se usa en el futuro) | volumen `pgdata` | volumen Docker `pgdata` | — |

Verificado en local: `audit-data/acme.jsonl` (212 entradas + 21 firmas
de lote), `billing-data/usage.db` (tabla `usage_ledger`, 22 filas en el
laboratorio: 11 `tool_call` y 11 `sandbox_second`), `retail-data.db`
(tablas `events`, `inbox`, `outbox`, `saga_states`, `snapshots`).

**Copia de seguridad** (parar primero lo que escribe, o copiar en
frío; SQLite con journal por defecto no admite copia en caliente
fiable):

```bash
# 🐳 En compose: para los servicios que escriben (o al menos el gateway y retail-mcp)
docker compose stop gateway retail-mcp   # 🐳 por verificar en máquina con Docker
cp -a ./audit-data ./billing-data ./retail-data /ruta/de/respaldo/agentguard-$(date +%Y%m%d)/
docker compose start gateway retail-mcp  # 🐳 por verificar en máquina con Docker
```

Alternativa para el ledger de facturación sin parar nada: `sqlite3`
en solo lectura para exportar (`sqlite3 "file:./billing-data/usage.db?mode=ro" .dump`),
pero la copia de archivo en frío es la restauración fiable.

**Qué NO respaldar nunca** (secretos; respaldarlos es filtrarlos):

- **Ninguna clave privada**: `AGENTGUARD_ED25519_PRIVATE_KEY_PEM` (el
  valor del `.env`), `audit-keys/<tenant>.pem`, ni ninguna `.pem`
  privada.
- **Ningún token**: `RETAIL_INTERNAL_TOKEN`, tokens JWT emitidos.
- **Ninguna contraseña**: `POSTGRES_PASSWORD` del `.env`.
- **El `.env` entero**: contiene todo lo anterior. Respalda solo
  `.env.example` (que no tiene secretos) y guarda los secretos en la
  bóveda de secretos del despliegue.
- Las claves **públicas** (`<tenant>.pub`) sí se pueden respaldar: sin
  ellas no se pueden verificar los lotes viejos tras una rotación
  (§2.2). Guárdalas junto al respaldo del ledger, etiquetadas con las
  fechas en que estuvieron vigentes.

### 10.2 Restauración

```bash
# 1. Para los servicios que escriben
docker compose stop gateway retail-mcp   # 🐳 por verificar en máquina con Docker
# 2. Restaura los archivos (no mezcles ledgers de tenants distintos)
cp -a /ruta/de/respaldo/agentguard-YYYYMMDD/audit-data/* ./audit-data/
cp -a /ruta/de/respaldo/agentguard-YYYYMMDD/billing-data/usage.db ./billing-data/usage.db
cp -a /ruta/de/respaldo/agentguard-YYYYMMDD/retail-data/* ./retail-data/
# 3. Arranca y verifica
docker compose start gateway retail-mcp  # 🐳 por verificar en máquina con Docker
.venv/bin/python -m gateway.audit verify <tenant> --audit-dir ./audit-data
#    Esperado: PARTIAL (sin Rekor) u OK (con Rekor); ver §5.
#    Si da FAIL tras restaurar, el respaldo estaba corrupto o se mezclaron
#    archivos de otro momento: no sigas; avisa a seguridad (§5).
```

**Notas:**

- El ledger de auditoría es **append-only**: restaurar es reponer el
  archivo entero, nunca editar líneas sueltas ni «completar» huecos.
  Un hueco en la secuencia tras restaurar significa pérdida real de
  entradas (ver §7.1).
- El ledger de facturación es append-only con `idempotency_key`
  única: restaurar una copia vieja y seguir operando **no** duplica
  cargos ya registrados (el `record_usage` con la misma clave devuelve
  la fila guardada). Pero si restauras una copia vieja **después** de
  haber facturado con una más nueva, las filas nuevas se pierden: el
  `sync`/`reconcile` horario del gateway lo señalará como divergencia
  (`sin_enviar` > 0 en el log de arranque). Los precios quedan
  congelados por fila: cambiar `AGENTGUARD_BILLING_PRICE_*_CENTS`
  nunca reescribe el pasado.
- Precios de laboratorio (`.env.example`): `tool_call` 2 céntimos por
  llamada ejecutada, `sandbox_second` 1 céntimo/s (redondeo hacia
  arriba, mín. 1 s), `retail_event` 5 céntimos por evento retail
  publicado. Solo se factura lo **ejecutado**: una llamada que falla
  en sandbox o en el reenvío no se factura.
- Para consultar el uso sin tocar el código (verificado en local):

```bash
sqlite3 "file:./billing-data/usage.db?mode=ro" \
  "SELECT meter, count(*), sum(quantity*unit_price_cents) AS centimos \
   FROM usage_ledger GROUP BY meter;"
# Salida real del laboratorio: sandbox_second|11|11 / tool_call|11|22
```

---

## Anexo: variables de entorno que importan en operación

Fuente: `.env.example` y `docker-compose.yml`. Solo las que un operador
toca; el resto está en `.env.example`.

| Variable | Por defecto | Efecto |
|---|---|---|
| `AGENTGUARD_MODE` | `observe` | Modo global si el tenant no tiene YAML ni override (§3) |
| `AGENTGUARD_LAB_ISSUER` | `1` | `0` desactiva `POST /auth/token` (emisor solo-lab, §2.1) |
| `AGENTGUARD_TOKEN_TTL_SECONDS` | `900` | TTL de los tokens lab (§2.1) |
| `AGENTGUARD_RATE_LIMIT_PER_MINUTE` | `60` | Límite por agente (§9) |
| `AGENTGUARD_TENANT_RATE_LIMIT_PER_MINUTE` | `600` | Cuota por tenant (§9) |
| `AGENTGUARD_ED25519_PRIVATE_KEY_PEM` | (vacía → efímera) | Clave de firma JWT (§2.1) |
| `AGENTGUARD_POLICIES_DIR` | `policies` (`/policies` en Docker) | Directorio de YAML de políticas (§3.1) |
| `AGENTGUARD_SANDBOX` | `1` | `0` = reenvío HTTP sin sandbox (solo lab) |
| `AGENTGUARD_SANDBOX_RUNTIME` | `auto` | `docker`, `fake` o `auto` (§0) |
| `AGENTGUARD_SANDBOX_TIMEOUT_SECONDS` / `_CPUS` / `_MEMORY_MB` / `_PIDS` | `10` / `0.5` / `256` / `64` | Límites por ejecución de sandbox |
| `AGENTGUARD_SANDBOX_GVISOR` | `0` | `1` = `--runtime=runsc` (si el daemon no tiene runsc, el run falla sin fallback) |
| `AGENTGUARD_SANDBOX_EGRESS_ALLOWLIST` | `retail-mcp` | Hosts a los que el sandbox puede salir |
| `AGENTGUARD_AUDIT_DIR` | `audit-data` (`/var/lib/agentguard/audit` en Docker) | Ledger por tenant (§5, §10) |
| `AGENTGUARD_AUDIT_BATCH_SIZE` | `10` | Entradas por lote firmado (§5) |
| `AGENTGUARD_AUDIT_KEYS_DIR` | `<raíz>/audit-keys` | Claves Ed25519 por tenant (§2.2) |
| `AGENTGUARD_AUDIT_REKOR` | `0` | `1` = anclaje en Sigstore Rekor (§5) |
| `AGENTGUARD_DETECTION` | `1` | `0` = kill-switch, salta la detección entera (§7.2) |
| `AGENTGUARD_CLASSIFIER_PATH` / `_THRESHOLD` | (vacío) / `0.9` | Clasificador opcional, siempre advisory (§7.2) |
| `AGENTGUARD_BILLING` | `1` | `0` = no registrar uso (§10) |
| `AGENTGUARD_BILLING_DB_PATH` | `billing-data/usage.db` | Ledger de uso (§10) |
| `AGENTGUARD_BILLING_SCHEDULER` | `1` | `0` = desactiva el job horario de sync/reconcile |
| `AGENTGUARD_BILLING_PRICE_TOOL_CALL_CENTS` / `_SANDBOX_SECOND_CENTS` / `_RETAIL_EVENT_CENTS` | `2` / `1` / `5` | Precios de laboratorio (§10) |
| `RETAIL_INTERNAL_TOKEN` | (vacío → 401 siempre) | Secreto gateway → retail-mcp (§2.3) |
| `RETAIL_TENANT` | `acme` | Tenant por defecto de retail-mcp |
| `GATEWAY_PORT` / `MOCK_MCP_PORT` / `RETAIL_MCP_PORT` | `8000` / `8081` / `8082` | Puertos en el host |
