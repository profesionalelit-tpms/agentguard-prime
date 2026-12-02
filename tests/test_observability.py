"""Observabilidad (Fase 9, ADR-0014/ADR-0049): OTel + Prometheus + logs JSON.

Cubre: propagación del traceparent (mismo trace-id en spans,
``X-Trace-Id``, decisiones y ledger), métricas canónicas tras N
llamadas, logs JSON parseables, degradación no-op sin exportador y
la traza completa gateway -> política -> sandbox -> retail-mcp ->
ledger con un solo trace-id.

El instalador se aplica UNA vez por módulo (fixture ``obs``) sobre
una app FastAPI nueva y sobre la app real del gateway: el
envoltorio de ``observe`` es global y compartido, así que todos
los tests del archivo leen los mismos contadores con deltas.
"""

import importlib.util
import json
import re
import socket
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest
import uvicorn
from fastapi import FastAPI
from fastapi.testclient import TestClient
from opentelemetry import trace as otel_trace
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import SimpleSpanProcessor
from opentelemetry.sdk.trace.export.in_memory_span_exporter import (
    InMemorySpanExporter,
)
from prometheus_client import CollectorRegistry

from gateway import approvals, idempotency, mode, observe, rate_limit, tracing
from gateway.main import _reset_policy_cache, app as gateway_app
from gateway.observability import get_metrics, init_tracing, install
from gateway.observability.logging import clear_log_context, setup_logging
from gateway.sandbox import reset_runtime_cache
from tests.test_retail_mcp import INTERNAL_TOKEN, ITEMS_ARROZ_2

MOCK_PATH = Path(__file__).resolve().parent.parent / "mock-mcp" / "main.py"
RETAIL_MCP_PATH = Path(__file__).resolve().parent.parent / "retail-mcp" / "main.py"
RETAIL_OBS_PATH = Path(__file__).resolve().parent.parent / "retail-mcp" / "observability.py"
POLICIES_PATH = Path(__file__).resolve().parent.parent / "policies" / "acme-v1.yaml"

TENANT = "acme"
AGENT = "agente-ventas"
TRACE_ID = "4bf92f3577b34da6a3ce929d0e0e4736"
TRACEPARENT = f"00-{TRACE_ID}-00f067aa0ba902b7-01"
TRACE_ID_RE = re.compile(r"^[0-9a-f]{32}$")

CANONICAL_METRICS = [
    "agentguard_gateway_request_duration_seconds",
    "agentguard_policy_decisions_total",
    "agentguard_detection_findings_total",
    "agentguard_sandbox_executions_total",
    "agentguard_saga_states_total",
    "agentguard_billing_cents_total",
    "agentguard_http_errors_total",
    "agentguard_audit_failures_total",
    "agentguard_retail_orders_total",
    "agentguard_stock_units",
    "agentguard_saga_open",
]


def _load_module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


mock_mcp = _load_module("agentguard_mock_mcp_obs", MOCK_PATH)


def _free_port() -> int:
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    return port


def _counter(counter, **labels) -> float:
    """Valor actual de un contador (0 si la serie no existe aún)."""
    try:
        if labels:
            return counter.labels(**labels)._value.get()
        # Contador sin labels: el propio colector es el hijo.
        return counter._value.get()
    except Exception:  # noqa: BLE001 - serie sin muestras todavía
        return 0.0


def _histogram_count(histogram, registry, **labels) -> float:
    """Número de observaciones de un histograma para unos labels.

    En prometheus-client 0.23 el hijo del histograma no expone
    ``_count``: el conteo es el sample ``<nombre>_count`` del
    registro, así que se lee por ``collect()``.
    """
    wanted = histogram._name + "_count"
    for family in registry.collect():
        for sample in family.samples:
            if sample.name != wanted:
                continue
            if all(sample.labels.get(k) == v for k, v in labels.items()):
                return sample.value
    return 0.0


def _spans_with_trace(exporter, trace_id):
    return [
        s for s in exporter.get_finished_spans()
        if format(s.context.trace_id, "032x") == trace_id
    ]


def _provider():
    exporter = InMemorySpanExporter()
    provider = TracerProvider()
    provider.add_span_processor(SimpleSpanProcessor(exporter))
    return provider, exporter


@pytest.fixture(scope="module")
def obs():
    """Instalación única: app nueva + app real del gateway.

    Mismo registro y mismo proveedor OTel para las dos: los tests
    leen contadores y spans con deltas. El proveedor se registra
    además como global para que el span ``tenant.resolve`` (que
    usa el tracer global) quede registrado.
    """
    registry = CollectorRegistry()
    provider, exporter = _provider()
    try:
        otel_trace.set_tracer_provider(provider)
    except Exception:  # noqa: BLE001 - ya hay proveedor global
        pass

    fresh = FastAPI()

    @fresh.get("/ping")
    def ping():
        return {"ok": True}

    @fresh.get("/boom")
    def boom():
        from fastapi.responses import JSONResponse

        return JSONResponse({"error": "boom"}, status_code=500)

    install(fresh, tracer_provider=provider, registry=registry)
    gw_metrics = install(
        gateway_app, tracer_provider=provider, registry=registry
    )
    setup_logging()
    yield {
        "registry": registry,
        "provider": provider,
        "exporter": exporter,
        "fresh": fresh,
        "fresh_client": TestClient(fresh),
        "gateway_client": TestClient(gateway_app),
        "metrics": gw_metrics,
    }
    clear_log_context()


@pytest.fixture(autouse=True)
def _reset_state():
    """Limpia decisiones, aprobaciones, rate limiter, idempotencia y spans."""
    observe.clear_decisions()
    approvals.clear()
    rate_limit.default_limiter.reset()
    idempotency.default_store.clear()
    _reset_policy_cache()
    mode.clear()
    reset_runtime_cache()
    yield
    observe.clear_decisions()
    approvals.clear()
    rate_limit.default_limiter.reset()
    idempotency.default_store.clear()
    _reset_policy_cache()
    mode.clear()
    reset_runtime_cache()


@pytest.fixture()
def live_retail(tmp_path, monkeypatch):
    """Retail-mcp vivo con observabilidad instalada + entorno gateway.

    Replica el patrón de tests/test_retail_gateway.py: políticas
    reales en modo enforce, FakeRuntime y pin-check al mock en
    proceso. La observabilidad de retail usa el registro global
    (el mismo que el enganche de la saga) y su propio exportador.
    """
    retail_mcp = _load_module("agentguard_retail_mcp_obs", RETAIL_MCP_PATH)
    retail_obs = _load_module("agentguard_retail_obs", RETAIL_OBS_PATH)
    provider, exporter = _provider()

    policies_dir = tmp_path / "policies"
    policies_dir.mkdir()
    enforce_yaml = POLICIES_PATH.read_text(encoding="utf-8").replace(
        "mode: observe", "mode: enforce", 1
    )
    (policies_dir / "acme-v1.yaml").write_text(enforce_yaml, encoding="utf-8")
    monkeypatch.setenv("AGENTGUARD_POLICIES_DIR", str(policies_dir))
    monkeypatch.setenv("AGENTGUARD_SANDBOX_RUNTIME", "fake")
    monkeypatch.setenv("RETAIL_INTERNAL_TOKEN", INTERNAL_TOKEN)

    port = _free_port()
    monkeypatch.setenv("RETAIL_MCP_URL", f"http://127.0.0.1:{port}")
    retail_app = retail_mcp.create_app(store_path=str(tmp_path / "retail.db"))
    retail_obs.install(retail_app, tracer_provider=provider, registry=None)
    config = uvicorn.Config(
        retail_app, host="127.0.0.1", port=port, log_level="error"
    )
    server = uvicorn.Server(config)
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    for _ in range(100):
        if server.started:
            break
        time.sleep(0.05)
    assert server.started, "retail-mcp no arrancó"

    async def fake_post_to_mock(payload: dict) -> dict:
        response = await mock_mcp.mcp(payload)
        return json.loads(response.body.decode("utf-8"))

    monkeypatch.setattr("gateway.main._post_to_mock", fake_post_to_mock)
    yield {"app": retail_app, "exporter": exporter, "provider": provider}
    server.should_exit = True
    thread.join(timeout=5)


def _token(client, agent_id=AGENT, tenant=TENANT):
    response = client.post(
        "/auth/token", json={"agent_id": agent_id, "tenant": tenant}
    )
    assert response.status_code == 200, response.text
    return response.json()["access_token"]


def _rpc_call(client, tool_name, arguments, traceparent=None, request_id=1, token=None):
    headers = {"Authorization": f"Bearer {token or _token(client)}"}
    if traceparent:
        headers["traceparent"] = traceparent
    return client.post(
        "/mcp",
        json={
            "jsonrpc": "2.0",
            "id": request_id,
            "method": "tools/call",
            "params": {"name": tool_name, "arguments": arguments},
        },
        headers=headers,
    )


# --- Nombres canónicos -------------------------------------------------------


def test_metric_names_and_labels():
    """Las 11 métricas canónicas existen con sus labels exactos."""
    metrics = get_metrics(CollectorRegistry())
    assert metrics is not None
    assert metrics.policy_decisions._labelnames == ("tenant", "decision")
    assert metrics.detection_findings._labelnames == (
        "layer", "pattern", "outcome",
    )
    assert metrics.sandbox_executions._labelnames == ("result",)
    assert metrics.saga_states._labelnames == ("state",)
    assert metrics.billing_cents._labelnames == ("tenant", "unit")
    assert metrics.http_errors._labelnames == ("tenant", "status")
    assert metrics.audit_failures._labelnames == ()
    assert metrics.retail_orders._labelnames == ("tenant", "status")
    assert metrics.stock_units._labelnames == ("tenant", "sku")
    assert metrics.saga_open._labelnames == ("tenant",)
    assert metrics.request_duration._labelnames == (
        "method", "route", "status",
    )
    text = metrics.exposition()[0].decode("utf-8")
    for name in CANONICAL_METRICS:
        assert name in text, name


def test_install_adds_metrics_endpoint(obs):
    """install() añade GET /metrics con las 11 métricas."""
    response = obs["fresh_client"].get("/metrics")
    assert response.status_code == 200
    for name in CANONICAL_METRICS:
        assert name in response.text, name


# --- Trazas: traceparent -> spans + X-Trace-Id -------------------------------


def test_traceparent_propagates_to_span_and_header(obs):
    """Un traceparent entrante llega al span y a X-Trace-Id (el mismo)."""
    obs["exporter"].clear()
    response = obs["fresh_client"].get(
        "/ping", headers={"traceparent": TRACEPARENT}
    )
    assert response.status_code == 200
    assert response.headers["X-Trace-Id"] == TRACE_ID
    spans = _spans_with_trace(obs["exporter"], TRACE_ID)
    assert spans, "ningún span con el trace-id entrante"
    assert "HTTP GET /ping" in {s.name for s in spans}


def test_no_traceparent_generates_matching_trace_id(obs):
    """Sin traceparent, X-Trace-Id y el span comparten un id nuevo."""
    obs["exporter"].clear()
    response = obs["fresh_client"].get("/ping")
    assert response.status_code == 200
    trace_id = response.headers["X-Trace-Id"]
    assert TRACE_ID_RE.match(trace_id)
    spans = _spans_with_trace(obs["exporter"], trace_id)
    assert spans, "el span no lleva el trace-id de la respuesta"
    assert "HTTP GET /ping" in {s.name for s in spans}


def test_http_error_counter_and_duration(obs):
    """Un 500 cuenta en http_errors y en el histograma de duración."""
    m = obs["metrics"]
    before_err = _counter(m.http_errors, tenant="unknown", status="500")
    before_hist = _histogram_count(
        m.request_duration, obs["registry"],
        method="GET", route="/boom", status="500",
    )
    response = obs["fresh_client"].get("/boom")
    assert response.status_code == 500
    assert response.headers["X-Trace-Id"]
    assert _counter(m.http_errors, tenant="unknown", status="500") == before_err + 1
    assert _histogram_count(
        m.request_duration, obs["registry"],
        method="GET", route="/boom", status="500",
    ) == before_hist + 1


# --- Envoltorio de observe: decisiones -> métricas ---------------------------


def test_decision_wrapper_policy_counter(obs):
    """Una decisión de política cuenta con su nombre tal cual."""
    m = obs["metrics"]
    before = _counter(
        m.policy_decisions, tenant=TENANT, decision="denied_policy"
    )
    observe.record_decision(
        TRACE_ID, TENANT, AGENT, "enviar_pedido",
        observe.DENIED_POLICY, "la regla lo deniega",
    )
    assert _counter(
        m.policy_decisions, tenant=TENANT, decision="denied_policy"
    ) == before + 1


def test_decision_wrapper_detection_labels(obs):
    """Un hallazgo cuenta con capa, patrón y outcome del reason."""
    m = obs["metrics"]
    before = _counter(
        m.detection_findings, layer="injection",
        pattern="prompt_injection", outcome="blocked",
    )
    observe.record_decision(
        TRACE_ID, TENANT, AGENT, "echo",
        observe.DETECTION_BLOCKED,
        "injection prompt_injection conf=0.9: ignora lo anterior",
    )
    assert _counter(
        m.detection_findings, layer="injection",
        pattern="prompt_injection", outcome="blocked",
    ) == before + 1
    before_flag = _counter(
        m.detection_findings, layer="secrets",
        pattern="api_key", outcome="flagged",
    )
    observe.record_decision(
        TRACE_ID, TENANT, AGENT, "echo",
        observe.DETECTION_FLAGGED,
        "secrets api_key conf=0.8: posible clave",
    )
    assert _counter(
        m.detection_findings, layer="secrets",
        pattern="api_key", outcome="flagged",
    ) == before_flag + 1


def test_decision_wrapper_sandbox_and_billing(obs):
    """Sandbox ejecutado: contador + céntimos por segundos (techo).

    Los céntimos los registra el envoltorio de
    ``record_usage_for_decision`` cuando el ledger escribe la
    fila de verdad (Fase 9, cierre; ADR-0050): ``sandbox_second``
    se factura al registrarse ``SANDBOX_EXECUTED`` porque esa
    decisión solo existe tras ejecutar. ``allowed_observed``,
    en cambio, se registra ANTES de ejecutar: por sí sola NO
    factura nada (antes sumaba 2 céntimos aquí aunque la llamada
    luego se denegara en el sandbox; el cargo del ``tool_call``
    lo registra el gateway tras la ejecución confirmada).
    """
    m = obs["metrics"]
    before_sbx = _counter(m.sandbox_executions, result="executed")
    before_cents = _counter(
        m.billing_cents, tenant=TENANT, unit="sandbox_second"
    )
    observe.record_decision(
        TRACE_ID, TENANT, AGENT, "crear_pedido",
        observe.SANDBOX_EXECUTED, "sandbox: exit_code=0 duration=2.3s",
    )
    assert _counter(m.sandbox_executions, result="executed") == before_sbx + 1
    # 2.3 s -> 3 s facturables x 1 céntimo (pricing de laboratorio).
    assert _counter(
        m.billing_cents, tenant=TENANT, unit="sandbox_second"
    ) == before_cents + 3
    before_call = _counter(m.billing_cents, tenant=TENANT, unit="tool_call")
    observe.record_decision(
        TRACE_ID, TENANT, AGENT, "crear_pedido",
        observe.ALLOWED_OBSERVED, "modo observe: se registra",
    )
    # Permitida pero aún sin ejecutar: 0 céntimos. El tool_call
    # solo se factura cuando el gateway confirma la ejecución
    # (record_usage_for_decision explícito tras ejecutar).
    assert _counter(
        m.billing_cents, tenant=TENANT, unit="tool_call"
    ) == before_call


def test_denied_decision_bills_zero_cents(obs):
    """Regresión (Fase 9, cierre; ADR-0050): una llamada denegada
    no factura nada en la métrica, en ninguna unidad.

    Antes, ``allowed_observed`` sumaba 2 céntimos de ``tool_call``
    al registrarse, antes de ejecutar: una llamada que luego se
    denegaba en el sandbox (p. ej. retail-mcp 401 por tenant no
    autorizado) ya había dejado el cargo en la métrica, mientras
    el ledger (arreglo de la Fase 8) no la facturaba. Ahora la
    métrica solo se mueve cuando el ledger escribe la fila.
    """
    m = obs["metrics"]
    before_call = _counter(m.billing_cents, tenant=TENANT, unit="tool_call")
    before_seconds = _counter(
        m.billing_cents, tenant=TENANT, unit="sandbox_second"
    )
    before_denied = _counter(
        m.policy_decisions, tenant=TENANT, decision="denied_policy"
    )
    for decision, reason in (
        (observe.DENIED_POLICY, "la regla lo deniega"),
        (observe.DENIED_OBSERVED, "denegada en modo observe"),
        (observe.DENIED_AUTHORIZATION, "denegada por ReBAC"),
        (observe.REJECTED_UNREGISTERED, "herramienta no registrada"),
        (observe.REJECTED_PIN_MISMATCH, "pin no coincide"),
        (observe.DETECTION_BLOCKED, "bloqueada por detección"),
        (observe.SANDBOX_BLOCKED, "bloqueada por el sandbox"),
    ):
        observe.record_decision(
            TRACE_ID, TENANT, AGENT, "enviar_pedido", decision, reason
        )
    assert _counter(
        m.billing_cents, tenant=TENANT, unit="tool_call"
    ) == before_call
    assert _counter(
        m.billing_cents, tenant=TENANT, unit="sandbox_second"
    ) == before_seconds
    # Y la denegada sí cuenta como decisión de política.
    assert _counter(
        m.policy_decisions, tenant=TENANT, decision="denied_policy"
    ) == before_denied + 1


def test_audit_failure_counter(obs, monkeypatch):
    """Un fallo real del ledger cuenta; la auditoría desactivada no."""

    class _FailingLedger:
        def append(self, *args, **kwargs):
            raise RuntimeError("disco lleno (simulado)")

    monkeypatch.setattr(
        "gateway.observe._audit_ledger", lambda: _FailingLedger()
    )
    m = obs["metrics"]
    before = _counter(m.audit_failures)
    entry = observe.audit_append(
        TENANT, AGENT, "echo", observe.ALLOWED_OBSERVED,
        "prueba", trace_id=TRACE_ID,
    )
    assert entry is None
    assert _counter(m.audit_failures) == before + 1


def test_decision_wrapper_opens_stage_spans(obs):
    """Cada decisión abre un span hijo con el nombre de su etapa."""
    obs["exporter"].clear()
    observe.record_decision(
        TRACE_ID, TENANT, AGENT, "enviar_pedido",
        observe.DENIED_POLICY, "la regla lo deniega",
    )
    names = {s.name for s in obs["exporter"].get_finished_spans()}
    assert "policy.evaluate" in names
    observe.record_decision(
        TRACE_ID, TENANT, AGENT, "echo",
        observe.SANDBOX_EXECUTED, "sandbox: exit_code=0 duration=0.1s",
    )
    names = {s.name for s in obs["exporter"].get_finished_spans()}
    assert "sandbox.execute" in names


# --- Logs JSON ----------------------------------------------------------------


def test_json_logs_parseable_with_required_fields(obs, capsys):
    """Las líneas JSON del middleware llevan trace_id y campos de petición."""
    obs["fresh_client"].get("/ping", headers={"traceparent": TRACEPARENT})
    out, _ = capsys.readouterr()
    lines = [json.loads(line) for line in out.splitlines() if line.startswith("{")]
    http_lines = [e for e in lines if e.get("message", "").startswith("http GET /ping")]
    assert http_lines, "no hay línea JSON de la petición"
    entry = http_lines[-1]
    assert entry["trace_id"] == TRACE_ID
    assert entry["method"] == "GET"
    assert entry["route"] == "/ping"
    assert entry["status"] == 200
    assert isinstance(entry["duration_ms"], (int, float))
    observe.record_decision(
        TRACE_ID, TENANT, AGENT, "echo",
        observe.ALLOWED_OBSERVED, "modo observe",
    )
    out, _ = capsys.readouterr()
    lines = [json.loads(line) for line in out.splitlines() if line.startswith("{")]
    decision_lines = [
        e for e in lines if e.get("decision") == "allowed_observed"
    ]
    assert decision_lines, "no hay línea JSON de la decisión"
    entry = decision_lines[-1]
    assert entry["trace_id"] == TRACE_ID
    assert entry["tenant"] == TENANT
    assert entry["agent"] == AGENT


# --- tracing.py y runner -------------------------------------------------------


def test_tracing_state_wins_over_traceparent():
    """request.state.trace_id (OTel) manda sobre el traceparent."""
    from fastapi import Request

    scope = {
        "type": "http",
        "headers": [(b"traceparent", TRACEPARENT.encode("latin-1"))],
    }
    request = Request(scope)
    assert tracing.get_or_create_trace_id(request) == TRACE_ID
    tracing.set_trace_id(request, "a" * 32)
    assert tracing.get_or_create_trace_id(request) == "a" * 32


def test_traceparent_header_builder():
    """traceparent_header construye un header válido o vacío."""
    header = tracing.traceparent_header(TRACE_ID)
    assert header.startswith(f"00-{TRACE_ID}-")
    assert re.fullmatch(r"00-[0-9a-f]{32}-[0-9a-f]{16}-01", header)
    assert tracing.traceparent_header("no-es-un-id") == ""
    assert tracing.traceparent_header("0" * 32) == ""


def test_runner_forwards_traceparent_to_retail_mcp(tmp_path, monkeypatch):
    """El runner reenvía el trace-id como traceparent a retail-mcp."""
    runner = _load_module(
        "agentguard_runner_obs",
        Path(__file__).resolve().parent.parent / "gateway" / "sandbox" / "runner.py",
    )
    seen: dict[str, str] = {}

    class _Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            seen["traceparent"] = self.headers.get("traceparent") or ""
            seen["tenant"] = self.headers.get("X-Retail-Tenant") or ""
            body = json.dumps({"result": {"ok": True}}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    port = _free_port()
    server = ThreadingHTTPServer(("127.0.0.1", port), _Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        monkeypatch.setenv("RETAIL_MCP_URL", f"http://127.0.0.1:{port}")
        result = runner.handle_call(
            {
                "tool": "crear_pedido",
                "arguments": {"items": ITEMS_ARROZ_2},
                "tenant": TENANT,
                "trace_id": TRACE_ID,
            }
        )
    finally:
        server.shutdown()
        thread.join(timeout=5)
    assert result == {"result": {"ok": True}}
    assert seen["tenant"] == TENANT
    assert seen["traceparent"].startswith(f"00-{TRACE_ID}-")
    assert re.fullmatch(r"00-[0-9a-f]{32}-[0-9a-f]{16}-01", seen["traceparent"])


def test_init_tracing_noop_without_exporter(monkeypatch):
    """Sin endpoint o con OTel desactivado, init_tracing es no-op."""
    monkeypatch.setenv("OTEL_EXPORTER_OTLP_ENDPOINT", "")
    assert init_tracing("test-noop") is None
    monkeypatch.setenv("OTEL_EXPORTER_OTLP_ENDPOINT", "http://localhost:4317")
    monkeypatch.setenv("AGENTGUARD_OTEL_ENABLED", "0")
    assert init_tracing("test-noop") is None


def test_init_tracing_with_explicit_exporter():
    """Con un exporter explícito, init_tracing devuelve un proveedor real."""
    from opentelemetry.sdk.trace.export.in_memory_span_exporter import (
        InMemorySpanExporter,
    )
    from gateway.observability.tracing import current_trace_id, get_tracer

    exporter = InMemorySpanExporter()
    provider = init_tracing(
        "test-explicit", exporter=exporter, set_global=False
    )
    assert provider is not None
    tracer = get_tracer("test", provider)
    with tracer.start_as_current_span("prueba"):
        assert current_trace_id()
    provider.force_flush()
    assert exporter.get_finished_spans()[0].name == "prueba"


def test_init_tracing_builds_otlp_exporter(monkeypatch):
    """Con endpoint por entorno se construye el exportador OTLP (sin conectar).

    La construcción no conecta (el envío es asíncrono): basta con
    que devuelva un proveedor. No se crean spans para no disparar
    el exportador en background contra un colector ausente.
    """
    monkeypatch.setenv("OTEL_EXPORTER_OTLP_ENDPOINT", "http://localhost:4317")
    monkeypatch.delenv("AGENTGUARD_OTEL_ENABLED", raising=False)
    provider = init_tracing("test-otlp", set_global=False)
    assert provider is not None


def test_metrics_create_or_get_reuses_collectors():
    """Dos GatewayMetrics sobre el mismo registro comparten colectores."""
    from gateway.observability.metrics import GatewayMetrics

    registry = CollectorRegistry()
    first = GatewayMetrics(registry)
    second = GatewayMetrics(registry)
    assert first.policy_decisions is second.policy_decisions
    assert first.request_duration is second.request_duration
    assert first.retail_orders is second.retail_orders


def test_record_functions_directly():
    """Las funciones de registro mueven los contadores con sus labels."""
    from gateway.observability import metrics as om

    registry = CollectorRegistry()
    m = get_metrics(registry)
    om.record_policy_decision(TENANT, "denied_policy", metrics=m)
    assert _counter(m.policy_decisions, tenant=TENANT, decision="denied_policy") == 1
    om.record_detection_finding("schema", "type_error", "flagged", metrics=m)
    assert _counter(
        m.detection_findings, layer="schema",
        pattern="type_error", outcome="flagged",
    ) == 1
    om.record_sandbox_execution("timeout", metrics=m)
    assert _counter(m.sandbox_executions, result="timeout") == 1
    om.record_saga_state("failed", metrics=m)
    assert _counter(m.saga_states, state="failed") == 1
    om.record_retail_order(TENANT, "error", metrics=m)
    assert _counter(m.retail_orders, tenant=TENANT, status="error") == 1
    om.record_http_error(TENANT, "403", metrics=m)
    assert _counter(m.http_errors, tenant=TENANT, status="403") == 1
    om.record_audit_failure(metrics=m)
    assert _counter(m.audit_failures) == 1
    om.record_billing_cents(TENANT, "tool_call", 5, metrics=m)
    assert _counter(m.billing_cents, tenant=TENANT, unit="tool_call") == 5


def test_install_without_tracing_still_serves():
    """Sin trazas, install() sigue sirviendo: trace-id y /metrics."""
    from gateway.observability.middleware import install as _install

    app = FastAPI()

    @app.get("/ping")
    def ping():
        return {"ok": True}

    registry = CollectorRegistry()
    _install(app, enable_tracing=False, registry=registry)
    client = TestClient(app)
    response = client.get("/ping")
    assert response.status_code == 200
    assert TRACE_ID_RE.match(response.headers["X-Trace-Id"])
    assert client.get("/metrics").status_code == 200


# --- Saga ---------------------------------------------------------------------


def test_saga_state_counter(tmp_path):
    """Una saga completada cuenta en saga_states_total{completed}."""
    from retail import EventStore, seed_store
    from retail.bus import InMemoryBus
    from retail.saga import RetailSagaServices, SagaOrchestrator

    metrics = get_metrics()  # registro global: ahí registra la saga
    assert metrics is not None
    before_completed = _counter(metrics.saga_states, state="completed")
    before_running = _counter(metrics.saga_states, state="running")
    store = EventStore(str(tmp_path / "saga.db"))
    seed_store(store)
    orchestrator = SagaOrchestrator(
        store, InMemoryBus(), RetailSagaServices(store).as_dict()
    )
    order = {
        "order_id": "order-obs-1",
        "tenant": TENANT,
        "customer": "Cliente 1",
        "items": [{"sku": "ARROZ-5KG", "qty": 1, "price_cents": 2850}],
        "total_cents": 2850,
        "fail_payment": False,
    }
    saga_id = orchestrator.start(order)
    state = orchestrator.run(saga_id)
    assert state["status"] == "completed"
    assert _counter(metrics.saga_states, state="completed") == before_completed + 1
    assert _counter(metrics.saga_states, state="running") > before_running
    store.close()


# --- Retail-mcp standalone ------------------------------------------------------


def test_retail_install_traces_and_counts_orders(tmp_path, monkeypatch):
    """install() en retail-mcp: span por herramienta y contador de pedidos."""
    retail_mcp = _load_module(
        "agentguard_retail_mcp_obs2", RETAIL_MCP_PATH
    )
    retail_obs = _load_module(
        "agentguard_retail_obs2", RETAIL_OBS_PATH
    )
    provider, exporter = _provider()
    monkeypatch.setenv("RETAIL_INTERNAL_TOKEN", INTERNAL_TOKEN)
    retail_app = retail_mcp.create_app(store_path=str(tmp_path / "retail.db"))
    retail_obs.install(retail_app, tracer_provider=provider, registry=None)
    client = TestClient(retail_app)
    metrics = get_metrics()  # registro global
    before = _counter(metrics.retail_orders, tenant=TENANT, status="ok")
    exporter.clear()
    response = client.post(
        "/mcp",
        json={
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "crear_pedido",
                "arguments": {"items": ITEMS_ARROZ_2, "customer": "Ana"},
            },
        },
        headers={
            "X-Retail-Internal-Token": INTERNAL_TOKEN,
            "X-Retail-Tenant": TENANT,
            "traceparent": TRACEPARENT,
        },
    )
    assert response.status_code == 200, response.text
    assert response.headers["X-Trace-Id"] == TRACE_ID
    assert response.json()["result"]["status"] == "notified"
    spans = _spans_with_trace(exporter, TRACE_ID)
    assert {s.name for s in spans} == {"retail-mcp.crear_pedido"}
    assert _counter(metrics.retail_orders, tenant=TENANT, status="ok") == before + 1


def test_retail_gauges_refresh_from_service(tmp_path):
    """refresh_retail_gauges: stock desde la proyección y sagas abiertas.

    Gauges nuevos del cierre de la Fase 9 (ADR-0050). El stock
    sale de la proyección reconstruida desde el event store (la
    siembra deja ARROZ-5KG en 40); las sagas abiertas son las
    que están en `running` (una saga creada y sin ejecutar
    cuenta 1; al completarse vuelve a 0 y el stock baja).
    """
    from retail import EventStore, seed_store
    from retail.bus import InMemoryBus
    from retail.service import RetailService

    retail_obs = _load_module(
        "agentguard_retail_obs_gauges", RETAIL_OBS_PATH
    )
    registry = CollectorRegistry()
    metrics = retail_obs.get_metrics(registry)
    assert metrics is not None

    store = EventStore(str(tmp_path / "gauges.db"))
    seed_store(store)
    service = RetailService(store, InMemoryBus(), tenant=TENANT)
    retail_obs.refresh_retail_gauges(service, TENANT, metrics=metrics)
    assert (
        metrics.stock_units.labels(tenant=TENANT, sku="ARROZ-5KG")._value.get()
        == 40
    )
    assert (
        metrics.stock_units.labels(tenant=TENANT, sku="ACEITE-1L")._value.get()
        == 30
    )
    assert metrics.saga_open.labels(tenant=TENANT)._value.get() == 0

    order = {
        "order_id": "order-gauge-1",
        "tenant": TENANT,
        "customer": "Cliente 1",
        "items": [{"sku": "ARROZ-5KG", "qty": 1, "price_cents": 2850}],
        "total_cents": 2850,
        "fail_payment": False,
    }
    saga_id = service.orchestrator.start(order)
    retail_obs.refresh_retail_gauges(service, TENANT, metrics=metrics)
    assert metrics.saga_open.labels(tenant=TENANT)._value.get() == 1
    state = service.orchestrator.run(saga_id)
    assert state["status"] == "completed"
    retail_obs.refresh_retail_gauges(service, TENANT, metrics=metrics)
    assert metrics.saga_open.labels(tenant=TENANT)._value.get() == 0
    assert (
        metrics.stock_units.labels(tenant=TENANT, sku="ARROZ-5KG")._value.get()
        == 39
    )
    store.close()


def test_retail_gauges_end_to_end_via_tools_call(tmp_path, monkeypatch):
    """Un tools/call en retail-mcp actualiza los gauges (hook de main.py).

    El endpoint refresca stock y sagas abiertas tras cada
    llamada (Fase 9, cierre; ADR-0050): un crear_pedido de 2 de
    arroz deja ARROZ-5KG en 38 y las sagas abiertas en 0 (la
    saga completó). El módulo de observabilidad se resuelve
    desde main.py aunque se cargue con otro nombre en tests.
    """
    retail_mcp = _load_module(
        "agentguard_retail_mcp_obs_gauges", RETAIL_MCP_PATH
    )
    retail_obs = _load_module(
        "agentguard_retail_obs_gauges2", RETAIL_OBS_PATH
    )
    # En Docker `observability` vive junto a main.py y el import
    # directo funciona; en tests el módulo se carga con otro
    # nombre y el helper no lo registra en sys.modules, así que
    # se registra aquí con el MISMO objeto (sin cargar dos veces)
    # para que create_app lo resuelva como en producción.
    sys.modules.setdefault("observability", retail_obs)
    provider, _exporter = _provider()
    monkeypatch.setenv("RETAIL_INTERNAL_TOKEN", INTERNAL_TOKEN)
    retail_app = retail_mcp.create_app(store_path=str(tmp_path / "retail.db"))
    retail_obs.install(retail_app, tracer_provider=provider, registry=None)
    client = TestClient(retail_app)
    metrics = get_metrics()  # registro global: ahí refresca el hook
    assert metrics is not None
    response = client.post(
        "/mcp",
        json={
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "crear_pedido",
                "arguments": {"items": ITEMS_ARROZ_2, "customer": "Ana"},
            },
        },
        headers={
            "X-Retail-Internal-Token": INTERNAL_TOKEN,
            "X-Retail-Tenant": TENANT,
        },
    )
    assert response.status_code == 200, response.text
    assert response.json()["result"]["status"] == "notified"
    assert (
        metrics.stock_units.labels(tenant=TENANT, sku="ARROZ-5KG")._value.get()
        == 38
    )
    assert metrics.saga_open.labels(tenant=TENANT)._value.get() == 0


# --- Punta a punta --------------------------------------------------------------


def test_e2e_trace_gateway_to_retail_same_trace_id(obs, live_retail):
    """Gateway -> política -> sandbox -> retail-mcp -> ledger, un trace-id."""
    gw_metrics = obs["metrics"]
    gw_exporter = obs["exporter"]
    retail_exporter = live_retail["exporter"]
    retail_metrics = get_metrics()  # registro global (retail + saga)
    # El token se pide ANTES de limpiar los exportadores: su
    # petición lleva otro trace-id y no debe entrar en la traza.
    token = _token(obs["gateway_client"])
    gw_exporter.clear()
    retail_exporter.clear()

    before_policy = _counter(
        gw_metrics.policy_decisions, tenant=TENANT, decision="allowed_observed"
    )
    before_sandbox = _counter(gw_metrics.sandbox_executions, result="executed")
    before_cents = _counter(
        gw_metrics.billing_cents, tenant=TENANT, unit="tool_call"
    )
    before_duration = _histogram_count(
        gw_metrics.request_duration, obs["registry"],
        method="POST", route="/mcp", status="200",
    )
    before_orders = _counter(
        retail_metrics.retail_orders, tenant=TENANT, status="ok"
    )
    before_saga = _counter(retail_metrics.saga_states, state="completed")

    response = _rpc_call(
        obs["gateway_client"], "crear_pedido",
        {"items": ITEMS_ARROZ_2, "customer": "Ana"},
        traceparent=TRACEPARENT, token=token,
    )
    assert response.status_code == 200, response.text
    assert response.headers["X-Trace-Id"] == TRACE_ID
    result = response.json()["result"]
    assert result["order_id"].startswith("ORD-")
    assert result["status"] == "notified"

    # Métricas del gateway tras la llamada.
    assert _counter(
        gw_metrics.policy_decisions, tenant=TENANT, decision="allowed_observed"
    ) == before_policy + 1
    assert _counter(
        gw_metrics.sandbox_executions, result="executed"
    ) == before_sandbox + 1
    assert _counter(
        gw_metrics.billing_cents, tenant=TENANT, unit="tool_call"
    ) == before_cents + 2
    assert _histogram_count(
        gw_metrics.request_duration, obs["registry"],
        method="POST", route="/mcp", status="200",
    ) == before_duration + 1

    # Métricas de retail-mcp tras la llamada.
    assert _counter(
        retail_metrics.retail_orders, tenant=TENANT, status="ok"
    ) == before_orders + 1
    assert _counter(
        retail_metrics.saga_states, state="completed"
    ) == before_saga + 1

    # Spans del gateway: todos con el mismo trace-id y con las etapas.
    gw_spans = _spans_with_trace(gw_exporter, TRACE_ID)
    assert gw_spans, "el gateway no dejó spans con el trace-id"
    assert {
        "HTTP POST /mcp",
        "tenant.resolve",
        "policy.evaluate",
        "sandbox.execute",
        "audit.append",
        "auth.authenticate",
    } <= {s.name for s in gw_spans}
    # Mis spans del gateway (middleware + etapas), todos con el
    # mismo trace-id. Los spans nativos de FastAPI/Starlette del
    # servidor retail (pin-check sin traceparent) también caen en
    # este exportador porque en los tests ambos servicios comparten
    # proceso y proveedor global; en producción son procesos
    # separados y no se mezclan, así que no se incluyen aquí.
    own_span_names = {
        "HTTP POST /mcp",
        "tenant.resolve",
        "policy.evaluate",
        "sandbox.execute",
        "audit.append",
        "auth.authenticate",
    }
    assert all(
        format(s.context.trace_id, "032x") == TRACE_ID
        for s in gw_exporter.get_finished_spans()
        if s.name in own_span_names
    ), "hay spans propios del gateway fuera de la traza"

    # Spans de retail-mcp: el mismo trace-id, nombrados por herramienta.
    retail_spans = _spans_with_trace(retail_exporter, TRACE_ID)
    assert retail_spans, "retail-mcp no dejó spans con el trace-id"
    assert "retail-mcp.crear_pedido" in {s.name for s in retail_spans}

    # Decisiones y ledger de auditoría con el mismo trace-id.
    decisions = [d for d in observe.get_decisions() if d["trace_id"] == TRACE_ID]
    assert decisions, "ninguna decisión con el trace-id"
    assert "sandbox_executed" in {d["decision"] for d in decisions}
    from gateway.audit import get_ledger

    entries = get_ledger().read_entries(TENANT)
    assert any(e.get("trace_id") == TRACE_ID for e in entries), (
        "el ledger no tiene entradas con el trace-id"
    )
