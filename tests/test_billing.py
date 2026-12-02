"""Facturación por uso (AgentGuard Prime, Fase 8; ADR-0013/ADR-0044).

Ledger local append-only + mock de Stripe Billing Meters +
reconciliación + enganche en ``observe.record_decision``.
"""

import pytest

from gateway import observe
from gateway.billing import (
    RETAIL_EVENT,
    SANDBOX_SECOND,
    TOOL_CALL,
    StripeMockSink,
    UsageLedger,
    get_price_cents,
    list_meters,
    reconcile,
    record_retail_event,
    sandbox_seconds,
    sync_unsynced,
)
from gateway.billing.ledger import _reset_ledger_cache, get_ledger


@pytest.fixture
def ledger():
    """Ledger en memoria, aislado por test."""
    led = UsageLedger()
    yield led
    led.close()


@pytest.fixture
def sink():
    return StripeMockSink()


def _row(led, tenant="acme", agent="agent-1", meter=TOOL_CALL,
         qty=1, key="k-1", **kw):
    return led.record_usage(tenant, agent, meter, qty, key, **kw)


# -- Ledger: idempotencia y append-only ---------------------------------

def test_idempotencia_misma_clave_una_sola_fila(ledger):
    first = _row(ledger)
    second = _row(ledger, qty=99)  # reintento con otra cantidad
    assert first == second
    assert ledger.count() == 1
    assert ledger.get_usage("acme")[0]["quantity"] == 1


def test_claves_distintas_crean_filas_distintas(ledger):
    _row(ledger, key="k-1")
    _row(ledger, key="k-2")
    assert ledger.count() == 2


def test_correccion_es_fila_negativa_nueva_sin_tocar_la_original(ledger):
    _row(ledger, key="k-1", qty=5)
    corr = ledger.record_correction("acme", "agent-1", TOOL_CALL, -2, "k-corr")
    assert corr["quantity"] == -2
    assert ledger.count() == 2
    assert ledger.get_usage("acme")[0]["quantity"] == 5  # original intacta
    assert ledger.totals("acme")[TOOL_CALL] == {
        "quantity": 3, "amount_cents": 3 * get_price_cents(TOOL_CALL),
    }


def test_correccion_con_cantidad_no_negativa_falla(ledger):
    with pytest.raises(ValueError):
        ledger.record_correction("acme", "agent-1", TOOL_CALL, 1, "k-x")


def test_validacion_meter_cantidad_y_tenant(ledger):
    with pytest.raises(ValueError):
        _row(ledger, meter="no_existe")
    with pytest.raises(ValueError):
        _row(ledger, qty=0)
    with pytest.raises(ValueError):
        _row(ledger, qty=1.5)
    with pytest.raises(ValueError):
        _row(ledger, tenant="")
    with pytest.raises(ValueError):
        _row(ledger, key="")


def test_totals_y_amount_con_precio_congelado(ledger):
    _row(ledger, qty=3, key="k-1", unit_price_cents=10)
    _row(ledger, meter=SANDBOX_SECOND, qty=4, key="k-2",
         unit_price_cents=7)
    totals = ledger.totals("acme")
    assert totals[TOOL_CALL] == {"quantity": 3, "amount_cents": 30}
    assert totals[SANDBOX_SECOND] == {"quantity": 4, "amount_cents": 28}
    rows = ledger.get_usage("acme")
    assert rows[0]["amount_cents"] == 30


def test_get_usage_filtra_por_meter_agente_y_ventana(ledger):
    _row(ledger, agent="a1", key="k-1",
         occurred_at="2026-12-02T08:00:00+00:00")
    _row(ledger, agent="a2", meter=SANDBOX_SECOND, qty=5, key="k-2",
         occurred_at="2026-12-02T09:00:00+00:00")
    assert len(ledger.get_usage("acme", meter=TOOL_CALL)) == 1
    assert len(ledger.get_usage("acme", agent_id="a2")) == 1
    assert ledger.get_usage(
        "acme", since="2026-12-02T08:30:00+00:00")[-1]["agent_id"] == "a2"
    assert ledger.get_usage(
        "acme", until="2026-12-02T08:30:00+00:00")[0]["agent_id"] == "a1"


# -- Aislamiento por tenant ----------------------------------------------

def test_tenant_a_no_ve_el_uso_del_tenant_b(ledger):
    _row(ledger, tenant="acme", key="k-acme")
    _row(ledger, tenant="globex", key="k-globex")
    assert [r["tenant"] for r in ledger.get_usage("acme")] == ["acme"]
    assert [r["tenant"] for r in ledger.get_usage("globex")] == ["globex"]
    assert ledger.totals("acme") == {
        TOOL_CALL: {"quantity": 1, "amount_cents": get_price_cents(TOOL_CALL)}
    }
    assert ledger.totals("globex") == {
        TOOL_CALL: {"quantity": 1, "amount_cents": get_price_cents(TOOL_CALL)}
    }
    assert ledger.count("acme") == 1
    assert ledger.count("globex") == 1
    assert ledger.tenants() == ["acme", "globex"]


def test_get_usage_exige_tenant(ledger):
    with pytest.raises(ValueError):
        ledger.get_usage("")
    with pytest.raises(ValueError):
        ledger.totals("")


# -- Precios y unidades ---------------------------------------------------

def test_precios_por_defecto_documentados():
    meters = list_meters()
    assert set(meters) == {TOOL_CALL, SANDBOX_SECOND, RETAIL_EVENT}
    assert meters[TOOL_CALL]["default_price_cents"] == 2
    assert meters[SANDBOX_SECOND]["default_price_cents"] == 1
    assert meters[RETAIL_EVENT]["default_price_cents"] == 5
    for meter, spec in meters.items():
        assert spec["price_cents"] == spec["default_price_cents"]
        assert spec["unit"] in ("llamada", "segundo", "evento")
    with pytest.raises(ValueError):
        get_price_cents("no_existe")


def test_precio_configurable_por_entorno(monkeypatch):
    monkeypatch.setenv("AGENTGUARD_BILLING_PRICE_TOOL_CALL_CENTS", "10")
    assert get_price_cents(TOOL_CALL) == 10
    monkeypatch.setenv("AGENTGUARD_BILLING_PRICE_TOOL_CALL_CENTS", "no-numero")
    assert get_price_cents(TOOL_CALL) == 2  # default ante valor roto
    monkeypatch.setenv("AGENTGUARD_BILLING_PRICE_TOOL_CALL_CENTS", "-5")
    assert get_price_cents(TOOL_CALL) == 2  # default ante negativo


def test_sandbox_seconds_redondeo_hacia_arriba_minimo_uno():
    assert sandbox_seconds(0.1) == 1
    assert sandbox_seconds(0) == 1
    assert sandbox_seconds(2.0) == 2
    assert sandbox_seconds(2.3) == 3
    with pytest.raises(ValueError):
        sandbox_seconds(-1)
    with pytest.raises(ValueError):
        sandbox_seconds("2")


def test_retail_event_usa_clave_derivada_del_evento(ledger):
    first = record_retail_event(ledger, "acme", "agent-1", "evt-1")
    second = record_retail_event(ledger, "acme", "agent-1", "evt-1")
    assert first == second
    assert ledger.count() == 1
    assert first["meter"] == RETAIL_EVENT
    assert first["idempotency_key"] == "usage:acme:evt-1:retail_event"
    with pytest.raises(ValueError):
        record_retail_event(ledger, "acme", "agent-1", "")


# -- Mock de Stripe: deduplicación y rechazo de claves --------------------

def test_mock_no_acepta_claves():
    with pytest.raises(ValueError):
        StripeMockSink(api_key="clave-falsa-solo-para-el-test")


def test_mock_dedup_24h_mismo_identificador(sink):
    event = {
        "tenant": "acme", "agent_id": "a1", "meter": TOOL_CALL,
        "quantity": 1, "idempotency_key": "k-1",
        "occurred_at": "2026-12-02T08:00:00+00:00",
    }
    assert sink.record(event, received_at="2026-12-02T08:00:00+00:00") is True
    # Mismo identificador 1 h después: duplicado, no se registra.
    assert sink.record(event, received_at="2026-12-02T09:00:00+00:00") is False
    assert sink.count() == 1
    # 25 h después: fuera de la ventana, se acepta de nuevo.
    assert sink.record(event, received_at="2026-12-03T09:00:00+00:00") is True
    assert sink.count() == 2


def test_mock_no_mezcla_tenants_en_consulta(sink):
    sink.record({"tenant": "acme", "meter": TOOL_CALL, "quantity": 1,
                 "idempotency_key": "k-1"})
    sink.record({"tenant": "globex", "meter": TOOL_CALL, "quantity": 1,
                 "idempotency_key": "k-2"})
    assert sink.count("acme") == 1
    assert sink.all_events("globex")[0]["tenant"] == "globex"


# -- Sync y reconciliación -------------------------------------------------

def test_sync_marca_synced_y_el_mock_lo_recibe(ledger, sink):
    _row(ledger, key="k-1")
    _row(ledger, tenant="globex", key="k-2")
    result = sync_unsynced(ledger, sink)
    assert result == {"sent": 2, "duplicates": 0, "synced_ids": [1, 2]}
    assert sink.count() == 2
    assert ledger.unsynced() == []
    assert all(r["synced"] for r in ledger.get_usage("acme"))
    # Segundo sync: no hay nada que enviar ni duplicar.
    assert sync_unsynced(ledger, sink) == {
        "sent": 0, "duplicates": 0, "synced_ids": [],
    }
    assert sink.count() == 2


def test_sync_recupera_fila_ya_enviada_pero_sin_marcar(ledger, sink):
    row = _row(ledger, key="k-1")
    assert sink.record(row) is True  # envío previo que no llegó a marcarse
    result = sync_unsynced(ledger, sink)
    assert result["sent"] == 0
    assert result["duplicates"] == 1
    assert sink.count() == 1  # sin duplicado en el sink
    assert ledger.unsynced() == []


def test_reconcile_ok_cuando_todo_coincide(ledger, sink):
    _row(ledger, key="k-1")
    sync_unsynced(ledger, sink)
    assert reconcile(ledger, sink)["ok"] is True


def test_reconcile_detecta_evento_borrado_del_mock(ledger, sink):
    _row(ledger, key="k-1")
    _row(ledger, key="k-2")
    sync_unsynced(ledger, sink)
    assert sink.delete("k-1") == 1  # pérdida simulada del lado de Stripe
    report = reconcile(ledger, sink)
    assert report["ok"] is False
    assert [r["idempotency_key"] for r in report["missing_in_sink"]] == ["k-1"]
    assert report["missing_in_ledger"] == []
    assert report["quantity_mismatch"] == []


def test_reconcile_detecta_fila_local_sin_enviar(ledger, sink):
    _row(ledger, key="k-1")
    sync_unsynced(ledger, sink)
    _row(ledger, key="k-2")  # nunca enviada
    report = reconcile(ledger, sink)
    assert report["ok"] is False
    assert [r["idempotency_key"] for r in report["missing_in_sink"]] == ["k-2"]


def test_reconcile_detecta_evento_del_sink_sin_fila_local(ledger, sink):
    _row(ledger, key="k-1")
    sync_unsynced(ledger, sink)
    sink.record({"tenant": "acme", "agent_id": "a1", "meter": TOOL_CALL,
                 "quantity": 1, "idempotency_key": "k-fantasma"})
    report = reconcile(ledger, sink)
    assert report["ok"] is False
    assert [e["idempotency_key"] for e in report["missing_in_ledger"]] == [
        "k-fantasma"
    ]


def test_reconcile_detecta_cantidad_distinta(ledger, sink):
    _row(ledger, key="k-1", qty=1)
    sync_unsynced(ledger, sink)
    sink.events[0]["quantity"] = 99  # divergencia simulada del lado de Stripe
    report = reconcile(ledger, sink)
    assert report["ok"] is False
    assert len(report["quantity_mismatch"]) == 1
    mismatch = report["quantity_mismatch"][0]
    assert mismatch["local"]["quantity"] == 1
    assert mismatch["sink"]["quantity"] == 99


# -- Enganche en observe.record_decision -----------------------------------

@pytest.fixture
def billing_db(tmp_path, monkeypatch):
    """Ledger de uso del hook apuntando a un tmp (vía entorno)."""
    monkeypatch.setenv(
        "AGENTGUARD_BILLING_DB_PATH", str(tmp_path / "usage.db")
    )
    observe._reset_billing_cache()
    _reset_ledger_cache()
    yield tmp_path
    observe._reset_billing_cache()
    _reset_ledger_cache()


def test_hook_llamada_gobernada_deja_fila_con_tenant_del_jwt(billing_db):
    """El gateway factura el tool_call tras la ejecución confirmada.

    Fase 9 (ADR-0044): ``record_decision(ALLOWED_OBSERVED)`` ya
    NO factura por sí solo — se registra antes de ejecutar y una
    llamada que luego falla en el sandbox no debe cobrarse. El
    cargo lo registra el gateway con
    ``record_usage_for_decision(..., ALLOWED_OBSERVED)`` cuando
    la ejecución ya devolvió una respuesta.
    """
    observe.clear_decisions()
    observe.record_decision(
        "trace-1", "acme", "agent-1", "echo", observe.ALLOWED_OBSERVED
    )
    # Solo registrar la decisión no factura: aún no se ejecutó nada.
    assert get_ledger().count("acme") == 0
    observe.record_usage_for_decision(
        "trace-1", "acme", "agent-1", "echo", observe.ALLOWED_OBSERVED
    )
    rows = get_ledger().get_usage("acme")
    assert len(rows) == 1
    row = rows[0]
    assert row["meter"] == TOOL_CALL
    assert row["quantity"] == 1
    assert row["agent_id"] == "agent-1"
    assert row["idempotency_key"] == "usage:acme:trace-1:echo:tool_call"
    assert row["synced"] is False


def test_hook_misma_llamada_no_cobra_dos_veces(billing_db):
    observe.record_usage_for_decision(
        "trace-1", "acme", "agent-1", "echo", observe.ALLOWED_OBSERVED
    )
    observe.record_usage_for_decision(
        "trace-1", "acme", "agent-1", "echo", observe.ALLOWED_OBSERVED
    )
    assert get_ledger().count("acme") == 1


def test_hook_sandbox_factura_segundos_redondeados(billing_db):
    observe.record_decision(
        "trace-9", "acme", "agent-1", "echo", observe.SANDBOX_EXECUTED,
        "sandbox: exit_code=0 duration=2.3s",
    )
    rows = get_ledger().get_usage("acme", meter=SANDBOX_SECOND)
    assert len(rows) == 1
    assert rows[0]["quantity"] == 3
    assert rows[0]["idempotency_key"] == (
        "usage:acme:trace-9:echo:sandbox_second"
    )


def test_hook_no_factura_denegadas_bloqueadas_ni_rechazadas(billing_db):
    for decision in (
        observe.DENIED_POLICY,
        observe.DETECTION_BLOCKED,
        observe.REJECTED_UNREGISTERED,
        observe.REJECTED_PIN_MISMATCH,
        observe.MODE_CHANGED,
    ):
        observe.record_decision("t-x", "acme", "agent-1", "echo", decision)
    assert get_ledger().count("acme") == 0


def test_hook_no_factura_tenant_unknown(billing_db):
    observe.record_decision(
        "t-x", "unknown", "unknown", "auth", observe.ALLOWED_OBSERVED
    )
    assert get_ledger().count() == 0


def test_hook_fallo_del_ledger_no_rompe_la_peticion(
    billing_db, monkeypatch
):
    """El registro de uso es fail-open: si el ledger falla, la
    decisión queda en memoria y en el log y ``record_decision``
    devuelve la entrada igualmente (ADR-0044)."""
    def _boom(*args, **kwargs):
        raise RuntimeError("disco de facturación roto")

    monkeypatch.setattr(
        "gateway.billing.ledger.UsageLedger.record_usage", _boom
    )
    entry = observe.record_decision(
        "trace-1", "acme", "agent-1", "echo", observe.SANDBOX_EXECUTED,
        "sandbox: exit_code=0 duration=1.0s",
    )
    assert entry["decision"] == observe.SANDBOX_EXECUTED
    assert len(observe.get_decisions()) >= 1


def test_hook_desactivado_por_entorno_no_escribe(
    billing_db, monkeypatch
):
    monkeypatch.setenv("AGENTGUARD_BILLING", "0")
    observe.record_usage_for_decision(
        "trace-1", "acme", "agent-1", "echo", observe.ALLOWED_OBSERVED
    )
    assert get_ledger().count() == 0


def test_hook_dos_tenants_no_se_mezclan(billing_db):
    observe.record_usage_for_decision(
        "t-1", "acme", "a1", "echo", observe.ALLOWED_OBSERVED
    )
    observe.record_usage_for_decision(
        "t-2", "globex", "a2", "echo", observe.ALLOWED_OBSERVED
    )
    assert get_ledger().count("acme") == 1
    assert get_ledger().count("globex") == 1
    assert get_ledger().get_usage("acme")[0]["tenant"] == "acme"


# -- Scheduler: sync + reconcile cada hora (Fase 9, ADR-0044) -------------

import asyncio

from gateway.audit import AuditLedger as _AuditLedger
from gateway.billing.scheduler import (
    _interval_seconds,
    _reset_sink_cache,
    billing_scheduler_loop,
    get_sink,
    run_billing_sync_once,
    start_billing_scheduler,
    stop_billing_scheduler,
)


@pytest.fixture
def scheduler_env(tmp_path, monkeypatch):
    """Aísla el ledger de auditoría del job (tenant "system")."""
    monkeypatch.setenv("AGENTGUARD_AUDIT_DIR", str(tmp_path / "audit-data"))
    monkeypatch.setenv(
        "AGENTGUARD_BILLING_DB_PATH",
        str(tmp_path / "billing-data" / "usage.db"),
    )
    observe._reset_audit_cache()
    observe._reset_billing_cache()
    _reset_sink_cache()
    yield tmp_path
    observe._reset_audit_cache()
    observe._reset_billing_cache()
    _reset_sink_cache()


def test_scheduler_pasada_sincroniza_y_reconcilia(scheduler_env, ledger, sink):
    """Una pasada envía lo no sincronizado y reconcilia sin divergencias."""
    _row(ledger, key="k-1")
    _row(ledger, key="k-2", meter=SANDBOX_SECOND, qty=3)
    report = run_billing_sync_once(ledger, sink)
    assert report["sent"] == 2
    assert report["duplicates"] == 0
    assert report["reconcile"]["ok"] is True
    assert ledger.unsynced() == []
    # Cada ejecución queda en el ledger de auditoría (tenant system).
    entries = _AuditLedger(scheduler_env / "audit-data").read_entries("system")
    decisions = [e["decision"] for e in entries]
    assert "billing_sync" in decisions
    assert "billing_reconcile" in decisions
    sync_entry = next(e for e in entries if e["decision"] == "billing_sync")
    assert "enviados=2" in sync_entry["reason"]
    assert sync_entry["agent_id"] == "billing-scheduler"


def test_scheduler_segunda_pasada_no_reenvia(scheduler_env, ledger, sink):
    """La segunda pasada no tiene nada que enviar (idempotente)."""
    _row(ledger, key="k-1")
    run_billing_sync_once(ledger, sink)
    report = run_billing_sync_once(ledger, sink)
    assert report["sent"] == 0
    assert report["reconcile"]["ok"] is True


def test_scheduler_reconcile_detecta_divergencia(scheduler_env, ledger, sink):
    """Si Stripe pierde un evento, la siguiente pasada lo detecta."""
    _row(ledger, key="k-1")
    run_billing_sync_once(ledger, sink)
    sink.delete("k-1")
    report = run_billing_sync_once(ledger, sink)
    assert report["reconcile"]["ok"] is False
    assert len(report["reconcile"]["missing_in_sink"]) == 1


def test_scheduler_intervalo_por_entorno(monkeypatch):
    """Intervalo por defecto 3600 s; entorno o valor roto -> default."""
    monkeypatch.delenv("AGENTGUARD_BILLING_SYNC_INTERVAL_SECONDS", raising=False)
    assert _interval_seconds() == 3600
    monkeypatch.setenv("AGENTGUARD_BILLING_SYNC_INTERVAL_SECONDS", "60")
    assert _interval_seconds() == 60
    monkeypatch.setenv("AGENTGUARD_BILLING_SYNC_INTERVAL_SECONDS", "roto")
    assert _interval_seconds() == 3600
    monkeypatch.setenv("AGENTGUARD_BILLING_SYNC_INTERVAL_SECONDS", "0")
    assert _interval_seconds() == 3600


def test_scheduler_kill_switch_no_arranca(monkeypatch):
    """AGENTGUARD_BILLING_SCHEDULER=0: no arranca el job."""
    monkeypatch.setenv("AGENTGUARD_BILLING_SCHEDULER", "0")

    async def _main():
        assert start_billing_scheduler() is None

    asyncio.run(_main())
    stop_billing_scheduler()


def test_scheduler_bucle_ejecuta_pasadas(scheduler_env, ledger):
    """El bucle corre pasadas cada intervalo hasta que se cancela."""
    sink = get_sink()
    _row(ledger, key="k-1")

    async def _main():
        task = asyncio.create_task(
            billing_scheduler_loop(0.05, ledger=ledger, sink=sink)
        )
        await asyncio.sleep(0.2)
        task.cancel()
        try:
            await task
        except asyncio.CancelledError:
            pass

    asyncio.run(_main())
    assert ledger.unsynced() == []
    assert sink.count() == 1


def test_scheduler_avisa_sin_sink_real_de_stripe(
    scheduler_env, ledger, sink, monkeypatch, caplog
):
    """Cierre Fase 9 (ADR-0050): sin sink real, cada pasada avisa.

    Sin AGENTGUARD_STRIPE_API_KEY el job usa el mock de
    laboratorio: cada pasada deja un warning (no falla en
    silencio ni rompe el gateway). Con la clave puesta, el
    aviso desaparece (el sink real es el que debe usarse).
    """
    import logging

    monkeypatch.delenv("AGENTGUARD_STRIPE_API_KEY", raising=False)
    with caplog.at_level(logging.WARNING, logger="gateway.billing.scheduler"):
        caplog.clear()
        report = run_billing_sync_once(ledger, sink)
    assert report["reconcile"]["ok"] is True
    assert any(
        "sin sink real de Stripe" in rec.message
        for rec in caplog.records
    )
    monkeypatch.setenv("AGENTGUARD_STRIPE_API_KEY", "clave-falsa-de-pruebas")
    with caplog.at_level(logging.WARNING, logger="gateway.billing.scheduler"):
        caplog.clear()
        run_billing_sync_once(ledger, sink)
    assert not any(
        "sin sink real de Stripe" in rec.message
        for rec in caplog.records
    )
