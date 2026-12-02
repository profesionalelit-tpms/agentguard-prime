"""Tests de gateway/idempotency.py: respuestas guardadas y TTL."""

import time

from gateway.idempotency import IdempotencyStore, make_key


def test_same_key_returns_same_saved_response():
    store = IdempotencyStore()
    key = make_key("acme", "agente-ventas", "clave-123")
    assert store.lookup(key) is None
    store.store(key, 200, {"result": "echo-ok"})
    assert store.lookup(key) == (200, {"result": "echo-ok"})
    # La repetición devuelve la misma respuesta sin re-ejecutar.
    assert store.lookup(key) == (200, {"result": "echo-ok"})


def test_different_key_executes_again():
    store = IdempotencyStore()
    key_a = make_key("acme", "agente-ventas", "clave-A")
    key_b = make_key("acme", "agente-ventas", "clave-B")
    store.store(key_a, 200, {"result": "primera"})
    assert store.lookup(key_b) is None
    store.store(key_b, 200, {"result": "segunda"})
    assert store.lookup(key_a) == (200, {"result": "primera"})
    assert store.lookup(key_b) == (200, {"result": "segunda"})


def test_same_idempotency_key_different_tenant_or_agent_is_separate():
    store = IdempotencyStore()
    key_acme = make_key("acme", "agente-ventas", "clave-1")
    key_globex = make_key("globex", "agente-ventas", "clave-1")
    key_otro_agente = make_key("acme", "agente-compras", "clave-1")
    store.store(key_acme, 200, {"result": "acme"})
    assert store.lookup(key_globex) is None
    assert store.lookup(key_otro_agente) is None


def test_entry_expires_after_ttl():
    store = IdempotencyStore(ttl_seconds=0.05)
    key = make_key("acme", "agente-ventas", "clave-corta")
    store.store(key, 200, {"result": "efimero"})
    assert store.lookup(key) == (200, {"result": "efimero"})
    time.sleep(0.1)
    assert store.lookup(key) is None


def test_stored_body_is_copied_not_shared():
    store = IdempotencyStore()
    key = make_key("acme", "agente-ventas", "clave-mutable")
    body = {"result": {"items": [1, 2]}}
    store.store(key, 200, body)
    body["result"]["items"].append(99)
    # Mutar el objeto original no debe contaminar lo guardado.
    assert store.lookup(key) == (200, {"result": {"items": [1, 2]}})
