"""Tests de gateway/rate_limit.py: ventana deslizante y fail-closed."""

from gateway import rate_limit


def test_n_allowed_then_n_plus_1_denied():
    limiter = rate_limit.RateLimiter(limit_per_minute=3)
    for _ in range(3):
        allowed, remaining, _ = limiter.check("acme", "agente-ventas")
        assert allowed is True
    allowed, remaining, reset = limiter.check("acme", "agente-ventas")
    assert allowed is False
    assert remaining == 0
    assert 0 < reset <= 60


def test_remaining_decreases_within_window():
    limiter = rate_limit.RateLimiter(limit_per_minute=3)
    _, remaining_1, _ = limiter.check("acme", "agente-ventas")
    _, remaining_2, _ = limiter.check("acme", "agente-ventas")
    assert remaining_1 == 2
    assert remaining_2 == 1


def test_separate_windows_per_agent():
    limiter = rate_limit.RateLimiter(limit_per_minute=2)
    limiter.check("acme", "agente-ventas")
    limiter.check("acme", "agente-ventas")
    # Otro agente del mismo tenant tiene su propia ventana.
    allowed, _, _ = limiter.check("acme", "agente-compras")
    assert allowed is True


def test_separate_windows_per_tenant():
    limiter = rate_limit.RateLimiter(limit_per_minute=2)
    limiter.check("acme", "agente-ventas")
    limiter.check("acme", "agente-ventas")
    # El mismo agente en otro tenant tiene su propia ventana.
    allowed, _, _ = limiter.check("globex", "agente-ventas")
    assert allowed is True


def test_fail_closed_on_internal_error(monkeypatch):
    limiter = rate_limit.RateLimiter(limit_per_minute=60)

    def _broken(*args, **kwargs):
        raise RuntimeError("fallo simulado del store interno")

    # Simula un fallo interno del limitador (p. ej. el store en memoria).
    monkeypatch.setattr(limiter, "_prune", _broken)
    allowed, remaining, reset = limiter.check("acme", "agente-ventas")
    assert allowed is False
    assert remaining == 0
    assert reset > 0


def test_fail_closed_when_clock_fails(monkeypatch):
    limiter = rate_limit.RateLimiter(limit_per_minute=60)
    monkeypatch.setattr(
        rate_limit.time, "monotonic", lambda: (_ for _ in ()).throw(OSError("reloj roto"))
    )
    allowed, remaining, _ = limiter.check("acme", "agente-ventas")
    assert allowed is False
    assert remaining == 0
