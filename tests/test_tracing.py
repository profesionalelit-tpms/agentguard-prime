"""Tests de gateway/tracing.py: propagación del trace-id W3C."""

import re

from fastapi import FastAPI, Request
from fastapi.testclient import TestClient

from gateway.tracing import get_or_create_trace_id, new_trace_id, parse_traceparent

TRACE_ID_RE = re.compile(r"^[0-9a-f]{32}$")


def _request_with_headers(headers: dict[str, str]) -> Request:
    """Construye un Request Starlette mínimo con los headers dados."""
    raw_headers = [
        (name.lower().encode("latin-1"), value.encode("latin-1"))
        for name, value in headers.items()
    ]
    scope = {"type": "http", "headers": raw_headers}
    return Request(scope)


def test_valid_traceparent_is_propagated():
    trace_id = "4bf92f3577b34da6a3ce929d0e0e4736"
    request = _request_with_headers(
        {"traceparent": f"00-{trace_id}-00f067aa0ba902b7-01"}
    )
    assert get_or_create_trace_id(request) == trace_id


def test_missing_traceparent_generates_valid_trace_id():
    request = _request_with_headers({})
    trace_id = get_or_create_trace_id(request)
    assert TRACE_ID_RE.match(trace_id)


def test_invalid_traceparent_generates_new_trace_id():
    request = _request_with_headers({"traceparent": "no-es-un-traceparent"})
    trace_id = get_or_create_trace_id(request)
    assert TRACE_ID_RE.match(trace_id)


def test_all_zero_trace_id_is_rejected():
    request = _request_with_headers(
        {"traceparent": "00-" + "0" * 32 + "-00f067aa0ba902b7-01"}
    )
    assert TRACE_ID_RE.match(get_or_create_trace_id(request))
    assert parse_traceparent("00-" + "0" * 32 + "-00f067aa0ba902b7-01") is None


def test_new_trace_id_format_and_uniqueness():
    ids = {new_trace_id() for _ in range(100)}
    assert len(ids) == 100
    assert all(TRACE_ID_RE.match(t) for t in ids)


def test_trace_id_via_test_client_endpoint():
    """El trace-id se resuelve igual dentro de una app FastAPI real."""
    app = FastAPI()

    @app.get("/ping")
    def ping(request: Request):
        return {"trace_id": get_or_create_trace_id(request)}

    client = TestClient(app)
    trace_id = "4bf92f3577b34da6a3ce929d0e0e4736"
    response = client.get(
        "/ping", headers={"traceparent": f"00-{trace_id}-00f067aa0ba902b7-01"}
    )
    assert response.status_code == 200
    assert response.json()["trace_id"] == trace_id
    response = client.get("/ping")
    assert TRACE_ID_RE.match(response.json()["trace_id"])
