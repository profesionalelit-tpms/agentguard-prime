"""Smoke tests de la Fase 1: el gateway responde y está sano."""

from fastapi.testclient import TestClient

from gateway.main import app

client = TestClient(app)


def test_health_returns_ok():
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json() == {"status": "ok"}


def test_version_returns_service_and_version():
    response = client.get("/version")
    assert response.status_code == 200
    body = response.json()
    assert body["service"] == "agentguard-prime-gateway"
    assert body["version"]
