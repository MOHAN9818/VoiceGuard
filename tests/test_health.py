from fastapi.testclient import TestClient

from voiceguard.main import app


def test_health_check(tmp_path, monkeypatch):
    monkeypatch.setenv("VOICEGUARD_DB_PATH", str(tmp_path / "health_test.db"))

    with TestClient(app) as client:
        response = client.get("/health")

    assert response.status_code == 200

    data = response.json()

    assert data["status"] == "healthy"
    assert data["service"] == "VoiceGuard"
    assert data["version"] == "0.3.0"
    assert data["database"] == "connected"
