import pytest
from fastapi.testclient import TestClient

from voiceguard.main import app


@pytest.fixture
def client(tmp_path, monkeypatch):

    db_path = tmp_path / "test_voiceguard.db"

    monkeypatch.setenv("VOICEGUARD_DB_PATH", str(db_path))

    with TestClient(app) as test_client:
        yield test_client


def sample_call():

    return {
        "call_id": "CALL101",
        "agent_id": "AGENT01",
        "messages": [
            {"speaker": "customer", "text": "Hello, I need help with my account."},
            {"speaker": "agent", "text": "Sure, how can I help you?"},
        ],
    }


def test_accept_new_call(client):

    response = client.post("/api/v1/calls", json=sample_call())

    assert response.status_code == 201

    data = response.json()

    assert data["call_id"] == "CALL101"
    assert data["status"] == "accepted"
    assert data["message_count"] == 2
    assert len(data["content_hash"]) == 64


def test_identical_retry_is_idempotent(client):

    payload = sample_call()

    first = client.post("/api/v1/calls", json=payload)

    second = client.post("/api/v1/calls", json=payload)

    assert first.status_code == 201
    assert second.status_code == 200

    assert second.json()["status"] == "already_exists"

    assert first.json()["content_hash"] == second.json()["content_hash"]

    assert first.json()["created_at"] == second.json()["created_at"]


def test_same_call_id_with_different_content(client):

    first = sample_call()

    client.post("/api/v1/calls", json=first)

    modified = sample_call()

    modified["messages"][0]["text"] = "I want to update my account."

    response = client.post("/api/v1/calls", json=modified)

    assert response.status_code == 409


def test_invalid_speaker_is_rejected(client):

    payload = sample_call()

    payload["messages"][0]["speaker"] = "unknown"

    response = client.post("/api/v1/calls", json=payload)

    assert response.status_code == 422


def test_empty_messages_are_rejected(client):

    payload = sample_call()

    payload["messages"] = []

    response = client.post("/api/v1/calls", json=payload)

    assert response.status_code == 422


def test_empty_message_text_is_rejected(client):

    payload = sample_call()

    payload["messages"][0]["text"] = "   "

    response = client.post("/api/v1/calls", json=payload)

    assert response.status_code == 422
