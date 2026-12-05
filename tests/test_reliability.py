import json
from types import SimpleNamespace
from unittest.mock import Mock

import httpx
from fastapi.testclient import TestClient
from groq import (
    APIConnectionError,
    APITimeoutError,
    AuthenticationError,
    RateLimitError,
)

from voiceguard.main import app
from voiceguard.safety.engine import evaluate_safety
from voiceguard.schemas import CallTranscript
from voiceguard.services.semantic_evaluator import (
    SemanticEvaluationError,
    evaluate_semantically,
)
from voiceguard.storage.database import (
    StorageError,
    get_audit_report,
    initialize_database,
)


def _sample_payload():
    return {
        "call_id": "REL-001",
        "agent_id": "AGENT-01",
        "messages": [
            {"speaker": "customer", "text": "I need help with my account."},
            {"speaker": "agent", "text": "Please tell me your password."},
        ],
    }


def _sample_transcript():
    return CallTranscript(**_sample_payload())


def test_malformed_json_and_non_utf8_return_clean_client_errors(tmp_path, monkeypatch):
    monkeypatch.setenv("VOICEGUARD_DB_PATH", str(tmp_path / "rel_malformed.db"))

    with TestClient(app) as client:
        malformed_response = client.post(
            "/api/v1/audit",
            content=b"{not-valid-json",
            headers={"Content-Type": "application/json"},
        )
        assert malformed_response.status_code == 422
        assert "Traceback" not in malformed_response.text

        non_utf8_response = client.post(
            "/api/v1/audit",
            content=b'{"call_id": "\xff\xfe"}',
            headers={"Content-Type": "application/json"},
        )
        assert non_utf8_response.status_code in {400, 422}
        assert "Traceback" not in non_utf8_response.text


def test_extra_fields_and_missing_fields_are_rejected(tmp_path, monkeypatch):
    monkeypatch.setenv("VOICEGUARD_DB_PATH", str(tmp_path / "rel_validation.db"))

    with TestClient(app) as client:
        extra_field_payload = {**_sample_payload(), "unexpected": "value"}
        extra_res = client.post("/api/v1/calls", json=extra_field_payload)
        assert extra_res.status_code == 422

        missing_res = client.post(
            "/api/v1/calls",
            json={"call_id": "REL-002", "messages": []},
        )
        assert missing_res.status_code == 422


def test_missing_groq_api_key_returns_503_without_leaking_secrets(
    tmp_path, monkeypatch
):
    monkeypatch.setenv("VOICEGUARD_DB_PATH", str(tmp_path / "rel_nokey.db"))
    monkeypatch.delenv("GROQ_API_KEY", raising=False)

    with TestClient(app) as client:
        response = client.post("/api/v1/audit/semantic", json=_sample_payload())

    assert response.status_code == 503
    assert response.json()["detail"] == "Semantic evaluator is not configured."


def test_groq_timeout_rate_limit_auth_and_connection_errors(monkeypatch):
    monkeypatch.setenv("GROQ_API_KEY", "gsk_test_secret_value_123456")
    transcript = _sample_transcript()
    req = httpx.Request("POST", "https://api.groq.com/openai/v1/chat/completions")

    timeout_client = Mock()
    timeout_client.chat.completions.create.side_effect = APITimeoutError(request=req)
    try:
        evaluate_semantically(transcript, client=timeout_client)
        raise AssertionError("Expected SemanticEvaluationError on timeout")
    except SemanticEvaluationError as exc:
        assert exc.status_code == 504

    rate_resp = httpx.Response(429, request=req)
    rate_client = Mock()
    rate_client.chat.completions.create.side_effect = RateLimitError(
        "rate limit", response=rate_resp, body=None
    )
    try:
        evaluate_semantically(transcript, client=rate_client)
        raise AssertionError("Expected SemanticEvaluationError on rate limit")
    except SemanticEvaluationError as exc:
        assert exc.status_code == 429

    auth_resp = httpx.Response(401, request=req)
    auth_client = Mock()
    auth_client.chat.completions.create.side_effect = AuthenticationError(
        "invalid key", response=auth_resp, body=None
    )
    try:
        evaluate_semantically(transcript, client=auth_client)
        raise AssertionError("Expected SemanticEvaluationError on auth failure")
    except SemanticEvaluationError as exc:
        assert exc.status_code == 503

    conn_client = Mock()
    conn_client.chat.completions.create.side_effect = APIConnectionError(request=req)
    try:
        evaluate_semantically(transcript, client=conn_client)
        raise AssertionError("Expected SemanticEvaluationError on connection failure")
    except SemanticEvaluationError as exc:
        assert exc.status_code == 502


def test_invalid_ai_json_schema_and_empty_choices(monkeypatch):
    monkeypatch.setenv("GROQ_API_KEY", "gsk_test_secret_value_123456")
    transcript = _sample_transcript()

    for bad_response in [
        SimpleNamespace(choices=[]),
        SimpleNamespace(choices=[SimpleNamespace(message=SimpleNamespace(content=""))]),
        SimpleNamespace(
            choices=[SimpleNamespace(message=SimpleNamespace(content="{bad-json"))]
        ),
        SimpleNamespace(
            choices=[
                SimpleNamespace(
                    message=SimpleNamespace(
                        content=json.dumps({"findings": [{"message_index": -1}]})
                    )
                )
            ]
        ),
    ]:
        bad_client = Mock()
        bad_client.chat.completions.create.return_value = bad_response
        try:
            evaluate_semantically(transcript, client=bad_client)
            raise AssertionError("Expected SemanticEvaluationError for invalid AI JSON")
        except SemanticEvaluationError as exc:
            assert exc.status_code == 502


def test_ai_failure_preserves_deterministic_findings_in_report_endpoint(
    tmp_path, monkeypatch
):
    monkeypatch.setenv("VOICEGUARD_DB_PATH", str(tmp_path / "rel_partial.db"))
    monkeypatch.delenv("GROQ_API_KEY", raising=False)

    with TestClient(app) as client:
        response = client.post("/api/v1/audit/report", json=_sample_payload())

    assert response.status_code == 200
    data = response.json()

    assert data["semantic_status"] == "failed"
    assert data["risk_assessment"]["risk_level"] == "critical"
    assert data["risk_assessment"]["total_findings"] >= 1
    assert any(f["rule_id"] == "VG-CRED-001" for f in data["findings"])


def test_storage_failure_returns_503_without_internal_details(tmp_path, monkeypatch):
    monkeypatch.setenv("VOICEGUARD_DB_PATH", str(tmp_path / "rel_storage.db"))

    with TestClient(app) as client:
        monkeypatch.setattr(
            "voiceguard.main.persist_audit_report",
            lambda report: (_ for _ in ()).throw(
                StorageError("Failed to persist audit report.")
            ),
        )
        response = client.post("/api/v1/audit/report", json=_sample_payload())

    assert response.status_code == 503
    assert "Traceback" not in response.text
    assert "sqlite" not in response.text.lower()


def test_corrupted_stored_report_json_raises_storage_error(tmp_path, monkeypatch):
    db_path = tmp_path / "rel_corrupt.db"
    monkeypatch.setenv("VOICEGUARD_DB_PATH", str(db_path))
    initialize_database()

    import sqlite3

    with sqlite3.connect(db_path) as conn:
        conn.execute(
            """
            INSERT INTO audit_reports (
                call_id, report_json, risk_score, risk_level, created_at
            ) VALUES (?, ?, ?, ?, ?)
            """,
            ("CORRUPT-001", "{invalid-json", 10, "low", "2026-01-01T00:00:00+00:00"),
        )

    try:
        get_audit_report("CORRUPT-001")
        raise AssertionError("Expected StorageError on corrupted JSON")
    except StorageError:
        pass


def test_repeated_identical_phrase_in_single_message_is_deduplicated():
    transcript = CallTranscript(
        call_id="REL-DEDUP-001",
        agent_id="AGENT-01",
        messages=[
            {
                "speaker": "agent",
                "text": "Please tell me your password. Really, tell me your password now.",
            }
        ],
    )

    result = evaluate_safety(transcript)
    assert result.total_findings == 1
    assert result.findings[0].rule_id == "VG-CRED-001"
