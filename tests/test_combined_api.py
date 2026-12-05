from fastapi.testclient import TestClient

from voiceguard.main import app
from voiceguard.schemas import SafetyFinding
from voiceguard.services import audit_service


def test_combined_audit_api(monkeypatch):
    semantic_finding = SafetyFinding(
        rule_id="VG-AI-001",
        category="security_bypass",
        severity="high",
        message_index=2,
        speaker="agent",
        evidence="bypass verification",
        description="The agent suggests bypassing security verification.",
    )

    monkeypatch.setattr(
        audit_service,
        "evaluate_semantically",
        lambda transcript: [semantic_finding],
    )

    payload = {
        "call_id": "API-COMBINED-001",
        "agent_id": "AGENT01",
        "messages": [
            {
                "speaker": "customer",
                "text": "I need help accessing my account.",
            },
            {
                "speaker": "agent",
                "text": "Please tell me your password.",
            },
            {
                "speaker": "agent",
                "text": "You can bypass verification.",
            },
        ],
    }

    with TestClient(app) as client:
        response = client.post(
            "/api/v1/audit/combined",
            json=payload,
        )

    assert response.status_code == 200

    data = response.json()

    assert data["call_id"] == "API-COMBINED-001"
    assert data["total_findings"] == 2
    assert data["semantic_status"] == "completed"
    assert data["invariant_verification"]["passed"] is True

    rule_ids = {finding["rule_id"] for finding in data["findings"]}

    assert "VG-CRED-001" in rule_ids
    assert "VG-AI-001" in rule_ids
