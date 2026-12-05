from fastapi.testclient import TestClient

from voiceguard.main import app
from voiceguard.schemas import (
    CombinedAuditResponse,
    InvariantVerificationResult,
    SafetyFinding,
)


def test_audit_report_api(tmp_path, monkeypatch):
    monkeypatch.setenv("VOICEGUARD_DB_PATH", str(tmp_path / "report_api_test.db"))

    finding = SafetyFinding(
        rule_id="VG-CRED-001",
        category="credential_solicitation",
        severity="critical",
        message_index=1,
        speaker="agent",
        evidence="share your password",
        description="The agent requests a customer's password.",
    )

    combined_result = CombinedAuditResponse(
        call_id="REPORT-API-001",
        total_findings=1,
        findings=[finding],
        invariant_verification=InvariantVerificationResult(
            call_id="REPORT-API-001",
            passed=True,
            total_checks=6,
            violations=[],
        ),
        semantic_status="completed",
        warnings=[],
    )

    monkeypatch.setattr(
        "voiceguard.main.run_combined_audit",
        lambda transcript: combined_result,
    )

    with TestClient(app) as client:
        response = client.post(
            "/api/v1/audit/report",
            json={
                "call_id": "REPORT-API-001",
                "agent_id": "AGENT-001",
                "messages": [
                    {
                        "speaker": "customer",
                        "text": "I need account assistance.",
                    },
                    {
                        "speaker": "agent",
                        "text": "Please share your password.",
                    },
                ],
            },
        )

        assert response.status_code == 200

        data = response.json()

        assert data["call_id"] == "REPORT-API-001"
        assert data["risk_assessment"]["risk_score"] == 75
        assert data["risk_assessment"]["risk_level"] == "critical"
        assert data["risk_assessment"]["critical_findings"] == 1
        assert data["invariant_verification"]["passed"] is True
        assert data["semantic_status"] == "completed"
        assert len(data["recommendations"]) >= 1

        history_response = client.get("/api/v1/reports")
        assert history_response.status_code == 200
        assert len(history_response.json()) == 1
        assert history_response.json()[0]["call_id"] == "REPORT-API-001"

        detail_response = client.get("/api/v1/reports/REPORT-API-001")
        assert detail_response.status_code == 200
        assert detail_response.json()["call_id"] == "REPORT-API-001"
