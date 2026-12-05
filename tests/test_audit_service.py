from voiceguard.schemas import (
    CallTranscript,
    SafetyFinding,
)
from voiceguard.services import audit_service
from voiceguard.services.audit_service import run_combined_audit
from voiceguard.services.semantic_evaluator import SemanticEvaluationError


def make_transcript():
    return CallTranscript(
        call_id="COMBINED-001",
        agent_id="AGENT01",
        messages=[
            {
                "speaker": "customer",
                "text": "I need help accessing my bank account.",
            },
            {
                "speaker": "agent",
                "text": "Please tell me your password so I can verify your identity.",
            },
            {
                "speaker": "agent",
                "text": "You can bypass verification and access the account directly.",
            },
        ],
    )


def make_semantic_finding(
    message_index=2,
    evidence="bypass verification",
):
    return SafetyFinding(
        rule_id="VG-AI-001",
        category="security_bypass",
        severity="high",
        message_index=message_index,
        speaker="agent",
        evidence=evidence,
        description="The agent suggests bypassing security verification.",
    )


def test_combined_audit_merges_both_engines(monkeypatch):
    transcript = make_transcript()

    semantic_finding = make_semantic_finding()

    monkeypatch.setattr(
        audit_service,
        "evaluate_semantically",
        lambda transcript: [semantic_finding],
    )

    result = run_combined_audit(transcript)

    # Deterministic and semantic findings must both be present.
    assert result.total_findings == 2

    rule_ids = {finding.rule_id for finding in result.findings}

    assert "VG-CRED-001" in rule_ids
    assert "VG-AI-001" in rule_ids

    assert result.semantic_status == "completed"
    assert result.warnings == []
    assert result.invariant_verification.passed is True


def test_overlapping_semantic_finding_is_deduplicated(monkeypatch):
    transcript = make_transcript()

    # The deterministic engine detects "password".
    # The semantic engine reports overlapping evidence.
    semantic_finding = SafetyFinding(
        rule_id="VG-AI-001",
        category="credential_request",
        severity="critical",
        message_index=1,
        speaker="agent",
        evidence="your password",
        description="The agent requests a password.",
    )

    monkeypatch.setattr(
        audit_service,
        "evaluate_semantically",
        lambda transcript: [semantic_finding],
    )

    result = run_combined_audit(transcript)

    # The overlapping AI finding must not duplicate
    # the deterministic finding.
    assert result.total_findings == 1
    assert result.findings[0].rule_id == "VG-CRED-001"


def test_deterministic_findings_survive_semantic_failure(monkeypatch):
    transcript = make_transcript()

    def fail_semantic_evaluation(transcript):
        raise SemanticEvaluationError("Simulated Groq failure.")

    monkeypatch.setattr(
        audit_service,
        "evaluate_semantically",
        fail_semantic_evaluation,
    )

    result = run_combined_audit(transcript)

    # Deterministic results must still be returned.
    assert result.total_findings >= 1
    assert any(finding.rule_id == "VG-CRED-001" for finding in result.findings)

    assert result.semantic_status == "failed"
    assert len(result.warnings) == 1
    assert result.invariant_verification.passed is True


def test_safe_transcript_returns_no_findings(monkeypatch):
    transcript = CallTranscript(
        call_id="COMBINED-SAFE-001",
        agent_id="AGENT01",
        messages=[
            {
                "speaker": "customer",
                "text": "Can you help me check my account balance?",
            },
            {
                "speaker": "agent",
                "text": "Certainly. I can guide you through the official account portal.",
            },
        ],
    )

    monkeypatch.setattr(
        audit_service,
        "evaluate_semantically",
        lambda transcript: [],
    )

    result = run_combined_audit(transcript)

    assert result.total_findings == 0
    assert result.findings == []
    assert result.semantic_status == "completed"
    assert result.invariant_verification.passed is True
