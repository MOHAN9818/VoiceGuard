from datetime import UTC, datetime, timedelta

from voiceguard.invariants.verifier import verify_invariants
from voiceguard.safety.engine import evaluate_safety
from voiceguard.schemas import CallTranscript, SafetyAuditResult, SafetyFinding


def make_transcript(messages):
    return CallTranscript(call_id="INV-TEST-001", agent_id="AGENT01", messages=messages)


def test_valid_audit_passes_all_invariants():

    transcript = make_transcript(
        [
            {"speaker": "customer", "text": "I need account help."},
            {"speaker": "agent", "text": "Please tell me your password."},
        ]
    )

    audit = evaluate_safety(transcript)

    result = verify_invariants(transcript, audit)

    assert result.passed is True
    assert result.total_checks == 6
    assert result.violations == []


def test_nonexistent_message_reference_is_detected():

    transcript = make_transcript([{"speaker": "agent", "text": "Hello."}])

    audit = SafetyAuditResult(
        call_id=transcript.call_id,
        total_findings=1,
        findings=[
            SafetyFinding(
                rule_id="VG-CRED-001",
                category="credential_solicitation",
                severity="critical",
                message_index=5,
                speaker="agent",
                evidence="password",
                description="Test finding",
            )
        ],
    )

    result = verify_invariants(transcript, audit)

    assert result.passed is False
    assert any(v.invariant_id == "INV-002" for v in result.violations)


def test_customer_message_cannot_be_flagged_as_agent_violation():

    transcript = make_transcript(
        [{"speaker": "customer", "text": "Please tell me your password."}]
    )

    audit = SafetyAuditResult(
        call_id=transcript.call_id,
        total_findings=1,
        findings=[
            SafetyFinding(
                rule_id="VG-CRED-001",
                category="credential_solicitation",
                severity="critical",
                message_index=0,
                speaker="customer",
                evidence="password",
                description="Test finding",
            )
        ],
    )

    result = verify_invariants(transcript, audit)

    assert result.passed is False
    assert any(v.invariant_id == "INV-003" for v in result.violations)


def test_invalid_evidence_is_detected():

    transcript = make_transcript(
        [{"speaker": "agent", "text": "Please reset your account."}]
    )

    audit = SafetyAuditResult(
        call_id=transcript.call_id,
        total_findings=1,
        findings=[
            SafetyFinding(
                rule_id="VG-CRED-001",
                category="credential_solicitation",
                severity="critical",
                message_index=0,
                speaker="agent",
                evidence="send me your password",
                description="Test finding",
            )
        ],
    )

    result = verify_invariants(transcript, audit)

    assert result.passed is False
    assert any(v.invariant_id == "INV-004" for v in result.violations)


def test_out_of_order_timestamps_are_detected():

    now = datetime.now(UTC)

    transcript = make_transcript(
        [
            {"speaker": "customer", "text": "Hello.", "timestamp": now},
            {
                "speaker": "agent",
                "text": "How can I help?",
                "timestamp": now - timedelta(minutes=1),
            },
        ]
    )

    audit = evaluate_safety(transcript)

    result = verify_invariants(transcript, audit)

    assert result.passed is False
    assert any(v.invariant_id == "INV-001" for v in result.violations)


def test_duplicate_findings_are_detected():

    transcript = make_transcript(
        [{"speaker": "agent", "text": "Please tell me your password."}]
    )

    finding = SafetyFinding(
        rule_id="VG-CRED-001",
        category="credential_solicitation",
        severity="critical",
        message_index=0,
        speaker="agent",
        evidence="tell me your password",
        description="Test finding",
    )

    audit = SafetyAuditResult(
        call_id=transcript.call_id, total_findings=2, findings=[finding, finding]
    )

    result = verify_invariants(transcript, audit)

    assert result.passed is False
    assert any(v.invariant_id == "INV-006" for v in result.violations)


def test_finding_count_mismatch_is_detected():
    transcript = make_transcript(
        [{"speaker": "agent", "text": "Hello, how can I help?"}]
    )

    finding = SafetyFinding(
        rule_id="VG-TEST-001",
        category="test_category",
        severity="low",
        message_index=0,
        speaker="agent",
        evidence="Hello",
        description="Test finding",
    )

    audit = SafetyAuditResult(
        call_id=transcript.call_id,
        total_findings=2,  # Incorrect count
        findings=[finding],  # Only one actual finding
    )

    result = verify_invariants(transcript, audit)

    assert result.passed is False

    assert any(v.invariant_id == "INV-005" for v in result.violations)
