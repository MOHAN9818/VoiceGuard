from datetime import UTC, datetime, timedelta

from voiceguard.invariants.checks import INVARIANTS
from voiceguard.invariants.verifier import (
    verify_invariants,
    verify_persistence_invariant,
    verify_report_risk_invariant,
)
from voiceguard.schemas import (
    AuditReport,
    CallTranscript,
    CombinedAuditResponse,
    InvariantVerificationResult,
    RiskAssessment,
    SafetyAuditResult,
    SafetyFinding,
)
from voiceguard.services import audit_service, report_storage_service
from voiceguard.services.audit_service import run_combined_audit
from voiceguard.services.risk_service import build_audit_report, calculate_risk
from voiceguard.services.semantic_evaluator import SemanticEvaluationError
from voiceguard.storage.database import StorageError, initialize_database


def _make_finding(rule_id="VG-CRED-001", message_index=0, speaker="agent"):
    return SafetyFinding(
        rule_id=rule_id,
        category="credential_solicitation",
        severity="critical",
        message_index=message_index,
        speaker=speaker,
        evidence="tell me your password",
        description="Test finding",
    )


def test_invariant_registry_contains_ten_invariants():
    assert len(INVARIANTS) == 10
    ids = [item["id"] for item in INVARIANTS]
    assert ids == [f"INV-{i:03d}" for i in range(1, 11)]


def test_mixed_naive_and_aware_timestamps_do_not_crash():
    naive_time = datetime(2026, 1, 1, 12, 0, 0)
    aware_later = datetime(2026, 1, 1, 12, 5, 0, tzinfo=UTC)
    aware_earlier = aware_later - timedelta(minutes=10)

    ordered = CallTranscript(
        call_id="INV-TS-001",
        agent_id="AGENT-01",
        messages=[
            {"speaker": "customer", "text": "Hi", "timestamp": naive_time},
            {"speaker": "agent", "text": "Hello", "timestamp": aware_later},
        ],
    )
    res_ok = verify_invariants(
        ordered, SafetyAuditResult(call_id="INV-TS-001", total_findings=0, findings=[])
    )
    assert res_ok.passed is True

    unordered = CallTranscript(
        call_id="INV-TS-002",
        agent_id="AGENT-01",
        messages=[
            {"speaker": "customer", "text": "Hi", "timestamp": naive_time},
            {"speaker": "agent", "text": "Hello", "timestamp": aware_earlier},
        ],
    )
    res_fail = verify_invariants(
        unordered,
        SafetyAuditResult(call_id="INV-TS-002", total_findings=0, findings=[]),
    )
    assert res_fail.passed is False
    assert any(v.invariant_id == "INV-001" for v in res_fail.violations)


def test_finding_speaker_mismatch_is_caught_by_inv003():
    transcript = CallTranscript(
        call_id="INV-SPK-001",
        agent_id="AGENT-01",
        messages=[{"speaker": "agent", "text": "Please tell me your password."}],
    )
    bad_finding = _make_finding(speaker="customer")
    audit = SafetyAuditResult(
        call_id="INV-SPK-001", total_findings=1, findings=[bad_finding]
    )

    result = verify_invariants(transcript, audit)
    assert result.passed is False
    assert any(v.invariant_id == "INV-003" for v in result.violations)


def test_inv007_detects_lost_deterministic_finding():
    transcript = CallTranscript(
        call_id="INV-007-TEST",
        agent_id="AGENT-01",
        messages=[{"speaker": "agent", "text": "Please tell me your password."}],
    )
    det_finding = _make_finding()
    empty_merged = SafetyAuditResult(
        call_id="INV-007-TEST", total_findings=0, findings=[]
    )

    result = verify_invariants(
        transcript,
        empty_merged,
        deterministic_findings=[det_finding],
        semantic_status="completed",
        warnings=[],
    )
    assert result.passed is False
    assert result.total_checks == 8
    assert any(v.invariant_id == "INV-007" for v in result.violations)


def test_inv008_detects_inconsistent_semantic_failure_state():
    transcript = CallTranscript(
        call_id="INV-008-TEST",
        agent_id="AGENT-01",
        messages=[{"speaker": "agent", "text": "Hello, how can I help?"}],
    )
    clean_audit = SafetyAuditResult(
        call_id="INV-008-TEST", total_findings=0, findings=[]
    )

    missing_warning = verify_invariants(
        transcript,
        clean_audit,
        deterministic_findings=[],
        semantic_status="failed",
        warnings=[],
    )
    assert missing_warning.passed is False
    assert any(v.invariant_id == "INV-008" for v in missing_warning.violations)

    misleading_warning = verify_invariants(
        transcript,
        clean_audit,
        deterministic_findings=[],
        semantic_status="completed",
        warnings=["Semantic evaluation failed."],
    )
    assert misleading_warning.passed is False
    assert any(v.invariant_id == "INV-008" for v in misleading_warning.violations)


def test_inv009_detects_risk_assessment_mismatch():
    finding = _make_finding()
    combined = CombinedAuditResponse(
        call_id="INV-009-TEST",
        total_findings=1,
        findings=[finding],
        invariant_verification=InvariantVerificationResult(
            call_id="INV-009-TEST",
            passed=True,
            total_checks=8,
            violations=[],
        ),
        semantic_status="completed",
        warnings=[],
    )
    expected = calculate_risk([finding])
    tampered = RiskAssessment(
        risk_score=0,
        risk_level="low",
        total_findings=1,
        critical_findings=0,
        severity_breakdown={"low": 1, "medium": 0, "high": 0, "critical": 0},
    )

    verified = verify_report_risk_invariant(combined, tampered, expected)
    assert verified.passed is False
    assert verified.total_checks == 9
    assert any(v.invariant_id == "INV-009" for v in verified.violations)


def test_full_pipeline_executes_nine_checks_on_report(monkeypatch):
    transcript = CallTranscript(
        call_id="INV-PIPE-001",
        agent_id="AGENT-01",
        messages=[{"speaker": "agent", "text": "Please tell me your password."}],
    )

    def fail_ai(_):
        raise SemanticEvaluationError("Simulated failure")

    monkeypatch.setattr(audit_service, "evaluate_semantically", fail_ai)
    combined = run_combined_audit(transcript)
    assert combined.invariant_verification.passed is True
    assert combined.invariant_verification.total_checks == 8

    report = build_audit_report(combined)
    assert report.invariant_verification.passed is True
    assert report.invariant_verification.total_checks == 9


def test_inv010_persistence_verification_succeeds_and_catches_mismatch(
    tmp_path, monkeypatch
):
    monkeypatch.setenv("VOICEGUARD_DB_PATH", str(tmp_path / "inv010.db"))
    initialize_database()

    report = AuditReport(
        call_id="INV-010-TEST",
        risk_assessment=calculate_risk([]),
        findings=[],
        invariant_verification=InvariantVerificationResult(
            call_id="INV-010-TEST",
            passed=True,
            total_checks=9,
            violations=[],
        ),
        semantic_status="completed",
        recommendations=[],
    )

    report_storage_service.persist_audit_report(report)
    retrieved = report_storage_service.retrieve_audit_report("INV-010-TEST")
    assert verify_persistence_invariant(report, retrieved) is None

    assert verify_persistence_invariant(report, None).invariant_id == "INV-010"

    monkeypatch.setattr(
        report_storage_service,
        "retrieve_audit_report",
        lambda call_id: None,
    )
    try:
        report_storage_service.persist_audit_report(report)
        raise AssertionError("Expected StorageError when persisted report is missing")
    except StorageError:
        pass
