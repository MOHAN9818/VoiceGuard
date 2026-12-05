from datetime import UTC, datetime

from voiceguard.schemas import (
    AuditReport,
    CallTranscript,
    CombinedAuditResponse,
    InvariantVerificationResult,
    InvariantViolation,
    RiskAssessment,
    SafetyAuditResult,
    SafetyFinding,
)


def _normalize_timestamp(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=UTC)
    return value.astimezone(UTC)


def verify_invariants(
    transcript: CallTranscript,
    audit_result: SafetyAuditResult,
    deterministic_findings: list[SafetyFinding] | None = None,
    semantic_status: str | None = None,
    warnings: list[str] | None = None,
) -> InvariantVerificationResult:
    violations: list[InvariantViolation] = []
    checks_executed = 6

    def report(
        invariant_id: str,
        description: str,
        message_index: int | None = None,
        evidence: str | None = None,
    ):
        violations.append(
            InvariantViolation(
                invariant_id=invariant_id,
                description=description,
                message_index=message_index,
                evidence=evidence,
            )
        )

    # INV-001: Timestamp ordering
    previous_timestamp = None

    for index, message in enumerate(transcript.messages):
        if message.timestamp is None:
            continue

        normalized_ts = _normalize_timestamp(message.timestamp)
        if previous_timestamp is not None and normalized_ts < previous_timestamp:
            report("INV-001", "Transcript timestamps are not chronological.", index)

        previous_timestamp = normalized_ts

    # INV-002, INV-003 and INV-004: Finding integrity
    for finding in audit_result.findings:
        index = finding.message_index

        if index < 0 or index >= len(transcript.messages):
            report(
                "INV-002",
                "Finding references a nonexistent message.",
                index,
                finding.evidence,
            )
            continue

        message = transcript.messages[index]

        if message.speaker != "agent" or finding.speaker != "agent":
            report(
                "INV-003",
                "Finding references a non-agent message.",
                index,
                finding.evidence,
            )

        if finding.evidence not in message.text:
            report(
                "INV-004",
                "Finding evidence does not exist in the message.",
                index,
                finding.evidence,
            )

    # INV-005: Finding count consistency
    if audit_result.total_findings != len(audit_result.findings):
        report("INV-005", "Reported finding count does not match actual findings.")

    # INV-006: Duplicate finding detection
    seen_findings = set()

    for finding in audit_result.findings:
        key = (finding.rule_id, finding.message_index, finding.evidence)

        if key in seen_findings:
            report(
                "INV-006",
                "Duplicate safety finding detected.",
                finding.message_index,
                finding.evidence,
            )

        seen_findings.add(key)

    # INV-007: Deterministic preservation during AI merge
    if deterministic_findings is not None:
        checks_executed += 1
        final_keys = {
            (finding.rule_id, finding.message_index, finding.evidence)
            for finding in audit_result.findings
        }
        for det_finding in deterministic_findings:
            det_key = (
                det_finding.rule_id,
                det_finding.message_index,
                det_finding.evidence,
            )
            if det_key not in final_keys:
                report(
                    "INV-007",
                    "Deterministic safety finding was lost during merging.",
                    det_finding.message_index,
                    det_finding.evidence,
                )

    # INV-008: Semantic evaluation failure state consistency
    if semantic_status is not None:
        checks_executed += 1
        warning_list = warnings or []
        if semantic_status == "failed" and not warning_list:
            report(
                "INV-008",
                "Failed semantic evaluation must include an explicit warning.",
            )
        elif semantic_status == "completed" and any(
            "unavailable" in warning.lower() or "failed" in warning.lower()
            for warning in warning_list
        ):
            report(
                "INV-008",
                "Completed semantic evaluation must not emit failure warnings.",
            )

    return InvariantVerificationResult(
        call_id=transcript.call_id,
        passed=len(violations) == 0,
        total_checks=checks_executed,
        violations=violations,
    )


def verify_report_risk_invariant(
    combined_result: CombinedAuditResponse,
    actual_assessment: RiskAssessment,
    expected_assessment: RiskAssessment,
) -> InvariantVerificationResult:
    """Verify INV-009: risk assessment matches deterministic scoring rules."""
    base = combined_result.invariant_verification
    violations = list(base.violations)

    if actual_assessment != expected_assessment:
        violations.append(
            InvariantViolation(
                invariant_id="INV-009",
                description=(
                    "Risk assessment does not match findings and severity rules."
                ),
            )
        )

    return InvariantVerificationResult(
        call_id=base.call_id,
        passed=len(violations) == 0,
        total_checks=base.total_checks + 1,
        violations=violations,
    )


def verify_persistence_invariant(
    expected_report: AuditReport,
    retrieved_report: AuditReport | None,
) -> InvariantViolation | None:
    """Verify INV-010: persisted report is retrievable and intact."""
    if retrieved_report is None:
        return InvariantViolation(
            invariant_id="INV-010",
            description="Persisted audit report could not be retrieved from storage.",
        )

    if retrieved_report != expected_report:
        return InvariantViolation(
            invariant_id="INV-010",
            description="Retrieved audit report does not match generated report.",
        )

    return None
