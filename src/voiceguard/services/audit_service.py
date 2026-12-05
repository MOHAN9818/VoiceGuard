from voiceguard.invariants.verifier import verify_invariants
from voiceguard.safety.engine import evaluate_safety
from voiceguard.schemas import (
    CallTranscript,
    CombinedAuditResponse,
    SafetyAuditResult,
    SafetyFinding,
)
from voiceguard.services.semantic_evaluator import (
    SemanticEvaluationError,
    evaluate_semantically,
)


def findings_overlap(
    first: SafetyFinding,
    second: SafetyFinding,
) -> bool:
    """
    Check whether two findings refer to overlapping evidence
    in the same transcript message.
    """

    if first.message_index != second.message_index:
        return False

    first_evidence = first.evidence.strip().casefold()
    second_evidence = second.evidence.strip().casefold()

    if not first_evidence or not second_evidence:
        return False

    return first_evidence in second_evidence or second_evidence in first_evidence


def merge_findings(
    deterministic_findings: list[SafetyFinding],
    semantic_findings: list[SafetyFinding],
) -> list[SafetyFinding]:
    """
    Preserve every deterministic finding.

    Add semantic findings only when they do not overlap
    with an already accepted finding.
    """

    merged_findings = list(deterministic_findings)

    for semantic_finding in semantic_findings:
        duplicate = any(
            findings_overlap(semantic_finding, existing) for existing in merged_findings
        )

        if not duplicate:
            merged_findings.append(semantic_finding)

    return merged_findings


def run_combined_audit(
    transcript: CallTranscript,
) -> CombinedAuditResponse:
    """
    Execute deterministic and semantic safety evaluation,
    merge findings, and verify the final audit result.

    Deterministic findings are preserved even if semantic
    evaluation fails.
    """

    # Step 1: Deterministic safety evaluation
    deterministic_result = evaluate_safety(transcript)

    # Step 2: Semantic evaluation
    semantic_status = "completed"
    warnings = []

    try:
        semantic_findings = evaluate_semantically(transcript)

    except SemanticEvaluationError:
        semantic_findings = []
        semantic_status = "failed"

        warnings.append(
            "Semantic evaluation was unavailable. "
            "Deterministic findings were preserved."
        )

    # Step 3: Merge findings
    merged_findings = merge_findings(
        deterministic_findings=deterministic_result.findings,
        semantic_findings=semantic_findings,
    )

    # Step 4: Construct the final audit result
    combined_result = SafetyAuditResult(
        call_id=transcript.call_id,
        total_findings=len(merged_findings),
        findings=merged_findings,
    )

    # Step 5: Verify invariants on the combined result
    invariant_result = verify_invariants(
        transcript,
        combined_result,
        deterministic_findings=deterministic_result.findings,
        semantic_status=semantic_status,
        warnings=warnings,
    )

    # Step 6: Return the combined response
    return CombinedAuditResponse(
        call_id=transcript.call_id,
        total_findings=combined_result.total_findings,
        findings=combined_result.findings,
        invariant_verification=invariant_result,
        semantic_status=semantic_status,
        warnings=warnings,
    )
