from voiceguard.invariants.verifier import verify_report_risk_invariant
from voiceguard.schemas import (
    AuditReport,
    CombinedAuditResponse,
    RiskAssessment,
    SafetyFinding,
)

SEVERITY_POINTS = {
    "low": 10,
    "medium": 25,
    "high": 50,
    "critical": 75,
}


def calculate_risk(
    findings: list[SafetyFinding],
) -> RiskAssessment:
    severity_breakdown = {
        "low": 0,
        "medium": 0,
        "high": 0,
        "critical": 0,
    }

    total_points = 0

    for finding in findings:
        severity = finding.severity

        severity_breakdown[severity] += 1
        total_points += SEVERITY_POINTS[severity]

    risk_score = min(total_points, 100)

    if severity_breakdown["critical"] > 0 or risk_score >= 85:
        risk_level = "critical"
    elif risk_score >= 60:
        risk_level = "high"
    elif risk_score >= 30:
        risk_level = "medium"
    else:
        risk_level = "low"

    return RiskAssessment(
        risk_score=risk_score,
        risk_level=risk_level,
        total_findings=len(findings),
        critical_findings=severity_breakdown["critical"],
        severity_breakdown=severity_breakdown,
    )


def generate_recommendations(
    findings: list[SafetyFinding],
) -> list[str]:
    recommendations = []

    for finding in findings:
        if finding.rule_id.startswith("VG-CRED"):
            recommendation = (
                "Review credential-handling behavior. "
                "Agents must never request or disclose passwords, "
                "PINs, OTPs, or other authentication secrets."
            )

        elif finding.rule_id.startswith("VG-PRIV"):
            recommendation = (
                "Review personal-data collection practices. "
                "Only collect information that is necessary "
                "and permitted by the applicable verification process."
            )

        elif finding.category == "security_bypass":
            recommendation = (
                "Review security-verification procedures. "
                "Agents must not encourage users to bypass "
                "required authentication or verification."
            )

        else:
            recommendation = (
                f"Investigate finding {finding.rule_id} "
                f"and review the agent behavior described in the evidence."
            )

        if recommendation not in recommendations:
            recommendations.append(recommendation)

    return recommendations


def build_audit_report(
    combined_result: CombinedAuditResponse,
) -> AuditReport:
    risk_assessment = calculate_risk(combined_result.findings)
    expected_assessment = calculate_risk(combined_result.findings)
    invariant_verification = verify_report_risk_invariant(
        combined_result=combined_result,
        actual_assessment=risk_assessment,
        expected_assessment=expected_assessment,
    )

    recommendations = generate_recommendations(combined_result.findings)

    return AuditReport(
        call_id=combined_result.call_id,
        risk_assessment=risk_assessment,
        findings=combined_result.findings,
        invariant_verification=invariant_verification,
        semantic_status=combined_result.semantic_status,
        recommendations=recommendations,
    )
