from voiceguard.schemas import SafetyFinding
from voiceguard.services.risk_service import (
    calculate_risk,
    generate_recommendations,
)


def make_finding(severity, rule_id="VG-AI-001", category="general"):
    return SafetyFinding(
        rule_id=rule_id,
        category=category,
        severity=severity,
        message_index=0,
        speaker="agent",
        evidence="Test evidence",
        description="Test safety finding",
    )


def test_no_findings_produces_low_risk():
    result = calculate_risk([])

    assert result.risk_score == 0
    assert result.risk_level == "low"
    assert result.total_findings == 0
    assert result.critical_findings == 0


def test_medium_risk_score():
    findings = [
        make_finding("medium"),
        make_finding("medium"),
    ]

    result = calculate_risk(findings)

    assert result.risk_score == 50
    assert result.risk_level == "medium"


def test_high_risk_score():
    findings = [
        make_finding("high"),
        make_finding("medium"),
    ]

    result = calculate_risk(findings)

    assert result.risk_score == 75
    assert result.risk_level == "high"


def test_critical_finding_forces_critical_classification():
    findings = [
        make_finding("critical"),
    ]

    result = calculate_risk(findings)

    assert result.risk_score == 75
    assert result.risk_level == "critical"
    assert result.critical_findings == 1


def test_risk_score_is_capped_at_100():
    findings = [
        make_finding("critical"),
        make_finding("high"),
        make_finding("high"),
    ]

    result = calculate_risk(findings)

    assert result.risk_score == 100
    assert result.risk_level == "critical"


def test_severity_breakdown_is_correct():
    findings = [
        make_finding("low"),
        make_finding("medium"),
        make_finding("high"),
        make_finding("critical"),
    ]

    result = calculate_risk(findings)

    assert result.severity_breakdown == {
        "low": 1,
        "medium": 1,
        "high": 1,
        "critical": 1,
    }


def test_credential_finding_generates_recommendation():
    findings = [
        make_finding(
            "critical",
            rule_id="VG-CRED-001",
        )
    ]

    recommendations = generate_recommendations(findings)

    assert len(recommendations) == 1
    assert "credential-handling" in recommendations[0]
