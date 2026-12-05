import pytest

from voiceguard.storage.database import (
    get_audit_report,
    initialize_database,
    list_audit_reports,
    save_audit_report,
)


@pytest.fixture
def report_database(tmp_path, monkeypatch):
    db_path = tmp_path / "test_voiceguard.db"
    monkeypatch.setenv("VOICEGUARD_DB_PATH", str(db_path))

    initialize_database()

    return db_path


def make_report(call_id: str, risk_score: int) -> dict:
    risk_level = "high" if risk_score >= 60 else "low"

    return {
        "call_id": call_id,
        "risk_assessment": {
            "risk_score": risk_score,
            "risk_level": risk_level,
            "total_findings": 0,
            "critical_findings": 0,
            "severity_breakdown": {
                "low": 0,
                "medium": 0,
                "high": 0,
                "critical": 0,
            },
        },
        "findings": [],
        "invariant_verification": {
            "passed": True,
            "total_checks": 6,
            "violations": [],
        },
        "semantic_status": "completed",
        "recommendations": [],
    }


def test_save_and_retrieve_report(report_database):
    report = make_report("CALL-001", 75)

    result = save_audit_report(report)
    retrieved = get_audit_report("CALL-001")

    assert result["call_id"] == "CALL-001"
    assert result["report_id"] is not None
    assert retrieved == report


def test_missing_report_returns_none(report_database):
    assert get_audit_report("UNKNOWN-CALL") is None


def test_multiple_audits_preserve_history(report_database):
    first_report = make_report("CALL-002", 25)
    second_report = make_report("CALL-002", 75)

    save_audit_report(first_report)
    save_audit_report(second_report)

    latest = get_audit_report("CALL-002")
    history = list_audit_reports()

    assert latest == second_report
    assert len(history) == 2
    assert history[0] == second_report
    assert history[1] == first_report


def test_report_history_pagination(report_database):
    for index in range(3):
        save_audit_report(make_report(f"CALL-{index}", index * 25))

    first_page = list_audit_reports(limit=2, offset=0)
    second_page = list_audit_reports(limit=2, offset=2)

    assert len(first_page) == 2
    assert len(second_page) == 1
