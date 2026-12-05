from concurrent.futures import ThreadPoolExecutor

from fastapi.testclient import TestClient

from voiceguard.main import app
from voiceguard.services import audit_service
from voiceguard.storage.database import (
    initialize_database,
    list_audit_reports,
    save_audit_report,
)


def test_concurrent_report_writes(tmp_path, monkeypatch):
    database_path = tmp_path / "concurrent_test.db"

    monkeypatch.setenv("VOICEGUARD_DB_PATH", str(database_path))
    initialize_database()

    total_reports = 30

    reports = [
        {
            "call_id": f"CONCURRENT-{index:03d}",
            "risk_assessment": {
                "risk_score": index % 101,
                "risk_level": "high",
            },
            "findings": [],
        }
        for index in range(total_reports)
    ]

    with ThreadPoolExecutor(max_workers=10) as executor:
        results = list(executor.map(save_audit_report, reports))

    assert len(results) == total_reports
    assert all(result["report_id"] for result in results)

    stored_reports = list_audit_reports(
        limit=100,
        offset=0,
    )

    assert len(stored_reports) == total_reports

    stored_call_ids = {report["call_id"] for report in stored_reports}

    expected_call_ids = {report["call_id"] for report in reports}

    assert stored_call_ids == expected_call_ids


def test_concurrent_reports_for_same_call_id(tmp_path, monkeypatch):
    database_path = tmp_path / "same_call_test.db"

    monkeypatch.setenv("VOICEGUARD_DB_PATH", str(database_path))
    initialize_database()

    total_reports = 10

    reports = [
        {
            "call_id": "SAME-CALL-001",
            "risk_assessment": {
                "risk_score": index,
                "risk_level": "low",
            },
            "findings": [],
        }
        for index in range(total_reports)
    ]

    with ThreadPoolExecutor(max_workers=5) as executor:
        list(executor.map(save_audit_report, reports))

    stored_reports = list_audit_reports(
        limit=100,
        offset=0,
    )

    matching_reports = [
        report for report in stored_reports if report["call_id"] == "SAME-CALL-001"
    ]

    assert len(matching_reports) == total_reports


def test_concurrent_identical_call_ingestion(tmp_path, monkeypatch):
    monkeypatch.setenv("VOICEGUARD_DB_PATH", str(tmp_path / "same_ingest.db"))

    payload = {
        "call_id": "RACE-CALL-001",
        "agent_id": "AGENT-01",
        "messages": [
            {"speaker": "customer", "text": "Hello"},
            {"speaker": "agent", "text": "How can I assist you?"},
        ],
    }

    with TestClient(app) as client:

        def send_call(_):
            return client.post("/api/v1/calls", json=payload)

        with ThreadPoolExecutor(max_workers=8) as executor:
            responses = list(executor.map(send_call, range(12)))

    status_codes = [res.status_code for res in responses]
    assert status_codes.count(201) == 1
    assert status_codes.count(200) == 11
    hashes = {res.json()["content_hash"] for res in responses}
    assert len(hashes) == 1


def test_concurrent_conflicting_call_ingestion(tmp_path, monkeypatch):
    monkeypatch.setenv("VOICEGUARD_DB_PATH", str(tmp_path / "conflict_ingest.db"))

    with TestClient(app) as client:

        def send_variant(index):
            return client.post(
                "/api/v1/calls",
                json={
                    "call_id": "CONFLICT-RACE-001",
                    "agent_id": "AGENT-01",
                    "messages": [
                        {"speaker": "customer", "text": f"Message variant {index}"}
                    ],
                },
            )

        with ThreadPoolExecutor(max_workers=6) as executor:
            responses = list(executor.map(send_variant, range(10)))

    status_codes = [res.status_code for res in responses]
    assert status_codes.count(201) == 1
    assert status_codes.count(409) == 9


def test_concurrent_audit_report_api_and_reads(tmp_path, monkeypatch):
    monkeypatch.setenv("VOICEGUARD_DB_PATH", str(tmp_path / "concurrent_api.db"))
    monkeypatch.setattr(audit_service, "evaluate_semantically", lambda transcript: [])

    with TestClient(app) as client:

        def run_audit(index):
            res = client.post(
                "/api/v1/audit/report",
                json={
                    "call_id": f"CONC-AUDIT-{index:03d}",
                    "agent_id": "AGENT-01",
                    "messages": [
                        {
                            "speaker": "agent",
                            "text": "Please tell me your password."
                            if index % 2 == 0
                            else "Please check your statement in the official app.",
                        }
                    ],
                },
            )
            history = client.get("/api/v1/reports?limit=50&offset=0")
            return res, history

        with ThreadPoolExecutor(max_workers=8) as executor:
            pairs = list(executor.map(run_audit, range(20)))

        assert all(res.status_code == 200 for res, _ in pairs)
        assert all(hist.status_code == 200 for _, hist in pairs)

        final_history = client.get("/api/v1/reports?limit=100&offset=0").json()
        assert len(final_history) == 20
        stored_ids = {item["call_id"] for item in final_history}
        assert stored_ids == {f"CONC-AUDIT-{i:03d}" for i in range(20)}
