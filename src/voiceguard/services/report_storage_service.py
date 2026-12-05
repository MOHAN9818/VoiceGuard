from voiceguard.invariants.verifier import verify_persistence_invariant
from voiceguard.schemas import AuditReport
from voiceguard.storage.database import (
    StorageError,
    get_audit_report,
    list_audit_reports,
    save_audit_report,
)


def persist_audit_report(report: AuditReport) -> None:
    save_audit_report(report.model_dump(mode="json"))

    retrieved = retrieve_audit_report(report.call_id)
    violation = verify_persistence_invariant(report, retrieved)
    if violation is not None:
        raise StorageError(violation.description)


def retrieve_audit_report(call_id: str) -> AuditReport | None:
    report_data = get_audit_report(call_id)

    if report_data is None:
        return None

    return AuditReport.model_validate(report_data)


def retrieve_audit_reports(
    limit: int = 20,
    offset: int = 0,
) -> list[AuditReport]:
    reports = list_audit_reports(limit=limit, offset=offset)

    return [AuditReport.model_validate(report) for report in reports]
