import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI, HTTPException, Path, Query, Request, status
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from voiceguard.config import configure_logging, get_cors_origins
from voiceguard.middleware.security import (
    RateLimitMiddleware,
    RequestSizeLimitMiddleware,
)
from voiceguard.safety.engine import evaluate_safety
from voiceguard.schemas import (
    AuditReport,
    CallTranscript,
    CombinedAuditResponse,
    IngestionResponse,
    SafetyAuditResult,
)
from voiceguard.services.audit_service import run_combined_audit
from voiceguard.services.ingestion_service import ingest_conversation
from voiceguard.services.report_storage_service import (
    persist_audit_report,
    retrieve_audit_report,
    retrieve_audit_reports,
)
from voiceguard.services.risk_service import build_audit_report
from voiceguard.services.semantic_evaluator import (
    SemanticEvaluationError,
    evaluate_semantically,
)
from voiceguard.storage.database import (
    DuplicateCallConflict,
    StorageError,
    check_database_health,
    initialize_database,
)

logger = logging.getLogger(__name__)
configure_logging()


@asynccontextmanager
async def lifespan(app: FastAPI):
    configure_logging()
    initialize_database()
    yield


app = FastAPI(
    title="VoiceGuard",
    description="AI Voice Agent Safety and Invariant Verification Framework",
    version="0.3.0",
    lifespan=lifespan,
)

app.add_middleware(RequestSizeLimitMiddleware)
app.add_middleware(RateLimitMiddleware)
app.add_middleware(
    CORSMiddleware,
    allow_origins=get_cors_origins(),
    allow_credentials=False,
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=["Content-Type", "Authorization"],
)


@app.exception_handler(StorageError)
async def handle_storage_error(request: Request, exc: StorageError):
    logger.error("Storage error on %s: %s", request.url.path, str(exc))
    return JSONResponse(
        status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
        content={"detail": str(exc)},
    )


@app.exception_handler(RequestValidationError)
async def handle_validation_error(request: Request, exc: RequestValidationError):
    sanitized_errors = [
        {
            "loc": list(err.get("loc", ())),
            "msg": str(err.get("msg", "Invalid input")),
            "type": str(err.get("type", "validation_error")),
        }
        for err in exc.errors()
    ]
    return JSONResponse(
        status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
        content={"detail": sanitized_errors},
    )


@app.exception_handler(UnicodeDecodeError)
async def handle_unicode_decode_error(request: Request, exc: UnicodeDecodeError):
    return JSONResponse(
        status_code=status.HTTP_400_BAD_REQUEST,
        content={"detail": "Request body must be valid UTF-8 encoded JSON."},
    )


@app.exception_handler(Exception)
async def handle_unexpected_error(request: Request, exc: Exception):
    logger.error(
        "Unhandled error on %s: %s",
        request.url.path,
        type(exc).__name__,
    )
    return JSONResponse(
        status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
        content={"detail": "An internal server error occurred."},
    )


@app.get("/health")
async def health_check():
    db_ok = check_database_health()
    if not db_ok:
        return JSONResponse(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            content={
                "status": "unhealthy",
                "service": "VoiceGuard",
                "version": "0.3.0",
                "database": "unavailable",
            },
        )

    return {
        "status": "healthy",
        "service": "VoiceGuard",
        "version": "0.3.0",
        "database": "connected",
    }


@app.post(
    "/api/v1/calls",
    response_model=IngestionResponse,
)
def submit_call(transcript: CallTranscript):
    try:
        result = ingest_conversation(transcript)

        response_status = (
            status.HTTP_200_OK
            if result["status"] == "already_exists"
            else status.HTTP_201_CREATED
        )

        response_data = IngestionResponse(**result).model_dump(mode="json")

        return JSONResponse(
            status_code=response_status,
            content=response_data,
        )

    except DuplicateCallConflict as error:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=str(error),
        ) from error


@app.post(
    "/api/v1/audit",
    response_model=SafetyAuditResult,
)
def audit_conversation(transcript: CallTranscript):
    return evaluate_safety(transcript)


@app.post(
    "/api/v1/audit/semantic",
    response_model=SafetyAuditResult,
)
def semantic_audit_conversation(transcript: CallTranscript):
    try:
        findings = evaluate_semantically(transcript)

        return SafetyAuditResult(
            call_id=transcript.call_id,
            total_findings=len(findings),
            findings=findings,
        )

    except SemanticEvaluationError as error:
        raise HTTPException(
            status_code=error.status_code,
            detail=str(error),
        ) from error


@app.post(
    "/api/v1/audit/combined",
    response_model=CombinedAuditResponse,
)
def combined_audit_conversation(transcript: CallTranscript):
    return run_combined_audit(transcript)


@app.post(
    "/api/v1/audit/report",
    response_model=AuditReport,
)
def generate_conversation_audit_report(transcript: CallTranscript):
    combined_result = run_combined_audit(transcript)
    report = build_audit_report(combined_result)

    persist_audit_report(report)

    return report


@app.get(
    "/api/v1/reports",
    response_model=list[AuditReport],
)
def get_report_history(
    limit: int = Query(default=20, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
):
    return retrieve_audit_reports(limit=limit, offset=offset)


@app.get(
    "/api/v1/reports/{call_id}",
    response_model=AuditReport,
)
def get_report_by_call_id(
    call_id: str = Path(min_length=1, max_length=128),
):
    cleaned_call_id = call_id.strip()
    if not cleaned_call_id or "\x00" in call_id:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid call ID.",
        )

    report = retrieve_audit_report(cleaned_call_id)

    if report is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"No audit report found for call ID: {cleaned_call_id}",
        )

    return report
