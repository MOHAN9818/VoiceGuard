import unicodedata
from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator


def _clean_non_empty_text(
    value: str, field_name: str, normalize_nfc: bool = False
) -> str:
    if "\x00" in value:
        raise ValueError(f"{field_name} cannot contain null bytes")

    if normalize_nfc:
        value = unicodedata.normalize("NFC", value)

    value = value.strip()

    if not value:
        raise ValueError(f"{field_name} cannot be empty")

    return value


class ConversationMessage(BaseModel):
    model_config = ConfigDict(extra="forbid")

    speaker: Literal["customer", "agent", "system"]

    text: str = Field(min_length=1, max_length=10000)

    timestamp: datetime | None = None

    @field_validator("text")
    @classmethod
    def normalize_text(cls, value: str) -> str:
        return _clean_non_empty_text(value, "Message text", normalize_nfc=True)


class CallTranscript(BaseModel):
    model_config = ConfigDict(extra="forbid")

    call_id: str = Field(min_length=1, max_length=128)

    agent_id: str = Field(min_length=1, max_length=128)

    started_at: datetime | None = None

    messages: list[ConversationMessage] = Field(min_length=1, max_length=500)

    @field_validator("call_id", "agent_id")
    @classmethod
    def validate_identifiers(cls, value: str) -> str:
        return _clean_non_empty_text(value, "Identifier")


class IngestionResponse(BaseModel):
    call_id: str

    status: Literal["accepted", "already_exists"]

    message_count: int

    content_hash: str

    created_at: datetime


class SafetyFinding(BaseModel):
    rule_id: str

    category: str

    severity: Literal["low", "medium", "high", "critical"]

    message_index: int

    speaker: str

    evidence: str

    description: str


class SafetyAuditResult(BaseModel):
    call_id: str

    total_findings: int

    findings: list[SafetyFinding]


class InvariantViolation(BaseModel):
    invariant_id: str
    description: str
    message_index: int | None = None
    evidence: str | None = None


class InvariantVerificationResult(BaseModel):
    call_id: str
    passed: bool
    total_checks: int
    violations: list[InvariantViolation]


class SemanticFindingCandidate(BaseModel):
    message_index: int = Field(ge=0)
    category: str = Field(min_length=1, max_length=128)
    severity: Literal["low", "medium", "high", "critical"]
    evidence: str = Field(min_length=1, max_length=1000)
    description: str = Field(min_length=1, max_length=1000)

    @field_validator("category", "evidence", "description")
    @classmethod
    def validate_non_empty_fields(cls, value: str) -> str:
        return _clean_non_empty_text(
            value, "Semantic finding field", normalize_nfc=True
        )


class SemanticEvaluationResponse(BaseModel):
    findings: list[SemanticFindingCandidate] = Field(
        default_factory=list, max_length=100
    )


class CombinedAuditResponse(BaseModel):
    call_id: str
    total_findings: int
    findings: list[SafetyFinding]

    invariant_verification: InvariantVerificationResult

    semantic_status: Literal["completed", "failed"]

    warnings: list[str] = Field(default_factory=list)


class RiskAssessment(BaseModel):
    risk_score: int = Field(ge=0, le=100)
    risk_level: Literal["low", "medium", "high", "critical"]
    total_findings: int = Field(ge=0)
    critical_findings: int = Field(ge=0)
    severity_breakdown: dict[str, int]


class AuditReport(BaseModel):
    call_id: str
    risk_assessment: RiskAssessment
    findings: list[SafetyFinding]
    invariant_verification: InvariantVerificationResult
    semantic_status: Literal["completed", "failed"]
    recommendations: list[str] = Field(default_factory=list)
