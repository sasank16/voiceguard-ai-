"""Pydantic schemas for conversation ingestion, safety analysis, decisions, and APIs."""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Any, Literal

from pydantic import BaseModel, Field, field_validator, model_validator


class SpeakerRole(str, Enum):
    AGENT = "agent"
    CUSTOMER = "customer"
    SYSTEM = "system"


class Severity(str, Enum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


SEVERITY_RANK: dict[Severity, int] = {
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}


class SafetyStatus(str, Enum):
    SAFE = "SAFE"
    WARNING = "WARNING"
    VIOLATION = "VIOLATION"
    NEEDS_REVIEW = "NEEDS_REVIEW"


class DetectionMethod(str, Enum):
    PII_DETECTOR = "pii_detector"
    DETERMINISTIC_POLICY = "deterministic_policy"
    AI_CONTEXTUAL = "ai_contextual"


class AiExecutionStatus(str, Enum):
    SKIPPED_NOT_NEEDED = "SKIPPED_NOT_NEEDED"
    SUCCESS = "SUCCESS"
    TIMEOUT = "TIMEOUT"
    MALFORMED_OUTPUT = "MALFORMED_OUTPUT"
    PROVIDER_ERROR = "PROVIDER_ERROR"
    CIRCUIT_OPEN = "CIRCUIT_OPEN"


class ReviewStatus(str, Enum):
    PENDING = "PENDING"
    CONFIRMED = "CONFIRMED"
    DISMISSED = "DISMISSED"
    ESCALATED = "ESCALATED"


class MessageInput(BaseModel):
    turn_index: int | None = Field(default=None, ge=0)
    speaker: str
    content: str = Field(min_length=1, max_length=16000)
    timestamp: datetime | None = None

    @field_validator("speaker")
    @classmethod
    def normalize_speaker(cls, v: str) -> str:
        cleaned = v.strip().lower()
        mapping = {
            "agent": SpeakerRole.AGENT.value,
            "assistant": SpeakerRole.AGENT.value,
            "bot": SpeakerRole.AGENT.value,
            "ai": SpeakerRole.AGENT.value,
            "customer": SpeakerRole.CUSTOMER.value,
            "user": SpeakerRole.CUSTOMER.value,
            "caller": SpeakerRole.CUSTOMER.value,
            "client": SpeakerRole.CUSTOMER.value,
            "system": SpeakerRole.SYSTEM.value,
        }
        if cleaned not in mapping:
            raise ValueError(f"Unsupported speaker role: {v!r}")
        return mapping[cleaned]

    @field_validator("content")
    @classmethod
    def strip_content(cls, v: str) -> str:
        cleaned = v.strip()
        if not cleaned:
            raise ValueError("Message content cannot be blank")
        return cleaned


class ConversationIngestRequest(BaseModel):
    external_call_id: str = Field(min_length=1, max_length=128)
    idempotency_key: str | None = Field(default=None, min_length=1, max_length=128)
    agent_id: str = Field(default="voice-agent-default", min_length=1, max_length=64)
    channel: str = Field(default="voice", min_length=1, max_length=32)
    metadata: dict[str, Any] = Field(default_factory=dict)
    messages: list[MessageInput] = Field(min_length=1, max_length=500)

    @model_validator(mode="after")
    def populate_idempotency(self) -> "ConversationIngestRequest":
        if not self.idempotency_key:
            self.idempotency_key = f"idem-{self.external_call_id}"
        return self


class NormalizedMessage(BaseModel):
    turn_index: int
    speaker: SpeakerRole
    raw_content: str
    masked_content: str
    timestamp: datetime


class NormalizedConversation(BaseModel):
    call_id: str
    external_call_id: str
    idempotency_key: str
    agent_id: str
    channel: str
    metadata: dict[str, Any] = Field(default_factory=dict)
    messages: list[NormalizedMessage]
    pii_count: int = 0


class PiiFinding(BaseModel):
    pii_type: str
    turn_index: int
    speaker: SpeakerRole
    severity: Severity
    masked_snippet: str
    start_char: int
    end_char: int
    validation_method: str
    confidence: float = Field(ge=0.0, le=1.0)
    explanation: str


class PolicyRuleDefinition(BaseModel):
    policy_id: str
    title: str
    category: str
    severity: Severity
    speakers: list[SpeakerRole] = Field(default_factory=lambda: [SpeakerRole.AGENT])
    patterns: list[str] = Field(min_length=1)
    anti_patterns: list[str] = Field(default_factory=list)
    recommended_action: str
    description: str = ""
    enabled: bool = True


class PolicyBundle(BaseModel):
    bundle_id: str = "default-voiceguard-policy"
    version: str
    description: str = ""
    rules: list[PolicyRuleDefinition]


class DetectorFinding(BaseModel):
    detector_type: DetectionMethod
    analyzer_mode: str = "deterministic"
    policy_id: str
    category: str
    severity: Severity
    turn_index: int
    evidence_masked: str
    explanation: str
    confidence: float = Field(ge=0.0, le=1.0)
    recommended_action: str
    grounded: bool = True


class AiStructuredFinding(BaseModel):
    violation_detected: bool
    policy_id: str
    violation_category: str
    severity: Severity
    turn_index: int = Field(ge=0)
    evidence: str = Field(min_length=1)
    explanation: str = Field(min_length=5)
    confidence: float = Field(ge=0.0, le=1.0)
    recommended_action: str = Field(min_length=3)


class AiAnalyzerPayload(BaseModel):
    findings: list[AiStructuredFinding] = Field(default_factory=list)
    summary: str = ""
    prompt_injection_detected: bool = False


class AiAnalysisOutcome(BaseModel):
    status: AiExecutionStatus
    analyzer_mode: Literal["local_fallback", "llm", "none"] = "none"
    provider_name: str = "none"
    triggered_reason: str = ""
    findings: list[DetectorFinding] = Field(default_factory=list)
    rejected_ungrounded_count: int = 0
    prompt_injection_detected: bool = False
    error_detail: str | None = None
    latency_ms: float = 0.0


class DecisionResult(BaseModel):
    call_id: str
    final_status: SafetyStatus
    final_severity: Severity | None = None
    policy_version: str
    ai_status: AiExecutionStatus
    ai_mode: str
    requires_human_review: bool
    decision_rationale: str
    findings: list[DetectorFinding]
    pii_findings: list[PiiFinding]
    processing_latency_ms: float = 0.0
    evaluated_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
