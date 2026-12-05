"""API request and response models."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from pydantic import BaseModel, Field

from voiceguard.schemas import PolicyRuleDefinition, ReviewStatus


class IngestResponse(BaseModel):
    call_id: str
    external_call_id: str
    idempotency_key: str
    job_id: int | None = None
    status: str
    idempotent_replay: bool = False
    pii_masked_count: int = 0


class ViolationReviewUpdate(BaseModel):
    review_status: ReviewStatus
    reviewer_notes: str | None = Field(default=None, max_length=1000)
    actor: str = Field(default="compliance_reviewer", min_length=1, max_length=64)


class PolicyCreateRequest(BaseModel):
    bundle_id: str = Field(default="default-voiceguard-policy", min_length=1, max_length=64)
    version: str = Field(min_length=1, max_length=32)
    description: str = Field(default="", max_length=500)
    created_by: str = Field(default="admin", min_length=1, max_length=64)
    rules: list[PolicyRuleDefinition] = Field(min_length=1)


class EvaluationTriggerRequest(BaseModel):
    dataset_name: str = "adversarial_suite_v1"
    config_label: str = "tiered_hybrid"
    escalation_mode: str = "selective"
