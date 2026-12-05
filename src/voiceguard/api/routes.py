"""FastAPI REST endpoints for VoiceGuard AI."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status

from voiceguard.api.schemas import (
    EvaluationTriggerRequest,
    IngestResponse,
    PolicyCreateRequest,
    ViolationReviewUpdate,
)
from voiceguard.database.repository import SafetyRepository
from voiceguard.processing.worker import WorkerPool
from voiceguard.safety.pipeline import SafetyPipeline
from voiceguard.schemas import ConversationIngestRequest, PolicyBundle

router = APIRouter(prefix="/api/v1", tags=["voiceguard"])


def _repo(request: Request) -> SafetyRepository:
    return request.app.state.repo


def _worker_pool(request: Request) -> WorkerPool:
    return request.app.state.worker_pool


def _pipeline(request: Request) -> SafetyPipeline:
    return request.app.state.pipeline


@router.post("/calls/ingest", response_model=IngestResponse, status_code=status.HTTP_202_ACCEPTED)
async def ingest_call_async(
    payload: ConversationIngestRequest,
    repo: SafetyRepository = Depends(_repo),
    pool: WorkerPool = Depends(_worker_pool),
    pipeline: SafetyPipeline = Depends(_pipeline),
) -> IngestResponse:
    call, job, created = repo.ingest_call(
        payload,
        pipeline.normalizer,
        max_retries=pipeline.settings.job_max_retries,
    )
    if created:
        await pool.queue.enqueue(call.id)
    return IngestResponse(
        call_id=call.id,
        external_call_id=call.external_call_id,
        idempotency_key=call.idempotency_key,
        job_id=job.id if job else None,
        status=call.status,
        idempotent_replay=not created,
        pii_masked_count=call.pii_count,
    )


@router.post("/calls/ingest-sync")
async def ingest_and_analyze_sync(
    payload: ConversationIngestRequest,
    repo: SafetyRepository = Depends(_repo),
    pool: WorkerPool = Depends(_worker_pool),
    pipeline: SafetyPipeline = Depends(_pipeline),
) -> dict[str, Any]:
    call, job, created = repo.ingest_call(
        payload,
        pipeline.normalizer,
        max_retries=pipeline.settings.job_max_retries,
        initial_job_status="PROCESSING",
    )
    if created or call.status == "QUEUED":
        policy_ver_id = pool.sync_active_policy()
        conv = repo.load_normalized_conversation(call.id)
        if conv is None:
            raise HTTPException(status_code=500, detail="Normalized conversation could not be loaded.")
        _, decision = pipeline.evaluate_request(payload, call_id=call.id)
        repo.persist_decision(
            call_id=call.id,
            decision=decision,
            policy_version_id=policy_ver_id,
            job_id=job.id if job else None,
            actor="sync_api",
        )
    detail = repo.get_call_detail(call.id)
    if detail is None:
        raise HTTPException(status_code=404, detail="Call not found")
    return _serialize_call_detail(detail) | {"idempotent_replay": not created}


@router.get("/calls")
def list_calls(
    status_filter: str | None = Query(default=None, alias="status"),
    agent_id: str | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    repo: SafetyRepository = Depends(_repo),
) -> dict[str, Any]:
    rows, total = repo.list_calls(status=status_filter, agent_id=agent_id, limit=limit, offset=offset)
    items = [
        {
            "id": c.id,
            "external_call_id": c.external_call_id,
            "agent_id": c.agent_id,
            "channel": c.channel,
            "status": c.status,
            "pii_count": c.pii_count,
            "final_severity": c.decision.final_severity if c.decision else None,
            "policy_version": c.decision.policy_version_str if c.decision else None,
            "requires_human_review": c.decision.requires_human_review if c.decision else False,
            "processing_latency_ms": c.decision.processing_latency_ms if c.decision else None,
            "created_at": c.created_at,
        }
        for c in rows
    ]
    return {"total": total, "limit": limit, "offset": offset, "items": items}


@router.get("/calls/{call_id}")
def get_call_detail(call_id: str, repo: SafetyRepository = Depends(_repo)) -> dict[str, Any]:
    detail = repo.get_call_detail(call_id)
    if detail is None:
        raise HTTPException(status_code=404, detail="Call not found")
    return _serialize_call_detail(detail)


@router.get("/violations")
def list_violations(
    severity: str | None = None,
    category: str | None = None,
    agent_id: str | None = None,
    policy_id: str | None = None,
    review_status: str | None = None,
    date_from: datetime | None = None,
    date_to: datetime | None = None,
    search: str | None = None,
    limit: int = Query(default=100, ge=1, le=500),
    repo: SafetyRepository = Depends(_repo),
) -> dict[str, Any]:
    items = repo.list_violations(
        severity=severity,
        category=category,
        agent_id=agent_id,
        policy_id=policy_id,
        review_status=review_status,
        date_from=date_from,
        date_to=date_to,
        search=search,
        limit=limit,
    )
    return {"count": len(items), "items": items}


@router.patch("/violations/{violation_id}/review")
def review_violation(
    violation_id: int,
    body: ViolationReviewUpdate,
    repo: SafetyRepository = Depends(_repo),
) -> dict[str, Any]:
    updated = repo.update_violation_review(
        violation_id=violation_id,
        review_status=body.review_status,
        reviewer_notes=body.reviewer_notes,
        actor=body.actor,
    )
    if updated is None:
        raise HTTPException(status_code=404, detail="Violation not found")
    return {
        "id": updated.id,
        "call_id": updated.call_id,
        "review_status": updated.review_status,
        "reviewer_notes": updated.reviewer_notes,
    }


@router.get("/policies")
def list_policies(repo: SafetyRepository = Depends(_repo)) -> dict[str, Any]:
    rows = repo.list_policies()
    return {
        "items": [
            {
                "id": p.id,
                "bundle_id": p.bundle_id,
                "version": p.version,
                "description": p.description,
                "checksum": p.checksum,
                "is_active": p.is_active,
                "created_by": p.created_by,
                "created_at": p.created_at,
                "rules": p.rules_json,
            }
            for p in rows
        ]
    }


@router.post("/policies", status_code=status.HTTP_201_CREATED)
def create_policy_version(
    body: PolicyCreateRequest,
    repo: SafetyRepository = Depends(_repo),
    pool: WorkerPool = Depends(_worker_pool),
) -> dict[str, Any]:
    bundle = PolicyBundle(
        bundle_id=body.bundle_id,
        version=body.version,
        description=body.description,
        rules=body.rules,
    )
    try:
        rec = repo.create_policy_version(bundle, created_by=body.created_by)
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    pool.sync_active_policy()
    return {
        "id": rec.id,
        "bundle_id": rec.bundle_id,
        "version": rec.version,
        "checksum": rec.checksum,
        "is_active": rec.is_active,
        "created_at": rec.created_at,
    }


@router.get("/metrics/overview")
def get_overview_metrics(
    repo: SafetyRepository = Depends(_repo),
    pool: WorkerPool = Depends(_worker_pool),
) -> dict[str, Any]:
    overview = repo.get_overview_metrics()
    overview["workers"] = pool.health_snapshot()
    return overview


@router.get("/evaluations")
def list_evaluations(
    limit: int = Query(default=20, ge=1, le=100),
    repo: SafetyRepository = Depends(_repo),
) -> dict[str, Any]:
    runs = repo.list_evaluation_runs(limit=limit)
    return {
        "items": [
            {
                "id": r.id,
                "run_name": r.run_name,
                "dataset_name": r.dataset_name,
                "config_label": r.config_label,
                "analyzer_mode": r.analyzer_mode,
                "total_conversations": r.total_conversations,
                "true_positives": r.true_positives,
                "false_positives": r.false_positives,
                "true_negatives": r.true_negatives,
                "false_negatives": r.false_negatives,
                "precision": r.precision,
                "recall": r.recall,
                "f1_score": r.f1_score,
                "false_positive_rate": r.false_positive_rate,
                "missed_violation_rate": r.missed_violation_rate,
                "p50_latency_ms": r.p50_latency_ms,
                "p95_latency_ms": r.p95_latency_ms,
                "throughput_cps": r.throughput_cps,
                "error_rate": r.error_rate,
                "details": r.details_json,
                "is_simulated": r.is_simulated,
                "created_at": r.created_at,
            }
            for r in runs
        ]
    }


@router.post("/evaluations/run")
def trigger_evaluation(
    body: EvaluationTriggerRequest,
    request: Request,
    repo: SafetyRepository = Depends(_repo),
) -> dict[str, Any]:
    from voiceguard.services.eval_runner import run_persisted_evaluation

    return run_persisted_evaluation(
        repo=repo,
        settings=request.app.state.settings,
        dataset_name=body.dataset_name,
        config_label=body.config_label,
        escalation_mode=body.escalation_mode,
    )


@router.get("/audit-logs")
def get_audit_logs(
    entity_id: str | None = None,
    limit: int = Query(default=100, ge=1, le=500),
    repo: SafetyRepository = Depends(_repo),
) -> dict[str, Any]:
    logs = repo.list_audit_logs(entity_id=entity_id, limit=limit)
    return {
        "items": [
            {
                "id": l.id,
                "entity_type": l.entity_type,
                "entity_id": l.entity_id,
                "action": l.action,
                "actor": l.actor,
                "details": l.details_json,
                "created_at": l.created_at,
            }
            for l in logs
        ]
    }


def _serialize_call_detail(detail: dict[str, Any]) -> dict[str, Any]:
    call = detail["call"]
    decision = detail["decision"]
    job = detail["job"]
    return {
        "call": {
            "id": call.id,
            "external_call_id": call.external_call_id,
            "idempotency_key": call.idempotency_key,
            "agent_id": call.agent_id,
            "channel": call.channel,
            "status": call.status,
            "pii_count": call.pii_count,
            "metadata": call.metadata_json,
            "created_at": call.created_at,
            "updated_at": call.updated_at,
        },
        "messages": [
            {
                "turn_index": m.turn_index,
                "speaker": m.speaker,
                "masked_content": m.masked_content,
                "raw_sha256": m.raw_sha256,
                "timestamp": m.timestamp,
            }
            for m in detail["messages"]
        ],
        "decision": (
            {
                "final_status": decision.final_status,
                "final_severity": decision.final_severity,
                "policy_version": decision.policy_version_str,
                "ai_status": decision.ai_status,
                "ai_mode": decision.ai_mode,
                "requires_human_review": decision.requires_human_review,
                "decision_rationale": decision.decision_rationale,
                "processing_latency_ms": decision.processing_latency_ms,
                "evaluated_at": decision.evaluated_at,
            }
            if decision
            else None
        ),
        "findings": [
            {
                "id": f.id,
                "turn_index": f.turn_index,
                "detector_type": f.detector_type,
                "analyzer_mode": f.analyzer_mode,
                "policy_id": f.policy_id,
                "category": f.category,
                "severity": f.severity,
                "confidence": f.confidence,
                "evidence_masked": f.evidence_masked,
                "explanation": f.explanation,
                "recommended_action": f.recommended_action,
                "grounded": f.grounded,
            }
            for f in detail["findings"]
        ],
        "violations": [
            {
                "id": v.id,
                "policy_id": v.policy_id,
                "policy_version": v.policy_version.version if v.policy_version else None,
                "category": v.category,
                "severity": v.severity,
                "turn_index": v.turn_index,
                "evidence_masked": v.evidence_masked,
                "explanation": v.explanation,
                "detection_method": v.detection_method,
                "confidence": v.confidence,
                "recommended_action": v.recommended_action,
                "review_status": v.review_status,
                "reviewer_notes": v.reviewer_notes,
                "created_at": v.created_at,
            }
            for v in detail["violations"]
        ],
        "job": (
            {
                "id": job.id,
                "status": job.status,
                "attempts": job.attempts,
                "worker_id": job.worker_id,
                "queue_wait_ms": job.queue_wait_ms,
                "processing_ms": job.processing_ms,
                "last_error": job.last_error,
            }
            if job
            else None
        ),
        "audit_logs": [
            {
                "id": a.id,
                "action": a.action,
                "actor": a.actor,
                "details": a.details_json,
                "created_at": a.created_at,
            }
            for a in detail["audit_logs"]
        ],
    }
