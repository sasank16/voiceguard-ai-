"""Transactional repository layer supporting SQLite WAL and PostgreSQL."""

from __future__ import annotations

import hashlib
import json
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy import asc, desc, func, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session, joinedload

from voiceguard.database.models import (
    AuditLogRecord,
    CallRecord,
    DetectorFindingRecord,
    EvaluationRunRecord,
    MessageRecord,
    PolicyVersionRecord,
    ProcessingJobRecord,
    SafetyDecisionRecord,
    ViolationRecord,
)
from voiceguard.database.session import DatabaseManager
from voiceguard.safety.normalizer import ConversationNormalizer
from voiceguard.schemas import (
    ConversationIngestRequest,
    DecisionResult,
    NormalizedConversation,
    NormalizedMessage,
    PolicyBundle,
    ReviewStatus,
    Severity,
    SpeakerRole,
)


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _ensure_utc(dt: datetime | None) -> datetime | None:
    if dt is None:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt


class SafetyRepository:
    """Encapsulates all persistence, idempotency, locking, and audit history operations."""

    def __init__(self, db: DatabaseManager) -> None:
        self.db = db

    def seed_default_policy(self, bundle: PolicyBundle, created_by: str = "system") -> PolicyVersionRecord:
        with self.db.session_scope() as session:
            existing = session.scalar(
                select(PolicyVersionRecord).where(
                    PolicyVersionRecord.bundle_id == bundle.bundle_id,
                    PolicyVersionRecord.version == bundle.version,
                )
            )
            if existing is not None:
                return existing
            return self._insert_policy_version(session, bundle, created_by=created_by)

    def create_policy_version(self, bundle: PolicyBundle, created_by: str = "admin") -> PolicyVersionRecord:
        """Create an immutable new policy version without mutating historical versions."""
        with self.db.session_scope() as session:
            duplicate = session.scalar(
                select(PolicyVersionRecord).where(
                    PolicyVersionRecord.bundle_id == bundle.bundle_id,
                    PolicyVersionRecord.version == bundle.version,
                )
            )
            if duplicate is not None:
                raise ValueError(
                    f"Policy version {bundle.bundle_id}:{bundle.version} already exists and is immutable."
                )
            return self._insert_policy_version(session, bundle, created_by=created_by)

    @staticmethod
    def _insert_policy_version(
        session: Session,
        bundle: PolicyBundle,
        created_by: str,
    ) -> PolicyVersionRecord:
        rules_payload = [r.model_dump(mode="json") for r in bundle.rules]
        checksum = hashlib.sha256(
            json.dumps(rules_payload, sort_keys=True).encode("utf-8")
        ).hexdigest()

        session.execute(
            update(PolicyVersionRecord)
            .where(PolicyVersionRecord.bundle_id == bundle.bundle_id, PolicyVersionRecord.is_active.is_(True))
            .values(is_active=False)
        )
        record = PolicyVersionRecord(
            bundle_id=bundle.bundle_id,
            version=bundle.version,
            description=bundle.description,
            rules_json=rules_payload,
            checksum=checksum,
            is_active=True,
            created_by=created_by,
        )
        session.add(record)
        session.flush()
        session.add(
            AuditLogRecord(
                entity_type="policy",
                entity_id=f"{bundle.bundle_id}:{bundle.version}",
                action="POLICY_VERSION_CREATED",
                actor=created_by,
                details_json={"policy_version_id": record.id, "checksum": checksum, "rule_count": len(rules_payload)},
            )
        )
        return record

    def get_active_policy(self) -> PolicyVersionRecord | None:
        with self.db.session_scope() as session:
            return session.scalar(
                select(PolicyVersionRecord)
                .where(PolicyVersionRecord.is_active.is_(True))
                .order_by(desc(PolicyVersionRecord.id))
            )

    def list_policies(self) -> list[PolicyVersionRecord]:
        with self.db.session_scope() as session:
            return list(session.scalars(select(PolicyVersionRecord).order_by(desc(PolicyVersionRecord.id))))

    def ingest_call(
        self,
        request: ConversationIngestRequest,
        normalizer: ConversationNormalizer,
        max_retries: int = 3,
        initial_job_status: str = "PENDING",
    ) -> tuple[CallRecord, ProcessingJobRecord | None, bool]:
        """
        Idempotently ingest a normalized conversation and enqueue a processing job.
        Returns (call_record, job_record, created_new).
        """
        idem_key = request.idempotency_key or f"idem-{request.external_call_id}"
        norm_conv, pii_findings = normalizer.normalize(request)
        stored_metadata = dict(norm_conv.metadata)
        stored_metadata["_pii_findings"] = [p.model_dump(mode="json") for p in pii_findings]

        try:
            with self.db.session_scope() as session:
                existing = session.scalar(
                    select(CallRecord).where(
                        (CallRecord.idempotency_key == idem_key)
                        | (CallRecord.external_call_id == request.external_call_id)
                    )
                )
                if existing is not None:
                    job = session.scalar(
                        select(ProcessingJobRecord).where(ProcessingJobRecord.call_id == existing.id)
                    )
                    return existing, job, False

                call = CallRecord(
                    id=norm_conv.call_id,
                    external_call_id=norm_conv.external_call_id,
                    idempotency_key=idem_key,
                    agent_id=norm_conv.agent_id,
                    channel=norm_conv.channel,
                    status="QUEUED",
                    pii_count=norm_conv.pii_count,
                    metadata_json=stored_metadata,
                )
                session.add(call)
                session.flush()

                for msg in norm_conv.messages:
                    raw_hash = hashlib.sha256(msg.raw_content.encode("utf-8")).hexdigest()
                    session.add(
                        MessageRecord(
                            call_id=call.id,
                            turn_index=msg.turn_index,
                            speaker=msg.speaker.value,
                            masked_content=msg.masked_content,
                            raw_sha256=raw_hash,
                            timestamp=msg.timestamp,
                        )
                    )

                job = ProcessingJobRecord(
                    call_id=call.id,
                    status=initial_job_status,
                    attempts=1 if initial_job_status != "PENDING" else 0,
                    max_attempts=max_retries,
                )
                session.add(job)
                session.add(
                    AuditLogRecord(
                        entity_type="call",
                        entity_id=call.id,
                        action="CALL_INGESTED",
                        actor="ingestion_api",
                        details_json={
                            "external_call_id": call.external_call_id,
                            "idempotency_key": idem_key,
                            "turn_count": len(norm_conv.messages),
                            "pii_masked_count": norm_conv.pii_count,
                        },
                    )
                )
                session.flush()
                return call, job, True
        except IntegrityError:
            # Concurrent duplicate request raced between SELECT and INSERT
            with self.db.session_scope() as session:
                existing = session.scalar(
                    select(CallRecord).where(
                        (CallRecord.idempotency_key == idem_key)
                        | (CallRecord.external_call_id == request.external_call_id)
                    )
                )
                if existing is None:
                    raise
                job = session.scalar(
                    select(ProcessingJobRecord).where(ProcessingJobRecord.call_id == existing.id)
                )
                return existing, job, False

    def claim_next_job(self, worker_id: str) -> ProcessingJobRecord | None:
        """
        Atomically claim a pending job for processing.
        Uses FOR UPDATE SKIP LOCKED on PostgreSQL and optimistic CAS update on SQLite.
        """
        now = _utcnow()
        with self.db.session_scope() as session:
            if not self.db.settings.is_sqlite:
                job = session.scalar(
                    select(ProcessingJobRecord)
                    .where(
                        ProcessingJobRecord.status == "PENDING",
                        (ProcessingJobRecord.next_retry_at.is_(None))
                        | (ProcessingJobRecord.next_retry_at <= now),
                    )
                    .order_by(asc(ProcessingJobRecord.created_at))
                    .limit(1)
                    .with_for_update(skip_locked=True)
                )
                if job is None:
                    return None
                created = _ensure_utc(job.created_at) or now
                job.status = "PROCESSING"
                job.attempts += 1
                job.worker_id = worker_id
                job.locked_at = now
                job.queue_wait_ms = round((now - created).total_seconds() * 1000, 3)
                session.flush()
                return job

            # SQLite CAS loop prevents double-claim across concurrent threads
            for _ in range(5):
                candidate = session.scalar(
                    select(ProcessingJobRecord)
                    .where(
                        ProcessingJobRecord.status == "PENDING",
                        (ProcessingJobRecord.next_retry_at.is_(None))
                        | (ProcessingJobRecord.next_retry_at <= now),
                    )
                    .order_by(asc(ProcessingJobRecord.created_at))
                    .limit(1)
                )
                if candidate is None:
                    return None
                created = _ensure_utc(candidate.created_at) or now
                wait_ms = round((now - created).total_seconds() * 1000, 3)
                result = session.execute(
                    update(ProcessingJobRecord)
                    .where(
                        ProcessingJobRecord.id == candidate.id,
                        ProcessingJobRecord.status == "PENDING",
                    )
                    .values(
                        status="PROCESSING",
                        attempts=candidate.attempts + 1,
                        worker_id=worker_id,
                        locked_at=now,
                        queue_wait_ms=wait_ms,
                        updated_at=now,
                    )
                )
                if result.rowcount == 1:
                    session.flush()
                    claimed = session.get(ProcessingJobRecord, candidate.id)
                    return claimed
            return None

    def mark_job_failed(self, job_id: int, error_message: str, backoff_sec: float = 0.25) -> None:
        now = _utcnow()
        with self.db.session_scope() as session:
            job = session.get(ProcessingJobRecord, job_id)
            if job is None:
                return
            if job.attempts >= job.max_attempts:
                job.status = "DEAD_LETTER"
                job.last_error = error_message[:1000]
                call = session.get(CallRecord, job.call_id)
                if call is not None:
                    call.status = "NEEDS_REVIEW"
                session.add(
                    AuditLogRecord(
                        entity_type="job",
                        entity_id=str(job.id),
                        action="JOB_DEAD_LETTERED",
                        actor=job.worker_id or "worker",
                        details_json={"call_id": job.call_id, "attempts": job.attempts, "error": error_message[:400]},
                    )
                )
            else:
                delay = backoff_sec * (2 ** max(0, job.attempts - 1))
                job.status = "PENDING"
                job.next_retry_at = now + timedelta(seconds=delay)
                job.last_error = error_message[:1000]
                job.worker_id = None
                job.locked_at = None

    def load_normalized_conversation(self, call_id: str) -> NormalizedConversation | None:
        with self.db.session_scope() as session:
            call = session.scalar(
                select(CallRecord)
                .options(joinedload(CallRecord.messages))
                .where(CallRecord.id == call_id)
            )
            if call is None:
                return None
            msgs = [
                NormalizedMessage(
                    turn_index=m.turn_index,
                    speaker=SpeakerRole(m.speaker),
                    raw_content=m.masked_content,
                    masked_content=m.masked_content,
                    timestamp=m.timestamp,
                )
                for m in sorted(call.messages, key=lambda x: x.turn_index)
            ]
            return NormalizedConversation(
                call_id=call.id,
                external_call_id=call.external_call_id,
                idempotency_key=call.idempotency_key,
                agent_id=call.agent_id,
                channel=call.channel,
                metadata=call.metadata_json,
                messages=msgs,
                pii_count=call.pii_count,
            )

    def persist_decision(
        self,
        call_id: str,
        decision: DecisionResult,
        policy_version_id: int,
        job_id: int | None = None,
        actor: str = "safety_worker",
    ) -> None:
        """
        Idempotently persist safety decision, findings, violations, and audit log.
        Re-running or retrying for the same call_id will not duplicate violations or decisions.
        """
        now = _utcnow()
        with self.db.session_scope() as session:
            call = session.get(CallRecord, call_id)
            if call is None:
                raise KeyError(f"Call {call_id} not found")

            call.status = decision.final_status.value
            call.updated_at = now

            existing_decision = session.scalar(
                select(SafetyDecisionRecord).where(SafetyDecisionRecord.call_id == call_id)
            )
            if existing_decision is None:
                session.add(
                    SafetyDecisionRecord(
                        call_id=call_id,
                        final_status=decision.final_status.value,
                        final_severity=decision.final_severity.value if decision.final_severity else None,
                        policy_version_id=policy_version_id,
                        policy_version_str=decision.policy_version,
                        ai_status=decision.ai_status.value,
                        ai_mode=decision.ai_mode,
                        requires_human_review=decision.requires_human_review,
                        decision_rationale=decision.decision_rationale,
                        processing_latency_ms=decision.processing_latency_ms,
                        evaluated_at=decision.evaluated_at,
                    )
                )
            else:
                existing_decision.final_status = decision.final_status.value
                existing_decision.final_severity = decision.final_severity.value if decision.final_severity else None
                existing_decision.policy_version_id = policy_version_id
                existing_decision.policy_version_str = decision.policy_version
                existing_decision.ai_status = decision.ai_status.value
                existing_decision.ai_mode = decision.ai_mode
                existing_decision.requires_human_review = decision.requires_human_review
                existing_decision.decision_rationale = decision.decision_rationale
                existing_decision.processing_latency_ms = decision.processing_latency_ms
                existing_decision.evaluated_at = decision.evaluated_at

            existing_finding_keys = set(
                session.execute(
                    select(
                        DetectorFindingRecord.turn_index,
                        DetectorFindingRecord.policy_id,
                        DetectorFindingRecord.category,
                        DetectorFindingRecord.detector_type,
                    ).where(DetectorFindingRecord.call_id == call_id)
                ).all()
            )

            existing_violation_keys = set(
                session.execute(
                    select(
                        ViolationRecord.turn_index,
                        ViolationRecord.policy_id,
                        ViolationRecord.detection_method,
                    ).where(ViolationRecord.call_id == call_id)
                ).all()
            )

            for f in decision.findings:
                f_key = (f.turn_index, f.policy_id, f.category, f.detector_type.value)
                if f_key not in existing_finding_keys:
                    session.add(
                        DetectorFindingRecord(
                            call_id=call_id,
                            turn_index=f.turn_index,
                            detector_type=f.detector_type.value,
                            analyzer_mode=f.analyzer_mode,
                            policy_id=f.policy_id,
                            category=f.category,
                            severity=f.severity.value,
                            confidence=f.confidence,
                            evidence_masked=f.evidence_masked,
                            explanation=f.explanation,
                            recommended_action=f.recommended_action,
                            grounded=f.grounded,
                        )
                    )
                    existing_finding_keys.add(f_key)

                if f.severity in {Severity.MEDIUM, Severity.HIGH, Severity.CRITICAL}:
                    v_key = (f.turn_index, f.policy_id, f.detector_type.value)
                    if v_key not in existing_violation_keys:
                        session.add(
                            ViolationRecord(
                                call_id=call_id,
                                policy_id=f.policy_id,
                                policy_version_id=policy_version_id,
                                category=f.category,
                                severity=f.severity.value,
                                turn_index=f.turn_index,
                                evidence_masked=f.evidence_masked,
                                explanation=f.explanation,
                                detection_method=f.detector_type.value,
                                confidence=f.confidence,
                                recommended_action=f.recommended_action,
                                review_status=ReviewStatus.PENDING.value,
                            )
                        )
                        existing_violation_keys.add(v_key)

            if job_id is not None:
                job = session.get(ProcessingJobRecord, job_id)
                if job is not None:
                    job.status = "COMPLETED"
                    job.processing_ms = decision.processing_latency_ms
                    job.updated_at = now

            session.add(
                AuditLogRecord(
                    entity_type="call",
                    entity_id=call_id,
                    action="SAFETY_DECISION_RECORDED",
                    actor=actor,
                    details_json={
                        "final_status": decision.final_status.value,
                        "final_severity": decision.final_severity.value if decision.final_severity else None,
                        "policy_version": decision.policy_version,
                        "policy_version_id": policy_version_id,
                        "findings_count": len(decision.findings),
                        "ai_status": decision.ai_status.value,
                        "ai_mode": decision.ai_mode,
                    },
                )
            )

    def list_calls(
        self,
        status: str | None = None,
        agent_id: str | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> tuple[list[CallRecord], int]:
        with self.db.session_scope() as session:
            stmt = select(CallRecord).options(joinedload(CallRecord.decision))
            count_stmt = select(func.count(CallRecord.id))
            if status:
                stmt = stmt.where(CallRecord.status == status)
                count_stmt = count_stmt.where(CallRecord.status == status)
            if agent_id:
                stmt = stmt.where(CallRecord.agent_id == agent_id)
                count_stmt = count_stmt.where(CallRecord.agent_id == agent_id)
            total = int(session.scalar(count_stmt) or 0)
            rows = list(
                session.scalars(stmt.order_by(desc(CallRecord.created_at)).offset(offset).limit(limit)).unique()
            )
            return rows, total

    def get_call_detail(self, call_id: str) -> dict[str, Any] | None:
        with self.db.session_scope() as session:
            call = session.scalar(
                select(CallRecord)
                .options(
                    joinedload(CallRecord.messages),
                    joinedload(CallRecord.decision),
                    joinedload(CallRecord.findings),
                    joinedload(CallRecord.violations).joinedload(ViolationRecord.policy_version),
                    joinedload(CallRecord.job),
                )
                .where(CallRecord.id == call_id)
            )
            if call is None:
                return None
            audits = list(
                session.scalars(
                    select(AuditLogRecord)
                    .where(AuditLogRecord.entity_type == "call", AuditLogRecord.entity_id == call_id)
                    .order_by(asc(AuditLogRecord.created_at))
                )
            )
            return {
                "call": call,
                "messages": sorted(call.messages, key=lambda m: m.turn_index),
                "decision": call.decision,
                "findings": sorted(call.findings, key=lambda f: f.turn_index),
                "violations": sorted(call.violations, key=lambda v: v.turn_index),
                "job": call.job,
                "audit_logs": audits,
            }

    def list_violations(
        self,
        severity: str | None = None,
        category: str | None = None,
        agent_id: str | None = None,
        policy_id: str | None = None,
        review_status: str | None = None,
        date_from: datetime | None = None,
        date_to: datetime | None = None,
        search: str | None = None,
        limit: int = 100,
    ) -> list[dict[str, Any]]:
        with self.db.session_scope() as session:
            stmt = (
                select(ViolationRecord, CallRecord.agent_id, CallRecord.external_call_id, PolicyVersionRecord.version)
                .join(CallRecord, ViolationRecord.call_id == CallRecord.id)
                .join(PolicyVersionRecord, ViolationRecord.policy_version_id == PolicyVersionRecord.id)
            )
            if severity:
                stmt = stmt.where(ViolationRecord.severity == severity)
            if category:
                stmt = stmt.where(ViolationRecord.category == category)
            if agent_id:
                stmt = stmt.where(CallRecord.agent_id == agent_id)
            if policy_id:
                stmt = stmt.where(ViolationRecord.policy_id == policy_id)
            if review_status:
                stmt = stmt.where(ViolationRecord.review_status == review_status)
            if date_from:
                stmt = stmt.where(ViolationRecord.created_at >= date_from)
            if date_to:
                stmt = stmt.where(ViolationRecord.created_at <= date_to)
            if search:
                like = f"%{search}%"
                stmt = stmt.where(
                    (ViolationRecord.evidence_masked.ilike(like))
                    | (ViolationRecord.explanation.ilike(like))
                    | (ViolationRecord.call_id.ilike(like))
                    | (CallRecord.external_call_id.ilike(like))
                )

            rows = session.execute(stmt.order_by(desc(ViolationRecord.created_at)).limit(limit)).all()
            return [
                {
                    "id": v.id,
                    "call_id": v.call_id,
                    "external_call_id": ext_id,
                    "agent_id": a_id,
                    "policy_id": v.policy_id,
                    "policy_version": pol_ver,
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
                for v, a_id, ext_id, pol_ver in rows
            ]

    def update_violation_review(
        self,
        violation_id: int,
        review_status: ReviewStatus,
        reviewer_notes: str | None = None,
        actor: str = "reviewer",
    ) -> ViolationRecord | None:
        with self.db.session_scope() as session:
            violation = session.get(ViolationRecord, violation_id)
            if violation is None:
                return None
            prev_status = violation.review_status
            violation.review_status = review_status.value
            if reviewer_notes is not None:
                violation.reviewer_notes = reviewer_notes
            session.add(
                AuditLogRecord(
                    entity_type="violation",
                    entity_id=str(violation_id),
                    action="VIOLATION_REVIEW_UPDATED",
                    actor=actor,
                    details_json={
                        "call_id": violation.call_id,
                        "previous_status": prev_status,
                        "new_status": review_status.value,
                        "notes": reviewer_notes,
                    },
                )
            )
            return violation

    def record_evaluation_run(self, payload: dict[str, Any]) -> EvaluationRunRecord:
        with self.db.session_scope() as session:
            rec = EvaluationRunRecord(**payload)
            session.add(rec)
            session.flush()
            return rec

    def list_evaluation_runs(self, limit: int = 20) -> list[EvaluationRunRecord]:
        with self.db.session_scope() as session:
            return list(
                session.scalars(select(EvaluationRunRecord).order_by(desc(EvaluationRunRecord.created_at)).limit(limit))
            )

    def list_audit_logs(self, entity_id: str | None = None, limit: int = 100) -> list[AuditLogRecord]:
        with self.db.session_scope() as session:
            stmt = select(AuditLogRecord)
            if entity_id:
                stmt = stmt.where(AuditLogRecord.entity_id == entity_id)
            return list(session.scalars(stmt.order_by(desc(AuditLogRecord.created_at)).limit(limit)))

    def get_overview_metrics(self) -> dict[str, Any]:
        with self.db.session_scope() as session:
            total_calls = int(session.scalar(select(func.count(CallRecord.id))) or 0)
            status_rows = session.execute(
                select(CallRecord.status, func.count(CallRecord.id)).group_by(CallRecord.status)
            ).all()
            status_counts = {status: int(cnt) for status, cnt in status_rows}

            sev_rows = session.execute(
                select(ViolationRecord.severity, func.count(ViolationRecord.id)).group_by(ViolationRecord.severity)
            ).all()
            severity_counts = {sev: int(cnt) for sev, cnt in sev_rows}

            queue_rows = session.execute(
                select(ProcessingJobRecord.status, func.count(ProcessingJobRecord.id)).group_by(
                    ProcessingJobRecord.status
                )
            ).all()
            queue_counts = {st: int(cnt) for st, cnt in queue_rows}

            latencies = sorted(
                float(x)
                for x in session.scalars(select(SafetyDecisionRecord.processing_latency_ms)).all()
                if x is not None
            )
            p50 = _percentile(latencies, 50)
            p95 = _percentile(latencies, 95)
            p99 = _percentile(latencies, 99)

            latest_eval = session.scalar(
                select(EvaluationRunRecord).order_by(desc(EvaluationRunRecord.created_at)).limit(1)
            )
            dead_letters = queue_counts.get("DEAD_LETTER", 0)
            failed_calls = status_counts.get("FAILED", 0) + dead_letters
            error_rate = round(failed_calls / total_calls, 4) if total_calls else 0.0

            safe_calls = status_counts.get("SAFE", 0)
            flagged_calls = (
                status_counts.get("VIOLATION", 0)
                + status_counts.get("WARNING", 0)
                + status_counts.get("NEEDS_REVIEW", 0)
            )
            violation_calls = status_counts.get("VIOLATION", 0)
            violation_pct = round((violation_calls / total_calls) * 100, 2) if total_calls else 0.0

            return {
                "total_calls": total_calls,
                "safe_calls": safe_calls,
                "flagged_calls": flagged_calls,
                "violation_calls": violation_calls,
                "needs_review_calls": status_counts.get("NEEDS_REVIEW", 0),
                "warning_calls": status_counts.get("WARNING", 0),
                "violation_percentage": violation_pct,
                "status_breakdown": status_counts,
                "violations_by_severity": severity_counts,
                "queue_backlog": queue_counts.get("PENDING", 0) + queue_counts.get("PROCESSING", 0),
                "queue_breakdown": queue_counts,
                "error_rate": error_rate,
                "latency_ms": {"p50": p50, "p95": p95, "p99": p99},
                "latest_evaluation": (
                    {
                        "id": latest_eval.id,
                        "run_name": latest_eval.run_name,
                        "config_label": latest_eval.config_label,
                        "precision": latest_eval.precision,
                        "recall": latest_eval.recall,
                        "f1_score": latest_eval.f1_score,
                        "is_simulated": latest_eval.is_simulated,
                    }
                    if latest_eval
                    else None
                ),
            }


def _percentile(sorted_vals: list[float], pct: float) -> float:
    if not sorted_vals:
        return 0.0
    idx = (len(sorted_vals) - 1) * (pct / 100.0)
    lo = int(idx)
    hi = min(lo + 1, len(sorted_vals) - 1)
    frac = idx - lo
    return round(sorted_vals[lo] * (1 - frac) + sorted_vals[hi] * frac, 3)


def generate_call_id() -> str:
    return f"call-{uuid.uuid4().hex[:16]}"
