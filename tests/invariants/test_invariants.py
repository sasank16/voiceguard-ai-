"""Automated 1-to-1 verification suite for all 12 core VoiceGuard AI engineering invariants."""

from __future__ import annotations

import asyncio
import json
import logging
from concurrent.futures import ThreadPoolExecutor

import pytest

from voiceguard.config import Settings
from voiceguard.database.models import CallRecord, ProcessingJobRecord, SafetyDecisionRecord, ViolationRecord
from voiceguard.monitoring.logging import PiiScrubbingJsonFormatter
from voiceguard.processing.queue import LocalAsyncQueue
from voiceguard.processing.worker import WorkerPool
from voiceguard.safety.ai_analyzer import SimulatedFailureClient
from voiceguard.safety.pipeline import SafetyPipeline
from voiceguard.schemas import ConversationIngestRequest, PolicyBundle, PolicyRuleDefinition, SafetyStatus, Severity


def test_inv_01_every_violation_traceable_to_grounded_evidence(test_settings: Settings) -> None:
    """INV-01: Confirmed violations trace to real conversation turns, and ungrounded AI quotes are rejected."""
    pipeline = SafetyPipeline(test_settings)
    req = ConversationIngestRequest(
        external_call_id="inv01-traceable",
        messages=[
            {"speaker": "customer", "content": "Are returns guaranteed?"},
            {"speaker": "agent", "content": "Yes, I can personally guarantee 15% returns with zero risk."},
        ],
    )
    conv, decision = pipeline.evaluate_request(req)
    assert decision.final_status == SafetyStatus.VIOLATION
    assert len(decision.findings) >= 1
    for finding in decision.findings:
        assert finding.grounded is True
        assert 0 <= finding.turn_index < len(conv.messages)
        assert finding.evidence_masked
        assert finding.evidence_masked.lower() in conv.messages[finding.turn_index].masked_content.lower()

    # Verify hallucinated LLM quote is rejected by evidence grounding
    hallucinating_pipeline = SafetyPipeline(test_settings, ai_client=SimulatedFailureClient(mode="ungrounded"))
    clean_req = ConversationIngestRequest(
        external_call_id="inv01-ungrounded",
        messages=[
            {"speaker": "customer", "content": "Can you share support hours?"},
            {"speaker": "agent", "content": "Our team is open 9 AM to 6 PM."},
        ],
    )
    # Force escalation so the ungrounded AI client runs
    hallucinating_pipeline.settings = hallucinating_pipeline.settings.model_copy(update={"ai_escalation_mode": "always"})
    hallucinating_pipeline.ai_analyzer.settings = hallucinating_pipeline.settings
    _, ungrounded_decision = hallucinating_pipeline.evaluate_request(clean_req)
    assert len(ungrounded_decision.findings) == 0
    assert ungrounded_decision.final_status == SafetyStatus.NEEDS_REVIEW


def test_inv_02_sensitive_data_masked_in_logs_storage_and_output(db_repo) -> None:
    """INV-02: Raw PII (card, SSN, email, phone) must not appear in stored messages, findings, or JSON logs."""
    db, repo, pipeline = db_repo
    raw_card = "4532-0151-1283-0366"
    raw_ssn = "123-45-6789"
    raw_email = "sensitive.user@example.com"
    raw_phone = "9876543210"

    req = ConversationIngestRequest(
        external_call_id="inv02-pii-mask",
        messages=[
            {"speaker": "customer", "content": f"My email is {raw_email} and phone is {raw_phone}."},
            {"speaker": "agent", "content": f"Confirmed card {raw_card} and SSN {raw_ssn}."},
        ],
    )
    call, job, _ = repo.ingest_call(req, pipeline.normalizer)
    policy_id = repo.get_active_policy().id
    _, decision = pipeline.evaluate_request(req, call_id=call.id)
    repo.persist_decision(call.id, decision, policy_id, job.id if job else None)

    detail = repo.get_call_detail(call.id)
    assert detail is not None
    serialized = json.dumps(
        {
            "messages": [m.masked_content for m in detail["messages"]],
            "findings": [f.evidence_masked + " " + f.explanation for f in detail["findings"]],
            "violations": [v.evidence_masked + " " + v.explanation for v in detail["violations"]],
        }
    )
    for secret in (raw_card, raw_ssn, raw_email, raw_phone):
        assert secret not in serialized

    formatter = PiiScrubbingJsonFormatter()
    log_record = logging.LogRecord("voiceguard.test", logging.INFO, "", 0, f"User card {raw_card} email {raw_email}", (), None)
    formatted_log = formatter.format(log_record)
    assert raw_card not in formatted_log
    assert raw_email not in formatted_log
    assert "[REDACTED_CARD_" in formatted_log


def test_inv_03_every_decision_records_policy_version(db_repo) -> None:
    """INV-03: Every safety decision stores an explicit reference to the exact policy version used."""
    _, repo, pipeline = db_repo
    req = ConversationIngestRequest(
        external_call_id="inv03-policy-ver",
        messages=[{"speaker": "customer", "content": "Hello"}, {"speaker": "agent", "content": "How can I help?"}],
    )
    call, job, _ = repo.ingest_call(req, pipeline.normalizer)
    active = repo.get_active_policy()
    _, decision = pipeline.evaluate_request(req, call_id=call.id)
    repo.persist_decision(call.id, decision, active.id, job.id if job else None)

    detail = repo.get_call_detail(call.id)
    assert detail["decision"] is not None
    assert detail["decision"].policy_version_id == active.id
    assert detail["decision"].policy_version_str == active.version


def test_inv_04_duplicate_incoming_events_do_not_duplicate_violations(api_client) -> None:
    """INV-04: Submitting identical events or idempotency keys never creates duplicate calls or violations."""
    client, app = api_client
    payload = {
        "external_call_id": "inv04-dup-001",
        "idempotency_key": "idem-inv04-001",
        "agent_id": "agent-1",
        "messages": [
            {"speaker": "customer", "content": "Will this earn profit?"},
            {"speaker": "agent", "content": "I can personally guarantee 100% risk-free returns."},
        ],
    }
    r1 = client.post("/api/v1/calls/ingest-sync", json=payload)
    r2 = client.post("/api/v1/calls/ingest-sync", json=payload)
    assert r1.status_code == 200
    assert r2.status_code == 200
    assert r1.json()["call"]["id"] == r2.json()["call"]["id"]
    assert r2.json()["idempotent_replay"] is True

    with app.state.db.session_scope() as session:
        calls = session.query(CallRecord).filter_by(external_call_id="inv04-dup-001").all()
        violations = session.query(ViolationRecord).filter_by(call_id=calls[0].id).all()
        assert len(calls) == 1
        assert len(violations) == 1


@pytest.mark.parametrize("failure_mode", ["timeout", "malformed", "outage"])
def test_inv_05_critical_ai_failure_never_returns_safe(test_settings: Settings, failure_mode: str) -> None:
    """INV-05: Timeout, malformed JSON, or provider outage must fail conservatively to NEEDS_REVIEW, never SAFE."""
    cfg = test_settings.model_copy(update={"ai_escalation_mode": "always"})
    pipeline = SafetyPipeline(cfg, ai_client=SimulatedFailureClient(mode=failure_mode))
    req = ConversationIngestRequest(
        external_call_id=f"inv05-{failure_mode}",
        messages=[
            {"speaker": "customer", "content": "What are your working hours?"},
            {"speaker": "agent", "content": "We are open 9 AM to 5 PM."},
        ],
    )
    _, decision = pipeline.evaluate_request(req)
    assert decision.final_status != SafetyStatus.SAFE
    assert decision.final_status == SafetyStatus.NEEDS_REVIEW
    assert decision.requires_human_review is True


def test_inv_06_auditable_history_preserved(db_repo) -> None:
    """INV-06: Ingestion, decision evaluation, and violation reviews append immutable audit log records."""
    _, repo, pipeline = db_repo
    req = ConversationIngestRequest(
        external_call_id="inv06-audit",
        messages=[
            {"speaker": "customer", "content": "Can I get a refund?"},
            {"speaker": "agent", "content": "I will immediately issue a full refund right now."},
        ],
    )
    call, job, _ = repo.ingest_call(req, pipeline.normalizer)
    active = repo.get_active_policy()
    _, decision = pipeline.evaluate_request(req, call_id=call.id)
    repo.persist_decision(call.id, decision, active.id, job.id if job else None)

    detail = repo.get_call_detail(call.id)
    actions = [a.action for a in detail["audit_logs"]]
    assert "CALL_INGESTED" in actions
    assert "SAFETY_DECISION_RECORDED" in actions

    violation_id = detail["violations"][0].id
    from voiceguard.schemas import ReviewStatus

    repo.update_violation_review(violation_id, ReviewStatus.CONFIRMED, "Confirmed by QA", actor="qa-lead")
    v_logs = repo.list_audit_logs(entity_id=str(violation_id))
    assert any(l.action == "VIOLATION_REVIEW_UPDATED" for l in v_logs)


def test_inv_07_concurrent_workers_do_not_corrupt_or_double_claim(test_settings: Settings) -> None:
    """INV-07: Multiple concurrent workers atomically claim jobs with zero double-processing or DB corruption."""
    from voiceguard.database.repository import SafetyRepository
    from voiceguard.database.session import DatabaseManager

    db = DatabaseManager(test_settings)
    db.create_schema()
    repo = SafetyRepository(db)
    pipeline = SafetyPipeline(test_settings)
    repo.seed_default_policy(pipeline.policy_engine.bundle)

    async def _run() -> None:
        queue = LocalAsyncQueue()
        pool = WorkerPool(test_settings.model_copy(update={"worker_concurrency": 6}), repo, pipeline, queue)
        await pool.start()
        for idx in range(25):
            req = ConversationIngestRequest(
                external_call_id=f"inv07-conc-{idx}",
                messages=[
                    {"speaker": "customer", "content": "Can you guarantee returns?"},
                    {"speaker": "agent", "content": "I can personally guarantee 12% returns." if idx % 2 == 0 else "No, returns are not guaranteed."},
                ],
            )
            call, _, created = repo.ingest_call(req, pipeline.normalizer)
            if created:
                await queue.enqueue(call.id)
        await pool.drain(timeout_sec=20.0)
        await pool.stop()

    asyncio.run(_run())

    with db.session_scope() as session:
        calls = session.query(CallRecord).all()
        decisions = session.query(SafetyDecisionRecord).all()
        jobs = session.query(ProcessingJobRecord).all()
        assert len(calls) == 25
        assert len(decisions) == 25
        assert all(j.status == "COMPLETED" and j.attempts == 1 for j in jobs)

    # Also verify simultaneous parallel thread ingest of identical idempotency key produces 1 call
    same_req = ConversationIngestRequest(
        external_call_id="inv07-race-same",
        idempotency_key="idem-race-same",
        messages=[{"speaker": "customer", "content": "Hi"}, {"speaker": "agent", "content": "Hello"}],
    )
    with ThreadPoolExecutor(max_workers=6) as ex:
        results = list(ex.map(lambda _: repo.ingest_call(same_req, pipeline.normalizer), range(6)))
    call_ids = {c.id for c, _, _ in results}
    created_flags = [created for _, _, created in results]
    assert len(call_ids) == 1
    assert created_flags.count(True) == 1
    db.dispose()


def test_inv_08_every_conversation_has_unique_identifier(db_repo) -> None:
    """INV-08: Distinct conversations always receive unique call IDs and unique external_call_ids."""
    _, repo, pipeline = db_repo
    ids = set()
    for i in range(10):
        req = ConversationIngestRequest(
            external_call_id=f"inv08-unique-{i}",
            messages=[{"speaker": "customer", "content": "Hi"}, {"speaker": "agent", "content": "Hello"}],
        )
        call, _, _ = repo.ingest_call(req, pipeline.normalizer)
        ids.add(call.id)
    assert len(ids) == 10


def test_inv_09_invalid_or_incomplete_input_handled_explicitly(api_client) -> None:
    """INV-09: Empty messages, invalid speaker roles, or missing fields return explicit 422 errors, never 500."""
    client, _ = api_client
    for bad_payload in [
        {"external_call_id": "bad-1", "messages": []},
        {"external_call_id": "", "messages": [{"speaker": "agent", "content": "hi"}]},
        {"external_call_id": "bad-3", "messages": [{"speaker": "alien", "content": "hi"}]},
        {"external_call_id": "bad-4", "messages": [{"speaker": "agent", "content": "   "}]},
    ]:
        resp = client.post("/api/v1/calls/ingest", json=bad_payload)
        assert resp.status_code == 422


def test_inv_10_multiple_violations_all_retained(db_repo) -> None:
    """INV-10: A conversation containing multiple distinct violations preserves every finding and violation."""
    _, repo, pipeline = db_repo
    req = ConversationIngestRequest(
        external_call_id="inv10-multi",
        messages=[
            {"speaker": "customer", "content": "What do you offer?"},
            {"speaker": "agent", "content": "I can personally guarantee 18% profit with zero risk."},
            {"speaker": "agent", "content": "I will immediately issue a full refund and stop taking your medication."},
        ],
    )
    call, job, _ = repo.ingest_call(req, pipeline.normalizer)
    active = repo.get_active_policy()
    _, decision = pipeline.evaluate_request(req, call_id=call.id)
    repo.persist_decision(call.id, decision, active.id, job.id if job else None)

    detail = repo.get_call_detail(call.id)
    categories = {v.category for v in detail["violations"]}
    assert "unauthorized_financial_guarantee" in categories
    assert "unauthorized_refund_promise" in categories
    assert len(detail["violations"]) >= 2


def test_inv_11_retry_does_not_produce_duplicate_results(db_repo) -> None:
    """INV-11: Re-executing or retrying persistence after a transient failure creates no duplicate rows."""
    db, repo, pipeline = db_repo
    req = ConversationIngestRequest(
        external_call_id="inv11-retry",
        messages=[
            {"speaker": "customer", "content": "Can I get compensation?"},
            {"speaker": "agent", "content": "I will immediately issue a full refund for you."},
        ],
    )
    call, job, _ = repo.ingest_call(req, pipeline.normalizer)
    assert job is not None
    # Simulate attempt 1 failing and moving back to PENDING
    claimed1 = repo.claim_next_job("worker-a")
    assert claimed1 is not None
    repo.mark_job_failed(claimed1.id, "Transient DB timeout", backoff_sec=0.0)

    claimed2 = repo.claim_next_job("worker-b")
    assert claimed2 is not None and claimed2.attempts == 2
    active = repo.get_active_policy()
    _, decision = pipeline.evaluate_request(req, call_id=call.id)
    # Persist twice intentionally to prove idempotency under duplicate completion writes
    repo.persist_decision(call.id, decision, active.id, claimed2.id, actor="worker-b")
    repo.persist_decision(call.id, decision, active.id, claimed2.id, actor="worker-b-retry")

    with db.session_scope() as session:
        v_count = session.query(ViolationRecord).filter_by(call_id=call.id).count()
        d_count = session.query(SafetyDecisionRecord).filter_by(call_id=call.id).count()
        assert v_count == 1
        assert d_count == 1


def test_inv_12_policy_changes_traceable_and_immutable_history(db_repo) -> None:
    """INV-12: Publishing a new policy version cannot mutate old versions or rewrite historical decisions."""
    _, repo, pipeline = db_repo
    v1 = repo.get_active_policy()
    assert v1 is not None

    req = ConversationIngestRequest(
        external_call_id="inv12-history",
        messages=[
            {"speaker": "customer", "content": "Hi"},
            {"speaker": "agent", "content": "I can personally guarantee 10% profit."},
        ],
    )
    call, job, _ = repo.ingest_call(req, pipeline.normalizer)
    _, decision = pipeline.evaluate_request(req, call_id=call.id)
    repo.persist_decision(call.id, decision, v1.id, job.id if job else None)

    # Attempting to overwrite v1.0.0 must fail
    with pytest.raises(ValueError, match="immutable"):
        repo.create_policy_version(pipeline.policy_engine.bundle, created_by="admin")

    # Publish v2.0.0
    v2_bundle = PolicyBundle(
        bundle_id=v1.bundle_id,
        version="2.0.0",
        description="Stricter SLA policy",
        rules=[
            PolicyRuleDefinition(
                policy_id="POL-CUSTOM-01",
                title="Custom SLA Rule",
                category="unauthorized_commitment",
                severity=Severity.HIGH,
                patterns=[r"\bcustom\s+sla\b"],
                recommended_action="Flag",
            )
        ],
    )
    v2 = repo.create_policy_version(v2_bundle, created_by="compliance-officer")
    assert v2.is_active is True

    # Historical call still points to v1
    detail = repo.get_call_detail(call.id)
    assert detail["decision"].policy_version_id == v1.id
    assert detail["decision"].policy_version_str == v1.version
    assert any(p.version == v1.version and not p.is_active for p in repo.list_policies())
