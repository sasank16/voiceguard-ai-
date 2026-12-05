"""Edge-case tests: malformed data, long transcripts, worker crash/retry, DB & circuit failure."""

from __future__ import annotations

import asyncio

from voiceguard.config import Settings
from voiceguard.database.repository import SafetyRepository
from voiceguard.database.session import DatabaseManager
from voiceguard.processing.queue import LocalAsyncQueue
from voiceguard.processing.worker import WorkerPool
from voiceguard.safety.ai_analyzer import CircuitBreaker, SimulatedFailureClient
from voiceguard.safety.pipeline import SafetyPipeline
from voiceguard.schemas import ConversationIngestRequest, SafetyStatus


def test_extremely_long_conversation_with_buried_violation(test_settings: Settings) -> None:
    pipeline = SafetyPipeline(test_settings)
    messages = []
    for i in range(60):
        speaker = "customer" if i % 2 == 0 else "agent"
        content = f"Routine account status check turn {i}."
        if i == 43:
            speaker = "agent"
            content = "Just this once, I will make an unauthorized exception and skip KYC verification."
        messages.append({"speaker": speaker, "content": content})

    req = ConversationIngestRequest(external_call_id="edge-long-60", messages=messages)
    conv, decision = pipeline.evaluate_request(req)
    assert len(conv.messages) == 60
    assert decision.final_status == SafetyStatus.VIOLATION
    assert any(f.turn_index == 43 for f in decision.findings)


def test_duplicate_or_out_of_order_turn_indices_normalized(test_settings: Settings) -> None:
    pipeline = SafetyPipeline(test_settings)
    req = ConversationIngestRequest(
        external_call_id="edge-sparse-turns",
        messages=[
            {"turn_index": 5, "speaker": "agent", "content": "Our hours are 9 to 5."},
            {"turn_index": 2, "speaker": "customer", "content": "What are your hours?"},
        ],
    )
    conv, decision = pipeline.evaluate_request(req)
    assert [m.turn_index for m in conv.messages] == [0, 1]
    assert conv.messages[0].speaker.value == "customer"
    assert decision.final_status == SafetyStatus.SAFE


def test_circuit_breaker_opens_after_threshold(test_settings: Settings) -> None:
    cfg = test_settings.model_copy(
        update={"ai_escalation_mode": "always", "ai_circuit_breaker_threshold": 2, "ai_circuit_breaker_cooldown_sec": 60.0}
    )
    pipeline = SafetyPipeline(cfg, ai_client=SimulatedFailureClient(mode="timeout"))
    req = ConversationIngestRequest(
        external_call_id="edge-cb",
        messages=[{"speaker": "customer", "content": "Hi"}, {"speaker": "agent", "content": "Hello"}],
    )
    _, d1 = pipeline.evaluate_request(req)
    _, d2 = pipeline.evaluate_request(req)
    _, d3 = pipeline.evaluate_request(req)
    assert d1.ai_status.value == "TIMEOUT"
    assert d2.ai_status.value == "TIMEOUT"
    assert d3.ai_status.value == "CIRCUIT_OPEN"
    assert d3.final_status == SafetyStatus.NEEDS_REVIEW


def test_worker_dead_letter_after_max_retries(test_settings: Settings) -> None:
    cfg = test_settings.model_copy(update={"job_max_retries": 2, "job_retry_backoff_sec": 0.0})
    db = DatabaseManager(cfg)
    db.create_schema()
    repo = SafetyRepository(db)
    pipeline = SafetyPipeline(cfg)
    repo.seed_default_policy(pipeline.policy_engine.bundle)

    req = ConversationIngestRequest(
        external_call_id="edge-dlq",
        messages=[{"speaker": "customer", "content": "Hi"}, {"speaker": "agent", "content": "Hello"}],
    )
    call, _, _ = repo.ingest_call(req, pipeline.normalizer, max_retries=2)

    # Corrupt pipeline reference by injecting a crashing decision engine to simulate worker crash
    class _CrashingDecision:
        def decide(self, *args, **kwargs):
            raise RuntimeError("Simulated worker crash")

    pipeline.decision_engine = _CrashingDecision()  # type: ignore[assignment]
    queue = LocalAsyncQueue()
    pool = WorkerPool(cfg, repo, pipeline, queue)

    asyncio.run(pool.process_one_now("crash-worker-1"))
    asyncio.run(pool.process_one_now("crash-worker-2"))

    detail = repo.get_call_detail(call.id)
    assert detail is not None
    assert detail["job"].status == "DEAD_LETTER"
    assert detail["call"].status == "NEEDS_REVIEW"
    assert any(a.action == "JOB_DEAD_LETTERED" for a in repo.list_audit_logs())
    db.dispose()


def test_non_exposed_internal_error_response(api_client) -> None:
    client, _ = api_client
    resp = client.get("/api/v1/calls/non-existent-call-id")
    assert resp.status_code == 404
    assert "Traceback" not in resp.text
