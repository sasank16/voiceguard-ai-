"""Asynchronous worker pool for non-blocking safety analysis and retry handling."""

from __future__ import annotations

import asyncio
import time
from datetime import datetime, timezone

from voiceguard.config import Settings
from voiceguard.database.repository import SafetyRepository
from voiceguard.monitoring.logging import get_logger
from voiceguard.processing.queue import LocalAsyncQueue, QueueBackend, RedisQueue
from voiceguard.safety.pipeline import SafetyPipeline
from voiceguard.schemas import PiiFinding, PolicyBundle, PolicyRuleDefinition

logger = get_logger("worker")


def build_queue_backend(settings: Settings) -> QueueBackend:
    if settings.queue_backend == "redis":
        return RedisQueue(settings.redis_url)
    return LocalAsyncQueue()


class WorkerPool:
    """Manages concurrent async safety workers with atomic DB locking and retries."""

    def __init__(
        self,
        settings: Settings,
        repo: SafetyRepository,
        pipeline: SafetyPipeline,
        queue: QueueBackend,
    ) -> None:
        self.settings = settings
        self.repo = repo
        self.pipeline = pipeline
        self.queue = queue
        self._tasks: list[asyncio.Task[None]] = []
        self._stop_event = asyncio.Event()
        self._processed_count = 0
        self._failed_count = 0
        self._in_flight = 0
        self._started_at: datetime | None = None
        self._active_policy_version_id: int | None = None

    def sync_active_policy(self) -> int:
        active = self.repo.get_active_policy()
        if active is None:
            rec = self.repo.seed_default_policy(self.pipeline.policy_engine.bundle)
            self._active_policy_version_id = rec.id
            return rec.id
        if self._active_policy_version_id != active.id:
            bundle = PolicyBundle(
                bundle_id=active.bundle_id,
                version=active.version,
                description=active.description,
                rules=[PolicyRuleDefinition.model_validate(r) for r in active.rules_json],
            )
            self.pipeline.update_policy_bundle(bundle)
            self._active_policy_version_id = active.id
        return active.id

    async def start(self) -> None:
        if self._tasks:
            return
        self._stop_event.clear()
        self._started_at = datetime.now(timezone.utc)
        self.sync_active_policy()
        for idx in range(max(1, self.settings.worker_concurrency)):
            task = asyncio.create_task(self._worker_loop(f"worker-{idx}"), name=f"voiceguard-worker-{idx}")
            self._tasks.append(task)
        logger.info("Worker pool started", extra={"extra_data": {"concurrency": len(self._tasks)}})

    async def stop(self) -> None:
        self._stop_event.set()
        if self._tasks:
            await asyncio.gather(*self._tasks, return_exceptions=True)
            self._tasks.clear()
        await self.queue.close()
        logger.info("Worker pool stopped")

    async def process_one_now(self, worker_id: str = "inline-worker") -> bool:
        """Claim and execute one pending job synchronously-in-async (useful for tests/CLI)."""
        job = await asyncio.to_thread(self.repo.claim_next_job, worker_id)
        if job is None:
            return False
        self._in_flight += 1
        try:
            policy_version_id = await asyncio.to_thread(self.sync_active_policy)
            conv = await asyncio.to_thread(self.repo.load_normalized_conversation, job.call_id)
            if conv is None:
                raise KeyError(f"Conversation {job.call_id} missing for job {job.id}")

            started = time.perf_counter()
            raw_pii_meta = conv.metadata.get("_pii_findings", [])
            pii_findings = [PiiFinding.model_validate(item) for item in raw_pii_meta]
            pii_detector_findings = self.pipeline.pii_detector.to_detector_findings(pii_findings)
            policy_findings = self.pipeline.policy_engine.evaluate(conv)
            ai_outcome = await asyncio.to_thread(
                self.pipeline.ai_analyzer.analyze,
                conv,
                [*pii_detector_findings, *policy_findings],
            )
            elapsed_ms = round((time.perf_counter() - started) * 1000, 3)

            decision = self.pipeline.decision_engine.decide(
                conversation=conv,
                policy_version=self.pipeline.policy_engine.version,
                pii_findings=pii_findings,
                pii_detector_findings=pii_detector_findings,
                policy_findings=policy_findings,
                ai_outcome=ai_outcome,
                processing_latency_ms=elapsed_ms,
            )
            await asyncio.to_thread(
                self.repo.persist_decision,
                conv.call_id,
                decision,
                policy_version_id,
                job.id,
                worker_id,
            )
            self._processed_count += 1
            return True
        except Exception as exc:  # noqa: BLE001
            self._failed_count += 1
            logger.error(
                "Worker job failed",
                extra={"extra_data": {"job_id": job.id, "call_id": job.call_id, "error": str(exc)}},
            )
            await asyncio.to_thread(
                self.repo.mark_job_failed,
                job.id,
                f"{type(exc).__name__}: {exc}",
                self.settings.job_retry_backoff_sec,
            )
            return True
        finally:
            self._in_flight -= 1

    async def drain(self, timeout_sec: float = 15.0) -> None:
        """Wait until all queued/processing jobs complete or timeout expires."""
        deadline = time.monotonic() + timeout_sec
        while time.monotonic() < deadline:
            metrics = await asyncio.to_thread(self.repo.get_overview_metrics)
            if metrics["queue_backlog"] == 0 and self._in_flight == 0:
                return
            await asyncio.sleep(0.05)
        raise TimeoutError("Timed out waiting for worker pool to drain")

    async def _worker_loop(self, worker_id: str) -> None:
        while not self._stop_event.is_set():
            did_work = await self.process_one_now(worker_id=worker_id)
            if not did_work:
                await self.queue.wait_for_signal(timeout_sec=0.15)

    def health_snapshot(self) -> dict[str, object]:
        return {
            "running": bool(self._tasks) and not self._stop_event.is_set(),
            "worker_count": len(self._tasks),
            "in_flight": self._in_flight,
            "processed_count": self._processed_count,
            "failed_count": self._failed_count,
            "started_at": self._started_at.isoformat() if self._started_at else None,
        }
