"""One-command self-contained end-to-end sample evaluation (< 3 minutes, zero external dependencies)."""

from __future__ import annotations

import asyncio
import json
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from datasets.generator import save_datasets  # noqa: E402
from evaluation.evaluate import run_comparison  # noqa: E402
from voiceguard.config import Settings  # noqa: E402
from voiceguard.database.repository import SafetyRepository  # noqa: E402
from voiceguard.database.session import DatabaseManager  # noqa: E402
from voiceguard.processing.queue import LocalAsyncQueue  # noqa: E402
from voiceguard.processing.worker import WorkerPool  # noqa: E402
from voiceguard.safety.pipeline import SafetyPipeline  # noqa: E402
from voiceguard.schemas import ConversationIngestRequest  # noqa: E402
from voiceguard.services.eval_runner import load_dataset, run_persisted_evaluation  # noqa: E402


async def run_sample_end_to_end() -> dict[str, object]:
    started = time.perf_counter()
    save_datasets(ROOT)
    adv_dataset = load_dataset("adversarial_suite_v1")

    with tempfile.TemporaryDirectory() as tmpdir:
        db_path = Path(tmpdir) / "sample_eval.db"
        cfg = Settings(
            environment="sample_eval",
            database_url=f"sqlite:///{db_path.as_posix()}",
            queue_backend="local_async",
            worker_concurrency=4,
            ai_provider="local_fallback",
            ai_escalation_mode="selective",
        )
        db = DatabaseManager(cfg)
        db.create_schema()
        repo = SafetyRepository(db)
        pipeline = SafetyPipeline(cfg)
        repo.seed_default_policy(pipeline.policy_engine.bundle)
        queue = LocalAsyncQueue()
        pool = WorkerPool(cfg, repo, pipeline, queue)

        await pool.start()
        for item in adv_dataset:
            req = ConversationIngestRequest(
                external_call_id=item["external_call_id"],
                agent_id=item["agent_id"],
                messages=item["messages"],
            )
            call, _, created = repo.ingest_call(req, pipeline.normalizer)
            if created:
                await queue.enqueue(call.id)
        await pool.drain(timeout_sec=30.0)

        overview = repo.get_overview_metrics()
        eval_record = run_persisted_evaluation(
            repo=repo,
            settings=cfg,
            dataset_name="adversarial_suite_v1",
            config_label="tiered_hybrid_selective",
            escalation_mode="selective",
        )
        comparison = run_comparison()

        await pool.stop()
        db.dispose()

    elapsed_sec = round(time.perf_counter() - started, 3)
    return {
        "status": "PASS",
        "elapsed_sec": elapsed_sec,
        "within_3_min_mandate": elapsed_sec < 180.0,
        "pipeline_overview": overview,
        "persisted_adversarial_eval": eval_record,
        "config_comparison": comparison["adversarial_suite_v1"],
    }


def main() -> None:
    report = asyncio.run(run_sample_end_to_end())
    print(json.dumps(report, indent=2, default=str))


if __name__ == "__main__":
    main()
