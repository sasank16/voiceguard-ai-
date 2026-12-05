"""Controlled concurrency and throughput benchmark suite for VoiceGuard AI."""

from __future__ import annotations

import asyncio
import json
import os
import platform
import sys
import tempfile
import time
import tracemalloc
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from datasets.generator import generate_synthetic_workload  # noqa: E402
from evaluation.metrics import percentile  # noqa: E402
from voiceguard.config import Settings  # noqa: E402
from voiceguard.database.repository import SafetyRepository  # noqa: E402
from voiceguard.database.session import DatabaseManager  # noqa: E402
from voiceguard.processing.queue import LocalAsyncQueue  # noqa: E402
from voiceguard.processing.worker import WorkerPool  # noqa: E402
from voiceguard.safety.pipeline import SafetyPipeline  # noqa: E402
from voiceguard.schemas import ConversationIngestRequest  # noqa: E402


async def run_pipeline_benchmark(
    call_count: int,
    worker_concurrency: int,
    escalation_mode: str = "selective",
) -> dict[str, Any]:
    with tempfile.TemporaryDirectory() as tmpdir:
        db_path = Path(tmpdir) / f"bench_{call_count}_{worker_concurrency}.db"
        cfg = Settings(
            environment="benchmark",
            database_url=f"sqlite:///{db_path.as_posix()}",
            queue_backend="local_async",
            worker_concurrency=worker_concurrency,
            ai_provider="local_fallback",
            ai_escalation_mode=escalation_mode,  # type: ignore[arg-type]
        )
        db = DatabaseManager(cfg)
        db.create_schema()
        repo = SafetyRepository(db)
        pipeline = SafetyPipeline(cfg)
        repo.seed_default_policy(pipeline.policy_engine.bundle)
        queue = LocalAsyncQueue()
        pool = WorkerPool(cfg, repo, pipeline, queue)

        workload = generate_synthetic_workload(call_count, seed=123)
        requests = [
            ConversationIngestRequest(
                external_call_id=item["external_call_id"],
                agent_id=item["agent_id"],
                messages=item["messages"],
            )
            for item in workload
        ]

        tracemalloc.start()
        await pool.start()
        ingest_latencies_ms: list[float] = []

        t_start = time.perf_counter()
        cpu_start = time.process_time()

        for req in requests:
            t0 = time.perf_counter()
            call, _, created = repo.ingest_call(req, pipeline.normalizer)
            if created:
                await queue.enqueue(call.id)
            ingest_latencies_ms.append((time.perf_counter() - t0) * 1000)

        ingest_elapsed_sec = time.perf_counter() - t_start
        await pool.drain(timeout_sec=120.0)
        total_elapsed_sec = time.perf_counter() - t_start
        cpu_elapsed_sec = time.process_time() - cpu_start
        _, peak_mem_bytes = tracemalloc.get_traced_memory()
        tracemalloc.stop()

        overview = repo.get_overview_metrics()
        with db.session_scope() as session:
            from sqlalchemy import select
            from voiceguard.database.models import ProcessingJobRecord

            waits = sorted(
                float(x)
                for x in session.scalars(select(ProcessingJobRecord.queue_wait_ms)).all()
                if x is not None
            )
            procs = sorted(
                float(x)
                for x in session.scalars(select(ProcessingJobRecord.processing_ms)).all()
                if x is not None
            )

        await pool.stop()
        db.dispose()

        sorted_ingest = sorted(ingest_latencies_ms)
        return {
            "calls": call_count,
            "workers": worker_concurrency,
            "escalation_mode": escalation_mode,
            "total_wall_sec": round(total_elapsed_sec, 3),
            "ingest_wall_sec": round(ingest_elapsed_sec, 3),
            "cpu_time_sec": round(cpu_elapsed_sec, 3),
            "peak_traced_mem_mb": round(peak_mem_bytes / (1024 * 1024), 2),
            "end_to_end_throughput_cps": round(call_count / max(1e-6, total_elapsed_sec), 2),
            "ingest_throughput_cps": round(call_count / max(1e-6, ingest_elapsed_sec), 2),
            "ingest_latency_ms": {
                "p50": percentile(sorted_ingest, 50),
                "p95": percentile(sorted_ingest, 95),
                "p99": percentile(sorted_ingest, 99),
            },
            "queue_wait_ms": {
                "p50": percentile(waits, 50),
                "p95": percentile(waits, 95),
                "p99": percentile(waits, 99),
            },
            "processing_latency_ms": {
                "p50": percentile(procs, 50),
                "p95": percentile(procs, 95),
                "p99": percentile(procs, 99),
            },
            "error_rate": overview["error_rate"],
            "status_breakdown": overview["status_breakdown"],
        }


async def run_all_benchmarks() -> dict[str, Any]:
    return {
        "environment": {
            "python": platform.python_version(),
            "platform": platform.platform(),
            "cpu_count": os.cpu_count(),
            "database": "sqlite_wal",
            "queue": "local_async",
            "ai_mode": "local_fallback",
        },
        "runs": [
            await run_pipeline_benchmark(50, worker_concurrency=1, escalation_mode="selective"),
            await run_pipeline_benchmark(200, worker_concurrency=4, escalation_mode="selective"),
            await run_pipeline_benchmark(500, worker_concurrency=4, escalation_mode="selective"),
            await run_pipeline_benchmark(200, worker_concurrency=4, escalation_mode="always"),
        ],
    }


if __name__ == "__main__":
    results = asyncio.run(run_all_benchmarks())
    print(json.dumps(results, indent=2))
