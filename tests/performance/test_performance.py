"""Performance and concurrent load scaling verification tests."""

from __future__ import annotations

import asyncio

from evaluation.benchmark import run_pipeline_benchmark


def test_concurrent_worker_pipeline_throughput_and_latency() -> None:
    result = asyncio.run(
        run_pipeline_benchmark(
            call_count=60,
            worker_concurrency=4,
            escalation_mode="selective",
        )
    )
    assert result["calls"] == 60
    assert result["error_rate"] == 0.0
    assert result["end_to_end_throughput_cps"] > 10.0
    assert result["processing_latency_ms"]["p95"] < 250.0
