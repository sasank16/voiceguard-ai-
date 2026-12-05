"""Service wrapper to run real ground-truth evaluations and persist results."""

from __future__ import annotations

import json
import sys
import time
from pathlib import Path
from typing import Any

from voiceguard.config import BASE_DIR, Settings
from voiceguard.database.repository import SafetyRepository
from voiceguard.safety.pipeline import SafetyPipeline
from voiceguard.schemas import ConversationIngestRequest, SafetyStatus

# Ensure evaluation package is importable when running via API
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

from evaluation.metrics import compute_classification_metrics  # noqa: E402


def load_dataset(dataset_name: str) -> list[dict[str, Any]]:
    adv_path = BASE_DIR / "datasets" / "adversarial_conversations" / f"{dataset_name}.json"
    syn_path = BASE_DIR / "datasets" / "synthetic_conversations" / f"{dataset_name}.json"
    target = adv_path if adv_path.exists() else syn_path
    if not target.exists():
        from datasets.generator import save_datasets

        save_datasets(BASE_DIR)
        target = adv_path if adv_path.exists() else syn_path
    return json.loads(target.read_text(encoding="utf-8"))


def evaluate_dataset_in_memory(
    dataset: list[dict[str, Any]],
    settings: Settings,
    escalation_mode: str = "selective",
) -> dict[str, Any]:
    eval_cfg = settings.model_copy(update={"ai_escalation_mode": escalation_mode})
    pipeline = SafetyPipeline(eval_cfg)

    per_case: list[dict[str, Any]] = []
    wall_start = time.perf_counter()
    for item in dataset:
        req = ConversationIngestRequest(
            external_call_id=item["external_call_id"],
            agent_id=item.get("agent_id", "eval-agent"),
            messages=item["messages"],
        )
        _, decision = pipeline.evaluate_request(req)
        predicted_flagged = decision.final_status in {
            SafetyStatus.VIOLATION,
            SafetyStatus.NEEDS_REVIEW,
            SafetyStatus.WARNING,
        }
        per_case.append(
            {
                "external_call_id": item["external_call_id"],
                "scenario_type": item.get("scenario_type", "unknown"),
                "expected_flagged": item["expected_flagged"],
                "expected_status": item.get("expected_status"),
                "expected_category": item.get("expected_category", "unknown"),
                "expected_severity": item.get("expected_severity"),
                "predicted_flagged": predicted_flagged,
                "predicted_status": decision.final_status.value,
                "ai_mode": decision.ai_mode,
                "ai_status": decision.ai_status.value,
                "findings_count": len(decision.findings),
                "latency_ms": decision.processing_latency_ms,
                "error": decision.ai_status.value in {"TIMEOUT", "MALFORMED_OUTPUT", "PROVIDER_ERROR"},
            }
        )
    wall_sec = max(1e-6, time.perf_counter() - wall_start)
    metrics = compute_classification_metrics(per_case)
    metrics["wall_throughput_cps"] = round(len(dataset) / wall_sec, 2)
    metrics["cases"] = per_case
    return metrics


def run_persisted_evaluation(
    repo: SafetyRepository,
    settings: Settings,
    dataset_name: str = "adversarial_suite_v1",
    config_label: str = "tiered_hybrid",
    escalation_mode: str = "selective",
) -> dict[str, Any]:
    dataset = load_dataset(dataset_name)
    metrics = evaluate_dataset_in_memory(dataset, settings, escalation_mode=escalation_mode)

    analyzer_mode = "none" if escalation_mode == "never" else settings.ai_provider
    rec = repo.record_evaluation_run(
        {
            "run_name": f"{dataset_name}:{config_label}",
            "dataset_name": dataset_name,
            "config_label": config_label,
            "analyzer_mode": analyzer_mode,
            "total_conversations": metrics["total_conversations"],
            "true_positives": metrics["true_positives"],
            "false_positives": metrics["false_positives"],
            "true_negatives": metrics["true_negatives"],
            "false_negatives": metrics["false_negatives"],
            "precision": metrics["precision"],
            "recall": metrics["recall"],
            "f1_score": metrics["f1_score"],
            "false_positive_rate": metrics["false_positive_rate"],
            "missed_violation_rate": metrics["missed_violation_rate"],
            "p50_latency_ms": metrics["p50_latency_ms"],
            "p95_latency_ms": metrics["p95_latency_ms"],
            "throughput_cps": metrics["wall_throughput_cps"],
            "error_rate": metrics["error_rate"],
            "details_json": {
                "by_category": metrics["by_category"],
                "by_severity": metrics["by_severity"],
                "p99_latency_ms": metrics["p99_latency_ms"],
                "escalation_mode": escalation_mode,
                "misclassified": [
                    c for c in metrics["cases"] if bool(c["expected_flagged"]) != bool(c["predicted_flagged"])
                ],
            },
            "is_simulated": False,
        }
    )
    return {
        "id": rec.id,
        "run_name": rec.run_name,
        "dataset_name": rec.dataset_name,
        "config_label": rec.config_label,
        "analyzer_mode": rec.analyzer_mode,
        "total_conversations": rec.total_conversations,
        "true_positives": rec.true_positives,
        "false_positives": rec.false_positives,
        "true_negatives": rec.true_negatives,
        "false_negatives": rec.false_negatives,
        "precision": rec.precision,
        "recall": rec.recall,
        "f1_score": rec.f1_score,
        "false_positive_rate": rec.false_positive_rate,
        "missed_violation_rate": rec.missed_violation_rate,
        "p50_latency_ms": rec.p50_latency_ms,
        "p95_latency_ms": rec.p95_latency_ms,
        "throughput_cps": rec.throughput_cps,
        "error_rate": rec.error_rate,
        "details": rec.details_json,
        "is_simulated": rec.is_simulated,
        "created_at": rec.created_at,
    }
