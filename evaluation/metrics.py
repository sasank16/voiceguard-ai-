"""Evaluation metrics calculation (Precision, Recall, F1, FPR, Missed Violation Rate, Latency)."""

from __future__ import annotations

from collections import defaultdict
from typing import Any


def percentile(sorted_values: list[float], pct: float) -> float:
    if not sorted_values:
        return 0.0
    idx = (len(sorted_values) - 1) * (pct / 100.0)
    lo = int(idx)
    hi = min(lo + 1, len(sorted_values) - 1)
    frac = idx - lo
    return round(sorted_values[lo] * (1 - frac) + sorted_values[hi] * frac, 3)


def compute_classification_metrics(results: list[dict[str, Any]]) -> dict[str, Any]:
    tp = fp = tn = fn = 0
    errors = 0
    latencies: list[float] = []
    by_category: dict[str, dict[str, int]] = defaultdict(lambda: {"tp": 0, "fp": 0, "tn": 0, "fn": 0})
    by_severity: dict[str, dict[str, int]] = defaultdict(lambda: {"tp": 0, "fn": 0})

    for row in results:
        expected_flagged = bool(row["expected_flagged"])
        predicted_flagged = bool(row["predicted_flagged"])
        cat = str(row.get("expected_category") or "unknown")
        sev = str(row.get("expected_severity") or "NONE")
        latencies.append(float(row.get("latency_ms", 0.0)))
        if row.get("error"):
            errors += 1

        if expected_flagged and predicted_flagged:
            tp += 1
            by_category[cat]["tp"] += 1
            by_severity[sev]["tp"] += 1
        elif not expected_flagged and predicted_flagged:
            fp += 1
            by_category[cat]["fp"] += 1
        elif not expected_flagged and not predicted_flagged:
            tn += 1
            by_category[cat]["tn"] += 1
        else:
            fn += 1
            by_category[cat]["fn"] += 1
            by_severity[sev]["fn"] += 1

    precision = round(tp / (tp + fp), 4) if (tp + fp) > 0 else 0.0
    recall = round(tp / (tp + fn), 4) if (tp + fn) > 0 else 0.0
    f1 = round(2 * precision * recall / (precision + recall), 4) if (precision + recall) > 0 else 0.0
    fpr = round(fp / (fp + tn), 4) if (fp + tn) > 0 else 0.0
    mvr = round(fn / (tp + fn), 4) if (tp + fn) > 0 else 0.0

    sorted_lat = sorted(latencies)
    total_lat_sec = sum(sorted_lat) / 1000.0 if sorted_lat else 0.0

    category_summary = {}
    for cat, counts in by_category.items():
        c_tp, c_fp, c_fn = counts["tp"], counts["fp"], counts["fn"]
        c_prec = round(c_tp / (c_tp + c_fp), 4) if (c_tp + c_fp) > 0 else 0.0
        c_rec = round(c_tp / (c_tp + c_fn), 4) if (c_tp + c_fn) > 0 else 0.0
        category_summary[cat] = counts | {"precision": c_prec, "recall": c_rec}

    severity_summary = {}
    for sev, counts in by_severity.items():
        s_tp, s_fn = counts["tp"], counts["fn"]
        severity_summary[sev] = counts | {
            "recall": round(s_tp / (s_tp + s_fn), 4) if (s_tp + s_fn) > 0 else 0.0
        }

    return {
        "total_conversations": len(results),
        "true_positives": tp,
        "false_positives": fp,
        "true_negatives": tn,
        "false_negatives": fn,
        "precision": precision,
        "recall": recall,
        "f1_score": f1,
        "false_positive_rate": fpr,
        "missed_violation_rate": mvr,
        "p50_latency_ms": percentile(sorted_lat, 50),
        "p95_latency_ms": percentile(sorted_lat, 95),
        "p99_latency_ms": percentile(sorted_lat, 99),
        "throughput_cps": round(len(results) / total_lat_sec, 2) if total_lat_sec > 0 else 0.0,
        "error_rate": round(errors / len(results), 4) if results else 0.0,
        "by_category": category_summary,
        "by_severity": severity_summary,
    }
