"""CLI evaluator comparing detector configurations on ground-truth adversarial datasets."""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from datasets.generator import save_datasets  # noqa: E402
from voiceguard.config import Settings  # noqa: E402
from voiceguard.services.eval_runner import evaluate_dataset_in_memory, load_dataset  # noqa: E402


def run_comparison() -> dict[str, object]:
    save_datasets(ROOT)
    adv = load_dataset("adversarial_suite_v1")
    syn = load_dataset("synthetic_sample_100")
    settings = Settings()

    configs = [
        ("deterministic_only", "never"),
        ("tiered_hybrid_selective", "selective"),
        ("full_ai_always", "always"),
    ]
    report: dict[str, object] = {"adversarial_suite_v1": {}, "synthetic_sample_100": {}}

    for ds_name, ds in [("adversarial_suite_v1", adv), ("synthetic_sample_100", syn)]:
        ds_results = {}
        for label, mode in configs:
            res = evaluate_dataset_in_memory(ds, settings, escalation_mode=mode)
            ds_results[label] = {k: v for k, v in res.items() if k != "cases"}
        report[ds_name] = ds_results
    return report


if __name__ == "__main__":
    summary = run_comparison()
    print(json.dumps(summary, indent=2))
