"""Command-line interface for VoiceGuard AI."""

from __future__ import annotations

import argparse
import asyncio
import json

from datasets.generator import save_datasets
from evaluation.benchmark import run_all_benchmarks
from evaluation.run_sample import run_sample_end_to_end
from voiceguard.config import BASE_DIR


def main() -> None:
    parser = argparse.ArgumentParser(description="VoiceGuard AI CLI")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("evaluate-sample", help="Run self-contained end-to-end sample evaluation (<3 min).")
    sub.add_parser("benchmark", help="Run concurrency & latency load benchmarks.")
    sub.add_parser("generate-datasets", help="Regenerate synthetic and adversarial datasets.")

    args = parser.parse_args()
    if args.command == "evaluate-sample":
        report = asyncio.run(run_sample_end_to_end())
        print(json.dumps(report, indent=2, default=str))
    elif args.command == "benchmark":
        report = asyncio.run(run_all_benchmarks())
        print(json.dumps(report, indent=2, default=str))
    elif args.command == "generate-datasets":
        adv, syn = save_datasets(BASE_DIR)
        print(f"Generated datasets: {adv}, {syn}")


if __name__ == "__main__":
    main()
