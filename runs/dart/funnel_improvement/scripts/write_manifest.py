#!/usr/bin/env python3
"""Write a compact integrity manifest for stable Dart funnel artifacts only."""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
FILES = [
    "execution_validation/dart_funnel_strict_repaired_threshold_118.json",
    "execution_validation/dart_funnel_strict_repaired_threshold_118.ev_provenance.json",
    "instance_images/dart_funnel_repair_registry_check.json",
    "swan_validation/dart_funnel_repair_swan_final.summary.json",
    "swan_validation/dart_funnel_repair_swan_final_resolved.json",
    "swan_validation/dart_funnel_repair_swan_final_skipped.json",
    "camera_ready/dart_funnel_repair_license_evidence.json",
    "camera_ready/dart_funnel_repair_public_schema_validation.json",
    "final/dart_funnel_repair_camera_ready.json",
    "final/dart_funnel_repair_camera_ready.summary.json",
    "swe_agent_runs/dart_funnel95_non_interfaced.json",
    "swe_agent_runs/dart_funnel7_interfaced.json",
    "swe_agent_runs/dart_funnel95_dataset_split.summary.json",
    "swe_agent_runs/qwen_launches.json",
    "swe_agent_runs/results/dart_funnel95_non_interfaced_qwen3_6_27b.collected.jsonl",
    "swe_agent_runs/results/dart_funnel7_interfaced_qwen3_6_27b.collected.jsonl",
    "swe_agent_runs/results/dart_funnel7_interface_comparison.json",
    "swe_agent_runs/results/summary.json",
]


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main() -> None:
    artifacts = {}
    for relative in FILES:
        path = ROOT / relative
        if not path.is_file():
            raise FileNotFoundError(path)
        artifacts[relative] = {"sha256": sha256(path), "bytes": path.stat().st_size}
    manifest = {
        "run": "dart/funnel_improvement",
        "created_at_utc": datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z"),
        "stable_artifacts": artifacts,
        "intentionally_excluded_active_streams": ["swe_agent_runs/output/"],
    }
    (ROOT / "manifest.json").write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n")
    print(json.dumps({"stable_artifacts": len(artifacts), "excluded": manifest["intentionally_excluded_active_streams"]}, indent=2))


if __name__ == "__main__":
    main()
