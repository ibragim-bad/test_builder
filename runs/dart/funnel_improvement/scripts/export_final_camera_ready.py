#!/usr/bin/env python3
"""Export only SWAN-resolved Dart funnel rows in the public V2 shape."""

from __future__ import annotations

import copy
import json
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
PUBLIC_KEYS = {
    "base_commit", "created_at", "image_name", "instance_id", "interface", "language", "license",
    "patch", "pr_description", "problem_statement", "repo", "test_patch", "FAIL_TO_PASS",
    "PASS_TO_PASS", "install_config", "meta",
}


def write(path: Path, value) -> None:
    path.parent.mkdir(exist_ok=True)
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def public_row(decision: dict, license_evidence: dict) -> dict:
    task = decision["task"]
    instance_id = task["instance_id"]
    strict = decision["strict_ev"]
    config = task["install_config"]
    if task["FAIL_TO_PASS"] != strict["buckets"]["FAIL_TO_PASS"] or task["PASS_TO_PASS"] != strict["buckets"]["PASS_TO_PASS"]:
        raise ValueError(f"Bucket provenance mismatch: {instance_id}")
    row = {
        "base_commit": task["base_commit"],
        "created_at": task["created_at"],
        "image_name": task["image_name"],
        "instance_id": instance_id,
        "interface": task["interface"],
        "language": task["language"],
        "license": license_evidence[instance_id]["license"],
        "patch": task["patch"],
        "pr_description": task["pr_description"],
        "problem_statement": task["problem_statement"],
        "repo": task["repo"],
        "test_patch": task["test_patch"],
        "FAIL_TO_PASS": list(task["FAIL_TO_PASS"]),
        "PASS_TO_PASS": list(task["PASS_TO_PASS"]),
        "install_config": {
            "base_image_name": config.get("base_image_name"),
            "docker_specs": config.get("docker_specs"),
            "install": list(config.get("install") or []),
            "log_parser": config["log_parser"],
            "test_cmd": config["test_cmd"],
        },
        "meta": copy.deepcopy(task["meta"]),
    }
    if set(row) != PUBLIC_KEYS or not row["FAIL_TO_PASS"]:
        raise ValueError(f"Invalid public row: {instance_id}")
    if not all(row[key] for key in ("image_name", "license", "interface", "problem_statement", "test_patch")):
        raise ValueError(f"Empty required public field: {instance_id}")
    return row


def main() -> None:
    resolved = json.loads((ROOT / "swan_validation/dart_funnel_repair_swan_final_resolved.json").read_text())
    skipped = json.loads((ROOT / "swan_validation/dart_funnel_repair_swan_final_skipped.json").read_text())
    license_evidence = json.loads((ROOT / "camera_ready/dart_funnel_repair_license_evidence.json").read_text())
    existing_final = json.loads((ROOT.parent / "final/dart_rebench_camera_ready.json").read_text())
    original = {
        row["instance_id"]: row
        for row in json.loads((ROOT / "execution_validation/dart_funnel_strict_repaired_threshold_118.json").read_text())
    }
    rows = sorted((public_row(item, license_evidence) for item in resolved), key=lambda row: row["instance_id"])
    ids = {row["instance_id"] for row in rows}
    if len(rows) != 95 or len(ids) != len(rows) or set(license_evidence) != ids:
        raise ValueError("Resolved IDs, public rows, and license evidence differ")
    overlap = sorted(ids & {row["instance_id"] for row in existing_final})
    if overlap:
        raise ValueError(f"Standalone funnel export overlaps existing Dart final: {overlap}")
    for row in rows:
        source = original[row["instance_id"]]
        if row["problem_statement"] != source["problem_statement"] or row["test_patch"] != source["test_patch"]:
            raise ValueError(f"Source text or test patch changed for {row['instance_id']}")
        if row["install_config"]["log_parser"] != "parse_log_dart_v3":
            raise ValueError(f"Final parser mismatch for {row['instance_id']}")

    bucket_totals = Counter()
    for row in rows:
        bucket_totals["FAIL_TO_PASS"] += len(row["FAIL_TO_PASS"])
        bucket_totals["PASS_TO_PASS"] += len(row["PASS_TO_PASS"])
    summary = {
        "language_name": "dart",
        "language_display": "Dart",
        "run": "standalone_dart_funnel_repair",
        "rows": len(rows),
        "strict_ev_candidates": 118,
        "swan_resolved_rows": len(rows),
        "skipped_after_swan": len(skipped),
        "existing_dart_final_untouched_rows": len(existing_final),
        "overlap_with_existing_dart_final": overlap,
        "bucket_totals": dict(sorted(bucket_totals.items())),
        "license_counts": dict(sorted(Counter(row["license"] for row in rows).items())),
        "repo_counts": dict(sorted(Counter(row["repo"] for row in rows).items())),
        "selected_parser": "parse_log_dart_v3",
        "strict_ev_evidence": "execution_validation/dart_funnel_strict_repaired_threshold_118.ev_provenance.json",
        "registry_evidence": "instance_images/dart_funnel_repair_registry_check.json",
        "swan_evidence": "swan_validation/dart_funnel_repair_swan_final.summary.json",
        "license_evidence": "camera_ready/dart_funnel_repair_license_evidence.json",
        "skipped_evidence": "swan_validation/dart_funnel_repair_swan_final_skipped.json",
        "source_problem_statements_unchanged": True,
        "test_patches_byte_identical": True,
        "created_at_utc": datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z"),
    }
    provenance = {
        "selected_instance_ids": sorted(ids),
        "excluded_instance_ids": sorted(row["instance_id"] for row in skipped),
        "resolved_decisions": "swan_validation/dart_funnel_repair_swan_final_resolved.json",
        "skipped_decisions": "swan_validation/dart_funnel_repair_swan_final_skipped.json",
        "license_evidence": "camera_ready/dart_funnel_repair_license_evidence.json",
        "image_manifest_evidence": "instance_images/dart_funnel_repair_registry_check.json",
    }
    write(ROOT / "camera_ready/dart_funnel_repair_camera_ready.json", rows)
    write(ROOT / "camera_ready/dart_funnel_repair_camera_ready_skipped.json", skipped)
    write(ROOT / "camera_ready/dart_funnel_repair_camera_ready.provenance.json", provenance)
    write(ROOT / "final/dart_funnel_repair_camera_ready.json", rows)
    write(ROOT / "final/dart_funnel_repair_camera_ready.summary.json", summary)
    print(json.dumps({"rows": len(rows), "skipped": len(skipped), "existing_final_overlap": overlap}, indent=2))


if __name__ == "__main__":
    main()
