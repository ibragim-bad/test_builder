#!/usr/bin/env python3
"""Materialize strict, SWAN-resolved Dart inputs for the paired Qwen runs."""

from __future__ import annotations

import json
import sys
from collections import Counter
from pathlib import Path


RUN_DIR = Path(__file__).resolve().parent
FUNNEL = RUN_DIR.parent
sys.path.insert(0, "/root/test_builder")

from lib.annotation_pipeline import problem_statement_with_interfaces, write_json_atomic  # noqa: E402


def main() -> None:
    decisions = json.loads((FUNNEL / "swan_validation/dart_funnel_repair_swan_final_resolved.json").read_text())
    published = json.loads((FUNNEL / "final/dart_funnel_repair_camera_ready.json").read_text())
    tasks = [decision["task"] for decision in decisions]
    published_by_id = {row["instance_id"]: row for row in published}
    if len(tasks) != 95 or len({task["instance_id"] for task in tasks}) != 95:
        raise ValueError("Expected 95 unique resolved SWAN tasks")
    if {task["instance_id"] for task in tasks} != set(published_by_id):
        raise ValueError("Final public rows do not exactly cover resolved SWAN IDs")

    baseline, interfaced = [], []
    counts: Counter[str] = Counter()
    for task in tasks:
        instance_id = task["instance_id"]
        if task.get("interface_validation_status") != "ok":
            raise ValueError(f"Unvalidated interface: {instance_id}")
        if not task.get("FAIL_TO_PASS") or task.get("PASS_TO_FAIL"):
            raise ValueError(f"Non-strict task: {instance_id}")
        if task["test_patch"] != published_by_id[instance_id]["test_patch"]:
            raise ValueError(f"Test patch mismatch: {instance_id}")
        if task["problem_statement"] != published_by_id[instance_id]["problem_statement"]:
            raise ValueError(f"Problem statement mismatch: {instance_id}")
        baseline.append(dict(task))
        augmented, concat = problem_statement_with_interfaces(task)
        counts[f"interface_source:{concat['interface_source']}"] += 1
        if concat["has_interface"]:
            if not augmented.endswith("\n") or "### Interfaces\n\n" not in augmented:
                raise ValueError(f"Invalid interface materialization: {instance_id}")
            item = dict(task)
            item["problem_statement_original"] = task["problem_statement"]
            item["problem_statement"] = augmented
            item["problem_statement_interface_concat"] = concat
            interfaced.append(item)
            counts["interfaced_rows"] += 1
        else:
            counts["non_interface_rows"] += 1

    baseline.sort(key=lambda row: row["instance_id"])
    interfaced.sort(key=lambda row: row["instance_id"])
    if any("problem_statement_original" in row for row in baseline):
        raise ValueError("Baseline must retain only original statements")
    if any(not row["problem_statement_interface_concat"]["has_interface"] for row in interfaced):
        raise ValueError("Interface subset contains a sentinel or empty block")
    if any(row["problem_statement_original"] == row["problem_statement"] for row in interfaced):
        raise ValueError("Interface subset contains an unchanged statement")

    non_path = RUN_DIR / "dart_funnel95_non_interfaced.json"
    interface_path = RUN_DIR / f"dart_funnel{len(interfaced)}_interfaced.json"
    write_json_atomic(non_path, baseline)
    write_json_atomic(interface_path, interfaced)
    write_json_atomic(RUN_DIR / "dart_funnel95_dataset_split.summary.json", {
        "source_resolved_decisions": "swan_validation/dart_funnel_repair_swan_final_resolved.json",
        "source_public_final": "final/dart_funnel_repair_camera_ready.json",
        "selected_status": "SWAN resolved",
        "non_interfaced_output": str(non_path),
        "non_interfaced_rows": len(baseline),
        "interfaced_output": str(interface_path),
        "interfaced_rows": len(interfaced),
        "excluded_swan_nonresolved_ids": sorted(
            row["instance_id"]
            for row in json.loads((FUNNEL / "swan_validation/dart_funnel_repair_swan_final_skipped.json").read_text())
        ),
        "interface_block_heading": "### Interfaces",
        "baseline_problem_statements_unchanged": True,
        "strict_bucket_contract_validated": True,
        "counts": dict(sorted(counts.items())),
    })
    print(json.dumps({"non_interfaced": len(baseline), "interfaced": len(interfaced)}, indent=2))


if __name__ == "__main__":
    main()
