#!/usr/bin/env python3
"""Compile the immutable strict-EV cohort into final SWAN decisions.

This deliberately makes no bucket or configuration changes.  A row can be
selected only if one of the recorded SWAN executions resolved the exact strict
task; the remaining rows retain their final retry evidence as explicit skips.
"""

from __future__ import annotations

import hashlib
import json
from collections import Counter
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
SWAN = ROOT / "swan_validation"
EV = ROOT / "execution_validation"

FULL_OP = "6c0717e9-62470cbc-270903e8-6351bed2"
RETRY1_OP = "f1dfb79c-a2c1a61a-270903e8-13d57b7d"
RETRY2_OP = "bd35817e-b2b5d164-270903e8-1e600ad5"


def read(path: Path):
    with path.open(encoding="utf-8") as handle:
        return json.load(handle)


def write(path: Path, value) -> None:
    with path.open("w", encoding="utf-8") as handle:
        json.dump(value, handle, indent=2, sort_keys=True)
        handle.write("\n")


def result_summary(result: dict) -> dict:
    expected = result["expected"]
    actual = result["test_results"]
    expected_passed = set(expected.get("PASSED", []))
    actual_passed = set(actual.get("PASSED", []))
    f2p = set(result["FAIL_TO_PASS"])
    return {
        "expected_passed_count": len(expected_passed),
        "actual_passed_count": len(actual_passed),
        "missing_expected_pass_count": len(expected_passed - actual_passed),
        "missing_fail_to_pass_count": len(f2p - actual_passed),
        "actual_failed_count": len(actual.get("FAILED", [])),
        "actual_error_count": len(actual.get("ERROR", [])),
        "actual_skipped_count": len(actual.get("SKIPPED", [])),
        "missing_expected_samples": sorted(expected_passed - actual_passed)[:5],
        "missing_fail_to_pass_samples": sorted(f2p - actual_passed)[:5],
        "actual_failure_samples": list(actual.get("FAILED", []))[:5],
        "actual_error_samples": list(actual.get("ERROR", []))[:5],
    }


def main() -> None:
    tasks = read(SWAN / "dart_funnel_repair_swan_tasks.json")
    strict = read(EV / "dart_funnel_strict_repaired_threshold_118.json")
    provenance = read(EV / "dart_funnel_strict_repaired_threshold_118.ev_provenance.json")
    full = read(SWAN / "dart_funnel_repair_swan_results.json")
    retry1 = read(SWAN / "dart_funnel_repair_swan_retry1_results.json")
    retry2 = read(SWAN / "dart_funnel_repair_swan_retry2_results.json")

    by_id = lambda rows: {row["instance_id"]: row for row in rows}
    tasks_by_id = by_id(tasks)
    strict_by_id = by_id(strict)
    provenance_by_id = by_id(provenance)
    full_by_id = by_id(full)
    retry1_by_id = by_id(retry1)
    retry2_by_id = by_id(retry2)
    ids = set(tasks_by_id)

    assert len(ids) == 118 == len(strict_by_id) == len(provenance_by_id)
    assert ids == set(full_by_id)
    assert set(retry1_by_id) <= ids and set(retry2_by_id) <= ids
    assert set(retry2_by_id) == {
        instance_id for instance_id, row in full_by_id.items() if not row["resolved"]
    } - {instance_id for instance_id, row in retry1_by_id.items() if row["resolved"]}

    resolved, skipped = [], []
    for instance_id in sorted(ids):
        task = tasks_by_id[instance_id]
        source = strict_by_id[instance_id]
        proof = provenance_by_id[instance_id]
        assert hashlib.sha256(task["test_patch"].encode()).hexdigest() == proof["test_patch_sha256"]
        assert task["install_config"] == proof["install_config"]
        assert task["FAIL_TO_PASS"] == proof["buckets"]["FAIL_TO_PASS"]
        assert task["PASS_TO_PASS"] == proof["buckets"]["PASS_TO_PASS"]
        assert task["test_patch"] == source["test_patch"]

        chosen = None
        if full_by_id[instance_id]["resolved"]:
            chosen = ("full", FULL_OP, full_by_id[instance_id])
        elif instance_id in retry1_by_id and retry1_by_id[instance_id]["resolved"]:
            chosen = ("retry1", RETRY1_OP, retry1_by_id[instance_id])

        if chosen:
            attempt, operation_id, result = chosen
            assert result["man_image_name"] == task["man_image_name"]
            assert result["install_config"] == task["install_config"]
            assert result["FAIL_TO_PASS"] == task["FAIL_TO_PASS"]
            resolved.append({
                "instance_id": instance_id,
                "repo": task["repo"],
                "strict_ev": {
                    "test_patch_sha256": proof["test_patch_sha256"],
                    "selected_parser": proof["selected_parser"],
                    "buckets": proof["buckets"],
                    "provenance": proof["strict_ev_provenance"],
                },
                "swan": {
                    "attempt": attempt,
                    "operation_id": operation_id,
                    "resolved": True,
                    "man_image_name": task["man_image_name"],
                    "parser": "parse_log_dart_v3",
                    "result_summary": result_summary(result),
                },
                "task": task,
            })
        else:
            assert instance_id in retry2_by_id and not retry2_by_id[instance_id]["resolved"]
            last = retry2_by_id[instance_id]
            assert last["man_image_name"] == task["man_image_name"]
            assert last["install_config"] == task["install_config"]
            assert last["FAIL_TO_PASS"] == task["FAIL_TO_PASS"]
            skipped.append({
                "instance_id": instance_id,
                "repo": task["repo"],
                "status": "skipped_after_swan",
                "reason": (
                    "The exact strict-EV configuration, test patch, image, and parser were retained. "
                    "Full SWAN and an unchanged retry completed without YT job failures; the final "
                    "Matterhorn-order retry (test patch with is_test_patch before gold patch) still "
                    "missed strict expected test identities. No allowed install_config or test_cmd "
                    "repair is supported by this evidence."
                ),
                "strict_ev": {
                    "test_patch_sha256": proof["test_patch_sha256"],
                    "selected_parser": proof["selected_parser"],
                    "buckets": proof["buckets"],
                    "provenance": proof["strict_ev_provenance"],
                },
                "swan_attempts": [
                    {"attempt": "full", "operation_id": FULL_OP, "result_summary": result_summary(full_by_id[instance_id])},
                    {"attempt": "retry1", "operation_id": RETRY1_OP, "result_summary": result_summary(retry1_by_id[instance_id])},
                    {"attempt": "retry2_matterhorn_order", "operation_id": RETRY2_OP, "result_summary": result_summary(last)},
                ],
                "man_image_name": task["man_image_name"],
                "parser": "parse_log_dart_v3",
            })

    assert len(resolved) == 95 and len(skipped) == 23
    assert {r["instance_id"] for r in resolved}.isdisjoint(r["instance_id"] for r in skipped)
    assert {r["instance_id"] for r in resolved} | {r["instance_id"] for r in skipped} == ids
    write(SWAN / "dart_funnel_repair_swan_final_resolved.json", resolved)
    write(SWAN / "dart_funnel_repair_swan_final_skipped.json", skipped)
    write(SWAN / "dart_funnel_repair_swan_final.summary.json", {
        "strict_ev_candidates": len(ids),
        "swan_resolved": len(resolved),
        "skipped_after_swan": len(skipped),
        "resolved_by_attempt": dict(Counter(row["swan"]["attempt"] for row in resolved)),
        "operations": {"full": FULL_OP, "retry1": RETRY1_OP, "retry2_matterhorn_order": RETRY2_OP},
        "final_parser": "parse_log_dart_v3",
        "all_candidate_images_verified": True,
        "exact_partition_validated": True,
    })


if __name__ == "__main__":
    main()
