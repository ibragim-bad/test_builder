#!/usr/bin/env python3
"""Compile the threshold-crossing strict-EV Dart repair set with provenance.

This intentionally has two outputs: a clean task list for image/SWAN work and
an evidence ledger that keeps the exact EV buckets and operation provenance.
The clean list is derived from the archived task, with only the strict-EV
``install_config`` substituted; repository test patches are never rewritten.
"""

from __future__ import annotations

import copy
import hashlib
import json
from collections import Counter
from pathlib import Path
from typing import Any


RUN = Path(__file__).resolve().parents[1]
FINAL = Path("/root/test_builder/runs/dart/final/dart_rebench_camera_ready.json")
BUCKETS = ("FAIL_TO_PASS", "FAIL_TO_FAIL", "PASS_TO_PASS", "PASS_TO_FAIL")

# The task input for an attempt is the only allowed source of its configuration.
ATTEMPTS = (
    {
        "batch": 1,
        "attempt": "attempt03_100gb",
        "tasks": "dart_funnel_batch01_repaired_input.json",
        "accepted": "batch01_attempt03_100gb_accepted_strict.json",
        "summary": "batch01_attempt03_100gb.summary.json",
    },
    {
        "batch": 1,
        "attempt": "attempt04",
        "tasks": "dart_funnel_batch01_attempt04_repaired_input.json",
        "accepted": "batch01_attempt04_accepted_strict.json",
        "summary": "batch01_attempt04.summary.json",
    },
    {
        "batch": 1,
        "attempt": "attempt06_parser_recovery",
        "tasks": "dart_funnel_batch01_attempt06_parser_recovery_input.json",
        "accepted": "batch01_attempt06_accepted_strict.json",
        "summary": "batch01_attempt06.summary.json",
    },
    {
        "batch": 2,
        "attempt": "attempt01",
        "tasks": "dart_funnel_batch02_repaired_input.json",
        "accepted": "batch02_attempt01_accepted_strict.json",
        "summary": "batch02_attempt01.summary.json",
    },
    {
        "batch": 3,
        "attempt": "attempt01",
        "tasks": "dart_funnel_batch03_repaired_input.json",
        "accepted": "batch03_attempt01_accepted_strict.json",
        "summary": "batch03_attempt01.summary.json",
    },
)


def read(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def write(path: Path, value: Any) -> None:
    path.write_text(json.dumps(value, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def sha256(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def main() -> int:
    backlog = read(RUN / "input/repair_backlog_812.json")
    priority = {row["instance_id"]: index for index, row in enumerate(backlog)}
    backlog_by_id = {row["instance_id"]: row for row in backlog}
    if len(priority) != 812:
        raise RuntimeError("backlog must contain 812 unique IDs")

    final_ids = {row["instance_id"] for row in read(FINAL)}
    accepted: dict[str, tuple[dict[str, Any], dict[str, Any], dict[str, Any]]] = {}
    counts: Counter[int] = Counter()
    for spec in ATTEMPTS:
        tasks = {row["instance_id"]: row for row in read(RUN / "execution_validation" / spec["tasks"])}
        result_rows = read(RUN / "execution_validation" / spec["accepted"])
        summary = read(RUN / "execution_validation" / spec["summary"])
        if len(result_rows) != summary["accepted_strict_rows"]:
            raise RuntimeError(f"accepted count mismatch for {spec['attempt']}")
        for result in result_rows:
            iid = result["instance_id"]
            if iid in accepted:
                raise RuntimeError(f"strict ID repeated across attempts: {iid}")
            if iid not in tasks or iid not in backlog_by_id:
                raise RuntimeError(f"strict row lacks task/backlog source: {iid}")
            if iid in final_ids:
                raise RuntimeError(f"strict row overlaps existing final artifact: {iid}")
            if not result.get("FAIL_TO_PASS") or result.get("PASS_TO_FAIL"):
                raise RuntimeError(f"non-strict result supplied for {iid}")
            task = tasks[iid]
            source = backlog_by_id[iid]
            if task["test_patch"] != source["test_patch"]:
                raise RuntimeError(f"attempt task changed test patch: {iid}")
            if result["install_config"] != task["install_config"]:
                raise RuntimeError(f"EV result config differs from attempted task: {iid}")
            if result["install_config"].get("log_parser") != "parse_log_dart_v3":
                raise RuntimeError(f"strict result lacks Dart v3 parser: {iid}")
            accepted[iid] = (spec, task, result)
            counts[spec["batch"]] += 1

    if len(accepted) != 118 or dict(counts) != {1: 42, 2: 44, 3: 32}:
        raise RuntimeError(f"unexpected strict threshold composition: {len(accepted)} {dict(counts)}")

    candidates: list[dict[str, Any]] = []
    ledger: list[dict[str, Any]] = []
    for iid in sorted(accepted, key=priority.__getitem__):
        spec, task, result = accepted[iid]
        source = backlog_by_id[iid]
        candidate = copy.deepcopy(source)
        candidate["install_config"] = copy.deepcopy(result["install_config"])
        candidate.pop("test_patch_sha256", None)
        if sha256(candidate["test_patch"]) != sha256(source["test_patch"]):
            raise RuntimeError(f"candidate test patch hash differs: {iid}")
        candidates.append(candidate)

        summary = read(RUN / "execution_validation" / spec["summary"])
        ledger.append(
            {
                "instance_id": iid,
                "repo": candidate["repo"],
                "stars": candidate["star_snapshot"]["stars"],
                "canonical_repo": candidate["star_snapshot"]["canonical_repo"],
                "priority_index": priority[iid],
                "test_patch_sha256": sha256(candidate["test_patch"]),
                "install_config": candidate["install_config"],
                "selected_parser": candidate["install_config"]["log_parser"],
                "buckets": {bucket: result[bucket] for bucket in BUCKETS},
                "strict_ev_provenance": {
                    "batch": spec["batch"],
                    "attempt": spec["attempt"],
                    "operation_id": summary["operation_id"],
                    "artifacts": summary["artifacts"],
                    "strict_rule": summary["strict_rule"],
                    "archive_ev_evidence": source["archive_ev_evidence"],
                },
            }
        )

    summary = {
        "candidate_rows": len(candidates),
        "strict_ev_rows": len(ledger),
        "threshold": 100,
        "threshold_overflow_retained": len(ledger) - 100,
        "batch_counts": {str(batch): counts[batch] for batch in sorted(counts)},
        "priority_order": "descending archived stars, canonical repo, instance_id",
        "final_artifact_overlap": [],
        "strict_rule": "FAIL_TO_PASS must be non-empty and PASS_TO_FAIL must be empty",
        "test_patch_sha256_verified": True,
        "selected_parser": "parse_log_dart_v3",
    }
    out = RUN / "execution_validation"
    write(out / "dart_funnel_strict_repaired_threshold_118.json", candidates)
    write(out / "dart_funnel_strict_repaired_threshold_118.ev_provenance.json", ledger)
    write(out / "strict_ev_threshold.summary.json", summary)
    # This is a small status ledger, deliberately without logs or task text.
    write(out / "strict_ev_passes_so_far.json", ledger)
    print(json.dumps(summary, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
