#!/usr/bin/env python3
"""Download a SWAN table and classify each unresolved row with evidence."""

from __future__ import annotations

import argparse
import json
import subprocess
from collections import Counter
from pathlib import Path
from typing import Any


YT = "/papyrax/.venv/bin/yt"


def classify(row: dict[str, Any]) -> tuple[str, dict[str, Any]]:
    expected = set((row.get("expected") or {}).get("PASSED") or [])
    actual = set((row.get("test_results") or {}).get("PASSED") or [])
    missing = sorted(expected - actual)
    if row.get("resolved") is True:
        return "resolved", {"missing_expected": []}
    if not row.get("test_results"):
        return "swan_job_error", {"missing_expected": sorted(expected), "test_log_present": bool(row.get("test_log"))}
    if not actual:
        return "parser_no_passes", {"missing_expected": missing, "test_log_present": bool(row.get("test_log"))}
    if expected and not (expected & actual):
        return "parser_or_name_mismatch", {"missing_expected": missing, "actual_passes": sorted(actual)}
    return "missing_expected_passes", {"missing_expected": missing, "actual_passes": sorted(actual)}


def write(path: Path, value: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--table", required=True)
    parser.add_argument("--tasks", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--summary-output", required=True, type=Path)
    parser.add_argument("--failures-output", required=True, type=Path)
    args = parser.parse_args()
    tasks = json.loads(args.tasks.read_text(encoding="utf-8"))
    task_ids = {row["instance_id"] for row in tasks}
    result = subprocess.run(
        [YT, "read-table", "--format", "json", "--as-json-list", args.table],
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
    )
    if result.returncode:
        raise RuntimeError(result.stderr.strip())
    rows = json.loads(result.stdout)
    ids = [row.get("instance_id") for row in rows]
    if len(rows) != len(tasks) or set(ids) != task_ids or len(set(ids)) != len(ids):
        raise RuntimeError("SWAN identity coverage failed")
    diagnoses = []
    for row in rows:
        status, evidence = classify(row)
        diagnoses.append({"instance_id": row["instance_id"], "repo": row.get("repo"), "classification": status, **evidence})
    failures = [row for row in diagnoses if row["classification"] != "resolved"]
    summary = {
        "table": args.table,
        "rows": len(rows),
        "status_counts": dict(sorted(Counter(row["classification"] for row in diagnoses).items())),
        "resolved": len(rows) - len(failures),
        "unresolved": len(failures),
        "unresolved_ids": [row["instance_id"] for row in failures],
    }
    write(args.output, rows)
    write(args.summary_output, summary)
    write(args.failures_output, failures)
    print(json.dumps(summary, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
