#!/usr/bin/env python3
"""Collect a completed EV operation and apply the strict bucket acceptance rule."""

from __future__ import annotations

import argparse
import json
import subprocess
from collections import Counter
from pathlib import Path
from typing import Any


YT = "/papyrax/.venv/bin/yt"
BUCKETS = ("FAIL_TO_PASS", "FAIL_TO_FAIL", "PASS_TO_PASS", "PASS_TO_FAIL")


def read_table(artifacts: str, name: str) -> list[dict[str, Any]]:
    result = subprocess.run(
        [YT, "read-table", "--format", "json", "--as-json-list", f"{artifacts}/{name}"],
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
    )
    if result.returncode:
        raise RuntimeError(f"cannot read {name}: {result.stderr.strip()}")
    value = json.loads(result.stdout)
    if not isinstance(value, list):
        raise RuntimeError(f"{name} is not a list")
    return value


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--artifacts", required=True)
    parser.add_argument("--operation-id", required=True)
    parser.add_argument("--tasks", required=True, type=Path)
    parser.add_argument("--output-prefix", required=True, type=Path)
    parser.add_argument("--batch", required=True, type=int)
    parser.add_argument("--attempt", required=True, type=int)
    parser.add_argument("--allow-missing", action="store_true", help="allow rows lost when a slow-tail operation is completed")
    parser.add_argument("--terminal-state", default="completed")
    args = parser.parse_args()

    tasks = json.loads(args.tasks.read_text(encoding="utf-8"))
    task_ids = {task["instance_id"] for task in tasks}
    stdout, stderr = read_table(args.artifacts, "stdout"), read_table(args.artifacts, "stderr")
    output = args.output_prefix.parent
    output.mkdir(parents=True, exist_ok=True)
    prefix = args.output_prefix.name
    (output / f"{prefix}_stdout.json").write_text(json.dumps(stdout, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    (output / f"{prefix}_stderr.json").write_text(json.dumps(stderr, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    ids = [row.get("instance_id") for row in stdout]
    unknown = sorted(set(ids) - task_ids)
    missing = sorted(task_ids - set(ids))
    duplicate_ids = sorted(identifier for identifier, count in Counter(ids).items() if count > 1)
    bucket_rows = [row for row in stdout if all(bucket in row for bucket in BUCKETS)]
    accepted = [row for row in bucket_rows if row["FAIL_TO_PASS"] and not row["PASS_TO_FAIL"]]
    rejected = [row for row in stdout if row not in accepted]
    (output / f"{prefix}_accepted_strict.json").write_text(json.dumps(accepted, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    (output / f"{prefix}_rejected.json").write_text(json.dumps(rejected, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    summary = {
        "batch": args.batch,
        "attempt": args.attempt,
        "operation_id": args.operation_id,
        "artifacts": args.artifacts,
        "terminal_state": args.terminal_state,
        "expected_rows": len(tasks),
        "stdout_rows": len(stdout),
        "stderr_rows": len(stderr),
        "unknown_instance_ids": unknown,
        "missing_instance_ids": missing,
        "duplicate_instance_ids": duplicate_ids,
        "rows_with_bucket_fields": len(bucket_rows),
        "accepted_strict_rows": len(accepted),
        "accepted_instance_ids": [row["instance_id"] for row in accepted],
        "rejected_instance_ids": [row.get("instance_id") for row in rejected],
        "bucket_totals": {bucket: sum(len(row.get(bucket, [])) for row in bucket_rows) for bucket in BUCKETS},
        "pass_to_fail_instance_ids": [row["instance_id"] for row in bucket_rows if row["PASS_TO_FAIL"]],
        "stderr_field_keys": dict(sorted(Counter(key for row in stderr for key in row).items())),
        "strict_rule": "FAIL_TO_PASS must be non-empty and PASS_TO_FAIL must be empty",
    }
    (output / f"{prefix}.summary.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    if unknown or duplicate_ids or (missing and not args.allow_missing) or (len(stdout) != len(tasks) and not args.allow_missing):
        raise RuntimeError("EV identity coverage failed; see collection summary")
    print(json.dumps({"accepted": len(accepted), "pass_to_fail": len(summary["pass_to_fail_instance_ids"]), "rows_with_buckets": len(bucket_rows)}, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
