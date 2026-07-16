#!/usr/bin/env python3
"""Collect the completed credential-corrected foreground EV run for batch 01."""

from __future__ import annotations

import json
import subprocess
from collections import Counter
from pathlib import Path
from typing import Any


RUN = Path(__file__).resolve().parents[1]
ARTIFACTS = "//home/llm/tmp/ibragim-bad/rebench_v2_exec/swebench-dart_funnel_batch01_retry_credentials-ev-vladimir-dev-cpu-475c99a"
OPERATION_ID = "853a8ce-dcd2a9e8-270903e8-da9bf23"
YT = "/papyrax/.venv/bin/yt"


def read_table(name: str) -> list[dict[str, Any]]:
    result = subprocess.run([YT, "read-table", "--format", "json", "--as-json-list", f"{ARTIFACTS}/{name}"], text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    if result.returncode:
        raise RuntimeError(f"cannot read {name}: {result.stderr.strip()}")
    value = json.loads(result.stdout)
    if not isinstance(value, list):
        raise RuntimeError(f"{name} is not a list")
    return value


def main() -> int:
    stdout, stderr = read_table("stdout"), read_table("stderr")
    output = RUN / "execution_validation"
    output.mkdir(exist_ok=True)
    (output / "batch01_attempt02_stdout.json").write_text(json.dumps(stdout, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    (output / "batch01_attempt02_stderr.json").write_text(json.dumps(stderr, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    required = ("FAIL_TO_PASS", "FAIL_TO_FAIL", "PASS_TO_PASS", "PASS_TO_FAIL")
    rows_with_buckets = [row for row in stdout if all(key in row for key in required)]
    accepted = [row for row in rows_with_buckets if row.get("FAIL_TO_PASS") and not row.get("PASS_TO_FAIL")]
    rejected = [row for row in stdout if row not in accepted]
    (output / "batch01_attempt02_accepted_strict.json").write_text(json.dumps(accepted, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    (output / "batch01_attempt02_rejected.json").write_text(json.dumps(rejected, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    summary = {
        "batch": 1,
        "attempt": 2,
        "operation_id": OPERATION_ID,
        "artifacts": ARTIFACTS,
        "terminal_state": "completed",
        "stdout_rows": len(stdout),
        "stderr_rows": len(stderr),
        "rows_with_bucket_fields": len(rows_with_buckets),
        "accepted_strict_rows": len(accepted),
        "accepted_instance_ids": [row.get("instance_id") for row in accepted],
        "rejected_instance_ids": [row.get("instance_id") for row in rejected],
        "bucket_totals": {key: sum(len(row.get(key, [])) for row in rows_with_buckets) for key in required},
        "pass_to_fail_instance_ids": [row.get("instance_id") for row in stdout if row.get("PASS_TO_FAIL")],
        "stderr_field_keys": dict(sorted(Counter(key for row in stderr for key in row).items())),
    }
    (output / "batch01_attempt02.summary.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"stdout_rows": len(stdout), "accepted": len(accepted), "pass_to_fail": len(summary["pass_to_fail_instance_ids"])}, sort_keys=True))


if __name__ == "__main__":
    main()
