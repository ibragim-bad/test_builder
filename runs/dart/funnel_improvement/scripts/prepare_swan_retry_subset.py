#!/usr/bin/env python3
"""Create an identity-preserving SWAN rerun subset from unresolved evidence."""

from __future__ import annotations

import json
from pathlib import Path


RUN = Path(__file__).resolve().parents[1]


def main() -> int:
    tasks = json.loads((RUN / "swan_validation/dart_funnel_repair_swan_tasks.json").read_text(encoding="utf-8"))
    failures = json.loads((RUN / "swan_validation/dart_funnel_repair_swan_failures.json").read_text(encoding="utf-8"))
    failure_ids = {row["instance_id"] for row in failures}
    retry = [row for row in tasks if row["instance_id"] in failure_ids]
    if len(failure_ids) != len(failures) or len(retry) != len(failures) or len(retry) != 26:
        raise RuntimeError("unresolved SWAN identity coverage failed")
    if any(not row["FAIL_TO_PASS"] or "PASS_TO_FAIL" in row or "FAIL_TO_FAIL" in row for row in retry):
        raise RuntimeError("retry tasks must retain strict buckets only")
    output = RUN / "swan_validation/dart_funnel_repair_swan_retry1_tasks.json"
    output.write_text(json.dumps(retry, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(json.dumps({"rows": len(retry), "instance_ids": [row["instance_id"] for row in retry]}, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
