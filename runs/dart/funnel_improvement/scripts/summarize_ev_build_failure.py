#!/usr/bin/env python3
"""Record evidence for a non-validation EV attempt without altering its tasks."""

from __future__ import annotations

import argparse
import json
from pathlib import Path


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--stdout", required=True)
    parser.add_argument("--output", required=True)
    parser.add_argument("--operation-id", required=True)
    args = parser.parse_args()
    rows = json.loads(Path(args.stdout).read_text(encoding="utf-8"))
    affected = []
    for row in rows:
        build_log = str(row.get("build_log", ""))
        if "no space left on device" in build_log.lower():
            affected.append({
                "instance_id": row.get("instance_id") or row.get("label"),
                "evidence": "build_log contains 'no space left on device' while committing an image layer",
            })
    result = {
        "operation_id": args.operation_id,
        "rows_examined": len(rows),
        "rows_with_storage_failure": len(affected),
        "affected": affected,
        "diagnosis": "The 48 GB execution-validator job/tmpfs capacity exhausted during image construction; no test bucket fields were emitted.",
        "allowed_follow_up": "Retry the unchanged task subset with the archived 100 GB Dart EV resource profile. No install_config or test_cmd mutation is supported or needed by this evidence.",
    }
    output = Path(args.output)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"rows_with_storage_failure": len(affected)}, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
