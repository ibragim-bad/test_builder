#!/usr/bin/env python3
"""Audit rendered Dockerfiles against a repaired batch without changing tasks."""

from __future__ import annotations

import argparse
import json
from pathlib import Path


RUN = Path(__file__).resolve().parents[1]


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--tasks", required=True)
    parser.add_argument("--rendered", required=True)
    parser.add_argument("--output", required=True)
    args = parser.parse_args()
    tasks = json.loads(Path(args.tasks).read_text(encoding="utf-8"))
    rendered = Path(args.rendered)
    checks = []
    for task in tasks:
        path = rendered / f"{task['instance_id']}.Dockerfile"
        text = path.read_text(encoding="utf-8") if path.exists() else ""
        command = json.dumps(task["install_config"]["test_cmd"])[1:-1].replace("&", "\\u0026")
        checks.append({
            "instance_id": task["instance_id"],
            "dockerfile": str(path),
            "exists": path.exists(),
            "versioned_base_present": "dart_base:v2026-07-02-dart-rebench" in text,
            "parser_present_in_task_comment": '"log_parser": "parse_log_dart_v3"' in text,
            "test_command_present": command in text,
            "test_patch_sha256": task["test_patch_sha256"],
        })
    required = ("exists", "versioned_base_present", "parser_present_in_task_comment", "test_command_present")
    failed = [item for item in checks if not all(item[key] for key in required)]
    result = {
        "expected": len(tasks), "rendered": len(list(rendered.glob("*.Dockerfile"))),
        "checked": len(checks), "failed": failed,
        "ok": not failed and len(checks) == len(tasks),
    }
    output = Path(args.output)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    if not result["ok"]:
        raise SystemExit(f"render audit failed: {failed[:3]}")
    print(json.dumps({"checked": len(checks), "ok": True}, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
