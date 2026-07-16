#!/usr/bin/env python3
"""Check every rendered batch-01 Dockerfile against the repaired task input."""

from __future__ import annotations

import json
from pathlib import Path


RUN = Path(__file__).resolve().parents[1]


def main() -> int:
    tasks = json.loads((RUN / "execution_validation/dart_funnel_batch01_repaired_input.json").read_text())
    rendered = RUN / "execution_validation/rendered_batch01"
    checks = []
    for task in tasks:
        path = rendered / f"{task['instance_id']}.Dockerfile"
        text = path.read_text(encoding="utf-8") if path.exists() else ""
        config = task["install_config"]
        rendered_command = json.dumps(config["test_cmd"])[1:-1].replace("&", "\\u0026")
        checks.append(
            {
                "instance_id": task["instance_id"],
                "dockerfile": str(path),
                "exists": path.exists(),
                "versioned_base_present": "dart_base:v2026-07-02-dart-rebench" in text,
                "parser_present_in_task_comment": '"log_parser": "parse_log_dart_v3"' in text,
                "test_command_present": rendered_command in text,
                "test_patch_sha256": task["test_patch_sha256"],
            }
        )
    failed = [item for item in checks if not all(item[key] for key in ("exists", "versioned_base_present", "parser_present_in_task_comment", "test_command_present"))]
    result = {"batch": 1, "expected": len(tasks), "rendered": len(list(rendered.glob("*.Dockerfile"))), "checked": len(checks), "failed": failed, "ok": not failed and len(checks) == 50}
    output = RUN / "execution_validation/rendered_batch01.audit.json"
    output.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    if not result["ok"]:
        raise SystemExit(f"render audit failed: {failed[:3]}")
    print(json.dumps({"batch": 1, "checked": len(checks), "ok": True}))


if __name__ == "__main__":
    main()
