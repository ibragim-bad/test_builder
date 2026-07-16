#!/usr/bin/env python3
"""Verify each deterministic image Dockerfile matches its strict candidate."""

from __future__ import annotations

import json
from pathlib import Path


RUN = Path(__file__).resolve().parents[1]


def main() -> int:
    candidates = json.loads(
        (RUN / "instance_images/dart_funnel_repair_candidates_for_image_build.json").read_text(encoding="utf-8")
    )
    rendered = RUN / "instance_images/rendered_candidates"
    audited = []
    for task in candidates:
        iid = task["instance_id"]
        dockerfile = rendered / f"{iid}.Dockerfile"
        if not dockerfile.exists():
            raise RuntimeError(f"missing rendered Dockerfile: {iid}")
        text = dockerfile.read_text(encoding="utf-8")
        config = task["install_config"]
        base = config["base_image_name"]
        expected_from = f"swe-agent-envs/{base} AS base"
        checks = {
            "base_image": expected_from in text,
            "stage_name": f"AS {iid}" in text,
            "base_commit": task["base_commit"] in text,
            "repo_clone": f"https://github.com/{task['repo']}" in text,
            "all_install_commands": all(command in text for command in config.get("install", [])),
            "no_test_execution_during_build": config["test_cmd"] not in text,
        }
        if not all(checks.values()):
            raise RuntimeError(f"rendered Dockerfile audit failed for {iid}: {checks}")
        audited.append({"instance_id": iid, "dockerfile": str(dockerfile), "checks": checks})
    output = RUN / "instance_images/rendered_candidates.audit.json"
    output.write_text(json.dumps(audited, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"audited": len(audited), "all_checks_passed": True}, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
