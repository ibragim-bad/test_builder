#!/usr/bin/env python3
"""Make evidence-backed, configuration-only retry repairs for batch 01."""

from __future__ import annotations

import copy
import hashlib
import json
import re
from pathlib import Path
from typing import Any


RUN = Path(__file__).resolve().parents[1]
ENV = 'export HOME=/workspace; export PUB_CACHE=/workspace/.pub-cache; export PATH="$PUB_CACHE/bin:$PATH"'
SPECIAL_FRAMEWORK_SOURCE = (
    'status=0; (cd packages/flutter && flutter --suppress-analytics test --no-color --reporter expanded '
    'test/cupertino/tab_test.dart test/material/app_test.dart test/widgets/framework_test.dart '
    'test/widgets/memory_allocations_test.dart test/widgets/navigator_restoration_test.dart '
    'test/widgets/tree_shape_test.dart) || status=$?; '
    '(flutter --suppress-analytics test --no-color --reporter expanded '
    'packages/flutter/test_release/widgets/memory_allocations_test.dart) || status=$?; exit $status'
)


def read(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def absolute_test_arguments(command: str, root: str) -> str:
    """Use absolute paths for the same test files so Dart v3 can identify them."""
    def replace(match: re.Match[str]) -> str:
        return f"{root}/test/{match.group(1)}"

    return re.sub(r"(?<![\w/])test/([^\s;)]+)", replace, command)


def repair_framework(task: dict[str, Any], result: dict[str, Any]) -> list[str]:
    config = task["install_config"]
    if task["instance_id"] == "flutter__flutter-173148":
        command = f"{ENV}; {SPECIAL_FRAMEWORK_SOURCE}"
        command = command.replace("cd packages/flutter && flutter", "cd /flutter && ./bin/flutter")
        command = command.replace("(flutter --suppress-analytics", "(cd /flutter && ./bin/flutter --suppress-analytics")
        config["test_cmd"] = absolute_test_arguments(command, "/flutter/packages/flutter").replace(
            "packages/flutter/test_release/", "/flutter/packages/flutter/test_release/"
        )
    else:
        config["test_cmd"] = config["test_cmd"].replace(
            "packages/flutter/test/", "/flutter/packages/flutter/test/"
        )
    changes = ["install_config.test_cmd"]
    if "fatal: Not a valid object name origin/master" in result.get("log_before", ""):
        config["install"].append(f"{ENV}; cd /flutter && git branch --force origin/master HEAD")
        changes.append("install_config.install")
    return changes


def repair_tools(task: dict[str, Any]) -> list[str]:
    task["install_config"]["test_cmd"] = absolute_test_arguments(
        task["install_config"]["test_cmd"], "/flutter/packages/flutter_tools"
    )
    return ["install_config.test_cmd"]


def repair_web_ui(task: dict[str, Any]) -> list[str]:
    config = task["install_config"]
    config["install"].append(
        "printf '%s\\n' '#!/bin/sh' 'exec /usr/bin/google-chrome --no-sandbox \"$@\"' "
        "> /workspace/chrome-no-sandbox && chmod +x /workspace/chrome-no-sandbox"
    )
    config["test_cmd"] = absolute_test_arguments(
        config["test_cmd"], "/flutter/engine/src/flutter/lib/web_ui"
    ).replace(
        "../../../../../bin/cache/dart-sdk/bin/dart test",
        "CHROME_EXECUTABLE=/workspace/chrome-no-sandbox ../../../../../bin/cache/dart-sdk/bin/dart test",
    )
    return ["install_config.install", "install_config.test_cmd"]


def main() -> int:
    tasks = read(RUN / "execution_validation/dart_funnel_batch01_repaired_input.json")
    results = {row["instance_id"]: row for row in read(RUN / "execution_validation/batch01_attempt03_100gb_stdout.json")}
    strict_ids = {
        row["instance_id"]
        for row in read(RUN / "execution_validation/batch01_attempt03_100gb_accepted_strict.json")
    }
    retry, diagnoses = [], []
    for source in tasks:
        if source["instance_id"] in strict_ids:
            continue
        task = copy.deepcopy(source)
        result = results[task["instance_id"]]
        original_patch = hashlib.sha256(task["test_patch"].encode()).hexdigest()
        command = task["install_config"]["test_cmd"]
        if "engine/src/flutter/lib/web_ui" in command:
            kind = "web_ui_chrome_root"
            evidence = "Both baseline and patched logs say Chrome cannot run as root without --no-sandbox."
            changed = repair_web_ui(task)
        elif "cd /flutter && ./bin/flutter" in command:
            kind = "framework_absolute_paths"
            evidence = "The v3 parser accepts absolute Dart test paths; these one-file Flutter commands emit unqualified test names, and some also report missing origin/master."
            changed = repair_framework(task, result)
        elif "packages/flutter_tools" in command:
            kind = "tools_absolute_paths"
            evidence = "The patched test run reaches expanded output but emits relative test paths, which v3 does not match."
            changed = repair_tools(task)
        else:
            raise RuntimeError(f"unclassified retry task {task['instance_id']}")
        if hashlib.sha256(task["test_patch"].encode()).hexdigest() != original_patch:
            raise AssertionError("test patch changed")
        retry.append(task)
        diagnoses.append({
            "instance_id": task["instance_id"],
            "attempt": 4,
            "previous_operation_id": "252148e4-dc56e8cd-270903e8-bd81bd41",
            "previous_bucket_counts": {key: len(result.get(key, [])) for key in ("FAIL_TO_PASS", "FAIL_TO_FAIL", "PASS_TO_PASS", "PASS_TO_FAIL")},
            "diagnosis": kind,
            "evidence": evidence,
            "allowed_fields_changed": changed,
            "test_patch_sha256_before": original_patch,
            "test_patch_sha256_after": hashlib.sha256(task["test_patch"].encode()).hexdigest(),
        })
    if len(retry) != 48 or len({task["instance_id"] for task in retry}) != 48:
        raise RuntimeError("batch 01 retry must contain exactly the 48 non-strict rows")
    output = RUN / "execution_validation/dart_funnel_batch01_attempt04_repaired_input.json"
    output.write_text(json.dumps(retry, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    with (RUN / "diagnoses/dart_funnel_batch01_attempt04_diagnoses.jsonl").open("w", encoding="utf-8") as handle:
        for item in diagnoses:
            handle.write(json.dumps(item, ensure_ascii=False) + "\n")
    print(json.dumps({"retry_rows": len(retry), "strict_rows_retained_unchanged": len(strict_ids)}, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
