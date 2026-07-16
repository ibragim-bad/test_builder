#!/usr/bin/env python3
"""Diagnose and make configuration-only repairs for priority EV batch 02."""

from __future__ import annotations

import copy
import hashlib
import json
import re
from collections import Counter
from pathlib import Path
from typing import Any


RUN = Path(__file__).resolve().parents[1]
ARCHIVE = Path("/mnt/llm/home/vladimir/runs_0709/dart")
ARCHIVE_OUTPUT = (
    "tranche2/execution_validation/"
    "tranche2_full_row_specific_no_flutter179039_no_sass286_lc_100gb_validation_stdout_results.json"
)
ENV = 'export HOME=/workspace; export PUB_CACHE=/workspace/.pub-cache; export PATH="$PUB_CACHE/bin:$PATH"'


def read(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def write(path: Path, value: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def test_paths(command: str) -> list[str]:
    match = re.search(r"--reporter expanded (.+?)\) \|\| status=\$\?; exit \$status$", command)
    if not match:
        raise ValueError(f"unsupported archived test command: {command}")
    return match.group(1).split()


def evidence(log: str) -> list[str]:
    markers = (
        "Error:",
        "Some tests failed.",
        "All tests passed!",
        "No tests were found.",
        "not available on this platform",
        "Could not find",
        "No such file",
        "Exception",
    )
    return [line[:500] for line in log.splitlines() if any(marker in line for marker in markers)][-10:]


def local_flutter_config(subdir: str, paths: list[str]) -> tuple[list[str], str]:
    local_paths = " ".join(f"{subdir}/{path}" for path in paths)
    local_flutter = "../" * len(subdir.split("/")) + "bin/flutter"
    install = [
        f"{ENV}; cd /flutter && ./bin/flutter --suppress-analytics --version",
        f"{ENV}; cd /flutter/{subdir} && {local_flutter} --suppress-analytics pub get",
    ]
    command = (
        f"{ENV}; status=0; (cd /flutter && ./bin/flutter --suppress-analytics "
        f"test --no-color --reporter expanded {local_paths}) || status=$?; exit $status"
    )
    return install, command


def repair(source: dict[str, Any], archived: dict[str, Any]) -> tuple[dict[str, Any], dict[str, Any]]:
    task = copy.deepcopy(source)
    original = source["install_config"]
    command = original["test_cmd"]
    config = task["install_config"]
    patch_hash = hashlib.sha256(task["test_patch"].encode()).hexdigest()
    diagnosis: dict[str, Any] = {
        "instance_id": task["instance_id"],
        "repo": task["repo"],
        "priority": {
            "stars": task["star_snapshot"]["stars"],
            "canonical_repo": task["star_snapshot"]["canonical_repo"],
        },
        "archive_ev_output": ARCHIVE_OUTPUT,
        "historical_bucket_counts": {
            key: len(archived.get(key, []))
            for key in ("FAIL_TO_PASS", "FAIL_TO_FAIL", "PASS_TO_PASS", "PASS_TO_FAIL")
        },
        "evidence_before": evidence(archived.get("log_before", "")),
        "evidence_after": evidence(archived.get("log_after", "")),
        "test_patch_sha256_before": patch_hash,
        "allowed_fields_changed": ["install_config.log_parser"],
    }
    config["log_parser"] = "parse_log_dart_v3"
    config.pop("try_log_parser", None)

    if command.count("--reporter expanded") == 2:
        if task["instance_id"] == "flutter__flutter-176010":
            config["install"] = [
                f"{ENV}; cd /flutter && ./bin/flutter --suppress-analytics --version",
                f"{ENV}; cd /flutter/dev/a11y_assessments && ../../bin/flutter --suppress-analytics pub get",
                f"{ENV}; cd /flutter/packages/flutter && ../../bin/flutter --suppress-analytics pub get",
            ]
            config["test_cmd"] = (
                f"{ENV}; status=0; (cd /flutter/dev/a11y_assessments && ../../bin/flutter --suppress-analytics "
                "test --no-color --reporter expanded test/home_page_test.dart) || status=$?; "
                "(cd /flutter/packages/flutter && ../../bin/flutter --suppress-analytics test --no-color "
                "--reporter expanded test/widgets/title_test.dart) || status=$?; exit $status"
            )
        elif task["instance_id"] == "flutter__flutter-176579":
            config["install"] = [
                f"{ENV}; cd /flutter && ./bin/flutter --suppress-analytics --version",
                f"{ENV}; cd /flutter/dev/integration_tests/flutter_gallery && ../../../bin/flutter --suppress-analytics pub get",
                f"{ENV}; cd /flutter/packages/flutter && ../../bin/flutter --suppress-analytics pub get",
            ]
            config["test_cmd"] = (
                f"{ENV}; status=0; (cd /flutter/dev/integration_tests/flutter_gallery && ../../../bin/flutter "
                "--suppress-analytics test --no-color --reporter expanded test/demo/material/buttons_demo_test.dart) "
                "|| status=$?; (cd /flutter/packages/flutter && ../../bin/flutter --suppress-analytics test "
                "--no-color --reporter expanded test/material/text_button_test.dart) || status=$?; exit $status"
            )
        elif task["instance_id"] == "flutter__flutter-176974":
            config["install"] = [
                f"{ENV}; cd /flutter && ./bin/flutter --suppress-analytics --version",
                f"{ENV}; cd /flutter/engine/src/flutter/lib/web_ui && ../../../../../bin/cache/dart-sdk/bin/dart pub get",
                f"{ENV}; cd /flutter/packages/flutter && ../../bin/flutter --suppress-analytics pub get",
                "printf '%s\\n' '#!/bin/sh' 'exec /usr/bin/google-chrome --no-sandbox \"$@\"' > /workspace/chrome-no-sandbox && chmod +x /workspace/chrome-no-sandbox",
            ]
            config["test_cmd"] = (
                f"{ENV}; status=0; (cd /flutter/engine/src/flutter/lib/web_ui && "
                "CHROME_EXECUTABLE=/workspace/chrome-no-sandbox ../../../../../bin/cache/dart-sdk/bin/dart "
                "test --platform chrome --no-color --reporter expanded test/engine/semantics/semantics_test.dart) "
                "|| status=$?; (cd /flutter/packages/flutter && ../../bin/flutter --suppress-analytics test "
                "--no-color --reporter expanded test/semantics/semantics_update_test.dart) || status=$?; exit $status"
            )
        else:
            raise ValueError(f"unclassified two-package command for {task['instance_id']}")
        diagnosis["diagnosis"] = "Archived logs show base-image runtime mismatches in both original per-instance test packages."
        diagnosis["repair"] = "Keep both original test targets and use the checked-out Flutter/Dart SDKs for their respective packages."
        diagnosis["allowed_fields_changed"] += ["install_config.install", "install_config.test_cmd"]
        diagnosis["test_patch_sha256_after"] = hashlib.sha256(task["test_patch"].encode()).hexdigest()
        if diagnosis["test_patch_sha256_before"] != diagnosis["test_patch_sha256_after"]:
            raise AssertionError("repair changed test patch")
        return task, diagnosis

    paths = test_paths(command)
    if "packages/flutter && flutter" in command:
        install, fixed_command = local_flutter_config("packages/flutter", paths)
        config["install"] = install
        config["test_cmd"] = fixed_command
        diagnosis["diagnosis"] = "Archived baseline and patched logs compile framework code with a mismatched base-image Flutter/Dart UI pair."
        diagnosis["repair"] = "Use the checked-out Flutter SDK and exact patched test paths from repository root."
        diagnosis["allowed_fields_changed"] += ["install_config.install", "install_config.test_cmd"]
    elif "packages/flutter_tools" in command:
        diagnosis["diagnosis"] = "Archived expanded Dart output has empty buckets because no final parser was selected."
        diagnosis["repair"] = "Keep the EV-proven per-instance command and select parse_log_dart_v3."
    elif "engine/src/flutter/lib/web_ui" in command:
        config["install"] = [
            f"{ENV}; cd /flutter && ./bin/flutter --suppress-analytics --version",
            f"{ENV}; cd /flutter/engine/src/flutter/lib/web_ui && ../../../../../bin/cache/dart-sdk/bin/dart pub get",
            "printf '%s\\n' '#!/bin/sh' 'exec /usr/bin/google-chrome --no-sandbox \"$@\"' > /workspace/chrome-no-sandbox && chmod +x /workspace/chrome-no-sandbox",
        ]
        config["test_cmd"] = (
            f"{ENV}; status=0; (cd /flutter/engine/src/flutter/lib/web_ui && "
            "CHROME_EXECUTABLE=/workspace/chrome-no-sandbox ../../../../../bin/cache/dart-sdk/bin/dart "
            f"test --platform chrome --no-color --reporter expanded {' '.join(paths)}) || status=$?; exit $status"
        )
        diagnosis["diagnosis"] = "Archived web_ui logs use VM/default tooling and report JS interop incompatibilities."
        diagnosis["repair"] = "Use the checked-out Dart SDK and Chrome platform with a no-sandbox wrapper."
        diagnosis["allowed_fields_changed"] += ["install_config.install", "install_config.test_cmd"]
    elif "dev/a11y_assessments" in command:
        install, fixed_command = local_flutter_config("dev/a11y_assessments", paths)
        config["install"] = install
        config["test_cmd"] = fixed_command
        diagnosis["diagnosis"] = "Archived a11y test logs show framework API mismatches from the base-image Flutter binary."
        diagnosis["repair"] = "Use the checked-out Flutter SDK after fetching the a11y package dependencies."
        diagnosis["allowed_fields_changed"] += ["install_config.install", "install_config.test_cmd"]
    elif "dev/integration_tests/flutter_gallery" in command:
        install, fixed_command = local_flutter_config("dev/integration_tests/flutter_gallery", paths)
        config["install"] = install
        config["test_cmd"] = fixed_command
        diagnosis["diagnosis"] = "Archived gallery test logs show framework API mismatches from the base-image Flutter binary."
        diagnosis["repair"] = "Use the checked-out Flutter SDK after fetching the gallery package dependencies."
        diagnosis["allowed_fields_changed"] += ["install_config.install", "install_config.test_cmd"]
    else:
        raise ValueError(f"unclassified batch-02 command for {task['instance_id']}: {command}")

    diagnosis["test_patch_sha256_after"] = hashlib.sha256(task["test_patch"].encode()).hexdigest()
    if diagnosis["test_patch_sha256_before"] != diagnosis["test_patch_sha256_after"]:
        raise AssertionError("repair changed test patch")
    return task, diagnosis


def main() -> int:
    backlog = read(RUN / "input/repair_backlog_812.json")
    target = backlog[50:100]
    if len(target) != 50 or {row["repo"] for row in target} != {"flutter/flutter"}:
        raise RuntimeError("batch 02 must be the next 50 highest-priority Flutter rows")
    archived = {row["instance_id"]: row for row in read(ARCHIVE / ARCHIVE_OUTPUT)}
    repaired, diagnoses = [], []
    for source in target:
        ev = archived.get(source["instance_id"])
        if ev is None:
            raise RuntimeError(f"missing retained EV output for {source['instance_id']}")
        task, diagnosis = repair(source, ev)
        repaired.append(task)
        diagnoses.append(diagnosis)
    if len({task["instance_id"] for task in repaired}) != 50:
        raise RuntimeError("duplicate batch-02 IDs")
    if any(task["test_patch"] != source["test_patch"] for task, source in zip(repaired, target, strict=True)):
        raise RuntimeError("batch-02 test patch changed")
    write(RUN / "execution_validation/dart_funnel_batch02_repaired_input.json", repaired)
    with (RUN / "diagnoses/dart_funnel_batch02_diagnoses.jsonl").open("w", encoding="utf-8") as handle:
        for diagnosis in diagnoses:
            handle.write(json.dumps(diagnosis, ensure_ascii=False) + "\n")
    summary = {
        "batch": 2,
        "rows": len(repaired),
        "priority_order": "descending archived stars, canonical repo, instance_id",
        "repos": dict(Counter(task["repo"] for task in repaired)),
        "repair_kinds": dict(Counter(diagnosis["repair"] for diagnosis in diagnoses)),
        "test_patch_sha256_verified": True,
        "allowed_mutations_only": True,
    }
    write(RUN / "execution_validation/dart_funnel_batch02_repaired_input.summary.json", summary)
    print(json.dumps(summary, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
