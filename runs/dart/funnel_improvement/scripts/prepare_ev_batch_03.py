#!/usr/bin/env python3
"""Diagnose and prepare the third 50-row, star-prioritized Dart EV batch."""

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
ENV = 'export HOME=/workspace; export PUB_CACHE=/workspace/.pub-cache; export PATH="$PUB_CACHE/bin:$PATH"'


def read(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def write(path: Path, value: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def paths_from_command(command: str) -> list[str]:
    matches = re.findall(r"--reporter expanded (.+?)(?:\) \|\| status=\$\?|; exit \$status)", command)
    if len(matches) != 1:
        raise ValueError(f"expected one expanded reporter clause: {command}")
    return matches[0].split()


def evidence(log: str) -> list[str]:
    markers = ("Error:", "Some tests failed.", "All tests passed!", "No tests were found.", "Exception", "No such file")
    return [line[:500] for line in log.splitlines() if any(marker in line for marker in markers)][-10:]


def local_flutter_install(subdirs: list[str]) -> list[str]:
    items = [f"{ENV}; cd /flutter && ./bin/flutter --suppress-analytics --version"]
    for subdir in subdirs:
        binary = "../" * len(subdir.split("/")) + "bin/flutter"
        items.append(f"{ENV}; cd /flutter/{subdir} && {binary} --suppress-analytics pub get")
    return items


def configure_flutter_framework(config: dict[str, Any], command: str) -> str:
    config["install"] = local_flutter_install(["packages/flutter"])
    config["test_cmd"] = command.replace(
        "(cd packages/flutter && flutter", "(cd /flutter/packages/flutter && ../../bin/flutter"
    )
    return "Use the checked-out Flutter SDK for the original framework test targets."


def configure_flutter_example(config: dict[str, Any], command: str) -> str:
    config["install"] = local_flutter_install(["examples/api"])
    config["test_cmd"] = command.replace(
        "(cd examples/api && flutter", "(cd /flutter/examples/api && ../../bin/flutter"
    )
    return "Use the checked-out Flutter SDK for the original examples/api test targets."


def configure_web_ui(config: dict[str, Any], command: str) -> str:
    paths = paths_from_command(command)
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
    return "Use the checked-out Dart SDK with Chrome for web_ui browser tests."


def configure_two_package_flutter(config: dict[str, Any], command: str) -> str:
    config["install"] = local_flutter_install(["packages/flutter", "packages/flutter_test"])
    config["test_cmd"] = command.replace(
        "(cd packages/flutter && flutter", "(cd /flutter/packages/flutter && ../../bin/flutter"
    ).replace(
        "(cd packages/flutter_test && flutter", "(cd /flutter/packages/flutter_test && ../../bin/flutter"
    )
    return "Keep both original Flutter and flutter_test targets under the checked-out Flutter SDK."


def configure_web_and_engine(config: dict[str, Any]) -> str:
    config["install"] = [
        f"{ENV}; cd /flutter && ./bin/flutter --suppress-analytics --version",
        f"{ENV}; cd /flutter/engine/src/flutter/lib/web_ui && ../../../../../bin/cache/dart-sdk/bin/dart pub get",
        "printf '%s\\n' '#!/bin/sh' 'exec /usr/bin/google-chrome --no-sandbox \"$@\"' > /workspace/chrome-no-sandbox && chmod +x /workspace/chrome-no-sandbox",
    ]
    config["test_cmd"] = (
        f"{ENV}; status=0; (cd /flutter/engine/src/flutter/lib/web_ui && "
        "CHROME_EXECUTABLE=/workspace/chrome-no-sandbox ../../../../../bin/cache/dart-sdk/bin/dart "
        "test --platform chrome --no-color --reporter expanded test/ui/fragment_shader_test.dart) || status=$?; "
        "(cd /flutter && ./bin/cache/dart-sdk/bin/dart test --no-color --reporter expanded "
        "engine/src/flutter/testing/dart/fragment_shader_test.dart) || status=$?; exit $status"
    )
    return "Keep both original web and engine targets with their checked-out runtime paths."


def archive_output(row: dict[str, Any], cache: dict[str, dict[str, Any]]) -> tuple[dict[str, Any], str]:
    source = row["archive_ev_evidence"][0]["source"]
    if source not in cache:
        items = read(ARCHIVE / source)
        cache[source] = {
            item["instance_id"]: item
            for item in items
            if item.get("instance_id")
        }
    result = cache[source].get(row["instance_id"])
    if result is None:
        raise RuntimeError(f"missing archived EV row {row['instance_id']} in {source}")
    return result, source


def repair(source: dict[str, Any], archived: dict[str, Any], archived_source: str) -> tuple[dict[str, Any], dict[str, Any]]:
    task = copy.deepcopy(source)
    config = task["install_config"]
    command = config["test_cmd"]
    patch_hash = hashlib.sha256(task["test_patch"].encode()).hexdigest()
    diagnosis: dict[str, Any] = {
        "instance_id": task["instance_id"],
        "repo": task["repo"],
        "priority": {"stars": task["star_snapshot"]["stars"], "canonical_repo": task["star_snapshot"]["canonical_repo"]},
        "archive_ev_output": archived_source,
        "historical_bucket_counts": {key: len(archived.get(key, [])) for key in ("FAIL_TO_PASS", "FAIL_TO_FAIL", "PASS_TO_PASS", "PASS_TO_FAIL")},
        "evidence_before": evidence(archived.get("log_before", "")),
        "evidence_after": evidence(archived.get("log_after", "")),
        "test_patch_sha256_before": patch_hash,
        "allowed_fields_changed": ["install_config.log_parser"],
    }
    config["log_parser"] = "parse_log_dart_v3"
    config.pop("try_log_parser", None)

    if task["instance_id"] in {"flutter__flutter-178744", "flutter__flutter-178817", "flutter__flutter-179100"}:
        repair_text = configure_two_package_flutter(config, command)
    elif task["instance_id"] == "flutter__flutter-179760":
        repair_text = configure_web_and_engine(config)
    elif "packages/flutter && flutter" in command:
        repair_text = configure_flutter_framework(config, command)
    elif "examples/api && flutter" in command:
        repair_text = configure_flutter_example(config, command)
    elif "engine/src/flutter/lib/web_ui" in command:
        repair_text = configure_web_ui(config, command)
    else:
        repair_text = "Preserve the archived per-instance command and select the committed Dart v3 parser."

    diagnosis["diagnosis"] = (
        "Retained output has no selected final parser; Flutter runtime mismatches are repaired only where the logs and command identify a checked-out SDK requirement."
    )
    diagnosis["repair"] = repair_text
    if repair_text.startswith("Use the") or repair_text.startswith("Keep both"):
        diagnosis["allowed_fields_changed"] += ["install_config.install", "install_config.test_cmd"]
    diagnosis["test_patch_sha256_after"] = hashlib.sha256(task["test_patch"].encode()).hexdigest()
    if diagnosis["test_patch_sha256_before"] != diagnosis["test_patch_sha256_after"]:
        raise AssertionError("repair changed test patch")
    return task, diagnosis


def main() -> int:
    target = read(RUN / "input/repair_backlog_812.json")[100:150]
    if len(target) != 50:
        raise RuntimeError("batch 03 requires the next 50 priority rows")
    cache: dict[str, dict[str, Any]] = {}
    repaired, diagnoses = [], []
    for source in target:
        archived, source_path = archive_output(source, cache)
        task, diagnosis = repair(source, archived, source_path)
        repaired.append(task)
        diagnoses.append(diagnosis)
    if len({task["instance_id"] for task in repaired}) != 50:
        raise RuntimeError("duplicate batch-03 IDs")
    if any(task["test_patch"] != source["test_patch"] for task, source in zip(repaired, target, strict=True)):
        raise RuntimeError("batch-03 test patch changed")
    write(RUN / "execution_validation/dart_funnel_batch03_repaired_input.json", repaired)
    with (RUN / "diagnoses/dart_funnel_batch03_diagnoses.jsonl").open("w", encoding="utf-8") as handle:
        for diagnosis in diagnoses:
            handle.write(json.dumps(diagnosis, ensure_ascii=False) + "\n")
    summary = {
        "batch": 3,
        "rows": len(repaired),
        "priority_order": "descending archived stars, canonical repo, instance_id",
        "repos": dict(Counter(task["repo"] for task in repaired)),
        "repair_kinds": dict(Counter(diagnosis["repair"] for diagnosis in diagnoses)),
        "archive_sources": sorted(cache),
        "test_patch_sha256_verified": True,
        "allowed_mutations_only": True,
    }
    write(RUN / "execution_validation/dart_funnel_batch03_repaired_input.summary.json", summary)
    print(json.dumps(summary, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
