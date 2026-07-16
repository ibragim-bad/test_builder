#!/usr/bin/env python3
"""Diagnose and make allowed configuration-only repairs for EV batch 01."""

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
OUTPUT = "tranche2/execution_validation/tranche2_full_row_specific_no_flutter179039_no_sass286_lc_100gb_validation_stdout_results.json"
ENV = 'export HOME=/workspace; export PUB_CACHE=/workspace/.pub-cache; export PATH="$PUB_CACHE/bin:$PATH"'


def read_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def write_json(path: Path, value: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def diagnostic_lines(value: str) -> list[str]:
    kept: list[str] = []
    for line in value.splitlines():
        if any(token in line for token in ("Error:", "Some tests failed", "All tests passed", "Could not find", "No such file", "not available on this platform")):
            kept.append(line[:500])
    return kept[:8]


def paths_from_command(command: str) -> list[str]:
    match = re.search(r"--reporter expanded (.+?)\) \|\| status=\$\?; exit \$status$", command)
    if not match:
        raise ValueError(f"unsupported archived command: {command}")
    return match.group(1).split()


def repair(row: dict[str, Any], ev: dict[str, Any]) -> tuple[dict[str, Any], dict[str, Any]]:
    """Return a config-only repair supported by this row's retained output."""
    changed = copy.deepcopy(row)
    original = copy.deepcopy(row["install_config"])
    config = changed["install_config"]
    command = original["test_cmd"]
    paths = paths_from_command(command)
    before, after = ev.get("log_before", ""), ev.get("log_after", "")
    diagnosis: dict[str, Any] = {
        "instance_id": row["instance_id"],
        "repo": row["repo"],
        "priority": {"stars": row["star_snapshot"]["stars"], "canonical_repo": row["star_snapshot"]["canonical_repo"]},
        "archive_ev_output": OUTPUT,
        "historical_bucket_counts": {key: len(ev.get(key, [])) for key in ("FAIL_TO_PASS", "FAIL_TO_FAIL", "PASS_TO_PASS", "PASS_TO_FAIL")},
        "evidence_before": diagnostic_lines(before),
        "evidence_after": diagnostic_lines(after),
        "test_patch_sha256_before": hashlib.sha256(row["test_patch"].encode()).hexdigest(),
        "allowed_fields_changed": [],
    }
    # The retained EV configuration did not select a final parser.  Every
    # command uses expanded Dart/Flutter lines, which both audited systems
    # parse with v3, so selecting it is a configuration-only repair.
    config["log_parser"] = "parse_log_dart_v3"
    config.pop("try_log_parser", None)
    diagnosis["allowed_fields_changed"].append("install_config.log_parser")

    if "packages/flutter && flutter" in command:
        # The output compiles framework sources against the base image's Dart
        # UI libraries and reports API/ABI mismatches.  Use the checked-out
        # Flutter SDK so the repo commit's engine artifacts are selected.
        local_paths = " ".join(f"packages/flutter/{path}" for path in paths)
        config["install"] = [
            f"{ENV}; cd /flutter && ./bin/flutter --suppress-analytics --version",
            f"{ENV}; cd /flutter/packages/flutter && ../../bin/flutter --suppress-analytics pub get",
        ]
        config["test_cmd"] = f"{ENV}; status=0; (cd /flutter && ./bin/flutter --suppress-analytics test --no-color --reporter expanded {local_paths}) || status=$?; exit $status"
        diagnosis["diagnosis"] = "Framework compilation uses the base-image Flutter/Dart UI pair rather than the checked-out Flutter revision; retained logs show incompatible SemanticsFlags and required-parameter API errors before and after the patch."
        diagnosis["repair"] = "Use the repository-local ./bin/flutter for dependency setup and the exact patched test files; select parse_log_dart_v3."
        diagnosis["allowed_fields_changed"] += ["install_config.install", "install_config.test_cmd"]
    elif "packages/flutter_tools" in command:
        # Most retained after-patch logs are already successful, but all have
        # empty buckets because a parser was not selected.  Keep their
        # per-instance test command exactly as EV-proven and only select v3.
        diagnosis["diagnosis"] = "The retained expanded test output contains Dart v3-compatible progress lines (and for many rows an after-patch 'All tests passed!') but the historical row has empty buckets with no selected final parser."
        diagnosis["repair"] = "Keep the archived per-instance command unchanged and select parse_log_dart_v3."
    elif "engine/src/flutter/lib/web_ui" in command:
        # These tests import JS interop libraries and their retained logs show
        # VM execution.  A Chrome platform and repo-local Dart SDK address the
        # observed platform mismatch without changing test files.
        config["install"] = [
            f"{ENV}; cd /flutter && ./bin/flutter --suppress-analytics --version",
            f"{ENV}; cd /flutter/engine/src/flutter/lib/web_ui && ../../../../../bin/cache/dart-sdk/bin/dart pub get",
        ]
        config["test_cmd"] = f"{ENV}; status=0; (cd /flutter/engine/src/flutter/lib/web_ui && ../../../../../bin/cache/dart-sdk/bin/dart test --platform chrome --no-color --reporter expanded {' '.join(paths)}) || status=$?; exit $status"
        diagnosis["diagnosis"] = "The retained logs report dart:js_interop unavailable on the VM, while these web_ui tests require a browser platform."
        diagnosis["repair"] = "Run the same patched test files with the checked-out Flutter SDK's Dart and --platform chrome; select parse_log_dart_v3."
        diagnosis["allowed_fields_changed"] += ["install_config.install", "install_config.test_cmd"]
    else:
        raise ValueError(f"unclassified batch row {row['instance_id']}")
    diagnosis["test_patch_sha256_after"] = hashlib.sha256(changed["test_patch"].encode()).hexdigest()
    if diagnosis["test_patch_sha256_before"] != diagnosis["test_patch_sha256_after"]:
        raise AssertionError("repair changed test_patch")
    return changed, diagnosis


def main() -> int:
    target = read_json(RUN / "input/repair_backlog_812.json")[:50]
    if len(target) != 50 or {row["repo"] for row in target} != {"flutter/flutter"}:
        raise RuntimeError("batch 01 must be the 50 highest-priority Flutter rows")
    outputs = {row.get("instance_id"): row for row in read_json(ARCHIVE / OUTPUT)}
    repaired, diagnoses = [], []
    for row in target:
        ev = outputs.get(row["instance_id"])
        if ev is None:
            raise RuntimeError(f"missing retained EV output for {row['instance_id']}")
        fixed, diagnosis = repair(row, ev)
        repaired.append(fixed)
        diagnoses.append(diagnosis)
    if any(row["test_patch"] != source["test_patch"] for row, source in zip(repaired, target)):
        raise RuntimeError("test patch changed")
    if len({row["instance_id"] for row in repaired}) != 50:
        raise RuntimeError("duplicate instance id in batch 01")
    write_json(RUN / "execution_validation/dart_funnel_batch01_repaired_input.json", repaired)
    diagnoses_path = RUN / "diagnoses/dart_funnel_batch01_diagnoses.jsonl"
    diagnoses_path.parent.mkdir(parents=True, exist_ok=True)
    with diagnoses_path.open("w", encoding="utf-8") as handle:
        for item in diagnoses:
            handle.write(json.dumps(item, ensure_ascii=False) + "\n")
    summary = {
        "batch": 1,
        "rows": len(repaired),
        "priority_order": "descending archived stars, canonical repo, instance_id",
        "repos": dict(Counter(row["repo"] for row in repaired)),
        "repair_kinds": dict(Counter(diagnosis["repair"] for diagnosis in diagnoses)),
        "test_patch_sha256_verified": True,
        "allowed_mutations_only": True,
    }
    write_json(RUN / "execution_validation/dart_funnel_batch01_repaired_input.summary.json", summary)
    print(json.dumps(summary, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
