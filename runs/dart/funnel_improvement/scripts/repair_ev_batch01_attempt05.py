#!/usr/bin/env python3
"""Prepare the final evidence-supported EV retry for batch 01."""

from __future__ import annotations

import copy
import hashlib
import json
import re
from pathlib import Path
from typing import Any


RUN = Path(__file__).resolve().parents[1]
ENV = 'export HOME=/workspace; export PUB_CACHE=/workspace/.pub-cache; export PATH="$PUB_CACHE/bin:$PATH"'
UNREPAIRED = {
    "flutter__flutter-172328": "Both baseline and patched runs pass; there is no failing test for an allowed configuration repair to convert.",
    "flutter__flutter-172326": "Both baseline and patched runs pass; there is no failing test for an allowed configuration repair to convert.",
    "flutter__flutter-174003": "Both runs retain the same create_test.dart setUpAll ProcessException without identifying an installable executable or an allowed test-command correction.",
    "flutter__flutter-171646": "Both runs retain ambient golden-image failures after the patch; changing test assets, golden files, or source is prohibited and no command-only fix is evidenced.",
}


def read(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def duplicate_single_test_argument(command: str) -> str:
    match = re.search(r"(--reporter expanded )([^\s;)]+)(\) \|\| status=\$\?)", command)
    if not match:
        raise RuntimeError(f"cannot locate one test argument in command: {command}")
    return command[: match.start(2)] + f"{match.group(2)} {match.group(2)}" + command[match.end(2) :]


def main() -> int:
    tasks = read(RUN / "execution_validation/dart_funnel_batch01_attempt04_repaired_input.json")
    results = {row["instance_id"]: row for row in read(RUN / "execution_validation/batch01_attempt04_stdout.json")}
    strict_ids = {
        row["instance_id"]
        for row in read(RUN / "execution_validation/batch01_attempt04_accepted_strict.json")
    }
    retry, diagnoses, unrepaired = [], [], []
    for source in tasks:
        iid = source["instance_id"]
        if iid in strict_ids:
            # A strict pass is immutable evidence; never re-run it with a new
            # configuration just to improve another row's parser behavior.
            continue
        result = results[iid]
        if iid in UNREPAIRED:
            unrepaired.append({
                "instance_id": iid,
                "operation_id": "94f74264-3d92ed4e-270903e8-65dd7bb6",
                "bucket_counts": {key: len(result.get(key, [])) for key in ("FAIL_TO_PASS", "FAIL_TO_FAIL", "PASS_TO_PASS", "PASS_TO_FAIL")},
                "reason": UNREPAIRED[iid],
                "queue_action": "removed_from_repair_queue",
            })
            continue
        before, after = result.get("log_before", ""), result.get("log_after", "")
        desired_transition = "Some tests failed." in before and "All tests passed!" in after
        origin_failure = "fatal: Not a valid object name origin/master" in before
        web_ui = "engine/src/flutter/lib/web_ui" in source["install_config"]["test_cmd"]
        command = source["install_config"]["test_cmd"]
        match = re.search(r"--reporter expanded (.+?)\) \|\| status=\$\?", command)
        test_args = match.group(1).split() if match else []
        if desired_transition and not origin_failure and not web_ui and len(test_args) != 1:
            unrepaired.append({
                "instance_id": iid,
                "operation_id": "94f74264-3d92ed4e-270903e8-65dd7bb6",
                "bucket_counts": {key: len(result.get(key, [])) for key in ("FAIL_TO_PASS", "FAIL_TO_FAIL", "PASS_TO_PASS", "PASS_TO_FAIL")},
                "reason": "The multi-file command already supplies absolute paths, yet v3 does not retain the patched failing test names. The retained output supplies no further install_config or test_cmd correction without changing the test scope.",
                "queue_action": "removed_from_repair_queue",
            })
            continue
        if not (desired_transition or origin_failure or web_ui):
            raise RuntimeError(f"no supported retry classification for {iid}")
        task = copy.deepcopy(source)
        before_patch = hashlib.sha256(task["test_patch"].encode()).hexdigest()
        command = task["install_config"]["test_cmd"]
        changes: list[str] = []
        if web_ui:
            # dart test treats the absolute supplied web-ui test as a load-only
            # target; its own relative notation discovers browser tests.
            command = command.replace("/flutter/engine/src/flutter/lib/web_ui/test/", "test/")
            changes.append("install_config.test_cmd (restore repository-relative web-ui test arguments)")
        else:
            command = duplicate_single_test_argument(command)
            changes.append("install_config.test_cmd (same test file supplied twice to retain a file-qualified expanded reporter line)")
        if origin_failure:
            command = command.replace(
                f"{ENV}; status=0",
                f"{ENV}; git -C /flutter update-ref refs/remotes/origin/master HEAD; status=0",
                1,
            )
            changes.append("install_config.test_cmd (create origin/master remote ref after image-builder Git cleanup)")
        task["install_config"]["test_cmd"] = command
        after_patch = hashlib.sha256(task["test_patch"].encode()).hexdigest()
        if before_patch != after_patch:
            raise AssertionError("test patch changed")
        retry.append(task)
        diagnoses.append({
            "instance_id": iid,
            "attempt": 5,
            "previous_operation_id": "94f74264-3d92ed4e-270903e8-65dd7bb6",
            "previous_bucket_counts": {key: len(result.get(key, [])) for key in ("FAIL_TO_PASS", "FAIL_TO_FAIL", "PASS_TO_PASS", "PASS_TO_FAIL")},
            "evidence": (
                "The baseline log contains failures while the patched log says All tests passed, but v3 emitted no FAIL_TO_PASS for a single-file reporter run."
                if desired_transition else
                "The image-builder reset Git refs after install and the test command reports origin/master missing."
                if origin_failure else
                "The absolute web-ui test argument compiled but reported No tests were found in both baseline and patched runs."
            ),
            "allowed_fields_changed": changes,
            "test_patch_sha256_before": before_patch,
            "test_patch_sha256_after": after_patch,
        })
    if len(retry) != 31 or len(unrepaired) != 6:
        raise RuntimeError(f"unexpected retry partition: retry={len(retry)} unrepaired={len(unrepaired)}")
    (RUN / "execution_validation/dart_funnel_batch01_attempt05_repaired_input.json").write_text(
        json.dumps(retry, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    (RUN / "diagnoses/dart_funnel_batch01_unrepaired_attempt04.json").write_text(
        json.dumps(unrepaired, indent=2) + "\n", encoding="utf-8"
    )
    with (RUN / "diagnoses/dart_funnel_batch01_attempt05_diagnoses.jsonl").open("w", encoding="utf-8") as handle:
        for item in diagnoses:
            handle.write(json.dumps(item, ensure_ascii=False) + "\n")
    print(json.dumps({"retry_rows": len(retry), "unrepaired_rows": len(unrepaired)}, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
