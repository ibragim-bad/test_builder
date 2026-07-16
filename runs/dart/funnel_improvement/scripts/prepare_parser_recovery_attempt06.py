#!/usr/bin/env python3
"""Select batch-01 rows that the committed Dart parser repair can recover."""

from __future__ import annotations

import copy
import hashlib
import json
from pathlib import Path

from lib.agent.swe_constants import TestStatus
from lib.agent.swe_log_parsers import parse_log_dart_v3


RUN = Path(__file__).resolve().parents[1]
PARSER_COMMIT = "e460bc1e1b39e0dd154d553534046012aece631b"
SOURCE_OPERATION = "14659f49-c9f378a7-270903e8-ae6a15bc"


def read(path: Path):
    return json.loads(path.read_text(encoding="utf-8"))


def buckets(before: dict[str, str], after: dict[str, str]) -> dict[str, list[str]]:
    result = {
        "FAIL_TO_PASS": [],
        "FAIL_TO_FAIL": [],
        "PASS_TO_PASS": [],
        "PASS_TO_FAIL": [],
    }
    for name, status in after.items():
        if status == TestStatus.PASSED.value:
            if before.get(name) == TestStatus.PASSED.value:
                result["PASS_TO_PASS"].append(name)
            elif before.get(name) in {
                None,
                TestStatus.FAILED.value,
                TestStatus.ERROR.value,
            }:
                result["FAIL_TO_PASS"].append(name)
        elif status == TestStatus.FAILED.value:
            if before.get(name) == TestStatus.PASSED.value:
                result["PASS_TO_FAIL"].append(name)
            elif before.get(name) in {None, TestStatus.FAILED.value, TestStatus.ERROR.value}:
                result["FAIL_TO_FAIL"].append(name)
    return {key: sorted(value) for key, value in result.items()}


def main() -> int:
    tasks = read(RUN / "execution_validation/dart_funnel_batch01_attempt05_repaired_input.json")
    results = {
        row["instance_id"]: row
        for row in read(RUN / "execution_validation/batch01_attempt05_stdout.json")
    }
    selected, audit = [], []
    for source in tasks:
        instance_id = source["instance_id"]
        result = results.get(instance_id)
        source_patch_hash = hashlib.sha256(source["test_patch"].encode()).hexdigest()
        if result is None:
            audit.append(
                {
                    "instance_id": instance_id,
                    "selected": False,
                    "reason": "not_committed_after_controlled_slow_tail_completion",
                    "test_patch_sha256": source_patch_hash,
                }
            )
            continue
        parsed_before = parse_log_dart_v3(result["log_before"])
        parsed_after = parse_log_dart_v3(result["log_after"])
        derived_buckets = buckets(parsed_before, parsed_after)
        strict = bool(derived_buckets["FAIL_TO_PASS"]) and not derived_buckets["PASS_TO_FAIL"]
        audit.append(
            {
                "instance_id": instance_id,
                "selected": strict,
                "test_patch_sha256": source_patch_hash,
                "parsed_before": parsed_before,
                "parsed_after": parsed_after,
                "derived_buckets": derived_buckets,
                "reason": (
                    "automatic v3 parser replay predicts strict buckets"
                    if strict
                    else "no automatic FAIL_TO_PASS transition in retained logs"
                ),
            }
        )
        if strict:
            task = copy.deepcopy(source)
            if hashlib.sha256(task["test_patch"].encode()).hexdigest() != source_patch_hash:
                raise AssertionError("test patch changed while selecting parser recovery")
            selected.append(task)

    if len(tasks) != 31 or len(selected) != 29:
        raise RuntimeError(f"unexpected parser-recovery selection: tasks={len(tasks)} selected={len(selected)}")
    if len({task["instance_id"] for task in selected}) != len(selected):
        raise RuntimeError("duplicate parser-recovery instance IDs")

    output = RUN / "execution_validation/dart_funnel_batch01_attempt06_parser_recovery_input.json"
    output.write_text(json.dumps(selected, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    provenance = {
        "source_operation": SOURCE_OPERATION,
        "source_stdout": "execution_validation/batch01_attempt05_stdout.json",
        "parser_name": "parse_log_dart_v3",
        "parser_commit": PARSER_COMMIT,
        "selected_rows": len(selected),
        "excluded_rows": len(tasks) - len(selected),
        "strict_rule": "FAIL_TO_PASS must be non-empty and PASS_TO_FAIL must be empty",
        "rows": audit,
    }
    (RUN / "execution_validation/batch01_attempt06_parser_recovery_preflight.json").write_text(
        json.dumps(provenance, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    print(json.dumps({"selected": len(selected), "excluded": len(tasks) - len(selected)}, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
