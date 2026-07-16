#!/usr/bin/env python3
"""Prepare deterministic candidate images and strict-bucket SWAN task copies."""

from __future__ import annotations

import copy
import json
from collections import Counter
from pathlib import Path
from typing import Any

from swan.evaluation.parsers import builtin_parsers
from swan.evaluation.utils import ansi_escape, group_by_status


RUN = Path(__file__).resolve().parents[1]
REGISTRY = "cr.eu-north1.nebius.cloud/e00e1t12ba6sp9r5xh/swe-agent-envs"
IMAGE_TAG = "v2026-07-15-dart-funnel-repair"
PARSER = "parse_log_dart_v3"
RESULT_FILES = (
    "batch01_attempt03_100gb_accepted_strict.json",
    "batch01_attempt04_accepted_strict.json",
    "batch01_attempt06_accepted_strict.json",
    "batch02_attempt01_accepted_strict.json",
    "batch03_attempt01_accepted_strict.json",
)


def read(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def write(path: Path, value: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def main() -> int:
    candidates = read(RUN / "execution_validation/dart_funnel_strict_repaired_threshold_118.json")
    ledger = read(RUN / "execution_validation/dart_funnel_strict_repaired_threshold_118.ev_provenance.json")
    ledger_by_id = {row["instance_id"]: row for row in ledger}
    if len(candidates) != 118 or len(ledger_by_id) != 118:
        raise RuntimeError("the complete 118-row strict threshold set is required")
    if set(row["instance_id"] for row in candidates) != set(ledger_by_id):
        raise RuntimeError("candidate/strict-ledger IDs differ")

    parser = builtin_parsers.get(PARSER)
    if parser is None:
        raise RuntimeError(f"SWAN parser unavailable: {PARSER}")
    results: dict[str, dict[str, Any]] = {}
    for filename in RESULT_FILES:
        for row in read(RUN / "execution_validation" / filename):
            iid = row["instance_id"]
            if iid in results:
                raise RuntimeError(f"duplicate strict EV result: {iid}")
            results[iid] = row
    if set(results) != set(ledger_by_id):
        raise RuntimeError("strict EV logs do not exactly cover candidate IDs")

    image_rows: list[dict[str, Any]] = []
    swan_rows: list[dict[str, Any]] = []
    parser_audit: list[dict[str, Any]] = []
    for candidate in candidates:
        iid = candidate["instance_id"]
        strict = ledger_by_id[iid]
        result = results[iid]
        if iid.lower() != iid:
            raise RuntimeError(f"image ID is not Docker-safe lowercase: {iid}")
        if candidate["install_config"] != result["install_config"]:
            raise RuntimeError(f"candidate config differs from strict EV config: {iid}")
        if candidate["install_config"].get("log_parser") != PARSER:
            raise RuntimeError(f"wrong selected parser for {iid}")
        buckets = strict["buckets"]
        if not buckets["FAIL_TO_PASS"] or buckets["PASS_TO_FAIL"]:
            raise RuntimeError(f"strict bucket rule failed: {iid}")

        parsed = group_by_status(parser(ansi_escape(result["log_after"]).replace("\r", "\n")))
        expected = set(buckets["FAIL_TO_PASS"]) | set(buckets["PASS_TO_PASS"])
        missing = sorted(expected - set(parsed["PASSED"]))
        failed_or_error = sorted(set(parsed["FAILED"]) | set(parsed["ERROR"]))
        audit = {
            "instance_id": iid,
            "status": "exact" if not missing else "missing_expected",
            "expected_passes": len(expected),
            "parsed_passes": len(parsed["PASSED"]),
            "missing_expected_passes": missing,
            "parsed_failures_or_errors": failed_or_error,
        }
        if missing:
            raise RuntimeError(f"SWAN parser audit misses strict EV test names for {iid}")
        parser_audit.append(audit)

        image = copy.deepcopy(candidate)
        image["image_name"] = f"{REGISTRY}/{iid}:{IMAGE_TAG}"
        image_rows.append(image)

        # SWAN receives no diagnostic/non-strict buckets.  It compares only
        # exact strict-EV expected passes from F2P and P2P.
        swan = copy.deepcopy(image)
        swan["FAIL_TO_PASS"] = list(buckets["FAIL_TO_PASS"])
        swan["PASS_TO_PASS"] = list(buckets["PASS_TO_PASS"])
        swan.pop("FAIL_TO_FAIL", None)
        swan.pop("PASS_TO_FAIL", None)
        swan["man_image_name"] = swan["image_name"]
        swan["install_config"]["log_parser"] = PARSER
        swan_rows.append(swan)

    if len({row["image_name"] for row in image_rows}) != len(image_rows):
        raise RuntimeError("candidate image names are not unique")
    if any(not row["FAIL_TO_PASS"] or "PASS_TO_FAIL" in row for row in swan_rows):
        raise RuntimeError("SWAN task has non-strict buckets")

    images = RUN / "instance_images"
    swan_dir = RUN / "swan_validation"
    smoke = [swan_rows[0]]
    write(images / "dart_funnel_repair_candidates_for_image_build.json", image_rows)
    write(
        images / "dart_funnel_repair_candidates_for_image_build.summary.json",
        {
            "rows": len(image_rows),
            "registry": REGISTRY,
            "tag": IMAGE_TAG,
            "image_names_unique": True,
            "base_images": sorted({row["install_config"]["base_image_name"] for row in image_rows}),
            "config_provenance": "exact strict-EV install_config per instance",
        },
    )
    write(swan_dir / "dart_funnel_repair_swan_tasks.json", swan_rows)
    write(
        swan_dir / "dart_funnel_repair_swan_tasks.summary.json",
        {
            "rows": len(swan_rows),
            "swan_parser": PARSER,
            "comparison_rule": "normalized_passed_subset(actual, expected)",
            "strict_bucket_fields": ["FAIL_TO_PASS", "PASS_TO_PASS"],
            "all_man_image_names_present": all(bool(row["man_image_name"]) for row in swan_rows),
            "empty_PASS_TO_FAIL": True,
        },
    )
    write(swan_dir / "dart_funnel_repair_swan_smoke_task.json", smoke)
    write(
        swan_dir / "dart_funnel_repair_swan_smoke_task.summary.json",
        {"rows": 1, "instance_id": smoke[0]["instance_id"], "selection": "highest-priority strict candidate"},
    )
    write(swan_dir / "dart_funnel_repair_parser_audit.json", parser_audit)
    write(
        swan_dir / "dart_funnel_repair_parser_audit.summary.json",
        {
            "rows": len(parser_audit),
            "status_counts": dict(Counter(row["status"] for row in parser_audit)),
            "parser": PARSER,
            "all_expected_strict_EV_passes_parse_as_passed": True,
        },
    )
    print(json.dumps({"images": len(image_rows), "swan": len(swan_rows), "smoke": smoke[0]["instance_id"]}, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
