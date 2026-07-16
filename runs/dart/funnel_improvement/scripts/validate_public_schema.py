#!/usr/bin/env python3
"""Validate the standalone Dart funnel export against public SWE-rebench-V2."""

from __future__ import annotations

import json
from pathlib import Path

from datasets import Dataset, load_dataset


ROOT = Path(__file__).resolve().parents[1]


def main() -> None:
    rows = json.loads((ROOT / "final/dart_funnel_repair_camera_ready.json").read_text())
    reference = load_dataset("nebius/SWE-rebench-V2", split="train")
    keys = set(rows[0]) if rows else set()
    reference_keys = set(reference.features)
    if any(set(row) != keys for row in rows):
        raise ValueError("Public rows do not share one key set")
    if keys != reference_keys:
        raise ValueError(f"Public schema differs: missing={reference_keys - keys}, extra={keys - reference_keys}")
    empty_f2p = [row["instance_id"] for row in rows if not row["FAIL_TO_PASS"]]
    if empty_f2p:
        raise ValueError(f"Rows with empty FAIL_TO_PASS: {empty_f2p}")
    Dataset.from_list(rows).cast(reference.features)
    report = {
        "rows": len(rows),
        "dataset_reference": "nebius/SWE-rebench-V2:train",
        "top_keys_match_ref": True,
        "cast_to_ref_features": "ok",
        "empty_FAIL_TO_PASS": empty_f2p,
        "has_public_PASS_TO_FAIL": sum("PASS_TO_FAIL" in row for row in rows),
        "has_public_FAIL_TO_FAIL": sum("FAIL_TO_FAIL" in row for row in rows),
        "unique_ids": len({row["instance_id"] for row in rows}) == len(rows),
    }
    path = ROOT / "camera_ready/dart_funnel_repair_public_schema_validation.json"
    path.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
