#!/usr/bin/env python3
"""Prepare the exact final registry-missing image subset for a last rebuild."""

from __future__ import annotations

import json
from pathlib import Path


RUN = Path(__file__).resolve().parents[1]


def main() -> int:
    candidates = json.loads(
        (RUN / "instance_images/dart_funnel_repair_candidates_for_image_build.json").read_text(encoding="utf-8")
    )
    check = json.loads(
        (RUN / "instance_images/dart_funnel_repair_registry_check_attempt02.json").read_text(encoding="utf-8")
    )
    missing = {row["instance_id"] for row in check if row["http_status"] != 200 or not row["content_digest"]}
    expected = {"flutter__flutter-174369", "flutter__flutter-175654"}
    if missing != expected:
        raise RuntimeError(f"unexpected final missing set: {sorted(missing)}")
    rows = [row for row in candidates if row["instance_id"] in missing]
    if len(rows) != 2:
        raise RuntimeError("candidate subset coverage failed")
    output = RUN / "instance_images/dart_funnel_repair_final_missing_retry.json"
    output.write_text(json.dumps(rows, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(json.dumps({"rows": len(rows), "instance_ids": [row["instance_id"] for row in rows]}, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
