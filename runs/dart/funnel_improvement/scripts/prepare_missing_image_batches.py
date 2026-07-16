#!/usr/bin/env python3
"""Split only registry-missing candidate images into rate-safe rebuild batches."""

from __future__ import annotations

import json
from pathlib import Path


RUN = Path(__file__).resolve().parents[1]
BATCH_SIZE = 10


def main() -> int:
    source = json.loads(
        (RUN / "instance_images/dart_funnel_repair_candidates_for_image_build.json").read_text(encoding="utf-8")
    )
    check = json.loads(
        (RUN / "instance_images/dart_funnel_repair_registry_check_attempt01.json").read_text(encoding="utf-8")
    )
    missing_ids = {row["instance_id"] for row in check if row["http_status"] != 200 or not row["content_digest"]}
    missing = [row for row in source if row["instance_id"] in missing_ids]
    if len(missing) != len(missing_ids) or len(missing) != 91:
        raise RuntimeError("expected the 91 exact registry-missing candidates")
    output = RUN / "instance_images/build_retry_inputs"
    output.mkdir(parents=True, exist_ok=True)
    batches = []
    for index in range(0, len(missing), BATCH_SIZE):
        rows = missing[index : index + BATCH_SIZE]
        filename = f"dart_funnel_repair_missing_batch_{index // BATCH_SIZE + 1:02d}.json"
        (output / filename).write_text(json.dumps(rows, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        batches.append({"batch": index // BATCH_SIZE + 1, "file": filename, "rows": len(rows), "instance_ids": [r["instance_id"] for r in rows]})
    manifest = {
        "reason": "attempt01 registry-login HTTP 503; rebuild only manifest-missing images",
        "source_registry_check": "instance_images/dart_funnel_repair_registry_check_attempt01.json",
        "batch_size": BATCH_SIZE,
        "missing_rows": len(missing),
        "batches": batches,
    }
    (output / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"missing": len(missing), "batches": len(batches), "batch_size": BATCH_SIZE}, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
