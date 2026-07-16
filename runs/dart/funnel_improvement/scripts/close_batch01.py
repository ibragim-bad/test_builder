#!/usr/bin/env python3
"""Finalize the batch-01 EV ledger after a controlled slow-tail completion."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path


RUN = Path(__file__).resolve().parents[1]


def read(path: Path):
    return json.loads(path.read_text(encoding="utf-8"))


def main() -> int:
    initial = read(RUN / "execution_validation/dart_funnel_batch01_repaired_input.json")
    attempts = {
        "attempt03_100gb": read(RUN / "execution_validation/batch01_attempt03_100gb_accepted_strict.json"),
        "attempt04": read(RUN / "execution_validation/batch01_attempt04_accepted_strict.json"),
        "attempt05": read(RUN / "execution_validation/batch01_attempt05_accepted_strict.json"),
        "attempt06_parser_recovery": read(RUN / "execution_validation/batch01_attempt06_accepted_strict.json"),
    }
    accepted_by_id = {}
    for attempt, rows in attempts.items():
        for row in rows:
            if row["instance_id"] in accepted_by_id:
                raise RuntimeError(f"strict row repeated: {row['instance_id']}")
            accepted_by_id[row["instance_id"]] = {"attempt": attempt, "ev_result": row}
    source_by_id = {row["instance_id"]: row for row in initial}
    unrepaired = read(RUN / "diagnoses/dart_funnel_batch01_unrepaired_attempt04.json")
    unrepaired_by_id = {row["instance_id"]: row for row in unrepaired}
    slow_tail_missing = {"flutter__flutter-174239"}
    outcomes = []
    for iid, source in source_by_id.items():
        base = {
            "instance_id": iid,
            "repo": source["repo"],
            "stars": source["star_snapshot"]["stars"],
            "test_patch_sha256": hashlib.sha256(source["test_patch"].encode()).hexdigest(),
        }
        if iid in accepted_by_id:
            base.update({"status": "strict_ev_pass", **accepted_by_id[iid]})
        elif iid in unrepaired_by_id:
            base.update({"status": "unrepaired", "reason": unrepaired_by_id[iid]["reason"]})
        elif iid in slow_tail_missing:
            base.update({
                "status": "unrepaired",
                "reason": "Slow-tail job was not committed when EV operation 14659f49-c9f378a7-270903e8-ae6a15bc was completed under the procedure. Its duplicate-file command was the final supported configuration repair; no strict bucket evidence exists.",
            })
        else:
            base.update({
                "status": "unrepaired",
                "reason": "The web-ui command reports `No tests were found` before and after the patch. The parser repair is not applicable because no test transition exists.",
            })
        outcomes.append(base)
    if len(outcomes) != 50 or sum(row["status"] == "strict_ev_pass" for row in outcomes) != 42:
        raise RuntimeError("invalid batch-01 closure")
    output = RUN / "execution_validation/batch01_outcomes.json"
    output.write_text(json.dumps(outcomes, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    strict = [row for row in outcomes if row["status"] == "strict_ev_pass"]
    skipped = [row for row in outcomes if row["status"] != "strict_ev_pass"]
    (RUN / "execution_validation/strict_ev_passes_so_far.json").write_text(
        json.dumps(strict, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    (RUN / "diagnoses/batch01_skipped_rows.json").write_text(
        json.dumps(skipped, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    print(json.dumps({"strict": len(strict), "unrepaired": len(skipped)}, sort_keys=True))


if __name__ == "__main__":
    main()
