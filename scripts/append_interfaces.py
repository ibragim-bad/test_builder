#!/usr/bin/env python3
"""Append generated interfaces to problem_statement and optionally suffix IDs."""

from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from lib.annotation_pipeline import (
    load_records,
    problem_statement_with_interfaces,
    suffix_instance_id_if_needed,
    write_json_atomic,
    write_jsonl,
)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Append real interface blocks to problem_statement for a selected JSONL dataset."
    )
    parser.add_argument("input", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--suffix-instance-ids", action="store_true")
    parser.add_argument("--suffix", default="_interface")
    parser.add_argument("--summary", type=Path)
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    rows = []
    counts = Counter()
    for row in load_records(args.input):
        item = dict(row)
        original = item.get("problem_statement")
        augmented, concat_meta = problem_statement_with_interfaces(item)
        item["problem_statement_original"] = original
        item["problem_statement"] = augmented
        item["problem_statement_interface_concat"] = concat_meta

        counts["rows"] += 1
        counts[f"interface_source:{concat_meta['interface_source']}"] += 1
        if concat_meta["has_interface"]:
            counts["has_interface"] += 1
            counts["problem_statement_changed"] += 1
        else:
            counts["no_interface"] += 1
            counts["problem_statement_unchanged"] += 1

        if args.suffix_instance_ids:
            item, suffixed = suffix_instance_id_if_needed(item, args.suffix)
            counts["suffixed" if suffixed else "id_unchanged"] += 1

        rows.append(item)

    write_jsonl(args.output, rows)
    summary_path = args.summary or args.output.with_suffix(args.output.suffix + ".summary.json")
    summary = {
        "input": str(args.input),
        "output": str(args.output),
        "suffix_instance_ids": args.suffix_instance_ids,
        "suffix": args.suffix,
        "interface_block_heading": "### Interfaces",
        "counts": dict(counts),
    }
    write_json_atomic(summary_path, summary)
    print(json.dumps(summary, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
