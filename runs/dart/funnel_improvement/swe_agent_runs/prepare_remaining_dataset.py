#!/usr/bin/env python3
"""Write only task rows not yet emitted by a resumable Qwen run."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("dataset", type=Path)
    parser.add_argument("pending", type=Path)
    parser.add_argument("output_dirs", nargs="+", type=Path)
    args = parser.parse_args()
    rows = json.loads(args.dataset.read_text())
    emitted = set()
    for directory in args.output_dirs:
        if not directory.is_dir():
            continue
        for path in directory.glob("*.jsonl"):
            for line in path.read_text(encoding="utf-8").splitlines():
                if line.strip():
                    emitted.add(json.loads(line)["instance_id"])
    if len(emitted) != len(set(emitted)):
        raise ValueError("Duplicate emitted IDs are not permitted")
    pending = [row for row in rows if row["instance_id"] not in emitted]
    args.pending.parent.mkdir(parents=True, exist_ok=True)
    args.pending.write_text(json.dumps(pending, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"Prepared {len(pending)} remaining rows ({len(emitted)} emitted of {len(rows)} total).", file=sys.stderr)
    print(len(pending))


if __name__ == "__main__":
    main()
