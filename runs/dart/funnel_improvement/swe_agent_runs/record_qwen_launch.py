#!/usr/bin/env python3
"""Record detached Qwen launches without inspecting or collecting results."""

from __future__ import annotations

import argparse
import json
import os
from datetime import datetime, timezone
from pathlib import Path


RUN = Path(__file__).resolve().parent


def alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except OSError:
        return False
    return True


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--non-pid", type=int, required=True)
    parser.add_argument("--interface-pid", type=int, required=True)
    args = parser.parse_args()
    launches = [
        ("non_interfaced", "dart_funnel95_non_interfaced.json", "dart_funnel95_non_interfaced_qwen3_6_27b", args.non_pid, 95),
        ("interfaced", "dart_funnel7_interfaced.json", "dart_funnel7_interfaced_qwen3_6_27b", args.interface_pid, 7),
    ]
    records = []
    for variant, dataset, run_name, pid, count in launches:
        if not alive(pid):
            raise RuntimeError(f"Detached {variant} launcher is not alive: {pid}")
        rows = json.loads((RUN / dataset).read_text())
        if len(rows) != count:
            raise ValueError(f"{variant} dataset count changed")
        directory = RUN / "output" / run_name
        log = directory / "launch.redacted.log"
        if not directory.is_dir() or not log.exists():
            raise RuntimeError(f"{variant} launch paths were not created")
        records.append({
            "variant": variant,
            "pid": pid,
            "started": True,
            "dataset": str(RUN / dataset),
            "dataset_rows": count,
            "output_directory": str(directory),
            "redacted_log": str(log),
            "runner": str(RUN / ("run_non_interfaced.sh" if variant == "non_interfaced" else "run_interfaced.sh")),
            "model": "Qwen/Qwen3.6-27B",
        })
    output = {
        "launched_at_utc": datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z"),
        "result_collection": "not started; detached runners intentionally left active",
        "launches": records,
    }
    (RUN / "qwen_launches.json").write_text(json.dumps(output, indent=2, sort_keys=True) + "\n")
    print(json.dumps(output, indent=2))


if __name__ == "__main__":
    main()
