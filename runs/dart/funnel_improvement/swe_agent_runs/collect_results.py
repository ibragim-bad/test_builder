#!/usr/bin/env python3
"""Consolidate completed Dart Qwen outputs with exact coverage validation."""

from __future__ import annotations

import json
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path
from typing import Any


RUN = Path(__file__).resolve().parent
RESULTS = RUN / "results"
VARIANTS = {
    "non_interfaced": {
        "dataset": RUN / "dart_funnel95_non_interfaced.json",
        "source": Path("/mnt/llm/shared/swan/swan-job-82ef44dc-05c8-401c-ada4-c8503950f68cffg1mbcn/outputs"),
        "combined": RESULTS / "dart_funnel95_non_interfaced_qwen3_6_27b.collected.jsonl",
    },
    "interfaced": {
        "dataset": RUN / "dart_funnel7_interfaced.json",
        "source": Path("/mnt/llm/shared/swan/swan-job-97af69d5-1452-4dbb-8fc2-35166f4a444e2fmgt16i/outputs"),
        "combined": RESULTS / "dart_funnel7_interfaced_qwen3_6_27b.collected.jsonl",
    },
}


def status(row: dict[str, Any]) -> str:
    if (row.get("swan_job_error") or {}).get("task") == "agent_run":
        return "agent_infrastructure_error"
    if row.get("resolved") is True:
        return "resolved"
    if row.get("resolved") is False:
        return "unresolved"
    return "incomplete_result"


def write_json(path: Path, value: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(path.suffix + ".tmp")
    temporary.write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    temporary.replace(path)


def write_jsonl(path: Path, rows: list[dict[str, Any]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(path.suffix + ".tmp")
    with temporary.open("w", encoding="utf-8") as handle:
        for row in rows:
            handle.write(json.dumps(row, ensure_ascii=False) + "\n")
    temporary.replace(path)


def collect(name: str, config: dict[str, Path]) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    expected_rows = json.loads(config["dataset"].read_text(encoding="utf-8"))
    expected_ids = [row["instance_id"] for row in expected_rows]
    source_files = sorted(config["source"].glob("*.jsonl"))
    if not source_files:
        raise ValueError(f"No output JSONL files at {config['source']}")
    records: dict[str, dict[str, Any]] = {}
    malformed = []
    for source in source_files:
        for line_number, line in enumerate(source.read_text(encoding="utf-8").splitlines(), start=1):
            if not line.strip():
                continue
            try:
                row = json.loads(line)
            except json.JSONDecodeError as error:
                malformed.append({"file": source.name, "line": line_number, "error": str(error)})
                continue
            instance_id = row.get("instance_id")
            if not isinstance(instance_id, str):
                raise ValueError(f"Missing instance_id at {source}:{line_number}")
            if instance_id in records:
                raise ValueError(f"Duplicate result: {instance_id}")
            row["collection_provenance"] = {
                "variant": name,
                "source_output_directory": str(config["source"]),
                "source_output_file": source.name,
                "source_line": line_number,
                "status": status(row),
            }
            records[instance_id] = row
    missing = [instance_id for instance_id in expected_ids if instance_id not in records]
    unexpected = sorted(set(records) - set(expected_ids))
    if malformed or missing or unexpected:
        raise ValueError(json.dumps({"variant": name, "malformed": malformed, "missing": missing, "unexpected": unexpected}, indent=2))
    ordered = [records[instance_id] for instance_id in expected_ids]
    write_jsonl(config["combined"], ordered)
    counts = Counter(status(row) for row in ordered)
    completed = counts["resolved"] + counts["unresolved"]
    return ordered, {
        "dataset": str(config["dataset"]),
        "source_output_directory": str(config["source"]),
        "source_output_files": [path.name for path in source_files],
        "collected_output": str(config["combined"]),
        "rows_expected": len(expected_ids),
        "rows_collected": len(ordered),
        "status_counts": dict(sorted(counts.items())),
        "resolved_instance_ids": [row["instance_id"] for row in ordered if row.get("resolved") is True],
        "success_rate_all_rows_percent": round(100 * counts["resolved"] / len(ordered), 2),
        "success_rate_completed_rows_percent": round(100 * counts["resolved"] / completed, 2) if completed else None,
        "agent_infrastructure_error_instance_ids": [
            row["instance_id"] for row in ordered if status(row) == "agent_infrastructure_error"
        ],
    }


def result_view(row: dict[str, Any]) -> dict[str, Any]:
    return {
        "status": status(row),
        "resolved": row.get("resolved"),
        "pred_patch_present": bool(str(row.get("pred_patch") or "").strip()),
        "test_results_present": isinstance(row.get("test_results"), dict),
        "source_output_file": row["collection_provenance"]["source_output_file"],
    }


def main() -> None:
    RESULTS.mkdir(exist_ok=True)
    baseline, baseline_summary = collect("non_interfaced", VARIANTS["non_interfaced"])
    interfaced, interfaced_summary = collect("interfaced", VARIANTS["interfaced"])
    baseline_by_id = {row["instance_id"]: row for row in baseline}
    comparison = [
        {
            "instance_id": row["instance_id"],
            "non_interfaced": result_view(baseline_by_id[row["instance_id"]]),
            "interfaced": result_view(row),
        }
        for row in interfaced
    ]
    comparison_path = RESULTS / "dart_funnel7_interface_comparison.json"
    write_json(comparison_path, comparison)
    summary = {
        "collected_at_utc": datetime.now(UTC).isoformat(),
        "model": "Qwen/Qwen3.6-27B",
        "non_interfaced": baseline_summary,
        "interfaced": interfaced_summary,
        "interface_subset_comparison": {
            "rows": len(comparison),
            "non_interfaced_resolved": sum(item["non_interfaced"]["resolved"] is True for item in comparison),
            "interfaced_resolved": sum(item["interfaced"]["resolved"] is True for item in comparison),
            "comparison_output": str(comparison_path),
        },
    }
    write_json(RESULTS / "summary.json", summary)
    print(json.dumps(summary, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
