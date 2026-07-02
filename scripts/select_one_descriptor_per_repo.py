#!/usr/bin/env python3
"""Select the newest installer descriptor per repository.

This helper reduces a per-instance CodeIssue descriptor file to one descriptor
per repo while preserving enough mapping data to fan extracted install configs
back out to all rows later. "Newest" is based on the matching instance row's
created_at value.
"""

from __future__ import annotations

import argparse
import json
from collections import OrderedDict
from datetime import datetime, timezone
from math import isfinite
from pathlib import Path
from typing import Any


def load_json_list(path: Path) -> list[dict[str, Any]]:
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, list):
        raise ValueError(f"Expected JSON list in {path}")
    rows = []
    for index, item in enumerate(data):
        if not isinstance(item, dict):
            raise ValueError(f"Expected object at {path}[{index}]")
        rows.append(item)
    return rows


def write_json(path: Path, payload: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(payload, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )


def require_str(row: dict[str, Any], field: str, context: str) -> str:
    value = row.get(field)
    if not isinstance(value, str) or not value:
        raise ValueError(f"{context} has no non-empty {field!r}")
    return value


def normalize_epoch_seconds(value: float) -> float | None:
    if not isfinite(value):
        return None
    absolute = abs(value)
    if absolute > 10_000_000_000_000:
        return value / 1_000_000
    if absolute > 10_000_000_000:
        return value / 1_000
    return value


def parse_created_at(value: Any) -> float | None:
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, (int, float)):
        return normalize_epoch_seconds(float(value))
    if not isinstance(value, str):
        return None

    text = value.strip()
    if not text:
        return None
    try:
        return normalize_epoch_seconds(float(text))
    except ValueError:
        pass

    iso_text = text[:-1] + "+00:00" if text.endswith("Z") else text
    try:
        timestamp = datetime.fromisoformat(iso_text)
    except ValueError:
        return None
    if timestamp.tzinfo is None:
        timestamp = timestamp.replace(tzinfo=timezone.utc)
    return timestamp.timestamp()


def descriptor_sort_key(
    candidate: tuple[int, dict[str, Any]],
    instances_by_id: dict[str, dict[str, Any]],
) -> tuple[int, float, int]:
    descriptor_index, descriptor = candidate
    instance_id = require_str(
        descriptor, "instance_id", f"descriptors[{descriptor_index}]"
    )
    created_at = parse_created_at(instances_by_id[instance_id].get("created_at"))
    if created_at is None:
        return (0, 0.0, -descriptor_index)
    return (1, created_at, -descriptor_index)


def build_selection(
    descriptors: list[dict[str, Any]],
    instances: list[dict[str, Any]],
) -> tuple[
    list[dict[str, Any]],
    list[dict[str, Any]],
    list[dict[str, Any]],
    dict[str, Any],
]:
    instances_by_id = {
        require_str(row, "instance_id", f"instances[{index}]"): row
        for index, row in enumerate(instances)
    }
    if len(instances_by_id) != len(instances):
        raise ValueError("Instances JSON contains duplicate instance_id values")

    groups: OrderedDict[str, list[tuple[int, dict[str, Any]]]] = OrderedDict()
    for index, descriptor in enumerate(descriptors):
        instance_id = require_str(descriptor, "instance_id", f"descriptors[{index}]")
        repo = require_str(descriptor, "repo_name", f"descriptors[{index}]")
        if instance_id not in instances_by_id:
            raise ValueError(f"Descriptor {instance_id!r} has no matching instance row")
        instance_repo = require_str(
            instances_by_id[instance_id], "repo", f"instances[{instance_id}]"
        )
        if instance_repo != repo:
            raise ValueError(
                f"Repo mismatch for {instance_id!r}: descriptor={repo!r}, "
                f"instance={instance_repo!r}"
            )
        groups.setdefault(repo, []).append((index, descriptor))

    selected_descriptors: list[dict[str, Any]] = []
    selected_instances: list[dict[str, Any]] = []
    mapping: list[dict[str, Any]] = []
    for repo, repo_descriptors in groups.items():
        selected_index, selected = max(
            repo_descriptors,
            key=lambda candidate: descriptor_sort_key(candidate, instances_by_id),
        )
        selected_id = require_str(selected, "instance_id", f"selected[{repo}]")
        selected_instance = instances_by_id[selected_id]
        all_ids = [
            require_str(descriptor, "instance_id", f"group[{repo}]")
            for _, descriptor in repo_descriptors
        ]
        base_commits = sorted(
            {
                str(instances_by_id[instance_id].get("base_commit", ""))
                for instance_id in all_ids
                if instances_by_id[instance_id].get("base_commit")
            }
        )
        selected_descriptors.append(selected)
        selected_instances.append(instances_by_id[selected_id])
        mapping.append(
            {
                "repo": repo,
                "selected_instance_id": selected_id,
                "selected_descriptor_index": selected_index,
                "selected_created_at": selected_instance.get("created_at"),
                "all_instance_ids": all_ids,
                "row_count": len(all_ids),
                "base_commits": base_commits,
                "base_commit_count": len(base_commits),
            }
        )

    valid_created_at_by_repo = {
        repo: sum(
            parse_created_at(
                instances_by_id[
                    require_str(descriptor, "instance_id", f"group[{repo}]")
                ].get("created_at")
            )
            is not None
            for _, descriptor in repo_descriptors
        )
        for repo, repo_descriptors in groups.items()
    }

    summary = {
        "selection_rule": "most_recent_created_at_per_repo",
        "input_descriptor_rows": len(descriptors),
        "input_instance_rows": len(instances),
        "selected_descriptor_rows": len(selected_descriptors),
        "selected_instance_rows": len(selected_instances),
        "repo_count": len(groups),
        "rows_with_valid_created_at": sum(valid_created_at_by_repo.values()),
        "rows_missing_or_invalid_created_at": len(descriptors)
        - sum(valid_created_at_by_repo.values()),
        "repos_without_valid_created_at": sum(
            count == 0 for count in valid_created_at_by_repo.values()
        ),
        "multirow_repo_count": sum(len(rows) > 1 for rows in groups.values()),
        "multi_commit_repo_count": sum(
            item["base_commit_count"] > 1 for item in mapping
        ),
        "top_repos": sorted(
            (
                {"repo": item["repo"], "row_count": item["row_count"]}
                for item in mapping
            ),
            key=lambda item: (-item["row_count"], item["repo"]),
        )[:25],
    }
    return selected_descriptors, selected_instances, mapping, summary


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Select the most recent installer descriptor per repo."
    )
    parser.add_argument("--descriptors-input", type=Path, required=True)
    parser.add_argument("--instances-input", type=Path, required=True)
    parser.add_argument("--descriptors-output", type=Path, required=True)
    parser.add_argument("--instances-output", type=Path, required=True)
    parser.add_argument("--mapping-output", type=Path, required=True)
    parser.add_argument("--summary-output", type=Path, required=True)
    args = parser.parse_args()

    descriptors = load_json_list(args.descriptors_input)
    instances = load_json_list(args.instances_input)
    selected_descriptors, selected_instances, mapping, summary = build_selection(
        descriptors, instances
    )

    write_json(args.descriptors_output, selected_descriptors)
    write_json(args.instances_output, selected_instances)
    write_json(args.mapping_output, mapping)
    write_json(args.summary_output, summary)
    print(json.dumps(summary, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
