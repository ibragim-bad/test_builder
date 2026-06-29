#!/usr/bin/env python3
"""Fan out one-per-repo Lua install configs to all covered issue rows."""

from __future__ import annotations

import argparse
import copy
import json
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any


def load_json(path: Path) -> Any:
    with path.open() as f:
        return json.load(f)


def write_json(path: Path, data: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w") as f:
        json.dump(data, f, indent=2, sort_keys=True)
        f.write("\n")


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser()
    parser.add_argument("--instances-input", required=True, type=Path)
    parser.add_argument("--repo-configs-input", required=True, type=Path)
    parser.add_argument("--mapping-input", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--summary-output", required=True, type=Path)
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    instances = load_json(args.instances_input)
    repo_configs = load_json(args.repo_configs_input)
    mapping = load_json(args.mapping_input)

    if not isinstance(instances, list):
        raise TypeError("--instances-input must contain a JSON list")
    if not isinstance(repo_configs, list):
        raise TypeError("--repo-configs-input must contain a JSON list")

    configs_by_repo: dict[str, dict[str, Any]] = {}
    duplicate_config_repos: list[str] = []
    for row in repo_configs:
        repo = row.get("repo")
        if not repo:
            raise ValueError(f"Repo config row missing repo: {row.get('instance_id')}")
        if repo in configs_by_repo:
            duplicate_config_repos.append(repo)
            continue
        install_config = row.get("install_config")
        if not isinstance(install_config, dict):
            raise ValueError(f"Repo config row missing install_config: {row.get('instance_id')}")
        configs_by_repo[repo] = install_config

    output_rows: list[dict[str, Any]] = []
    missing_by_repo: dict[str, list[str]] = defaultdict(list)
    covered_by_repo: Counter[str] = Counter()
    source_by_repo = {
        row.get("repo"): row.get("instance_id") for row in repo_configs if row.get("repo")
    }

    for row in instances:
        repo = row.get("repo")
        instance_id = row.get("instance_id")
        if repo not in configs_by_repo:
            missing_by_repo[str(repo)].append(str(instance_id))
            continue
        new_row = copy.deepcopy(row)
        new_row["install_config"] = copy.deepcopy(configs_by_repo[repo])
        output_rows.append(new_row)
        covered_by_repo[str(repo)] += 1

    ids = [row.get("instance_id") for row in output_rows]
    duplicate_output_ids = sorted(
        instance_id for instance_id, count in Counter(ids).items() if count > 1
    )
    missing_repos = [
        {
            "repo": repo,
            "row_count": len(instance_ids),
            "instance_ids": sorted(instance_ids),
        }
        for repo, instance_ids in sorted(missing_by_repo.items())
    ]

    if isinstance(mapping, dict):
        mapping_entries = mapping.get("selected_representatives", mapping)
    else:
        mapping_entries = mapping
    mapped_repos = {
        row.get("repo") for row in mapping_entries if isinstance(row, dict) and row.get("repo")
    }

    summary = {
        "inputs": {
            "instances_input": str(args.instances_input),
            "repo_configs_input": str(args.repo_configs_input),
            "mapping_input": str(args.mapping_input),
        },
        "input_instances": len(instances),
        "repo_config_rows": len(repo_configs),
        "repo_configs_unique_repos": len(configs_by_repo),
        "mapping_repos": len(mapped_repos),
        "output_rows": len(output_rows),
        "covered_repos": len(covered_by_repo),
        "missing_rows": sum(len(v) for v in missing_by_repo.values()),
        "missing_repos": missing_repos,
        "duplicate_config_repos": sorted(duplicate_config_repos),
        "duplicate_output_ids": duplicate_output_ids,
        "covered_rows_by_repo": dict(sorted(covered_by_repo.items())),
        "config_source_instance_by_repo": dict(sorted(source_by_repo.items())),
    }

    write_json(args.output, output_rows)
    write_json(args.summary_output, summary)
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
