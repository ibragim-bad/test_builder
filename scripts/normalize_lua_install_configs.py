#!/usr/bin/env python3
"""Apply agreed ad-hoc normalization to Lua install configs."""

from __future__ import annotations

import argparse
import copy
import json
import shlex
from collections import Counter
from pathlib import Path
from typing import Any


DROP_INSTANCE_IDS = {
    "harrisoncramer__gitlab.nvim-532": (
        "Drops per-row Go runtime installation; runtime belongs in the base image."
    )
}


def load_json_list(path: Path) -> list[dict[str, Any]]:
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, list):
        raise ValueError(f"Expected JSON list in {path}")
    rows: list[dict[str, Any]] = []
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


def needs_bash_lc(command: str) -> bool:
    stripped = command.strip()
    if stripped.startswith("bash ") or " bash -c " in f" {stripped} ":
        return False
    return "set -o pipefail" in command or "PIPESTATUS" in command


def bash_lc(command: str) -> str:
    return f"bash -lc {shlex.quote(command)}"


def normalize_claudecode(row: dict[str, Any], changes: list[dict[str, Any]]) -> None:
    install = list(row["install_config"].get("install") or [])
    new_install: list[str] = []
    for command in install:
        if "luarocks" in command and " luacov " in f" {command} ":
            changes.append(
                {
                    "instance_id": row["instance_id"],
                    "kind": "remove_coverage_dependency",
                    "before": command,
                    "after": None,
                }
            )
            continue
        new_command = command.replace(
            " .luarocks/bin/busted .luarocks/bin/luacheck .luarocks/bin/luacov",
            " .luarocks/bin/busted .luarocks/bin/luacheck",
        )
        if new_command != command:
            changes.append(
                {
                    "instance_id": row["instance_id"],
                    "kind": "remove_luacov_sed_target",
                    "before": command,
                    "after": new_command,
                }
            )
        new_install.append(new_command)
    row["install_config"]["install"] = new_install

    test_cmd = str(row["install_config"].get("test_cmd") or "")
    new_test_cmd = test_cmd.replace(" --coverage", "")
    if new_test_cmd != test_cmd:
        changes.append(
            {
                "instance_id": row["instance_id"],
                "kind": "remove_coverage_flag",
                "before": test_cmd,
                "after": new_test_cmd,
            }
        )
        row["install_config"]["test_cmd"] = new_test_cmd


def normalize_rows(rows: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    normalized: list[dict[str, Any]] = []
    changes: list[dict[str, Any]] = []
    dropped: list[dict[str, str]] = []

    for original in rows:
        row = copy.deepcopy(original)
        instance_id = str(row.get("instance_id") or "")
        if instance_id in DROP_INSTANCE_IDS:
            dropped.append(
                {
                    "instance_id": instance_id,
                    "repo": str(row.get("repo") or ""),
                    "reason": DROP_INSTANCE_IDS[instance_id],
                }
            )
            continue

        if instance_id == "coder__claudecode.nvim-297":
            normalize_claudecode(row, changes)

        test_cmd = str(row["install_config"].get("test_cmd") or "")
        if needs_bash_lc(test_cmd):
            new_test_cmd = bash_lc(test_cmd)
            changes.append(
                {
                    "instance_id": instance_id,
                    "kind": "wrap_bash_specific_test_cmd",
                    "before": test_cmd,
                    "after": new_test_cmd,
                }
            )
            row["install_config"]["test_cmd"] = new_test_cmd

        normalized.append(row)

    summary = {
        "input_rows": len(rows),
        "output_rows": len(normalized),
        "dropped_rows": dropped,
        "change_counts": dict(Counter(change["kind"] for change in changes)),
        "changes": changes,
        "policy": {
            "absolute_project_paths": "kept",
            "coverage_behavior": "removed unless documented as required",
            "bash_specific_test_commands": "wrapped with bash -lc",
            "harrisoncramer__gitlab.nvim-532": "dropped for per-row Go runtime install",
            "tarantool__cartridge-2376": "kept by decision",
        },
    }
    return normalized, summary


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Normalize Lua one-per-repo install configs after review."
    )
    parser.add_argument("--input", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--changelog-output", type=Path, required=True)
    args = parser.parse_args()

    rows = load_json_list(args.input)
    normalized, summary = normalize_rows(rows)
    write_json(args.output, normalized)
    write_json(args.changelog_output, summary)
    print(
        json.dumps(
            {
                "input_rows": summary["input_rows"],
                "output_rows": summary["output_rows"],
                "dropped_count": len(summary["dropped_rows"]),
                "change_counts": summary["change_counts"],
            },
            ensure_ascii=False,
            indent=2,
        )
    )


if __name__ == "__main__":
    main()
