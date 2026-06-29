#!/usr/bin/env python3
"""Audit Lua parser behavior used by Matterhorn and SWAN."""

from __future__ import annotations

import argparse
import importlib.util
import json
import sys
from pathlib import Path
from typing import Any


SNIPPETS = {
    "plenary_status_lines": "\n".join(
        [
            "Success || spec/basic_spec.lua::passes",
            "Fail || spec/basic_spec.lua::fails",
            "Skip || spec/basic_spec.lua::skips",
        ]
    ),
    "plenary_status_lines_with_ansi": "\n".join(
        [
            "\x1b[32mSuccess || spec/ansi_spec.lua::passes\x1b[0m",
            "\x1b[31mFailed || spec/ansi_spec.lua::fails\x1b[0m",
        ]
    ),
    "md_render_summary_style": "key_toggle_test: 18 passed, 0 failed\n",
    "md_render_fail_line_style": "FAIL: tests/key_toggle_test.lua::<CR> on plain line: window stays open\n",
}


def load_module(module_name: str, path: Path) -> Any:
    spec = importlib.util.spec_from_file_location(module_name, path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Could not load module from {path}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[module_name] = module
    spec.loader.exec_module(module)
    return module


def normalize_results(results: dict[str, Any]) -> dict[str, str]:
    normalized: dict[str, str] = {}
    for name, status in results.items():
        if hasattr(status, "value"):
            normalized[name] = str(status.value)
        else:
            normalized[name] = str(status)
    return normalized


def run_parser(parser: Any, snippet: str) -> dict[str, str]:
    return normalize_results(parser(snippet))


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--output",
        required=True,
        type=Path,
        help="Path to write parser audit JSON.",
    )
    args = parser.parse_args()

    matterhorn_path = Path("/papyrax/swebench_matterhorn/lib/agent/swe_log_parsers.py")
    matterhorn_src = Path("/papyrax/swebench_matterhorn")
    swan_src = Path("/papyrax/swan/src")
    swan_parser_path = swan_src / "swan/evaluation/parsers/lua.py"

    if str(matterhorn_src) not in sys.path:
        sys.path.insert(0, str(matterhorn_src))
    if str(swan_src) not in sys.path:
        sys.path.insert(0, str(swan_src))

    matterhorn = load_module("matterhorn_swe_log_parsers_for_lua_audit", matterhorn_path)
    from swan.evaluation.parsers import lua as swan_lua  # noqa: PLC0415

    matterhorn_parsers = {
        "parse_lue_nvim": matterhorn.parse_lue_nvim,
        "parse_lua_nvim": matterhorn.parse_lua_nvim,
        "parse_log_lua_nvim": matterhorn.parse_log_lua_nvim,
    }
    swan_parsers = {
        "parse_lue_nvim": swan_lua.parse_lue_nvim,
    }

    output: dict[str, Any] = {
        "sources": {
            "matterhorn": str(matterhorn_path),
            "swan": str(swan_parser_path),
        },
        "registered_or_available_names": {
            "matterhorn": sorted(matterhorn_parsers),
            "swan": sorted(swan_parsers),
        },
        "snippets": SNIPPETS,
        "results": {
            "matterhorn": {
                name: {
                    snippet_name: run_parser(fn, snippet)
                    for snippet_name, snippet in SNIPPETS.items()
                }
                for name, fn in matterhorn_parsers.items()
            },
            "swan": {
                name: {
                    snippet_name: run_parser(fn, snippet)
                    for snippet_name, snippet in SNIPPETS.items()
                }
                for name, fn in swan_parsers.items()
            },
        },
        "findings": [
            "Matterhorn exposes parse_lue_nvim, parse_lua_nvim, and parse_log_lua_nvim.",
            "SWAN exposes parse_lue_nvim in swan.evaluation.parsers.lua.",
            "Both implementations parse Success/Fail/Skip lines containing '||'.",
            "Both implementations currently return an empty map for md-render.nvim summary-style logs.",
        ],
    }

    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(output, indent=2, sort_keys=True) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
