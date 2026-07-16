#!/usr/bin/env python3
"""Collect SPDX license evidence at each final row's base commit via GitHub."""

from __future__ import annotations

import argparse
import concurrent.futures
import json
import subprocess
from collections import Counter
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
ALLOWED = {
    "0BSD", "Apache-2.0", "BSD-2-Clause", "BSD-3-Clause", "ISC", "MIT", "MPL-2.0",
}


def github_license(repo: str, ref: str | None) -> tuple[str | None, str | None]:
    endpoint = f"/repos/{repo}/license" + (f"?ref={ref}" if ref else "")
    completed = subprocess.run(
        ["gh", "api", "-H", "Accept: application/vnd.github+json", endpoint],
        text=True, capture_output=True, check=False,
    )
    if completed.returncode:
        return None, None
    try:
        payload = json.loads(completed.stdout)
        return payload.get("license", {}).get("spdx_id"), payload.get("html_url")
    except (json.JSONDecodeError, AttributeError):
        return None, None


def one(row: dict) -> tuple[str, dict]:
    task = row["task"]
    instance_id, repo, base_commit = task["instance_id"], task["repo"], task["base_commit"]
    license_id, url = github_license(repo, base_commit)
    source = "github_api_base_commit_http_200"
    if not license_id or license_id == "NOASSERTION":
        license_id, url = github_license(repo, None)
        source = "github_api_current_repo_fallback_after_base_commit_license_absent"
    if license_id not in ALLOWED:
        raise RuntimeError(f"{instance_id}: no accepted SPDX license at base/current repository")
    return instance_id, {
        "license": license_id,
        "source": source,
        "repository": repo,
        "base_commit": base_commit,
        "license_url": url,
    }


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--workers", type=int, default=8)
    args = parser.parse_args()
    rows = json.loads((ROOT / "swan_validation/dart_funnel_repair_swan_final_resolved.json").read_text())
    with concurrent.futures.ThreadPoolExecutor(max_workers=args.workers) as pool:
        evidence = dict(pool.map(one, rows))
    assert len(evidence) == len(rows) == 95
    output = ROOT / "camera_ready/dart_funnel_repair_license_evidence.json"
    output.parent.mkdir(exist_ok=True)
    output.write_text(json.dumps(dict(sorted(evidence.items())), indent=2, sort_keys=True) + "\n")
    summary = {
        "rows": len(evidence),
        "license_totals": dict(sorted(Counter(item["license"] for item in evidence.values()).items())),
        "source_totals": dict(sorted(Counter(item["source"] for item in evidence.values()).items())),
        "accepted_spdx_only": True,
    }
    (ROOT / "camera_ready/dart_funnel_repair_license_evidence.summary.json").write_text(
        json.dumps(summary, indent=2, sort_keys=True) + "\n"
    )


if __name__ == "__main__":
    main()
