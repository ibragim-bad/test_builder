#!/usr/bin/env python3
"""Check every candidate OCI manifest without persisting credentials."""

from __future__ import annotations

import argparse
import base64
import json
import subprocess
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any


def read(path: Path) -> list[dict[str, Any]]:
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, list):
        raise ValueError("expected JSON task list")
    return value


def registry_token() -> str:
    encoded = subprocess.check_output(
        ["kubectl", "get", "secret", "man-registry-sa-static-key", "-o", "template={{ .data.password }}"],
        text=True,
    ).strip()
    return base64.b64decode(encoded).decode("utf-8")


def inspect(task: dict[str, Any], bearer: str) -> dict[str, Any]:
    image = task["image_name"]
    registry, reference = image.split("/", 1)
    repository, tag = reference.rsplit(":", 1)
    request = urllib.request.Request(
        f"https://{registry}/v2/{repository}/manifests/{tag}",
        headers={
            "Authorization": f"Bearer {bearer}",
            "Accept": "application/vnd.oci.image.manifest.v1+json",
        },
        method="GET",
    )
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            return {
                "instance_id": task["instance_id"],
                "image_name": image,
                "http_status": response.status,
                "content_digest": response.headers.get("Docker-Content-Digest"),
                "media_type": response.headers.get("Content-Type"),
            }
    except urllib.error.HTTPError as exc:
        return {
            "instance_id": task["instance_id"],
            "image_name": image,
            "http_status": exc.code,
            "content_digest": None,
            "media_type": exc.headers.get("Content-Type"),
        }
    except urllib.error.URLError as exc:
        return {
            "instance_id": task["instance_id"],
            "image_name": image,
            "http_status": None,
            "content_digest": None,
            "media_type": None,
            "error": str(exc.reason),
        }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--input", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--summary-output", required=True, type=Path)
    parser.add_argument("--workers", type=int, default=12)
    args = parser.parse_args()
    rows = read(args.input)
    bearer = registry_token()
    with ThreadPoolExecutor(max_workers=args.workers) as executor:
        checked = list(executor.map(lambda row: inspect(row, bearer), rows))
    failed = [row for row in checked if row["http_status"] != 200 or not row["content_digest"]]
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(checked, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    args.summary_output.write_text(
        json.dumps(
            {
                "rows": len(checked),
                "ok": len(checked) - len(failed),
                "failed": len(failed),
                "failed_ids": [row["instance_id"] for row in failed],
                "registry_check": "authenticated OCI manifest GET",
            },
            indent=2,
            sort_keys=True,
        )
        + "\n",
        encoding="utf-8",
    )
    print(f"registry manifests: {len(checked) - len(failed)}/{len(checked)}")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
