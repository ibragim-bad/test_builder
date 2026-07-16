#!/usr/bin/env python3
"""Verify the retained Dart execution contract before new EV work."""

from __future__ import annotations

import base64
import importlib.util
import json
import re
import subprocess
import sys
from collections import Counter
from pathlib import Path
from typing import Any

import requests


RUN = Path(__file__).resolve().parents[1]
ARCHIVE = Path("/mnt/llm/home/vladimir/runs_0709/dart")
BASE_TAG = "dart_base:v2026-07-02-dart-rebench"
REGISTRY_IMAGE = "cr.eu-north1.nebius.cloud/e00e1t12ba6sp9r5xh/swe-agent-envs/dart_base:v2026-07-02-dart-rebench"


def read_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def write_json(path: Path, value: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load {path}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


def registry_manifest() -> dict[str, Any]:
    secret = json.loads(subprocess.check_output(["kubectl", "get", "secret", "man-registry-sa-static-key", "-o", "json"], text=True))
    token = base64.b64decode(secret["data"]["password"]).decode("utf-8")
    registry, path = REGISTRY_IMAGE.split("/", 1)
    repository, tag = path.rsplit(":", 1)
    response = requests.get(
        f"https://{registry}/v2/{repository}/manifests/{tag}",
        headers={"Authorization": f"Bearer {token}", "Accept": "application/vnd.oci.image.manifest.v1+json"},
        timeout=30,
    )
    if response.status_code != 200:
        raise RuntimeError(f"registry manifest status {response.status_code}")
    return {"image": REGISTRY_IMAGE, "http_status": response.status_code, "digest": response.headers.get("Docker-Content-Digest"), "media_type": response.headers.get("Content-Type")}


def parser_audit() -> dict[str, Any]:
    sys.path.insert(0, "/papyrax/swebench_matterhorn")
    matterhorn = load_module("dart_funnel_matterhorn_parser", Path("/papyrax/swebench_matterhorn/lib/agent/swe_log_parsers.py"))
    sys.path.insert(0, "/papyrax/swan/src")
    from swan.evaluation.parsers.other import parse_log_dart_v3 as swan_parser

    sample = "\n".join(
        [
            "00:01 +1: /workspace/test/a_test.dart: passes",
            "00:02 +1 -1: /workspace/test/a_test.dart: fails [E]",
            "00:03 +1 -2: loading /workspace/test/b_test.dart [E]",
        ]
    )
    matterhorn_result = matterhorn.parse_log_dart_v3(sample)
    swan_result = swan_parser(sample)
    normalize = lambda value: {key: getattr(status, "value", status) for key, status in value.items()}
    normalized_matterhorn = normalize(matterhorn_result)
    normalized_swan = normalize(swan_result)
    if normalized_matterhorn != normalized_swan:
        raise RuntimeError("Matterhorn and SWAN Dart v3 parser outputs differ")
    return {"matterhorn_parser": "parse_log_dart_v3", "swan_parser": "parse_log_dart_v3", "sample_result": normalized_matterhorn, "compatible": True}


def main() -> int:
    backlog = read_json(RUN / "input/repair_backlog_812.json")
    base_tags = read_json(ARCHIVE / "base_image/dart_base_tags.json")
    image_config = read_json(ARCHIVE / "base_image/dart_base_versioned_config.json")
    base_names = Counter(row["install_config"].get("base_image_name") for row in backlog)
    if base_names != Counter({BASE_TAG: len(backlog)}):
        raise RuntimeError(f"unexpected archived base image mapping: {base_names}")
    command_hashes = {
        row["instance_id"]: __import__("hashlib").sha256(row["install_config"]["test_cmd"].encode()).hexdigest()
        for row in backlog
    }
    configs_by_repo: dict[str, set[str]] = {}
    for row in backlog:
        configs_by_repo.setdefault(row["repo"], set()).add(command_hashes[row["instance_id"]])
    archive_one_per_repo = ARCHIVE / "installer_one_per_repo/dart_rebench_one_per_repo_generated.recoverable_anyexit.normalized.workspace_link.json"
    one_per_repo = read_json(archive_one_per_repo)
    dockerfile = (ARCHIVE / "execution_validation/rendered_full_fixed_base/flutter__packages-11027.Dockerfile").read_text(encoding="utf-8")
    if "dart_base:v2026-07-02-dart-rebench" not in dockerfile:
        raise RuntimeError("representative retained EV Dockerfile does not reference the required versioned Dart base")
    result = {
        "base_image": {
            "required_tag": BASE_TAG,
            "archive_tag_present": BASE_TAG.split(":", 1)[1] in base_tags.get("Tags", []),
            "archive_config_architecture": image_config.get("architecture"),
            "archive_config_os": image_config.get("os"),
            "archive_config_created": image_config.get("created"),
            "registry_manifest": registry_manifest(),
            "representative_dockerfile": str(ARCHIVE / "execution_validation/rendered_full_fixed_base/flutter__packages-11027.Dockerfile"),
        },
        "configs": {
            "backlog_rows": len(backlog),
            "all_backlog_base_images_versioned": sum(base_names.values()) == len(backlog),
            "per_instance_test_command_hashes": len(command_hashes),
            "unique_test_command_values": len(set(command_hashes.values())),
            "repositories_with_multiple_per_instance_commands": sum(len(value) > 1 for value in configs_by_repo.values()),
            "one_per_repository_installer_config_source": str(archive_one_per_repo),
            "one_per_repository_config_rows": len(one_per_repo),
            "policy": "one-per-repository installer data is dependency-setup audit evidence only; EV uses archived per-instance commands and never fans out a test command",
        },
        "parser": parser_audit(),
    }
    write_json(RUN / "base_image/dart_preflight_audit.json", result)
    print(json.dumps({"base": BASE_TAG, "rows": len(backlog), "parser_compatible": result["parser"]["compatible"]}, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
