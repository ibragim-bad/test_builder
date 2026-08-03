#!/usr/bin/env python3
"""Export SWAN-resolved tasks in the published SWE-rebench-V2 shape.

The exporter intentionally takes its input from a language run's SWAN-resolved
task join. It only emits the public schema, attaches a license recorded by the
permissive-repository collector, and validates the result against the current
published dataset features before writing artifacts.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import tempfile
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


PUBLIC_KEYS = (
    "base_commit",
    "created_at",
    "image_name",
    "instance_id",
    "interface",
    "language",
    "license",
    "patch",
    "pr_description",
    "problem_statement",
    "repo",
    "test_patch",
    "FAIL_TO_PASS",
    "PASS_TO_PASS",
    "install_config",
    "meta",
)
INSTALL_CONFIG_KEYS = (
    "base_image_name",
    "docker_specs",
    "install",
    "log_parser",
    "test_cmd",
)
LLM_ISSUE_KEYS = tuple(f"B{number}" for number in range(1, 7))
LLM_METADATA_KEYS = (
    "code",
    "confidence",
    "detected_issues",
    "difficulty",
    "external_urls",
    "intent_completeness",
    "pr_categories",
    "reasoning",
    "test_alignment_issues",
)


def read_json_list(path: Path, label: str) -> list[dict[str, Any]]:
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, list) or not all(isinstance(row, dict) for row in value):
        raise ValueError(f"{label} must be a JSON list of objects: {path}")
    return value


def write_json(path: Path, value: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(
        "w", encoding="utf-8", dir=path.parent, delete=False
    ) as temporary:
        json.dump(value, temporary, indent=2, ensure_ascii=False)
        temporary.write("\n")
        temporary_path = Path(temporary.name)
    os.replace(temporary_path, path)


def file_sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def require_string(value: Any, field: str, instance_id: str) -> str:
    if not isinstance(value, str) or not value:
        raise ValueError(f"{instance_id}: {field} must be a nonempty string")
    return value


def require_string_list(value: Any, field: str, instance_id: str) -> list[str]:
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        raise ValueError(f"{instance_id}: {field} must be a list of strings")
    return value


def require_mapping(value: Any, field: str, instance_id: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise ValueError(f"{instance_id}: {field} must be an object")
    return value


def optional_int(value: Any, field: str, instance_id: str) -> int | None:
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{instance_id}: {field} must be an integer or null")
    return value


def load_licenses(progress_paths: list[Path]) -> dict[str, str]:
    licenses: dict[str, str] = {}
    for path in progress_paths:
        for line_number, line in enumerate(
            path.read_text(encoding="utf-8").splitlines(), start=1
        ):
            if not line.strip():
                continue
            row = json.loads(line)
            if row.get("status") != "accepted":
                continue
            metadata = row.get("metadata")
            if not isinstance(metadata, dict):
                raise ValueError(
                    f"{path}:{line_number}: accepted record lacks metadata"
                )
            slug = row.get("canonical_slug") or metadata.get("canonical_slug")
            spdx = metadata.get("license_spdx")
            if (
                not isinstance(slug, str)
                or not slug
                or not isinstance(spdx, str)
                or not spdx
            ):
                raise ValueError(
                    f"{path}:{line_number}: accepted record lacks canonical slug or SPDX license"
                )
            key = slug.lower()
            existing = licenses.get(key)
            if existing is not None and existing != spdx:
                raise ValueError(
                    f"conflicting SPDX licenses for {slug}: {existing!r} and {spdx!r}"
                )
            licenses[key] = spdx
    if not licenses:
        raise ValueError("no accepted SPDX license records were loaded")
    return licenses


def project_public_row(
    source: dict[str, Any], licenses: dict[str, str]
) -> dict[str, Any]:
    instance_id = require_string(source.get("instance_id"), "instance_id", "<unknown>")
    repo = require_string(source.get("repo"), "repo", instance_id)
    license_spdx = licenses.get(repo.lower())
    if license_spdx is None:
        raise ValueError(f"{instance_id}: no accepted SPDX license record for {repo!r}")
    if source.get("PASS_TO_FAIL"):
        raise ValueError(f"{instance_id}: nonempty PASS_TO_FAIL cannot be exported")
    fail_to_pass = require_string_list(
        source.get("FAIL_TO_PASS"), "FAIL_TO_PASS", instance_id
    )
    if not fail_to_pass:
        raise ValueError(f"{instance_id}: empty FAIL_TO_PASS cannot be exported")

    source_install = require_mapping(
        source.get("install_config"), "install_config", instance_id
    )
    install_config = {
        "base_image_name": require_string(
            source_install.get("base_image_name"),
            "install_config.base_image_name",
            instance_id,
        ),
        "docker_specs": source_install.get("docker_specs"),
        "install": require_string_list(
            source_install.get("install"), "install_config.install", instance_id
        ),
        "log_parser": require_string(
            source_install.get("log_parser"), "install_config.log_parser", instance_id
        ),
        "test_cmd": require_string(
            source_install.get("test_cmd"), "install_config.test_cmd", instance_id
        ),
    }

    source_meta = require_mapping(source.get("meta"), "meta", instance_id)
    source_llm = require_mapping(
        source.get("meta_with_interface"), "meta_with_interface", instance_id
    )
    source_issues = require_mapping(
        source_llm.get("detected_issues"),
        "meta_with_interface.detected_issues",
        instance_id,
    )
    confidence = source_llm.get("confidence")
    if isinstance(confidence, bool) or not isinstance(confidence, (int, float)):
        raise ValueError(
            f"{instance_id}: meta_with_interface.confidence must be numeric"
        )
    llm_metadata = {
        "code": require_string(
            source_llm.get("code"), "meta_with_interface.code", instance_id
        ),
        "confidence": float(confidence),
        "detected_issues": {
            key: bool(source_issues.get(key, False)) for key in LLM_ISSUE_KEYS
        },
        "difficulty": require_string(
            source_llm.get("difficulty"), "meta_with_interface.difficulty", instance_id
        ),
        "external_urls": require_string_list(
            source_llm.get("external_urls"),
            "meta_with_interface.external_urls",
            instance_id,
        ),
        "intent_completeness": require_string(
            source_llm.get("intent_completeness"),
            "meta_with_interface.intent_completeness",
            instance_id,
        ),
        "pr_categories": require_string_list(
            source_llm.get("pr_categories"),
            "meta_with_interface.pr_categories",
            instance_id,
        ),
        "reasoning": require_string(
            source_llm.get("reasoning"), "meta_with_interface.reasoning", instance_id
        ),
        "test_alignment_issues": require_string_list(
            source_llm.get("test_alignment_issues"),
            "meta_with_interface.test_alignment_issues",
            instance_id,
        ),
    }
    pr_url = source_meta.get("pr_url")
    if pr_url is not None and not isinstance(pr_url, str):
        raise ValueError(f"{instance_id}: meta.pr_url must be a string or null")
    pr_labels = source_meta.get("pr_labels", [])

    return {
        "base_commit": require_string(
            source.get("base_commit"), "base_commit", instance_id
        ),
        "created_at": require_string(
            source.get("created_at"), "created_at", instance_id
        ),
        "image_name": require_string(
            source.get("image_name"), "image_name", instance_id
        ),
        "instance_id": instance_id,
        "interface": require_string(source.get("interface"), "interface", instance_id),
        "language": require_string(source.get("language"), "language", instance_id),
        "license": license_spdx,
        "patch": require_string(source.get("patch"), "patch", instance_id),
        "pr_description": require_string(
            source.get("pr_description"), "pr_description", instance_id
        ),
        "problem_statement": require_string(
            source.get("problem_statement"), "problem_statement", instance_id
        ),
        "repo": repo,
        "test_patch": require_string(
            source.get("test_patch"), "test_patch", instance_id
        ),
        "FAIL_TO_PASS": fail_to_pass,
        "PASS_TO_PASS": require_string_list(
            source.get("PASS_TO_PASS"), "PASS_TO_PASS", instance_id
        ),
        "install_config": install_config,
        "meta": {
            "llm_metadata": llm_metadata,
            "num_modified_files": optional_int(
                source_meta.get("num_modified_files"),
                "meta.num_modified_files",
                instance_id,
            ),
            # The collection API did not retain changed-line counts. Null is a
            # schema-valid public value and is more faithful than reconstructing
            # a number from the patch with different semantics.
            "num_modified_lines": optional_int(
                source_meta.get("num_modified_lines"),
                "meta.num_modified_lines",
                instance_id,
            ),
            "pr_author": require_string(
                source_meta.get("pr_author"), "meta.pr_author", instance_id
            ),
            "pr_labels": require_string_list(pr_labels, "meta.pr_labels", instance_id),
            "pr_url": pr_url,
        },
    }


def validate_public_rows(rows: list[dict[str, Any]]) -> None:
    if not rows:
        raise ValueError("no resolved rows to export")
    ids = [row["instance_id"] for row in rows]
    if len(ids) != len(set(ids)):
        raise ValueError("duplicate instance_id in public export")
    expected_keys = set(PUBLIC_KEYS)
    for row in rows:
        if set(row) != expected_keys:
            raise ValueError(
                f"{row.get('instance_id')}: public keys differ from required schema: "
                f"missing={sorted(expected_keys - set(row))}, extra={sorted(set(row) - expected_keys)}"
            )
        if not row["FAIL_TO_PASS"]:
            raise ValueError(
                f"{row['instance_id']}: empty FAIL_TO_PASS in public export"
            )
        if set(row["install_config"]) != set(INSTALL_CONFIG_KEYS):
            raise ValueError(
                f"{row['instance_id']}: install_config contains non-public keys"
            )
        if set(row["meta"]["llm_metadata"]) != set(LLM_METADATA_KEYS):
            raise ValueError(
                f"{row['instance_id']}: llm_metadata contains non-public keys"
            )


def validate_reference_schema(rows: list[dict[str, Any]], dataset_name: str) -> None:
    from datasets import Dataset, load_dataset

    reference = load_dataset(dataset_name, split="train")
    reference_keys = set(reference.features.keys())
    row_keys = set(rows[0])
    if row_keys != reference_keys:
        raise ValueError(
            f"reference schema mismatch: missing={sorted(reference_keys - row_keys)}, "
            f"extra={sorted(row_keys - reference_keys)}"
        )
    Dataset.from_list(rows).cast(reference.features)


def validate_skipped_rows(rows: list[dict[str, Any]], exported_ids: set[str]) -> None:
    ids = []
    for row in rows:
        instance_id = row.get("instance_id")
        if not isinstance(instance_id, str) or not instance_id:
            raise ValueError("skipped rows must have nonempty instance_id")
        ids.append(instance_id)
    if len(ids) != len(set(ids)):
        raise ValueError("duplicate instance_id in skipped rows")
    overlap = exported_ids & set(ids)
    if overlap:
        raise ValueError(f"exported/skipped instance overlap: {sorted(overlap)}")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--input", type=Path, required=True, help="resolved source task JSON"
    )
    parser.add_argument(
        "--license-progress",
        type=Path,
        action="append",
        required=True,
        help="accepted permissive-license progress JSONL; repeatable",
    )
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument(
        "--additional-output",
        type=Path,
        action="append",
        help="write the same validated public rows to an additional artifact; repeatable",
    )
    parser.add_argument("--summary-output", type=Path, required=True)
    parser.add_argument("--skipped-input", type=Path)
    parser.add_argument("--skipped-output", type=Path)
    parser.add_argument("--reference-dataset", default="nebius/SWE-rebench-V2")
    args = parser.parse_args()

    if (args.skipped_input is None) != (args.skipped_output is None):
        raise ValueError(
            "--skipped-input and --skipped-output must be supplied together"
        )
    additional_outputs = args.additional_output or []
    all_outputs = [args.output, *additional_outputs]
    if len(set(all_outputs)) != len(all_outputs):
        raise ValueError("public output paths must be unique")

    source_rows = read_json_list(args.input, "input")
    licenses = load_licenses(args.license_progress)
    public_rows = [project_public_row(row, licenses) for row in source_rows]
    validate_public_rows(public_rows)
    validate_reference_schema(public_rows, args.reference_dataset)

    skipped_rows: list[dict[str, Any]] = []
    if args.skipped_input is not None:
        skipped_rows = read_json_list(args.skipped_input, "skipped input")
        validate_skipped_rows(skipped_rows, {row["instance_id"] for row in public_rows})
        write_json(args.skipped_output, skipped_rows)

    for output_path in all_outputs:
        write_json(output_path, public_rows)
    write_json(
        args.summary_output,
        {
            "phase": 12,
            "exported_at_utc": datetime.now(timezone.utc)
            .replace(microsecond=0)
            .isoformat()
            .replace("+00:00", "Z"),
            "source_input": str(args.input),
            "source_sha256": file_sha256(args.input),
            "output": str(args.output),
            "output_sha256": file_sha256(args.output),
            "additional_outputs": [str(path) for path in additional_outputs],
            "public_row_count": len(public_rows),
            "skipped_row_count": len(skipped_rows),
            "license_counts": dict(
                sorted(Counter(row["license"] for row in public_rows).items())
            ),
            "reference_dataset": args.reference_dataset,
            "reference_schema_cast": "passed",
            "public_keys": list(PUBLIC_KEYS),
        },
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
