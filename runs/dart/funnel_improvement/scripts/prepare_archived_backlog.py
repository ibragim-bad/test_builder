#!/usr/bin/env python3
"""Make a self-contained, auditable Dart repair queue from the archived EV run.

This is intentionally a run-local bookkeeping helper.  It copies no benchmark
payload into the pre-existing Dart final artifact and never changes a patch;
it only joins the immutable archived EV inputs to their collection-time star
snapshots and records the historical EV decision for each instance.
"""

from __future__ import annotations

import hashlib
import json
from collections import Counter
from pathlib import Path
from typing import Any


ARCHIVE = Path("/mnt/llm/home/vladimir/runs_0709/dart")
RUN = Path(__file__).resolve().parents[1]
INPUT = RUN / "input"

INPUT_SOURCES = (
    "execution_validation/dart_rebench_full_from_repo_configs.recoverable_anyexit.normalized.workspace_link.row_specific_tests.lowercase_ids.json",
    "execution_validation/dart_rebench_missing_row_specific_tranche1_159_no_terminalstudio179.full_lowercase_ids.json",
    "execution_validation/dart_rebench_missing_row_specific_tranche2_remaining117_no_serverpod5251.full_lowercase_ids.json",
    "tranche2/execution_validation/dart_rebench_tranche2_full_row_specific.no_flutter179039_no_sass286.lowercase_ids.json",
    "tranche3/execution_validation/dart_rebench_tranche3_90_39_row_specific.lowercase_ids.json",
)
OUTPUT_SOURCES = (
    "execution_validation/full_123_row_specific_lc_100gb_validation_stdout_results.json",
    "execution_validation/missing_row_specific_tranche1_159_no_terminalstudio179_lc_100gb_validation_stdout_results.json",
    "execution_validation/missing_row_specific_tranche2_remaining117_no_serverpod5251_lc_100gb_validation_stdout_results.json",
    "tranche2/execution_validation/tranche2_full_row_specific_no_flutter179039_no_sass286_lc_100gb_validation_stdout_results.json",
    "tranche3/execution_validation/tranche3_90_39_row_specific_lc_100gb_validation_stdout_results.json",
)
STAR_SOURCES = (
    "collection/dart_repos_100_stars_permissive_progress.jsonl",
    "tranche2/collection/dart_repos_100_stars_permissive_progress.jsonl",
    "tranche3/collection/dart_repos_90_39_stars_permissive_progress.jsonl",
)
INPUT_TO_STAR_SOURCE = {
    INPUT_SOURCES[0]: STAR_SOURCES[0],
    INPUT_SOURCES[1]: STAR_SOURCES[0],
    INPUT_SOURCES[2]: STAR_SOURCES[0],
    INPUT_SOURCES[3]: STAR_SOURCES[1],
    INPUT_SOURCES[4]: STAR_SOURCES[2],
}
CAMERA_READY_ONLY = {"flame-engine__flame-3910"}


def read_json(path: Path) -> Any:
    with path.open(encoding="utf-8") as handle:
        return json.load(handle)


def write_json(path: Path, value: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def canonical(repo: str) -> str:
    return repo.lower()


def compact_ev(row: dict[str, Any], source: str) -> dict[str, Any]:
    buckets = {key: row.get(key, []) for key in ("FAIL_TO_PASS", "FAIL_TO_FAIL", "PASS_TO_PASS", "PASS_TO_FAIL")}
    return {
        "source": source,
        "has_bucket_fields": all(key in row for key in buckets),
        "resolved": row.get("resolved"),
        "bucket_counts": {key: len(value) if isinstance(value, list) else None for key, value in buckets.items()},
        # Full retained stdout/stderr remains immutable at ARCHIVE/source and
        # is copied only for a diagnosed repair batch.  Keeping pointers here
        # avoids duplicating hundreds of megabytes of private raw logs.
        "raw_log_fields": {key: len(row.get(key, "")) for key in ("build_log", "test_log", "log_before", "log_after")},
    }


def main() -> int:
    if not ARCHIVE.is_dir():
        raise SystemExit(f"archived source unavailable: {ARCHIVE}")

    # The archived sources are intentionally disjoint EV submission inputs.
    rows: list[dict[str, Any]] = []
    for source in INPUT_SOURCES:
        payload = read_json(ARCHIVE / source)
        if not isinstance(payload, list):
            raise ValueError(f"not a JSON list: {source}")
        for row in payload:
            copied = dict(row)
            copied["archive_input_source"] = source
            rows.append(copied)
    ids = [row["instance_id"] for row in rows]
    if len(rows) != 863 or len(set(ids)) != len(ids):
        raise ValueError(f"expected 863 unique archived rows, got rows={len(rows)} unique={len(set(ids))}")

    # Preserve all retained EV outputs.  Two operations completed with partial
    # records; their absence of bucket fields is evidence, not an implicit pass.
    evidence: dict[str, list[dict[str, Any]]] = {}
    for source in OUTPUT_SOURCES:
        for row in read_json(ARCHIVE / source):
            instance_id = row.get("instance_id")
            if instance_id:
                evidence.setdefault(instance_id, []).append(compact_ev(row, source))
    strict_ids = {
        instance_id
        for instance_id, attempts in evidence.items()
        if any(
            attempt["bucket_counts"]["FAIL_TO_PASS"]
            and not attempt["bucket_counts"]["PASS_TO_FAIL"]
            for attempt in attempts
        )
    }
    if len(strict_ids) != 50:
        raise ValueError(f"expected 50 historic strict EV passes, got {len(strict_ids)}")

    # Use collection-time permissive snapshots, not live stars.  Repositories
    # in more than one snapshot are expected to have equal preserved star data.
    snapshots: dict[str, dict[str, dict[str, Any]]] = {}
    conflicts: list[dict[str, Any]] = []
    for source in STAR_SOURCES:
        with (ARCHIVE / source).open(encoding="utf-8") as handle:
            for line in handle:
                item = json.loads(line)
                metadata = item.get("metadata") or {}
                repo = item.get("canonical_slug") or item.get("input_repo")
                stars = metadata.get("stars")
                if not repo or not isinstance(stars, int):
                    continue
                key = canonical(repo)
                record = {"canonical_repo": repo, "stars": stars, "source": source, "status": item.get("status")}
                source_snapshots = snapshots.setdefault(source, {})
                old = source_snapshots.get(key)
                if old and old["stars"] != stars:
                    conflicts.append({"repo": repo, "old": old, "new": record})
                source_snapshots.setdefault(key, record)
    if conflicts:
        raise ValueError(f"conflicting archived star snapshots: {conflicts[:3]}")

    enriched: list[dict[str, Any]] = []
    missing_stars: list[str] = []
    for row in rows:
        star_source = INPUT_TO_STAR_SOURCE[row["archive_input_source"]]
        record = snapshots[star_source].get(canonical(row["repo"]))
        if record is None:
            missing_stars.append(row["instance_id"])
            continue
        item = dict(row)
        item["archive_ev_evidence"] = evidence.get(row["instance_id"], [])
        item["test_patch_sha256"] = hashlib.sha256(item["test_patch"].encode("utf-8")).hexdigest()
        item["star_snapshot"] = record
        item["star_filter_decision"] = "retained_repo_stars_gte_20" if record["stars"] >= 20 else "excluded_repo_stars_lt_20"
        if item["star_filter_decision"] == "retained_repo_stars_gte_20":
            enriched.append(item)
    if missing_stars:
        raise ValueError(f"missing archived star snapshot for {len(missing_stars)} rows: {missing_stars[:10]}")
    if len(enriched) != 863 or min(item["star_snapshot"]["stars"] for item in enriched) != 30:
        raise ValueError("all 863 archived rows must satisfy the historical >=20-star filter with min 30")

    existing = read_json(RUN.parent / "final" / "dart_rebench_camera_ready.json")
    existing_ids = {row["instance_id"] for row in existing}
    backlog: list[dict[str, Any]] = []
    exclusions: list[dict[str, str]] = []
    for row in enriched:
        instance_id = row["instance_id"]
        if instance_id in strict_ids:
            exclusions.append({"instance_id": instance_id, "reason": "historic_strict_ev_pass"})
        elif instance_id in CAMERA_READY_ONLY:
            exclusions.append({"instance_id": instance_id, "reason": "already_camera_ready_preexisting_ev_pass"})
        elif instance_id in existing_ids:
            exclusions.append({"instance_id": instance_id, "reason": "overlap_existing_dart_final_artifact"})
        else:
            backlog.append(row)
    backlog.sort(key=lambda row: (-row["star_snapshot"]["stars"], canonical(row["repo"]), row["instance_id"]))
    if len(backlog) != 812:
        raise ValueError(f"expected 812-row repair backlog, got {len(backlog)}; exclusions={Counter(x['reason'] for x in exclusions)}")
    if set(row["instance_id"] for row in backlog) & existing_ids:
        raise ValueError("backlog overlaps existing Dart artifact")

    manifest = {
        "archive_root": str(ARCHIVE),
        "archived_ev_rows": len(rows),
        "historical_strict_ev_passes": len(strict_ids),
        "already_camera_ready_excluded": sorted(CAMERA_READY_ONLY),
        "star_filter": {"minimum_required": 20, "qualified_rows": len(enriched), "minimum_observed": min(row["star_snapshot"]["stars"] for row in enriched)},
        "repair_backlog_rows": len(backlog),
        "existing_final_rows_not_modified": len(existing_ids),
        "input_sources": list(INPUT_SOURCES),
        "ev_output_sources": list(OUTPUT_SOURCES),
        "star_snapshot_sources": list(STAR_SOURCES),
        "strict_pass_ids": sorted(strict_ids),
        "exclusion_counts": dict(sorted(Counter(item["reason"] for item in exclusions).items())),
        "star_source_counts": dict(sorted(Counter(row["star_snapshot"]["source"] for row in enriched).items())),
    }
    row_audit = [
        {
            "instance_id": row["instance_id"],
            "repo": row["repo"],
            "archive_input_source": row["archive_input_source"],
            "star_snapshot": row["star_snapshot"],
            "star_filter_decision": row["star_filter_decision"],
            "test_patch_sha256": row["test_patch_sha256"],
            "historical_ev_output_sources": [item["source"] for item in row["archive_ev_evidence"]],
        }
        for row in enriched
    ]
    write_json(INPUT / "archived_ev_rows.star_join_audit.json", row_audit)
    write_json(INPUT / "historical_strict_ev_passes.json", sorted(strict_ids))
    write_json(INPUT / "repair_backlog_812.json", backlog)
    write_json(INPUT / "backlog_exclusions.json", exclusions)
    write_json(INPUT / "archive_manifest.json", manifest)
    print(json.dumps({"archived_rows": len(rows), "strict_passes": len(strict_ids), "backlog": len(backlog), "min_stars": manifest["star_filter"]["minimum_observed"]}, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
