#!/usr/bin/env python3
"""Generate, validate, and materialize interface annotations without sharding."""

from __future__ import annotations

import argparse
import json
import sys
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from lib.annotation_pipeline import (
    api_key_from_env,
    empty_interface_response,
    load_records,
    materialize_interfaces,
    render_template,
    request_one,
    should_retry_interface_response,
    validate_interface_records,
    write_json_atomic,
    write_jsonl,
)


DEFAULT_MODEL = "deepseek-ai/DeepSeek-V4-Pro"
DEFAULT_API_BASE = "https://api.studio.nebius.com/v1/"
DEFAULT_TEMPLATE = Path("prompts/annotations/interfaces_guided.j2")


def default_sidecar(output: Path, suffix: str) -> Path:
    return output.with_name(f"{output.name}{suffix}")


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description=(
            "Generate interfaces from extracted candidates, checkpoint responses, "
            "validate generated names, and write materialized JSONL."
        )
    )
    parser.add_argument("--input", required=True, help="JSON/JSONL records with interfaces_candidates.")
    parser.add_argument("--output", required=True, help="Materialized JSONL output.")
    parser.add_argument(
        "--responses-output",
        help="Intermediate resumable JSON. Defaults to <output>.responses.json.",
    )
    parser.add_argument("--validation", help="Validation JSON. Defaults to <output>.validation.json.")
    parser.add_argument("--summary", help="Summary JSON. Defaults to <output>.summary.json.")
    parser.add_argument("--template", default=str(DEFAULT_TEMPLATE))
    parser.add_argument("--model", default=DEFAULT_MODEL)
    parser.add_argument("--api-base", default=DEFAULT_API_BASE)
    parser.add_argument("--api-key")
    parser.add_argument("--max-workers", type=int, default=8)
    parser.add_argument("--request-timeout", type=float, default=180.0)
    parser.add_argument("--checkpoint-every", type=int, default=25)
    parser.add_argument("--max-retries", type=int, default=5)
    parser.add_argument("--retry-initial-sleep", type=float, default=8.0)
    parser.add_argument("--retry-max-sleep", type=float, default=90.0)
    parser.add_argument("--retry-errors", action="store_true")
    parser.add_argument("--overwrite", action="store_true")
    parser.add_argument("--keep-audit-fields", action="store_true")
    parser.add_argument("--max-validation-examples", type=int, default=100)
    return parser.parse_args()


def load_working_records(args: argparse.Namespace, responses_output: Path) -> list[dict[str, Any]]:
    if responses_output.exists() and not args.overwrite:
        return load_records(responses_output)
    return load_records(Path(args.input))


def build_requests(
    records: list[dict[str, Any]],
    template_text: str,
    retry_errors: bool,
) -> list[tuple[int, str]]:
    requests = []
    for idx, record in enumerate(records):
        response = record.get("interfaces_response")
        if response and not should_retry_interface_response(response, retry_errors):
            continue

        if not record.get("interfaces_candidates"):
            record["interfaces_response"] = empty_interface_response()
            continue

        prompt = render_template(template_text, record)
        requests.append((idx, prompt))
    return requests


def save_progress(records: list[dict[str, Any]], responses_output: Path) -> None:
    compact = []
    for record in records:
        item = dict(record)
        item.pop("interfaces_prompt", None)
        compact.append(item)
    write_json_atomic(responses_output, compact)


def main() -> int:
    args = parse_args()
    output_path = Path(args.output)
    responses_output = (
        Path(args.responses_output)
        if args.responses_output
        else default_sidecar(output_path, ".responses.json")
    )
    validation_path = (
        Path(args.validation) if args.validation else default_sidecar(output_path, ".validation.json")
    )
    summary_path = Path(args.summary) if args.summary else default_sidecar(output_path, ".summary.json")

    template_text = Path(args.template).read_text(encoding="utf-8")
    records = load_working_records(args, responses_output)
    requests = build_requests(records, template_text, args.retry_errors)

    if requests:
        api_key = api_key_from_env(args.api_key)
        completed = 0
        with ThreadPoolExecutor(max_workers=args.max_workers) as executor:
            futures = {
                executor.submit(
                    request_one,
                    api_key=api_key,
                    api_base=args.api_base,
                    model=args.model,
                    prompt=prompt,
                    request_timeout=args.request_timeout,
                    max_retries=args.max_retries,
                    retry_initial_sleep=args.retry_initial_sleep,
                    retry_max_sleep=args.retry_max_sleep,
                    parse_response_json=False,
                ): idx
                for idx, prompt in requests
            }
            for future in as_completed(futures):
                idx = futures[future]
                records[idx]["interfaces_response"] = future.result()
                completed += 1
                if args.checkpoint_every > 0 and completed % args.checkpoint_every == 0:
                    save_progress(records, responses_output)
                print(f"completed {completed}/{len(requests)}", file=sys.stderr)

    save_progress(records, responses_output)

    validation = validate_interface_records(records, max_examples=args.max_validation_examples)
    write_json_atomic(validation_path, validation)
    bad_ids = set(validation.get("bad_instance_ids") or [])

    materialized, materialize_summary = materialize_interfaces(
        records,
        bad_ids,
        drop_audit_fields=not args.keep_audit_fields,
    )
    write_jsonl(output_path, materialized)

    summary = {
        "input": args.input,
        "output": str(output_path),
        "responses_output": str(responses_output),
        "validation": str(validation_path),
        "template": args.template,
        "model": args.model,
        "api_base": args.api_base,
        "requests_sent": len(requests),
        "validation_totals": validation.get("totals", {}),
        "validation_issue_counts": validation.get("issue_counts", {}),
        **materialize_summary,
    }
    write_json_atomic(summary_path, summary)
    print(json.dumps(summary, ensure_ascii=False, indent=2))
    return 0 if not validation.get("issue_counts") else 2


if __name__ == "__main__":
    raise SystemExit(main())
