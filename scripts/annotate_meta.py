#!/usr/bin/env python3
"""Run meta annotation on interface-materialized records without sharding."""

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
    load_records,
    materialize_meta,
    problem_statement_with_interfaces,
    render_template,
    request_one,
    should_retry_meta_response,
    write_json_atomic,
    write_jsonl,
)


DEFAULT_MODEL = "deepseek-ai/DeepSeek-V4-Pro"
DEFAULT_API_BASE = "https://api.studio.nebius.com/v1/"
DEFAULT_TEMPLATE = Path("prompts/annotations/meta_info.j2")


def default_sidecar(output: Path, suffix: str) -> Path:
    return output.with_name(f"{output.name}{suffix}")


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description=(
            "Annotate task meta labels from a JSONL file with generated interfaces. "
            "The prompt problem_statement is augmented with real interface blocks."
        )
    )
    parser.add_argument("--input", required=True, help="JSONL output from generate_interfaces.py.")
    parser.add_argument("--output", required=True, help="Final JSONL with meta_with_interface.")
    parser.add_argument(
        "--responses-output",
        help="Intermediate resumable JSON. Defaults to <output>.responses.json.",
    )
    parser.add_argument("--comparison", help="Comparison JSONL. Defaults to <output>.comparison.jsonl.")
    parser.add_argument("--summary", help="Summary JSON. Defaults to <output>.summary.json.")
    parser.add_argument("--template", default=str(DEFAULT_TEMPLATE))
    parser.add_argument("--model", default=DEFAULT_MODEL)
    parser.add_argument("--api-base", default=DEFAULT_API_BASE)
    parser.add_argument("--api-key")
    parser.add_argument("--max-workers", type=int, default=16)
    parser.add_argument("--request-timeout", type=float, default=180.0)
    parser.add_argument("--checkpoint-every", type=int, default=25)
    parser.add_argument("--max-retries", type=int, default=5)
    parser.add_argument("--retry-initial-sleep", type=float, default=8.0)
    parser.add_argument("--retry-max-sleep", type=float, default=90.0)
    parser.add_argument("--retry-errors", action="store_true")
    parser.add_argument("--overwrite", action="store_true")
    parser.add_argument(
        "--write-problem-statement-with-interfaces",
        action="store_true",
        help="Also write augmented problem_statement into the final JSONL.",
    )
    return parser.parse_args()


def load_working_records(args: argparse.Namespace, responses_output: Path) -> list[dict[str, Any]]:
    if responses_output.exists() and not args.overwrite:
        return load_records(responses_output)
    return load_records(Path(args.input))


def prompt_record(record: dict[str, Any]) -> dict[str, Any]:
    item = dict(record)
    augmented, concat_meta = problem_statement_with_interfaces(record)
    item["problem_statement"] = augmented
    item["meta_annotation_problem_statement_interface_concat"] = concat_meta
    return item


def build_requests(
    records: list[dict[str, Any]],
    template_text: str,
    retry_errors: bool,
) -> list[tuple[int, str]]:
    requests = []
    for idx, record in enumerate(records):
        response = record.get("meta_prompt_response")
        if response and not should_retry_meta_response(response, retry_errors):
            continue
        requests.append((idx, render_template(template_text, prompt_record(record))))
    return requests


def save_progress(records: list[dict[str, Any]], responses_output: Path) -> None:
    compact = []
    for record in records:
        item = dict(record)
        item.pop("meta_prompt", None)
        compact.append(item)
    write_json_atomic(responses_output, compact)


def maybe_write_augmented_problem_statements(records: list[dict[str, Any]]) -> None:
    for record in records:
        augmented, concat_meta = problem_statement_with_interfaces(record)
        record["problem_statement_original"] = record.get("problem_statement")
        record["problem_statement"] = augmented
        record["problem_statement_interface_concat"] = concat_meta


def main() -> int:
    args = parse_args()
    input_path = Path(args.input)
    output_path = Path(args.output)
    responses_output = (
        Path(args.responses_output)
        if args.responses_output
        else default_sidecar(output_path, ".responses.json")
    )
    comparison_path = (
        Path(args.comparison) if args.comparison else default_sidecar(output_path, ".comparison.jsonl")
    )
    summary_path = Path(args.summary) if args.summary else default_sidecar(output_path, ".summary.json")

    template_text = Path(args.template).read_text(encoding="utf-8")
    base_records = load_records(input_path)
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
                    parse_response_json=True,
                ): idx
                for idx, prompt in requests
            }
            for future in as_completed(futures):
                idx = futures[future]
                records[idx]["meta_prompt_response"] = future.result()
                completed += 1
                if args.checkpoint_every > 0 and completed % args.checkpoint_every == 0:
                    save_progress(records, responses_output)
                print(f"completed {completed}/{len(requests)}", file=sys.stderr)

    save_progress(records, responses_output)
    output_records, comparisons, meta_summary = materialize_meta(base_records, records)
    if args.write_problem_statement_with_interfaces:
        maybe_write_augmented_problem_statements(output_records)

    write_jsonl(output_path, output_records)
    write_jsonl(comparison_path, comparisons)
    summary = {
        "input": str(input_path),
        "output": str(output_path),
        "responses_output": str(responses_output),
        "comparison": str(comparison_path),
        "template": args.template,
        "model": args.model,
        "api_base": args.api_base,
        "requests_sent": len(requests),
        "problem_statement_augmented_for_prompt": True,
        "problem_statement_augmented_in_output": args.write_problem_statement_with_interfaces,
        **meta_summary,
    }
    write_json_atomic(summary_path, summary)
    print(json.dumps(summary, ensure_ascii=False, indent=2))
    if summary["missing_meta_count"] or summary.get("meta_schema_issue_count", 0):
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
