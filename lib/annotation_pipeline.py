from __future__ import annotations

import json
import os
import re
import time
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

from jinja2 import Environment, StrictUndefined, meta


EMPTY_INTERFACE = "No new interfaces are introduced."
ALLOWED_META_CODES = {"A", "B1", "B2", "B3", "B4", "B5", "B6", "B7", "B8", "B9", "B10", "B11"}
ALLOWED_DIFFICULTIES = {"easy", "medium", "hard"}
ALLOWED_PR_CATEGORIES = {
    "critical_bug",
    "major_bug",
    "minor_bug",
    "regression_bug",
    "edge_case_bug",
    "performance_bug",
    "security_bug",
    "integration_feat",
    "core_feat",
    "ui_ux_feat",
    "dev_ops_enh",
    "documentation_enh",
}
META_ISSUE_KEYS = {f"B{idx}" for idx in range(1, 12)}
NAME_RE = re.compile(r"^\s*Name:\s*`?([^`\n]+?)`?\s*$", flags=re.MULTILINE)


AUDIT_INTERFACE_FIELDS = {
    "interfaces_response",
    "interfaces_prompt",
    "prompt",
    "meta_prompt",
    "interfaces_candidates_text",
    "interfaces_tree_sitter_candidates",
    "interfaces_tree_sitter_output",
    "interfaces_tree_sitter_stats",
}


def load_records(path: Path) -> list[dict[str, Any]]:
    with path.open("r", encoding="utf-8", errors="replace") as handle:
        first = handle.read(1)
    if first == "[":
        payload = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(payload, list):
            raise TypeError(f"Expected JSON array in {path}")
        return payload

    records = []
    with path.open("r", encoding="utf-8") as handle:
        for line in handle:
            if line.strip():
                row = json.loads(line)
                if not isinstance(row, dict):
                    raise TypeError(f"Expected JSON object lines in {path}")
                records.append(row)
    return records


def write_json_atomic(path: Path, payload: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = path.with_name(f"{path.name}.tmp")
    tmp_path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    tmp_path.replace(path)


def write_jsonl(path: Path, records: list[dict[str, Any]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = path.with_name(f"{path.name}.tmp")
    with tmp_path.open("w", encoding="utf-8") as handle:
        for record in records:
            handle.write(json.dumps(record, ensure_ascii=False) + "\n")
    tmp_path.replace(path)


def get_template_vars(template_text: str) -> set[str]:
    env = Environment()
    parsed = env.parse(template_text)
    return set(meta.find_undeclared_variables(parsed))


def render_template(template_text: str, record: dict[str, Any]) -> str:
    env = Environment(undefined=StrictUndefined)
    template_vars = get_template_vars(template_text)
    missing = sorted(var for var in template_vars if var not in record)
    if missing:
        raise KeyError(
            f"Record {record.get('instance_id') or '<unknown>'} is missing template fields: "
            f"{', '.join(missing)}"
        )
    return env.from_string(template_text).render(**record)


def clean_model_output(text: str) -> str:
    stripped = text.strip()
    fence_match = re.fullmatch(r"```(?:json)?\s*(.*?)\s*```", stripped, flags=re.DOTALL)
    if fence_match:
        return fence_match.group(1).strip()
    return stripped


def extract_json_object(text: str) -> str | None:
    start = text.find("{")
    if start < 0:
        return None

    depth = 0
    in_string = False
    escaped = False
    for pos, char in enumerate(text[start:], start):
        if in_string:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == '"':
                in_string = False
            continue

        if char == '"':
            in_string = True
        elif char == "{":
            depth += 1
        elif char == "}":
            depth -= 1
            if depth == 0:
                return text[start : pos + 1]
    return None


def parse_json_output(text: str) -> tuple[Any, str | None]:
    if not text:
        return None, None
    try:
        return json.loads(text), None
    except json.JSONDecodeError as exc:
        embedded = extract_json_object(text)
        if embedded and embedded != text:
            try:
                return json.loads(embedded), None
            except json.JSONDecodeError:
                pass
        return None, str(exc)


def is_retryable_error(exc: Exception) -> bool:
    text = str(exc)
    return any(
        marker in text
        for marker in (
            "Error code: 429",
            "Error code: 500",
            "Error code: 502",
            "Error code: 503",
            "Error code: 504",
            "Error code: 529",
            "Unable to process request. Repeat the request later.",
            "rate limit",
            "temporarily unavailable",
            "Connection error",
            "connection error",
            "timed out",
            "Timeout",
        )
    )


def api_key_from_env(explicit: str | None = None) -> str:
    api_key = explicit or os.environ.get("OPENAI_API_KEY") or os.environ.get("NEBIUS_API_KEY")
    if not api_key:
        raise ValueError("API key is required via --api-key, OPENAI_API_KEY, or NEBIUS_API_KEY.")
    return api_key


def request_one(
    *,
    api_key: str,
    api_base: str,
    model: str,
    prompt: str,
    request_timeout: float,
    max_retries: int,
    retry_initial_sleep: float,
    retry_max_sleep: float,
    parse_response_json: bool,
) -> dict[str, Any]:
    from openai import OpenAI

    client = OpenAI(api_key=api_key, base_url=api_base)
    last_error = None
    for attempt in range(max_retries + 1):
        try:
            completion = client.chat.completions.create(
                model=model,
                messages=[
                    {"role": "system", "content": ""},
                    {"role": "user", "content": prompt},
                ],
                timeout=request_timeout,
            )
            content = ""
            if completion.choices and completion.choices[0].message:
                content = completion.choices[0].message.content or ""
            raw_clean = clean_model_output(content)
            parsed_json, json_error = (
                parse_json_output(raw_clean) if parse_response_json else (None, None)
            )
            return {
                "response": completion.to_dict(),
                "raw": content,
                "raw_clean": raw_clean,
                "json": parsed_json,
                "json_error": json_error,
                "error": None,
            }
        except Exception as exc:
            last_error = exc
            if attempt >= max_retries or not is_retryable_error(exc):
                break
            time.sleep(min(retry_max_sleep, retry_initial_sleep * (2 ** attempt)))

    return {
        "response": None,
        "raw": "",
        "raw_clean": "",
        "json": None,
        "json_error": None,
        "error": str(last_error),
    }


def empty_interface_response() -> dict[str, Any]:
    return {
        "response": None,
        "raw": EMPTY_INTERFACE,
        "raw_clean": EMPTY_INTERFACE,
        "json": None,
        "json_error": None,
        "error": None,
    }


def should_retry_interface_response(response: dict[str, Any] | None, retry_errors: bool) -> bool:
    return bool(retry_errors and response and response.get("error"))


def should_retry_meta_response(response: dict[str, Any] | None, retry_errors: bool) -> bool:
    if not retry_errors or not response:
        return False
    if response.get("error") or response.get("json_error"):
        return True
    return bool(validate_meta_payload(response.get("json")))


def validate_meta_payload(payload: Any) -> list[str]:
    issues = []
    if not isinstance(payload, dict):
        return ["not_object"]

    if payload.get("code") not in ALLOWED_META_CODES:
        issues.append("bad_code")

    if payload.get("difficulty") not in ALLOWED_DIFFICULTIES:
        issues.append("bad_difficulty")

    categories = payload.get("pr_categories")
    if not isinstance(categories, list) or not categories:
        issues.append("bad_categories_shape")
    else:
        invalid_categories = [
            category for category in categories if category not in ALLOWED_PR_CATEGORIES
        ]
        if invalid_categories:
            issues.append("bad_category_value")

    detected = payload.get("detected_issues")
    if not isinstance(detected, dict):
        issues.append("missing_detected_issues")
    else:
        missing_keys = META_ISSUE_KEYS - set(detected)
        extra_keys = set(detected) - META_ISSUE_KEYS
        nonbool_keys = {
            key
            for key, value in detected.items()
            if key in META_ISSUE_KEYS and not isinstance(value, bool)
        }
        if missing_keys:
            issues.append("detected_issues_missing_keys")
        if extra_keys:
            issues.append("detected_issues_extra_keys")
        if nonbool_keys:
            issues.append("detected_issues_nonbool")

    return issues


def response_text(response: dict[str, Any] | None) -> str:
    response = response or {}
    return str(response.get("raw_clean") or response.get("raw") or "").strip()


def has_interface_text(value: Any) -> bool:
    if not isinstance(value, str):
        return False
    text = value.strip()
    if not text:
        return False
    normalized = " ".join(text.lower().split())
    return normalized not in {
        "no new interfaces are introduced.",
        "no new interfaces are introduced",
        "no new interface is introduced.",
        "no new interface is introduced",
        "no interfaces are introduced.",
        "no interfaces are introduced",
        "no interface is introduced.",
        "no interface is introduced",
        "none",
        "n/a",
    }


def choose_interface(row: dict[str, Any]) -> tuple[str | None, str]:
    for field in ("interface_generated", "interface"):
        value = row.get(field)
        if has_interface_text(value):
            return str(value).strip(), field
    return None, "none"


def append_interface_block(problem_statement: Any, interface_text: str) -> str:
    statement = "" if problem_statement is None else str(problem_statement)
    return f"{statement.rstrip()}\n\n### Interfaces\n\n{interface_text.strip()}\n"


def problem_statement_with_interfaces(row: dict[str, Any]) -> tuple[str, dict[str, Any]]:
    original = row.get("problem_statement")
    original_text = "" if original is None else str(original)
    interface_text, interface_source = choose_interface(row)
    if interface_text is None:
        return original_text, {
            "interface_source": "none",
            "has_interface": False,
            "interface_chars": 0,
            "problem_statement_changed": False,
        }
    return append_interface_block(original_text, interface_text), {
        "interface_source": interface_source,
        "has_interface": True,
        "interface_chars": len(interface_text),
        "problem_statement_changed": True,
    }


def candidate_names(record: dict[str, Any]) -> set[str]:
    names = set()
    for candidate in record.get("interfaces_candidates") or []:
        value = candidate.get("display_name") or candidate.get("name")
        if isinstance(value, str) and value.strip():
            names.add(value.strip())
    return names


def output_names(text: str) -> list[str]:
    if text.strip() == EMPTY_INTERFACE:
        return []
    names = []
    for match in NAME_RE.finditer(text):
        value = match.group(1).strip().strip("`").strip()
        if value:
            names.append(value)
    return names


def validate_interface_record(record: dict[str, Any]) -> dict[str, Any]:
    candidates = candidate_names(record)
    text = response_text(record.get("interfaces_response"))
    names = output_names(text)
    name_set = set(names)
    duplicate_names = sorted(name for name, count in Counter(names).items() if count > 1)

    issues = []
    if not text:
        issues.append("empty_response_text")
    if not candidates and text and text != EMPTY_INTERFACE:
        issues.append("nonempty_output_without_candidates")
    if candidates and text == EMPTY_INTERFACE:
        issues.append("empty_output_with_candidates")
    if candidates and text and text != EMPTY_INTERFACE and not names:
        issues.append("no_name_lines_in_nonempty_output")

    missing = sorted(candidates - name_set)
    extra = sorted(name_set - candidates)
    if missing:
        issues.append("missing_candidate_names")
    if extra:
        issues.append("extra_output_names")
    if duplicate_names:
        issues.append("duplicate_output_names")

    response = record.get("interfaces_response") or {}
    if response.get("error"):
        issues.append("api_error")

    return {
        "instance_id": record.get("instance_id") or record.get("id"),
        "candidate_names": sorted(candidates),
        "output_names": names,
        "missing": missing,
        "extra": extra,
        "duplicates": duplicate_names,
        "issues": issues,
        "api_error": response.get("error"),
    }


def validate_interface_records(records: list[dict[str, Any]], max_examples: int = 25) -> dict[str, Any]:
    totals = Counter()
    issue_counts = Counter()
    examples = []
    bad_instance_ids = []

    for record in records:
        result = validate_interface_record(record)
        totals["records"] += 1
        if result["candidate_names"]:
            totals["candidate_records"] += 1
        totals["candidate_names"] += len(result["candidate_names"])
        totals["output_names"] += len(result["output_names"])
        if not result["issues"]:
            totals["ok_records"] += 1
        else:
            totals["bad_records"] += 1
            if result["instance_id"] is not None:
                bad_instance_ids.append(str(result["instance_id"]))
            for issue in result["issues"]:
                issue_counts[issue] += 1
            if len(examples) < max_examples:
                examples.append(result)

    return {
        "totals": dict(totals),
        "issue_counts": dict(sorted(issue_counts.items())),
        "bad_instance_ids": sorted(set(bad_instance_ids)),
        "examples": examples,
    }


def materialize_interfaces(
    records: list[dict[str, Any]],
    bad_instance_ids: set[str],
    *,
    drop_audit_fields: bool,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    materialized = []
    counts = Counter()
    language_counts = Counter()

    for record in records:
        item = dict(record)
        rid = str(item.get("instance_id") or item.get("id") or "")
        generated = response_text(item.get("interfaces_response")) or EMPTY_INTERFACE
        if "interface" in item and "interface_original" not in item:
            item["interface_original"] = item.get("interface")
        item["interface_generated"] = generated
        item["interface"] = generated
        item["interface_validation_status"] = "flagged" if rid in bad_instance_ids else "ok"
        if drop_audit_fields:
            for field in AUDIT_INTERFACE_FIELDS:
                item.pop(field, None)
        materialized.append(item)

        counts["record_count"] += 1
        counts["nonempty_interfaces" if has_interface_text(generated) else "empty_interfaces"] += 1
        if item["interface_validation_status"] == "flagged":
            counts["flagged_records"] += 1
        if item.get("language"):
            language_counts[str(item["language"])] += 1

    return materialized, {**dict(counts), "language_counts": dict(sorted(language_counts.items()))}


def old_meta_code(record: dict[str, Any]) -> str | None:
    meta_value = record.get("meta")
    if isinstance(meta_value, dict):
        llm_metadata = meta_value.get("llm_metadata")
        if isinstance(llm_metadata, dict) and llm_metadata.get("code"):
            return str(llm_metadata["code"])
        if meta_value.get("code"):
            return str(meta_value["code"])
    return None


def materialize_meta(
    base_records: list[dict[str, Any]],
    response_records: list[dict[str, Any]],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], dict[str, Any]]:
    response_by_id = {
        str(record.get("instance_id") or record.get("id") or ""): record
        for record in response_records
    }
    output_records = []
    comparisons = []
    counts = Counter()
    old_counts = Counter()
    new_counts = Counter()
    transition_counts = Counter()
    language_counts = Counter()
    changed_by_language = Counter()
    interface_status_counts = Counter()
    meta_schema_issue_counts = Counter()
    meta_schema_issue_ids = []
    missing_meta_ids = []

    for record in base_records:
        rid = str(record.get("instance_id") or record.get("id") or "")
        response_record = response_by_id.get(rid)
        response = (response_record or {}).get("meta_prompt_response") or {}
        parsed = response.get("json")
        if not isinstance(parsed, dict):
            missing_meta_ids.append(rid)
            continue

        schema_issues = validate_meta_payload(parsed)
        if schema_issues:
            meta_schema_issue_ids.append(rid)
            for issue in schema_issues:
                meta_schema_issue_counts[issue] += 1

        old = old_meta_code(record)
        new = str(parsed.get("code")) if parsed.get("code") is not None else None
        language = str(record.get("language") or "unknown")
        interface_status = str(record.get("interface_validation_status") or "unknown")

        item = dict(record)
        item["meta_with_interface"] = parsed
        item["meta_with_interface_response_status"] = {
            "error": response.get("error"),
            "json_error": response.get("json_error"),
        }
        output_records.append(item)

        comparison = {
            "instance_id": rid,
            "language": language,
            "interface_validation_status": interface_status,
            "old_code": old,
            "new_code": new,
            "changed": old != new,
            "new_difficulty": parsed.get("difficulty"),
            "new_pr_categories": parsed.get("pr_categories"),
        }
        comparisons.append(comparison)

        counts["record_count"] += 1
        if old:
            old_counts[old] += 1
        if new:
            new_counts[new] += 1
        transition_counts[f"{old or '<missing>'}->{new or '<missing>'}"] += 1
        language_counts[language] += 1
        interface_status_counts[interface_status] += 1
        if old != new:
            counts["changed_code_records"] += 1
            changed_by_language[language] += 1

    transition_matrix: dict[str, dict[str, int]] = defaultdict(dict)
    for key, count in transition_counts.items():
        old, new = key.split("->", 1)
        transition_matrix[old][new] = count

    summary = {
        "record_count": counts["record_count"],
        "missing_meta_count": len(missing_meta_ids),
        "missing_meta_ids": missing_meta_ids[:100],
        "meta_schema_issue_count": len(meta_schema_issue_ids),
        "meta_schema_issue_ids": meta_schema_issue_ids[:100],
        "meta_schema_issue_counts": dict(sorted(meta_schema_issue_counts.items())),
        "changed_code_records": counts["changed_code_records"],
        "old_code_counts": dict(sorted(old_counts.items())),
        "new_code_counts": dict(sorted(new_counts.items())),
        "transition_matrix": {
            old: dict(sorted(values.items())) for old, values in sorted(transition_matrix.items())
        },
        "language_counts": dict(sorted(language_counts.items())),
        "changed_by_language": dict(sorted(changed_by_language.items())),
        "interface_status_counts": dict(sorted(interface_status_counts.items())),
    }
    return output_records, comparisons, summary


def suffix_instance_id_if_needed(row: dict[str, Any], suffix: str) -> tuple[dict[str, Any], bool]:
    item = dict(row)
    original_id = str(item["instance_id"])
    has_interface = False
    concat_meta = item.get("problem_statement_interface_concat")
    if isinstance(concat_meta, dict) and isinstance(concat_meta.get("has_interface"), bool):
        has_interface = concat_meta["has_interface"]
    else:
        interface_text, _source = choose_interface(item)
        has_interface = interface_text is not None

    item["instance_id_original"] = item.get("instance_id_original", original_id)
    item["instance_id_has_interface_suffix"] = has_interface
    if has_interface and not original_id.endswith(suffix):
        item["instance_id"] = f"{original_id}{suffix}"
        return item, True
    return item, False
