# Annotation Pipeline

This is the maintained pipeline for generating task interfaces and quality
annotations.

The final artifact is a JSONL file where each task has:

- `interface_generated`
- `interface_validation_status`
- `meta_with_interface.code`
- `meta_with_interface.pr_categories`
- `meta_with_interface.difficulty`
- `meta_with_interface.detected_issues`

The default online model is `deepseek-ai/DeepSeek-V4-Pro`, but the pipeline name
is intentionally model-agnostic.

## Requirements

```bash
pip install -r requirements.txt
export NEBIUS_API_KEY="..."
```

Input may be JSON array or JSONL. Records should contain:

- `instance_id`
- `repo`
- `problem_statement`
- `patch`
- `test_patch`
- `language` or `source_language`

If only `source_language` exists, `extract_interface_candidates.py` normalizes it
into `language` for downstream summaries.

## Full Run

Example using the copied permissive dataset:

```bash
SOURCE=data/rebench_permissive_final_dataset.jsonl
RUN=runs/rebench_permissive_final
FINAL=data/rebench_permissive_final_dataset.with_interfaces_and_meta.jsonl

mkdir -p "$RUN"
```

### 1. Extract Interface Candidates

```bash
python scripts/extract_interface_candidates.py \
  --input "$SOURCE" \
  --output "$RUN/interface_candidates.json" \
  --tree-sitter-cache-dir /private/tmp/tree-sitter-language-pack-cache
```

This writes a single candidate-enriched JSON file. Each record gets:

- `interfaces_candidates`
- `interfaces_candidates_text`
- `interfaces_tree_sitter_candidates`
- `interfaces_tree_sitter_output`
- `interfaces_tree_sitter_stats`

Extraction is Tree-sitter-only:

- the command fails if no Tree-sitter package is available;
- files without a supported Tree-sitter parser produce no candidates;
- every emitted candidate has `extraction_mode == "tree_sitter"`;
- `interfaces_tree_sitter_stats.tree_sitter_candidate_count` must equal
  `interfaces_tree_sitter_stats.candidate_count`.

### 2. Generate, Validate, And Materialize Interfaces

```bash
python scripts/generate_interfaces.py \
  --input "$RUN/interface_candidates.json" \
  --output "$RUN/with_generated_interfaces.jsonl" \
  --responses-output "$RUN/interface_generation.responses.json" \
  --validation "$RUN/interface_generation.validation.json" \
  --summary "$RUN/interface_generation.summary.json" \
  --model deepseek-ai/DeepSeek-V4-Pro \
  --api-base https://api.studio.nebius.com/v1/ \
  --max-workers 8 \
  --request-timeout 180 \
  --checkpoint-every 25 \
  --max-retries 5 \
  --retry-initial-sleep 8 \
  --retry-max-sleep 90
```

Behavior:

- Rows without candidates are not sent to the model.
- Existing `--responses-output` is reused automatically.
- Use `--retry-errors` to retry failed API rows.
- Use `--overwrite` only when intentionally recomputing from scratch.

Output fields include:

- `interface_original`
- `interface_generated`
- `interface`
- `interface_validation_status`

`interface_validation_status == "flagged"` means the generated names did not
match extracted candidates and the row should be excluded unless reviewed.

### 3. Annotate Quality, Categories, And Difficulty

```bash
python scripts/annotate_meta.py \
  --input "$RUN/with_generated_interfaces.jsonl" \
  --output "$FINAL" \
  --responses-output "$RUN/meta_annotation.responses.json" \
  --comparison "$RUN/meta_annotation.comparison.jsonl" \
  --summary "$RUN/meta_annotation.summary.json" \
  --model deepseek-ai/DeepSeek-V4-Pro \
  --api-base https://api.studio.nebius.com/v1/ \
  --max-workers 16 \
  --request-timeout 180 \
  --checkpoint-every 25 \
  --max-retries 5 \
  --retry-initial-sleep 8 \
  --retry-max-sleep 90
```

For prompt rendering, real generated interfaces are appended under
`### Interfaces`. The output file preserves the original `problem_statement` by
default. Add `--write-problem-statement-with-interfaces` only if the final JSONL
should physically include the interface block.

The final JSONL is the pool with codes, categories, and difficulty:

```text
$FINAL
```

Each row has `meta_with_interface`, for example:

```json
{
  "code": "A",
  "pr_categories": ["core_feat"],
  "difficulty": "medium",
  "detected_issues": {"B1": false, "...": false}
}
```

## Inspect The Final Pool

Use this compact summary after the run:

```bash
python - <<'PY'
import json
from collections import Counter
from pathlib import Path

path = Path("data/rebench_permissive_final_dataset.with_interfaces_and_meta.jsonl")
rows = [json.loads(line) for line in path.open(encoding="utf-8") if line.strip()]

codes = Counter()
difficulties = Counter()
categories = Counter()
issues = Counter()
languages = Counter()
interface_status = Counter()

for row in rows:
    meta = row.get("meta_with_interface") or {}
    codes[meta.get("code")] += 1
    difficulties[meta.get("difficulty")] += 1
    for category in meta.get("pr_categories") or []:
        categories[category] += 1
    for key, value in (meta.get("detected_issues") or {}).items():
        if value:
            issues[key] += 1
    languages[row.get("language") or row.get("source_language") or "unknown"] += 1
    interface_status[row.get("interface_validation_status")] += 1

print("rows", len(rows))
print("codes", dict(codes.most_common()))
print("difficulty", dict(difficulties.most_common()))
print("categories", dict(categories.most_common()))
print("detected_issues", dict(issues.most_common()))
print("languages", dict(languages.most_common()))
print("interface_status", dict(interface_status.most_common()))
PY
```

For a clean final training/eval pool, filter to:

```python
row["interface_validation_status"] == "ok"
and row["meta_with_interface"]["code"] == "A"
```

Keep B-coded rows if the goal is audit, calibration, or quality analysis rather
than an A-only pool.

## Optional: Append Interfaces To Problem Statements

Run this only for a selected downstream dataset:

```bash
python scripts/append_interfaces.py \
  "$FINAL" \
  data/rebench_permissive_final_dataset.with_interfaces_in_problem_statement.jsonl \
  --suffix-instance-ids
```

This appends only real interfaces. It never appends:

```text
No new interfaces are introduced.
```

## Resume And Failure Handling

- `generate_interfaces.py` resumes from `interface_generation.responses.json`.
- `annotate_meta.py` resumes from `meta_annotation.responses.json`.
- Use `--retry-errors` after provider failures or invalid meta JSON.
- Lower `--max-workers` first if the provider rate-limits.
- Keep all generated files in ignored local paths such as `data/`, `runs/`, or
  `.local_artifacts/`.
