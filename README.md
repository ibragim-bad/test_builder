# SWE-rebench-v2 builder

Tools for SWE-rebench-v2 annotation, Docker image building, and evaluation.

The maintained annotation path is now intentionally small:

1. `scripts/extract_interface_candidates.py` extracts Tree-sitter interface candidates.
2. `scripts/generate_interfaces.py` calls the configured LLM, checkpoints interface responses, validates them, and writes materialized interface JSONL.
3. `scripts/annotate_meta.py` appends real interfaces into the prompt problem statement, calls the configured LLM for meta labels, and writes final `meta_with_interface` JSONL.

Use `scripts/append_interfaces.py` only when a selected downstream dataset should physically include `### Interfaces` in `problem_statement` and optionally suffix interface task IDs.

See `ANNOTATION_PIPELINE.md` for the full command sequence from source JSONL to
the final pool with `code`, `pr_categories`, and `difficulty`.

## Repository Layout

- `scripts/extract_interface_candidates.py` - stage 1, static candidate extraction.
- `scripts/generate_interfaces.py` - stage 2, interface LLM generation, resume, validation, materialization.
- `scripts/annotate_meta.py` - stage 3, meta annotation with generated interfaces.
- `scripts/append_interfaces.py` - optional final dataset post-processing.
- `prompts/annotations/interfaces_guided.j2` - canonical interface prompt.
- `prompts/annotations/meta_info.j2` - canonical A/B1-B11 meta prompt.
- `prompts/annotations/interfaces.j2` - legacy free-form comparison prompt.
- `prompts/installer/`, `base_dockerfiles/`, `combine.Dockerfile.j2` - Docker image build assets.
- `scripts/build_base_images.py`, `scripts/build_instance_images.py`, `scripts/eval.py` - Docker/eval tooling.
- `data/`, `runs/`, `.local_artifacts/` - ignored local datasets and generated outputs.

## Requirements

```bash
pip install -r requirements.txt
export NEBIUS_API_KEY="..."
```

## Annotation Flow

Extract candidates:

```bash
SOURCE=data/rebench_permissive_final_dataset.jsonl
RUN=runs/rebench_permissive_final
FINAL=data/rebench_permissive_final_dataset.with_interfaces_and_meta.jsonl

mkdir -p "$RUN"

python scripts/extract_interface_candidates.py \
  --input "$SOURCE" \
  --output "$RUN/interface_candidates.json" \
  --tree-sitter-cache-dir /private/tmp/tree-sitter-language-pack-cache
```

Extraction is strict Tree-sitter-only. Every emitted candidate has
`extraction_mode=tree_sitter`, and
`tree_sitter_candidate_count == candidate_count` in the extraction stats.

Generate, validate, and materialize interfaces:

```bash
python scripts/generate_interfaces.py \
  --input "$RUN/interface_candidates.json" \
  --output "$RUN/with_generated_interfaces.jsonl" \
  --responses-output "$RUN/interface_generation.responses.json" \
  --validation "$RUN/interface_generation.validation.json" \
  --summary "$RUN/interface_generation.summary.json"
```

Run meta annotation:

```bash
python scripts/annotate_meta.py \
  --input "$RUN/with_generated_interfaces.jsonl" \
  --output "$FINAL" \
  --responses-output "$RUN/meta_annotation.responses.json" \
  --comparison "$RUN/meta_annotation.comparison.jsonl" \
  --summary "$RUN/meta_annotation.summary.json"
```

Optional final dataset post-processing:

```bash
python scripts/append_interfaces.py \
  data/selected_tasks.jsonl \
  data/selected_tasks.with_interfaces.jsonl \
  --suffix-instance-ids
```

## Resume Behavior

`generate_interfaces.py` and `annotate_meta.py` both write intermediate response JSON files. Re-running the same command reuses that file unless `--overwrite` is passed. Use `--retry-errors` to retry rows with failed API responses or invalid meta JSON.

## Docker And Eval

Build base Docker images:

```bash
python scripts/build_base_images.py --dockerfiles-dir base_dockerfiles
```

Build per-task instance images:

```bash
python scripts/build_instance_images.py \
  --json data/tasks.json \
  --template combine.Dockerfile.j2 \
  --output-dir dockerfiles
```

Run evaluation:

```bash
python scripts/eval.py --json data/tasks.json --patches data/patches.json
```

## Artifact Policy

Generated datasets, model responses, checkpoints, eval YAMLs, notebooks, local samples, and old experiment outputs are not source. Keep them in `data/`, `runs/`, or `.local_artifacts/`; all are ignored by git. See `docs/artifacts.md`.
