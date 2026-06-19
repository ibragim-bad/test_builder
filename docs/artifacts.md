# Local Artifact Policy

This repository should keep source code, prompt templates, and runbooks in git.
Generated datasets and run outputs should stay local.

## Ignored Local Areas

- `data/` - local source datasets, materialized annotation outputs, pool outputs, and Tree-sitter caches.
- `runs/` - candidate files, resumable model responses, checkpoints, logs, and run summaries.
- `.local_artifacts/` - archived root outputs and legacy experiment files moved out of the repo surface.
- `logs/` and `dockerfiles/` - runtime/build outputs.

## What Belongs In Git

- Maintained Python scripts under `scripts/`.
- Prompt templates under `prompts/`.
- Dockerfile templates and checked-in base Dockerfiles.
- Documentation explaining how to reproduce a run.
- Small hand-written fixtures only when they are required by tests or docs.

## What Does Not Belong In Git

- Full JSON/JSONL datasets.
- Model response files.
- Checkpoint, retry, summary, and manifest outputs from runs.
- Eval YAMLs and generated instance-id lists.
- Notebooks and one-off local samples.
- API keys or shell scripts that export secrets.

If a generated artifact needs to be preserved, put it under `.local_artifacts/`
or external storage and document how it was produced.
