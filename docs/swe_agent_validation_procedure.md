# SWE Agent Validation Procedure

This guide describes the SWE-agent validation pass for a single language benchmark. It starts after a language agent has produced a camera-ready or joined camera-ready dataset following `docs/language_agent_procedure.md`.

The goal is not to maximize model score. The goal is to prove that the final
benchmark contains 30 clean, solvable rows and is not too easy for the reference
SWE agent.

The validation order is:

1. Evaluate solvability and contract clarity for every candidate row before running the SWE agent.
2. Run GLM-5.2 pass@5 as the reference SWE agent.
3. Re-evaluate every unsolved row using the GLM trajectories, predicted patches, and failed-test logs.

Do not rely on the original language agent to have caught all row-quality
issues. This pass is the final quality gate.

## Required Outcome

Each language must finish this procedure with:

- exactly 30 final rows;
- every row judged solvable;
- every row reviewed for solvability before the GLM-5.2 run;
- every GLM-5.2-unsolved row reviewed again with trajectories and failed logs;
- no more than 15 rows solved by GLM-5.2 at pass@5;
- all commands, outputs, repairs, and row decisions documented under
  `runs/LANGUAGE_NAME/swe_agent_runs/`;
- any new collection, overflow use, or row repair documented in the target
  language docs and handoff.

If the language has fewer than 30 solvable rows, add rows. If GLM-5.2 solves
more than 15 rows at pass@5, add harder rows and rebuild the final 30-row set.

## Directory Layout

Create this directory before running the SWE agent:

```bash
export LANGUAGE_NAME=<lowercase_slug>
export RUN=/root/test_builder/runs/${LANGUAGE_NAME}
export SWE_RUNS="${RUN}/swe_agent_runs"
mkdir -p "$SWE_RUNS"
touch "$SWE_RUNS/COMMAND_LOG.md"
```

All SWE-agent validation artifacts for the language must go under:

```text
runs/LANGUAGE_NAME/swe_agent_runs/
```

Use descriptive output names, for example:

```text
runs/LANGUAGE_NAME/swe_agent_runs/LANGUAGE_NAME_final_glm_5_2_pass5_YYYYMMDD_HHMMSS.jsonl
runs/LANGUAGE_NAME/swe_agent_runs/LANGUAGE_NAME_final_glm_5_2_pass5_YYYYMMDD_HHMMSS.summary.json
runs/LANGUAGE_NAME/swe_agent_runs/LANGUAGE_NAME_final_glm_5_2_pass5_YYYYMMDD_HHMMSS.row_audit.tsv
runs/LANGUAGE_NAME/swe_agent_runs/LANGUAGE_NAME_pre_swe_solvability_review.md
runs/LANGUAGE_NAME/swe_agent_runs/LANGUAGE_NAME_unsolved_trajectory_review.md
runs/LANGUAGE_NAME/swe_agent_runs/LANGUAGE_NAME_swe_agent_validation_decisions.md
```

`COMMAND_LOG.md` must record every command that changes data or launches work.
For each command, include:

- UTC timestamp;
- working directory;
- command with secrets redacted;
- exit code;
- output paths;
- operation/job IDs where applicable;
- any manual decision made from the output.

## Input Dataset Rule

Always run the SWE agent on the most final, most joined, most complete dataset
for the target language. Consult the handoff documentation to see which file it is.

Do not use an earlier candidate set merely because it already has a SWAN config.

If the final dataset is revised after a previous GLM-5.2 pass@5 run, do not
rerun rows whose public task contract and execution environment are unchanged.
Reuse the previous GLM outputs, trajectories, predicted patches, test logs, and
unsolved-row decisions for those unchanged rows. Run GLM-5.2 only on rows that
are new or materially changed, such as rows with a changed task statement,
golden patch, hidden tests, image, install config, or expected test buckets.
The final validation summary must explicitly record which rows reused prior
GLM evidence and which rows received a new incremental GLM run.

If the final public rows are not already in SWAN task shape, create a separate
SWAN/SWE-agent task copy under `runs/LANGUAGE_NAME/swe_agent_runs/`. Do not edit
the final dataset in place.

## Pre-SWE Solvability Review

Before running GLM-5.2, review every candidate row. Store the review under:

```text
runs/LANGUAGE_NAME/swe_agent_runs/LANGUAGE_NAME_pre_swe_solvability_review.md
```

For each row, inspect:

- the task/problem statement;
- the repository context needed to understand the change;
- the golden patch;
- the hidden test patch;
- `FAIL_TO_PASS` and `PASS_TO_PASS` buckets;
- previous execution/SWAN validation evidence.

Answer these questions for every row:

1. Is the task cleanly solvable from the issue, repo context, and public conventions?
2. Does the golden patch implement that task, rather than a different or larger behavior?
3. Do the hidden tests check user-visible behavior, documented public API, or repo-established internal contracts?
4. Would a plausible alternative implementation satisfy the task but fail only because the tests require arbitrary helper names, arbitrary payload field names, or implementation details not implied by the task or repo?

A row must be marked replacement debt before the SWE-agent run if the expected contract is not clear enough to distinguish a wrong solution from a different valid solution. Prior gold validation is necessary evidence, but it is not sufficient by itself.

Contract red flags include:

- a vague task statement plus hidden tests that require exact new helper names;
- a hidden-test-only data shape when the issue and repo conventions do not imply that shape;
- tests that primarily check private implementation hooks instead of the requested behavior;
- a golden patch that documents a new public contract that the issue did not request and the existing repo did not imply;
- hidden tests that would reject a user-visible behaviorally correct solution.

If a row is borderline but still kept, record why the contract is inferable.
Examples of acceptable inference include established conventions, existing config schema style, documented repo APIs, or a direct compatibility requirement from the issue.

Rows rejected during this pre-SWE review must be excluded or replaced before the GLM-5.2 run. Do not spend the reference-model run on rows already known to be unclean. Any replacement row must pass this same pre-SWE review before it is included in the candidate set.

## Reference Model

Use GLM-5.2 as the reference SWE agent model.

Recommended sampling and model parameters:

```yaml
model_name: zai-org/GLM-5.2
base_url: https://api.tokenfactory.nebius.com/v1/
model_kwargs:
  temperature: 1.0
  top_p: 1.0
  drop_params: true
```

Use pass@5:

```yaml
retry:
  rules:
    error_type: swan.tasks.evaluation.UnresolvedAttemptException
  max_attempts: 5
  wait: null
```

Default runtime parallelism may stay at `5` unless the coordinator requests a
different value:

```yaml
runtime:
  parallelism: 5
```

## GLM-5.2 Pass@5 Run

Prepare a SWAN config for GLM-5.2, pass@5, using the candidate language dataset that passed the pre-SWE solvability review. Store both the generated config and the output JSONL under `runs/LANGUAGE_NAME/swe_agent_runs/`.

For an initial validation pass, run all candidate rows. For an incremental
replacement pass, run only the new or materially changed rows and merge the
new GLM evidence with the prior evidence for unchanged rows when writing the
final decisions document. Do not rerun unchanged rows just because the final
30-row file was regenerated.

Command shape:

```bash
cd /papyrax
RUN_TAG="$(date -u +%Y%m%d_%H%M%S)"

NEBIUS_API_KEY="$TF_TOKEN" python -m swan.cli run \
  /root/test_builder/runs/LANGUAGE_NAME/swe_agent_runs/LANGUAGE_NAME_final_swe_tasks.json \
  /root/test_builder/runs/LANGUAGE_NAME/swe_agent_runs/LANGUAGE_NAME_final_glm_5_2_pass5_${RUN_TAG}.jsonl \
  -p /root/test_builder/runs/LANGUAGE_NAME/swe_agent_runs/LANGUAGE_NAME_glm_5_2_pass5.yaml \
  -f
```

The run might take a significant amount of time. Check on the task with the lowest possible cadence to avoid spending unnecessary tokens and polluting the context.

After the run, summarize the JSONL into at least:

- total rows;
- pass@5 count;
- failed count;
- per-row pass/fail;
- attempt count per row;
- final error type per row;
- total API calls;
- links/paths to raw trajectories and predicted patches.

## Trajectory-Informed Unsolved Row Review

After the GLM-5.2 run, review every row not solved at pass@5. Store the review
under:

```text
runs/LANGUAGE_NAME/swe_agent_runs/LANGUAGE_NAME_unsolved_trajectory_review.md
```

For every row not solved by GLM-5.2 at pass@5, inspect:

- the row itself;
- the task/problem statement;
- the golden patch;
- the hidden test patch;
- `FAIL_TO_PASS` and `PASS_TO_PASS` buckets;
- GLM trajectories and predicted patches;
- test logs from the failed attempts;
- any previous execution/SWAN validation evidence.

Answer these questions for each unsolved row:

1. Is the task cleanly solvable?
2. Did GLM-5.2 fail because it missed a clear requirement, broke existing behavior, or stopped before implementing the fix?
3. Or did GLM-5.2 produce a plausible task-satisfying behavior that failed only because the hidden tests require an underspecified contract?

A row is cleanly solvable only if all of these are true:

- the task description is clear enough to implement the intended change;
- the golden patch corresponds to the task description;
- the tests check the documented intended behavior;
- the tests do not require undocumented behavior outside the task scope;
- the test buckets and parser output line up after expected normalization;
- the gold patch is known to pass, or equivalent validation evidence proves it.

If the row is cleanly solvable, keep it even if GLM-5.2 failed.

If the row is not clean, decide whether it is trivially repairable. If it is not
trivially repairable, exclude it and record replacement debt.

The trajectory review must distinguish model mistakes from row-quality problems. Keep rows where GLM missed a clear lifecycle hook, parser edge case, existing public API, or documented behavior. Exclude rows where the only failure is that GLM chose a reasonable alternative contract that the task and repo did not rule out.

## Repair Policy

Never repair a dataset in place.

Allowed trivial repairs are changes that do not require rerunning the installer
agent or execution validation, for example:

- Unicode/mojibake normalization of expected test names;
- NFC normalization;
- correcting a parser-name serialization issue when the underlying test log and
  buckets are already validated;
- removing an accidental local serialization artifact from a copied task file.

Not trivial:

- changing the task statement semantics;
- changing the golden patch behavior;
- changing hidden tests to fit the model output;
- changing install commands or dependencies;
- rebuilding images;
- anything that requires rerunning the installer agent or execution validation.

For every repairable row:

1. Create a separate repaired-row copy under `runs/LANGUAGE_NAME/swe_agent_runs/`.
2. Document exactly what changed and why.
3. Run GLM-5.2 pass@5 only on the repaired rows.
4. Review the repaired-row trajectories/results again.
5. Keep the row only if it is now judged cleanly solvable.

If a row is not clean and not trivially repairable, exclude it. Record the row
as replacement debt.

## Adding More Rows

After review and repair, count solvable rows.

If fewer than 30 rows remain:

1. Use already-collected overflow rows first, if available.
2. If overflow is insufficient, collect a new tranche by following
   `docs/language_agent_procedure.md`.
3. Run the same SWE-agent validation procedure on every added row.
4. Document the source of the added rows in the target language docs.

Rows from overflow or a new tranche are not automatically clean. They must go
through the same pre-SWE solvability review, GLM-5.2 pass@5 run, trajectory-informed unsolved-row review, repair policy, and clean/solvable decision.

## Difficulty Gate

Once there are at least 30 solvable rows, examine GLM-5.2 pass@5 success count
on the candidate final set.

The benchmark is too easy if:

```text
GLM-5.2 pass@5 solved rows > 15
```

If the benchmark is too easy:

1. Keep the row-level solvability decisions.
2. Add more rows from overflow first.
3. If needed, collect a new tranche.
4. Validate the added rows with this same procedure.
5. Choose a final 30-row set with no more than 15 GLM-5.2 pass@5 solved rows.

Do not lower the model score by adding unclean rows. The final set must still
contain only cleanly solvable rows.

## Final Artifact Requirements

The final language artifact after this procedure must be a new copy, not an
in-place edit of an earlier artifact.

It must contain:

- exactly 30 rows;
- all rows cleanly solvable;
- no more than 15 rows solved by GLM-5.2 at pass@5;
- no rows marked replacement debt;
- public SWE-rebench-V2 fields only;
- no empty `FAIL_TO_PASS`;
- no public `FAIL_TO_FAIL` or `PASS_TO_FAIL` fields.

Write a final SWE-agent validation summary under:

```text
runs/LANGUAGE_NAME/swe_agent_runs/LANGUAGE_NAME_swe_agent_validation_decisions.md
```

It must include:

- final input artifact path;
- final output artifact path;
- pre-SWE solvability review path;
- GLM-5.2 pass@5 output path;
- trajectory-informed unsolved-row review path;
- GLM-5.2 pass@5 solved count;
- list of solved rows;
- list of unsolved but judged solvable rows;
- list of repaired rows and repair artifact paths;
- list of excluded/not-clean rows and replacement source;
- confirmation that final row count is 30;
- confirmation that GLM-5.2 solved no more than 15 rows.

## Language Documentation Updates

If any of the following happen, update the target language docs and handoff:

- rows are repaired;
- rows are excluded as not clean;
- overflow rows are used;
- a new tranche is collected;
- the final artifact path changes;
- the final 30-row composition changes;
- GLM-5.2 pass@5 success count changes.

For a language run under `runs/LANGUAGE_NAME/`, update at least:

```text
runs/LANGUAGE_NAME/HANDOFF.md
runs/LANGUAGE_NAME/COMMAND_LOG.md
runs/LANGUAGE_NAME/CHANGES.md
```

If the language has a root-level planning or notes document, update that too.
