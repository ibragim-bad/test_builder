# Multi-Language SWE Rebench Agent Procedure

This guide is for autonomous agents collecting SWE Rebench-style benchmark data for one language at a time.

Each agent owns exactly one language run directory:

```text
runs/LANGUAGE_NAME/
```

Everything the agent produces for that language must live under that directory, except approved core workflow/script changes in `/root/test_builder` or `/papyrax`. Any such changes must be recorded in `runs/LANGUAGE_NAME/CHANGES.md` and committed on the working branch.

## Required Agent Outputs

Each language agent must finish with these outputs:

```text
runs/LANGUAGE_NAME/final/LANGUAGE_NAME_rebench_camera_ready.json
runs/LANGUAGE_NAME/final/LANGUAGE_NAME_rebench_camera_ready.summary.json
runs/LANGUAGE_NAME/COMMAND_LOG.md
runs/LANGUAGE_NAME/CHANGES.md
runs/LANGUAGE_NAME/HANDOFF.md
runs/LANGUAGE_NAME/manifest.json
```

Intermediate artifacts must also remain under `runs/LANGUAGE_NAME/`, organized roughly as:

```text
runs/LANGUAGE_NAME/collection/
runs/LANGUAGE_NAME/annotation/
runs/LANGUAGE_NAME/base_image/
runs/LANGUAGE_NAME/test_contract_audit/
runs/LANGUAGE_NAME/execution_validation/
runs/LANGUAGE_NAME/instance_images/
runs/LANGUAGE_NAME/swan_validation/
runs/LANGUAGE_NAME/camera_ready/
runs/LANGUAGE_NAME/final/
```

The final dataset JSON must be a list of public rows in the published SWE-rebench-V2 shape.

## Official References

Use these as the source of truth for workflow behavior and external limits:

Local workflow docs:


- `README.md`: main README of the repository.
- `ANNOTATION_PIPELINE.md`: interface/meta annotation, response sidecars, validation, and retry policy.
- `/papyrax/papyrax/agent/README.md`: Papyrax agent framework.
- `/papyrax/swan/README.md`: SWAN validation framework.
- `/papyrax/swebench_matterhorn/README.md`: Matterhorn/SWE-bench execution environment.

Docs from earlier runs:
- `README.selection.md`: toy example of repository discovery, license filtering, PR-linked issue collection, and selected-pool shape.
- `README.python.md`: toy example of the flow for Python
- `README.lua_plan.md` and `runs/lua/HANDOFF.md`: latest completed Lua production run and policy decisions.

External official docs:

- GitHub REST search documentation: search returns at most 1,000 results per search, has custom search rate limits, can set `incomplete_results`, and can require sharding. https://docs.github.com/en/rest/search/search
- GitHub GraphQL rate/query limits: point limits, secondary limits, node limits, and retry behavior. https://docs.github.com/en/graphql/overview/rate-limits-and-query-limits-for-the-graphql-api
- GitHub GraphQL pagination: connection `first`/`last` arguments must be 1-100 and pages must be fetched until completion. https://docs.github.com/en/graphql/guides/using-pagination-in-the-graphql-api
- Hugging Face Datasets loading: use `load_dataset()` for Hub datasets and JSON/parquet validation. https://huggingface.co/docs/datasets/loading
- Published SWE-rebench-V2 schema reference: https://huggingface.co/datasets/nebius/SWE-rebench-V2
- Docker image tagging and private registry references: https://docs.docker.com/reference/cli/docker/image/tag/

## Repo Lock Protocol

Parallel language agents may write to the same two repositories:

```text
/root/test_builder
/papyrax
```

Agents must lock a repository before editing shared files in it. Agents do not need the repo-wide lock for language-local writes under their own `runs/LANGUAGE_NAME/` directory, but they must lock before changing shared scripts, prompts, configs, base Dockerfiles, docs, or `/papyrax` files.

Use short locks. Do not hold a repo lock while waiting for long GitHub, auditor, YT, image-build, or SWAN jobs. Start the job, write its language-local logs, and release any shared repo lock before waiting.

### Lock Directory

All agents use a shared lock root:

```bash
export REBENCH_LOCK_ROOT=/root/test_builder/.agent_locks
mkdir -p "$REBENCH_LOCK_ROOT"
```

The repo lock names are:

```text
/root/test_builder -> test_builder.lock
/papyrax          -> papyrax.lock
```

### Lock Functions

Copy these functions into the shell before editing shared files:

```bash
lock_repo() {
  repo_name="$1"      # test_builder or papyrax
  purpose="$2"
  lock_root="${REBENCH_LOCK_ROOT:-/root/test_builder/.agent_locks}"
  lock_dir="$lock_root/${repo_name}.lock"
  token="${LANGUAGE_NAME:-unknown}:$(hostname):$$:$(date -u +%Y%m%dT%H%M%SZ)"
  mkdir -p "$lock_root"

  while ! mkdir "$lock_dir" 2>/dev/null; do
    echo "waiting for $repo_name lock: $lock_dir"
    if [ -f "$lock_dir/owner.json" ]; then
      cat "$lock_dir/owner.json"
    fi
    sleep 15
  done

  printf '%s\n' "$token" > "$lock_dir/token"
  python3 - <<PY
import json, os, socket, time
payload = {
    "repo": "$repo_name",
    "language": os.environ.get("LANGUAGE_NAME"),
    "purpose": "$purpose",
    "pid": os.getpid(),
    "shell_pid": $$,
    "host": socket.gethostname(),
    "cwd": os.getcwd(),
    "started_at_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    "token": "$token",
}
with open("$lock_dir/owner.json", "w", encoding="utf-8") as f:
    json.dump(payload, f, indent=2, sort_keys=True)
    f.write("\n")
PY
  export "REBENCH_LOCK_${repo_name}_DIR=$lock_dir"
  export "REBENCH_LOCK_${repo_name}_TOKEN=$token"
}

unlock_repo() {
  repo_name="$1"      # test_builder or papyrax
  lock_dir_var="REBENCH_LOCK_${repo_name}_DIR"
  token_var="REBENCH_LOCK_${repo_name}_TOKEN"
  lock_dir="${!lock_dir_var}"
  token="${!token_var}"
  if [ -z "$lock_dir" ] || [ ! -d "$lock_dir" ]; then
    echo "no active $repo_name lock"
    return 0
  fi
  if [ "$(cat "$lock_dir/token" 2>/dev/null)" != "$token" ]; then
    echo "refusing to unlock $repo_name: token mismatch" >&2
    return 2
  fi
  rm -f "$lock_dir/token" "$lock_dir/owner.json"
  rmdir "$lock_dir"
  unset "$lock_dir_var" "$token_var"
}
```

### Lock Ordering

If an operation must edit both repositories, always acquire locks in this order:

```bash
lock_repo test_builder "short reason"
lock_repo papyrax "short reason"
# edit files
unlock_repo papyrax
unlock_repo test_builder
```

This prevents deadlock between agents.

### Stale Lock Recovery

A lock is stale only if all of the following are true:

- The owner process is not alive on the recorded host, or the recorded host is unreachable.
- The lock has been unchanged for at least 6 hours, or the coordinator explicitly declares it stale.
- The recovering agent records the stale-lock removal in `runs/LANGUAGE_NAME/CHANGES.md`.

Never remove another agent's lock with `rm -rf` casually. Prefer:

```bash
cat /root/test_builder/.agent_locks/test_builder.lock/owner.json
# after verifying stale
rm -f /root/test_builder/.agent_locks/test_builder.lock/token \
      /root/test_builder/.agent_locks/test_builder.lock/owner.json
rmdir /root/test_builder/.agent_locks/test_builder.lock
```

## Logging Requirements

Create logs before starting work:

```bash
export LANGUAGE_NAME=<lowercase_slug>
export LANGUAGE_DISPLAY=<Human Name>
export RUN=/root/test_builder/runs/${LANGUAGE_NAME}
mkdir -p "$RUN"
touch "$RUN/COMMAND_LOG.md" "$RUN/CHANGES.md"
```

`COMMAND_LOG.md` must record every process command that changes data or launches remote work. Include:

- UTC timestamp.
- Current working directory.
- Command with secrets redacted.
- Exit code.
- Output artifact paths.
- Operation IDs and YT/HF/registry URLs where applicable.

`CHANGES.md` must record every file change outside `runs/LANGUAGE_NAME/`. Include:

- File path.
- Repository lock used.
- Reason for change.
- Tests/validation run after the change.
- Whether the change is core workflow, language support, parser support, base-image support, or run-local helper.
- Commit hash, or `no commit needed` if validation produced no repository change.

Secrets must never be printed into logs. Use Python wrappers or environment variables and record the command shape with secret values redacted.

## Commit Policy

The working branch for both repositories is:

```text
vdobrovolskii/midrange
```

It should already be checked out. Before staging or committing, verify it:

```bash
git -C /root/test_builder branch --show-current
git -C /papyrax branch --show-current
```

Any repository change made by an agent must be committed after validation. Hold the corresponding repo lock while staging and committing so other agents do not race on the git index.

Rules:

- Commit only files the agent created or intentionally changed. Do not use broad `git add -A` unless the repo status was audited and all staged files belong to the agent's work.
- Preserve unrelated dirty changes from users or other agents.
- Record the commit command and resulting commit hash in `COMMAND_LOG.md`.
- Record the committed files and hash in `CHANGES.md`.
- Do not push unless the coordinator explicitly asks for it.

For `/root/test_builder`, use a normal commit:

```bash
lock_repo test_builder "commit LANGUAGE_NAME workflow outputs/changes"
cd /root/test_builder
git status --short
git add <owned files>
git commit -m "Add LANGUAGE_NAME rebench artifacts"
git rev-parse HEAD
unlock_repo test_builder
```

For `/papyrax`, commit with `--no-verify`; lint failures will be fixed after the collection phase:

```bash
lock_repo papyrax "commit LANGUAGE_NAME workflow support"
cd /papyrax
git status --short
git add <owned files>
git commit --no-verify -m "Support LANGUAGE_NAME rebench workflow"
git rev-parse HEAD
unlock_repo papyrax
```

## High-Level Policies

- Use core workflow scripts for core workflow steps. Run-local helper scripts are acceptable for sanity checks, summaries, joins, and language/tranche-specific bookkeeping. If a core step requires ad-hoc logic, update the core script under lock, test it, log the change, and rerun through the core script.
- Do not manually augment final buckets. Manual bucket augmentation is diagnostic-only. Final inclusion requires automatic non-empty `FAIL_TO_PASS` and empty `PASS_TO_FAIL` from execution validation.
- Annotation/category filtering should happen before audit work so audit/validation compute is not spent on semantically rejected rows.
- Use the maintained annotation policy from `ANNOTATION_PIPELINE.md`: response sidecars, resumability, interface generation for the metadata prompt, meta schema validation, and retry errors/schema failures through the core script. Interface-validation status does not gate audit eligibility; clean filtering uses categories `A`, `B2`, and `B5` unless the coordinator chooses another rule.
- Keep language runtimes and common test tooling in a versioned base image. Keep project-specific dependencies in `install_config.install`.
- Do not ask the test-contract auditor to install language runtimes if the runtime belongs in the base image.
- Use one shared audit/validation base image per language unless there is a documented reason to split them. Avoid a separate target-base-image concept unless the core workflow explicitly requires it.
- Never overwrite `latest` base image tags for benchmark work. Build and reference versioned tags.
- Treat rows unfinished after 90 minutes in the test-contract auditor as failed for that pass.
- For YT execution validation, run large queued batches and tune live parallelism separately. If progress stalls with a small slow tail, use `yt.complete_operation(OP_ID)` rather than `yt.abort_operation(OP_ID)`. `complete_operation` aborts pending/running jobs but preserves committed output from finished jobs; `abort_operation` can leave the destination `stdout` table empty.
- Preserve unrelated dirty worktree changes. Do not revert another agent's files or user changes.
- Use lowercase Docker-compatible `instance_id`/image tags before validation/image build. If the source slug contains uppercase characters, normalize consistently before execution validation and propagate the normalized ID to the final artifact.
- The standard collection already spans repository activity from `START_DATE` through `END_DATE` and uses the broad Phase 2 limits below. If the final camera-ready count is still below the default target, collect another non-overlapping tranche with lower stars. If it is above the target, keep all valid rows unless the coordinator asks for downselection.

## Default Run Variables

Agents may override these if the coordinator gives different values:

```bash
export LANGUAGE_NAME=<lowercase_slug>       # e.g. ruby, rust, java, php
export LANGUAGE_DISPLAY=<GitHub language>   # e.g. Ruby, Rust, Java, PHP
export START_DATE=2026-01-01
export END_DATE=$(date -u +%F)
export TARGET_FINAL_ROWS=30
export RUN=/root/test_builder/runs/${LANGUAGE_NAME}
```

Recommended initial layout:

```bash
mkdir -p \
  "$RUN/collection" \
  "$RUN/annotation" \
  "$RUN/base_image" \
  "$RUN/test_contract_audit" \
  "$RUN/execution_validation" \
  "$RUN/instance_images" \
  "$RUN/swan_validation" \
  "$RUN/camera_ready" \
  "$RUN/final"
```

## Phase 1: Collection Strategy

Use these standard filters unless the coordinator explicitly overrides them:

- GitHub language: `LANGUAGE_DISPLAY`.
- Repository stars: `>=10`, expressed inclusively as `stars:>=10`.
- Repository activity: `pushed:>=START_DATE`; do not restrict initial discovery to the script's 30-day convenience default.
- PR date window: `START_DATE` through `END_DATE`, inclusive.
- License policy: permissive-only, reject missing/unknown licenses unless explicitly allowed.
- Reject archived/disabled repos.
- Skip bot/dependency-update PRs through the core scripts.

Commands:

```bash
python scripts/github_pr_collection/fetch_repos.py \
  --language "$LANGUAGE_DISPLAY" \
  --min-stars 10 \
  --pushed-since "$START_DATE" \
  --output "$RUN/collection/${LANGUAGE_NAME}_repos_10_stars_pushed_since_${START_DATE}.txt"

python scripts/github_pr_collection/filter_repos_by_license.py \
  --repos-file "$RUN/collection/${LANGUAGE_NAME}_repos_10_stars_pushed_since_${START_DATE}.txt" \
  --output "$RUN/collection/${LANGUAGE_NAME}_repos_10_stars_pushed_since_${START_DATE}_permissive.txt"

python scripts/github_pr_collection/fetch_prs.py \
  --repos-file "$RUN/collection/${LANGUAGE_NAME}_repos_10_stars_pushed_since_${START_DATE}_permissive.txt" \
  --start-date "$START_DATE" \
  --end-date "$END_DATE" \
  --progress-jsonl "$RUN/collection/new_prs_${LANGUAGE_NAME}_permissive.jsonl" \
  --done-repos-file "$RUN/collection/new_prs_${LANGUAGE_NAME}_permissive.repos_done" \
  --repo-status-jsonl "$RUN/collection/new_prs_${LANGUAGE_NAME}_permissive.repo_status.jsonl" \
  --fails-file "$RUN/collection/new_prs_${LANGUAGE_NAME}_permissive.fails.txt"
```

### GitHub Caps And Sharding

GitHub search returns at most 1,000 results for each search. If the standard repository search hits the cap, or if the API reports incomplete results, shard the full `START_DATE`–`END_DATE` activity window into non-overlapping date bands and merge/de-duplicate the results. Preferred sharding order:

1. Date bands within the standard activity window, for example `START_DATE..2026-03-31`, `2026-04-01..2026-05-31`, and `2026-06-01..END_DATE`.
2. Exact star bands only for an additional lower-star tranche after the complete standard activity window has been collected.
3. Additional language/ecosystem qualifiers only if they do not bias the benchmark incorrectly.

For exact ranged searches, use a run-local helper under `$RUN/collection/` if the core script cannot express the exact range. Record this as a run-local helper in `CHANGES.md`; do not replace the core collection path unless exact ranges become a general requirement for all agents.

### Avoiding Overlap

For additional tranches, compute existing IDs and repos from prior selected/camera-ready artifacts:

```text
runs/LANGUAGE_NAME/**/lua_issue_pool_with_tests.jsonl equivalent
runs/LANGUAGE_NAME/**/camera_ready*.json
runs/LANGUAGE_NAME/final/*.json
```

Drop rows whose `instance_id` already exists. Prefer also avoiding exact duplicate repo/issue/base-commit triples.

## Phase 2: Select Test-Bearing Rows

Use the core selection script:

```bash
python scripts/github_pr_collection/filter_prs_output.py \
  "$RUN/collection/new_prs_${LANGUAGE_NAME}_permissive.jsonl" \
  --language "$LANGUAGE_DISPLAY" \
  --max-files 1000 \
  --max-test-patch-len 0 \
  --output-file "$RUN/collection/${LANGUAGE_NAME}_issue_pool_with_tests.jsonl" \
  --index-file "$RUN/collection/${LANGUAGE_NAME}_issue_pool_with_tests.index.json" \
  --summary-file "$RUN/collection/${LANGUAGE_NAME}_issue_pool_with_tests.summary.json"
```

The standard selector permits PRs with up to 1,000 changed files and does not
cap `test_patch` length. Its source-code patch-size limit and all semantic
requirements (a linked issue, non-empty test patch, supported source change,
and supported test change) remain in force. Do not silently restore the
smaller `--max-files` or `--max-test-patch-len` defaults for a language run.

If the language extension or test-file detection is not supported, lock `/root/test_builder`, update `filter_prs_output.py`, add/adjust tests or a validation snippet, log the change in `CHANGES.md`, and rerun this core command.

Validation requirements:

- Non-empty `test_patch`.
- At least one supported language source change.
- At least one supported language test-file change.
- Unique `instance_id`.
- Required fields present: `instance_id`, `repo`, `problem_statement`, `patch`, `test_patch`, `language`, `source_language`, issue/PR metadata.

## Phase 3: Annotation

Annotation uses the maintained normal policy.

```bash
mkdir -p "$RUN/annotation" "$RUN/tree-sitter-cache"

python3 scripts/extract_interface_candidates.py \
  --input "$RUN/collection/${LANGUAGE_NAME}_issue_pool_with_tests.jsonl" \
  --output "$RUN/annotation/interface_candidates.json" \
  --tree-sitter-cache-dir "$RUN/tree-sitter-cache"

OPENAI_API_KEY= NEBIUS_API_KEY="$TF_TOKEN" python3 scripts/generate_interfaces.py \
  --input "$RUN/annotation/interface_candidates.json" \
  --output "$RUN/annotation/with_generated_interfaces.jsonl" \
  --responses-output "$RUN/annotation/interface_generation.responses.json" \
  --validation "$RUN/annotation/interface_generation.validation.json" \
  --summary "$RUN/annotation/interface_generation.summary.json" \
  --model deepseek-ai/DeepSeek-V4-Pro \
  --api-base https://api.studio.nebius.com/v1/ \
  --max-workers 8 \
  --request-timeout 180 \
  --checkpoint-every 25 \
  --max-retries 5 \
  --retry-initial-sleep 8 \
  --retry-max-sleep 90

OPENAI_API_KEY= NEBIUS_API_KEY="$TF_TOKEN" python3 scripts/annotate_meta.py \
  --input "$RUN/annotation/with_generated_interfaces.jsonl" \
  --output "$RUN/annotation/${LANGUAGE_NAME}_issue_pool_with_tests.with_interfaces_and_meta.jsonl" \
  --responses-output "$RUN/annotation/meta_annotation.responses.json" \
  --comparison "$RUN/annotation/meta_annotation.comparison.jsonl" \
  --summary "$RUN/annotation/meta_annotation.summary.json" \
  --model deepseek-ai/DeepSeek-V4-Pro \
  --api-base https://api.studio.nebius.com/v1/ \
  --max-workers 16 \
  --request-timeout 180 \
  --checkpoint-every 25 \
  --max-retries 5 \
  --retry-initial-sleep 8 \
  --retry-max-sleep 90
```

If meta output has schema issues, rerun with `--retry-errors`. If schema validation itself is insufficient, update the core annotation validation under lock; do not silently normalize model output ad hoc.

Continue to materialize generated interfaces because the meta annotation prompt
uses them, but do not exclude a row solely because its
`interface_validation_status` is not `ok`.

Clean audit input normally means:

```text
meta_with_interface.code in {"A", "B2", "B5"}
language == LANGUAGE_DISPLAY
```

## Phase 4: Base Image

Before audit work, confirm a compatible versioned base image exists for the language.

Checklist:

- Contains the language runtime(s) needed by typical repos.
- Contains common package manager/test tooling for the language.
- Contains Python/Node/build tools if the ecosystem commonly needs them.
- Can run the test-contract auditor itself.
- Is tagged with a versioned tag, not only `latest`.
- Is reachable from the MAN registry used by YT image builds.

Registry credentials must not be printed:

```bash
MAN_REGISTRY_TOKEN="$(kubectl get secret man-registry-sa-static-key -o template='{{ .data.password | base64decode }}')"
```

If the base image does not exist or is insufficient:

1. Lock `/root/test_builder` before editing `base_dockerfiles/` or run-local base specs.
2. Build/push a versioned tag, for example `LANGUAGE_NAME_base:vYYYY-MM-DD-rebench`.
3. Inspect the pushed image and record runtime/tool versions under `$RUN/base_image/`.
4. Update `/papyrax` language mapping only under the `/papyrax` lock.
5. Log all file changes in `CHANGES.md`.

Do not overwrite `latest` for benchmark runs.

## Phase 5: Test-Contract Audit Input

The auditor consumes raw SWE-rebench JSON or JSONL rows. Materialize the clean
annotation subset selected in Phase 3 under
`$RUN/test_contract_audit/input.json`. Each row must contain:

```json
{
  "instance_id": "optional-stable-id",
  "repo": "owner/repository",
  "base_commit": "0123456789abcdef0123456789abcdef01234567",
  "problem_statement": "Original GitHub issue text",
  "test_patch": "diff --git ...",
  "patch": "diff --git ..."
}
```

`instance_id` is optional and is generated deterministically when absent. Keep
the source `instance_id` whenever one exists so downstream joins remain stable.
The other five fields are required. `problem_statement` is the GitHub issue
taken as-is, `test_patch` is the proposed test change, and `patch` is the
immutable reference solution.

The input may retain other annotation and source fields; the auditor ignores
them, while extraction preserves them in the output rows. Validate before
launch that every selected row has the required non-empty fields, a hexadecimal
base commit, a GitHub `owner/repository` slug, a unique `instance_id`, the
expected language, and a valid coordinator-approved metadata code. Do not
require `interface_validation_status == "ok"`.

## Phase 6: Test-Contract Auditor

Run the auditor once for every selected task. Do not select one representative
row per repository or fan out repository-level configs: tests, issue text, and
installation requirements are audited per task.

```bash
cd /papyrax
python tools/agent/run.py \
  -c configs/agent/swelike_proxy_benchmark_auditor.yaml \
  --custom-issue-path "$RUN/test_contract_audit/input.json" \
  -o vars.base_image="$LANGUAGE_BASE_IMAGE" \
  -o vars.runner.trajectories_path="$RUN/test_contract_audit/trajectories"
```

Add the approved model/provider override for the run and pass authentication
through environment variables. Never write API or registry tokens into a YAML
file, command log, trajectory, or launch script. Set `LANGUAGE_BASE_IMAGE` to
the versioned image verified in Phase 4.

For each row, the runner starts a pod, clones the repository, and checks out the
requested base commit before the agent begins. The agent must then:

1. Inspect repository documentation, manifests, build files, test guidance, and
   CI; install all project dependencies needed to run the tests; and record the
   successful install and build commands.
2. Verify the environment by running real existing tests successfully at the
   base commit.
3. Apply the supplied test patch and run its target tests. At least one target
   test must fail because the requested behavior is absent. Collection errors,
   missing dependencies, invalid tests, timeouts, and unrelated failures do not
   satisfy this requirement.
4. Apply the immutable reference solution and rerun the identical target-test
   command. Every target test must pass.
5. Compare the issue with the tests and repository conventions. The tests must
   accept any valid solution, must not impose an arbitrary hidden contract, and
   may test behavior not stated in the issue only when it follows an established
   ecosystem convention or a documented/evident repository-local convention.
   They must rigorously cover justified boundaries, corner cases, error paths,
   and tricky interactions.
6. Remove or generalize overfitted tests and add justified coverage when needed.
   After every test edit, repeat both checks: failure without the reference
   solution and success with it.
7. Check that the issue does not direct the implementer toward a solution. The
   issue may only be changed by replacing one or more non-empty original spans
   with the exact literal `[HIDDEN]`; no other addition, rewrite, reordering, or
   summarization is allowed.

The agent must not modify production code or the reference patch. A successful
submission adds exactly these three files at the repository root:

- `install_config.json`, containing exactly `install`, `build`, and `test_cmd`;
- `test_patch.patch`, containing the finalized tests and test support as a clean
  Git patch against the base commit;
- `issue_description.md`, containing the original issue with only permitted
  `[HIDDEN]` omissions.

Audit-run policies:

- Unfinished after 90 minutes means failed for the current pass.
- Extract only clean `submit` trajectories.
- Deduplicate retries by instance, preferring the highest clean retry.
- Missing or invalid audit output means that task is skipped unless rerun and
  repaired.
- Treat LLM quota/rate errors separately from YT validation capacity.
  OpenAI-compatible APIs may surface request-per-minute or token-per-minute
  throttling as a misleading `tokens quota` message. If trajectories contain
  real model completions before 429s, lower auditor concurrency, add backoff,
  and preserve clean submissions. Do not carry that concurrency cap over to
  YT-only EV, image, or SWAN jobs.

Extract and validate the audit outputs:

```bash
cd /papyrax
python tools/agent/extract_install_config.py \
  --instances-json "$RUN/test_contract_audit/input.json" \
  --trajectories-path "$RUN/test_contract_audit/trajectories" \
  --require-exit-reason submit \
  --dedupe-by-instance \
  --require-audit-artifacts \
  --summary-output "$RUN/test_contract_audit/audited_tasks.summary.json" \
  --output "$RUN/test_contract_audit/audited_tasks.json"
```

Extraction accepts only the exact three-file submission, validates the install
config and test patch, and verifies that the issue is byte-for-byte identical
to the original except for valid `[HIDDEN]` omissions. It replaces
`test_patch` and `problem_statement` with the audited versions and attaches the
generated `install_config`.

## Phase 7: Review Audited Install Configs

Review each generated install config before validation. Because the audit is
per task, no repository-level fan-out step is needed.

Check for:

- Runtime installation that belongs in the base image.
- `curl | bash` or package-manager global installs that are avoidable.
- Coverage-only dependencies that alter test behavior.
- Shell-specific syntax needing `bash -lc`.
- Absolute paths that will not exist in Matterhorn/SWAN.
- Hidden auth/network dependencies.
- Broad test commands that take too long or include unrelated integration
  tests.

Drop invalid rows or rerun their audits. Normalize an install config only when
the change is mechanical and does not invalidate the agent's verified command;
otherwise rerun the auditor. Use a language-specific run-local helper when
needed, or generalize an existing helper if the rule is reusable. Log every
change and dropped row. Save the reviewed task list as:

```text
$RUN/test_contract_audit/audited_tasks.normalized.json
```

If no normalization is needed, copy `audited_tasks.json` unchanged to that
path.

## Phase 8: Parser Audit

Before broad validation, verify that Matterhorn and SWAN parser names line up for the language.

- Matterhorn parser metadata is used during execution validation.
- SWAN parser name is used in final image validation tasks.
- If names differ, map the Matterhorn parser to the SWAN parser when creating SWAN tasks, or add a SWAN alias under lock.
- If the parser misses a systematic log format, add parser fixtures/tests and update the parser under lock. Do not manually add bucket entries to final rows.

## Phase 9: Execution Validation

### Preserve Build Commands In The Effective EV Command

Before rendering, inspect the active EV Dockerfile template and Matterhorn test
harness to confirm whether they consume `install_config.build`. Do not assume
that this field is executed merely because it is present in the audited schema.

If the active EV path executes `install_config.test_cmd` but ignores
`install_config.build`, create a run-local validation input derived from
`audited_tasks.normalized.json`. For every row with a non-empty `build` list,
preserve the audited command text and order by composing:

```python
build = install_config["build"]
install_config["test_cmd"] = "\n".join(
    ["set -e", *build, install_config["test_cmd"]]
)
install_config["build"] = []
```

This makes a build failure stop the test command and prevents the ignored field
from silently dropping required work. In Matterhorn validity execution, the
composed `test_cmd` runs once after the test patch and again after the golden
patch, so the project is rebuilt for both the before and after observations.

Apply this compatibility transformation only when the selected EV path really
ignores `build`; otherwise the build would run twice. Do not modify the reviewed
Phase 7 source artifact. Record the source and derived hashes, affected-row and
command counts, and the exact transformation in a manifest. Validate that:

- every derived row maps one-to-one to its reviewed source row;
- command text and list order are unchanged apart from the explicit joining;
- every moved row has an empty `build` list and the expected composed
  `test_cmd`;
- every untouched row retains its original `test_cmd`;
- each composed command parses with the shell that Matterhorn will use, such as
  `bash -n` for the current Bash harness;
- Dockerfile rendering and the EV launch both use the derived input.

Propagate the effective transformed `install_config` through candidate image
build, SWAN validation, and final export unless a later runner explicitly
executes `build` separately. Never restore a non-empty `build` list while also
retaining the composed `test_cmd`, because that would duplicate the build.

Render Dockerfiles first:

```bash
cd /papyrax
PYTHONPATH=/papyrax python tools/data_processing/build_images.py \
  -c configs/image_building/swerebench_ev.yaml \
  -o vars.lang=${LANGUAGE_NAME}_rebench_full \
  -o vars.tasks="$RUN/test_contract_audit/audited_tasks.normalized.json" \
  render-dockerfiles \
  -o "$RUN/execution_validation/rendered_full"
```

Inspect representative Dockerfiles. Confirm:

- Correct versioned base image.
- Correct repo checkout and base commit.
- Correct parser metadata.
- Docker stage/tag names are lowercase-compatible.

If any instance IDs have uppercase characters, create a lowercased validation input and propagate those IDs consistently through image build and final export.

Run validation with a secret-safe wrapper that sets:

```text
NEWBIUS_REGISTRY_TOKEN
TURING_REGISTRY_TOKEN
PYTHONPATH=/papyrax
```

Command shape:

```bash
cd /papyrax
python tools/data_processing/build_images.py \
  -c configs/image_building/swerebench_ev.yaml \
  -o vars.lang=${LANGUAGE_NAME}_rebench_full \
  -o vars.tasks="$RUN/execution_validation/<validation_input>.json" \
  run
```

Recommended batching policy:

- Prefer large queued EV batches over tiny chunks. Keep enough queued rows to amortize slow repositories.
- Set YT `resource_limits.user_slots` according to cluster capacity; this is independent of LLM auditor concurrency.
- Poll progress at a low rate, for example every 5 minutes for large operations.
- When the pending queue has drained or throughput collapses to a slow tail, preserve completed rows:

```bash
python3 - <<'PY'
import yt.wrapper as yt
yt.complete_operation("OP_ID")
PY
```

Do not use `yt.abort_operation()` as the normal slow-tail recovery path. Aborted map operations may retain `stderr` logs but lose the structured `stdout` rows required for bucket classification.

After completion, download committed `stdout` and `stderr` YT tables. Summarize buckets from top-level validator fields:

```text
FAIL_TO_PASS
FAIL_TO_FAIL
PASS_TO_PASS
PASS_TO_FAIL
```

Candidate rule:

```text
len(FAIL_TO_PASS) > 0
len(PASS_TO_FAIL) == 0
```

Rows with non-empty `PASS_TO_FAIL` are rejected. Rows with empty `FAIL_TO_PASS` are rejected. Rows without committed bucket fields are failed for this pass.

## Phase 10: Build Candidate Instance Images

Assign deterministic image names before build. Use a versioned tag:

```text
cr.eu-north1.nebius.cloud/e00e1t12ba6sp9r5xh/swe-agent-envs/<instance_id>:vYYYY-MM-DD-LANGUAGE_NAME-rebench
```

Create candidate JSON:

```text
runs/LANGUAGE_NAME/instance_images/LANGUAGE_NAME_rebench_candidates_for_image_build.json
```

Render build Dockerfiles:

```bash
cd /papyrax
PYTHONPATH=/papyrax python tools/data_processing/build_images.py \
  -c configs/image_building/swerebench_v2.yaml \
  -c "$RUN/instance_images/${LANGUAGE_NAME}_image_build_override.yaml" \
  render-dockerfiles \
  -o "$RUN/instance_images/rendered_candidates"
```

Run image build through YT with `MAN_REGISTRY_TOKEN` loaded from Kubernetes without printing it:

```bash
cd /papyrax
python tools/data_processing/build_images.py \
  -c configs/image_building/swerebench_v2.yaml \
  -c "$RUN/instance_images/${LANGUAGE_NAME}_image_build_override.yaml" \
  run
```

After build, inspect every expected image tag with `skopeo inspect --raw docker://...`. The registry check is the source of truth that images exist.

## Phase 11: SWAN Validation

Create SWAN task rows from candidates:

- Copy `image_name` to `man_image_name`.
- Set `install_config.log_parser` to the SWAN parser name.
- Keep `FAIL_TO_PASS` and `PASS_TO_PASS` as expected passing tests.
- Ensure `PASS_TO_FAIL` is empty before creating tasks.

Run a one-row smoke if the language/parser/image path is new. Then run full validation:

```bash
cd /papyrax
MAN_REGISTRY_TOKEN="$(kubectl get secret man-registry-sa-static-key -o template='{{ .data.password | base64decode }}')" \
python -m swan.cli run \
  -p <swan_pipeline_yaml> \
  -f "$RUN/swan_validation/${LANGUAGE_NAME}_swan_tasks.json" \
  //home/llm/tmp/ibragim-bad/swan_reb_leaderbaord/${LANGUAGE_NAME}_image_validation_<date>_0
```

If string encoding or harmless parser-name normalization causes false misses, use a normalized comparison config based on SWAN's existing comparator rather than changing source buckets. If tests are genuinely missing, keep the row skipped.

Summarize statuses:

```text
resolved
missing_expected_passes
parser_or_name_mismatch
parser_no_passes
swan_job_error
```

Only `resolved` rows can enter the camera-ready artifact.

## Phase 12: Camera-Ready Export

Final public keys:

```text
base_commit
created_at
image_name
instance_id
interface
language
license
patch
pr_description
problem_statement
repo
test_patch
FAIL_TO_PASS
PASS_TO_PASS
install_config
meta
```

Attach SPDX license from the permissive-license progress files. Fail export if a final row lacks a license.

Remove private/internal fields:

```text
FAIL_TO_FAIL
PASS_TO_FAIL
_validation_label
raw logs
responses
private parser diagnostics
```

Export paths:

```text
runs/LANGUAGE_NAME/camera_ready/LANGUAGE_NAME_rebench_camera_ready.json
runs/LANGUAGE_NAME/camera_ready/LANGUAGE_NAME_rebench_camera_ready_skipped.json
runs/LANGUAGE_NAME/final/LANGUAGE_NAME_rebench_camera_ready.json
runs/LANGUAGE_NAME/final/LANGUAGE_NAME_rebench_camera_ready.summary.json
```

Final export validation:

```bash
python3 - <<'PY'
import json
from pathlib import Path
from datasets import load_dataset, Dataset
artifact = Path('runs/LANGUAGE_NAME/final/LANGUAGE_NAME_rebench_camera_ready.json')
rows = json.loads(artifact.read_text())
ref = load_dataset('nebius/SWE-rebench-V2', split='train')
ref_keys = set(ref.features.keys())
row_keys = set(rows[0].keys())
print('rows', len(rows))
print('top_keys_match_ref', row_keys == ref_keys)
print('missing_keys', sorted(ref_keys - row_keys))
print('extra_keys', sorted(row_keys - ref_keys))
print('empty_FAIL_TO_PASS', [r['instance_id'] for r in rows if not r['FAIL_TO_PASS']])
print('has_public_PASS_TO_FAIL', sum('PASS_TO_FAIL' in r for r in rows))
assert rows, 'final artifact has no rows'
assert row_keys == ref_keys, 'final keys do not match reference schema'
assert not [r['instance_id'] for r in rows if not r['FAIL_TO_PASS']]
assert not any('PASS_TO_FAIL' in r for r in rows)
assert not any('FAIL_TO_FAIL' in r for r in rows)
Dataset.from_list(rows).cast(ref.features)
print('cast_to_ref_features', 'ok')
PY
```

This validation is mandatory before declaring the language run complete. It checks the exported final artifact, not an intermediate joined file. If the run produced more valid rows than the target, keep all valid rows in a camera-ready joined artifact and explicitly mark rows omitted from the final target-capped artifact as `target_cap_overflow` in the skipped report.

## Phase 13: If Final Count Is Too Low

Default target is at least 30 camera-ready rows.

If final count is below target:

1. Estimate additional selected repo-issue rows needed from observed yield.
2. Collect another tranche without overlap.
3. If the first tranche used `100+` stars, try `90-100`, then `80-90`, then `70-80`, etc.
4. Continue the same pipeline through camera-ready export.
5. Join existing and new camera-ready batches.
6. Validate the joined artifact for duplicates and schema compatibility.

The extra tranche can use run-local helpers for unpredictable bookkeeping, but core workflow steps should still use core scripts or documented core-script updates.

## Phase 14: Handoff

Create:

```text
runs/LANGUAGE_NAME/HANDOFF.md
runs/LANGUAGE_NAME/manifest.json
```

Handoff must include:

- Final artifact path and row count.
- Summary of repos/licenses/language.
- Bucket totals.
- Base image tag and digest if known.
- Parser names and SWAN comparison rule.
- Major artifact paths by phase.
- Skipped/failure reasons.
- Core script changes.
- Run-local helper scripts.
- Dirty worktree caveats.
- Remote operation IDs and registry tag verification.
- Known unresolved caveats.

`manifest.json` should include at least:

```json
{
  "language_name": "LANGUAGE_NAME",
  "language_display": "LANGUAGE_DISPLAY",
  "final_artifact": "runs/LANGUAGE_NAME/final/LANGUAGE_NAME_rebench_camera_ready.json",
  "final_rows": 0,
  "target_final_rows": 30,
  "command_log": "runs/LANGUAGE_NAME/COMMAND_LOG.md",
  "changes_log": "runs/LANGUAGE_NAME/CHANGES.md",
  "handoff": "runs/LANGUAGE_NAME/HANDOFF.md",
  "base_image": null,
  "image_tag": null,
  "created_at_utc": null
}
```

## Phase 15: Publish Instance Mappings And Alignment Tasks

Run this phase only after the final camera-ready artifact has been produced. It updates external mapping data and shared Papyrax data: acquire the `papyrax` lock and work on its required shared branch before changing the aggregate or its DVC pointer. The external mapping file is not a Papyrax-tracked file and is not part of the Git commit.

1. Update `/mnt/llm/home/vladimir/data/instance_mappings/newbius.yaml` with an instance mapping for every final task. Preserve the file's established schema and use the final artifact as the source of the canonical instance and image metadata; do not invent a new mapping format.
2. From `/papyrax`, merge the final tasks into `data/alignment/evals/swebench/swe-bench-tasks-all.json`. Preserve its established task schema. Match existing tasks by `instance_id`: if a final task already has a corresponding mapping or aggregate record, replace it instead of appending a duplicate. Report the number and IDs of replacements in each destination, along with the number newly added.
3. Verify that every final `instance_id` has one mapping and one aggregate task record, and that the aggregate contains no duplicate `instance_id` values.
4. From `/papyrax`, track and publish the aggregate through DVC, then commit its DVC pointer:

```bash
cd /papyrax
dvc add data/alignment/evals/swebench/swe-bench-tasks-all.json
dvc push
git add data/alignment/evals/swebench/swe-bench-tasks-all.json.dvc
git commit -m "Add LANGUAGE_NAME SWE-bench alignment tasks"
```

Do not commit the external mapping file or the DVC-managed JSON directly. Record the final row count, added count, replaced count and IDs by destination, DVC push result, and Papyrax commit hash in the language run's `COMMAND_LOG.md` and `CHANGES.md`.

## Common Failure Modes And Recovery

| Failure | Detection | Recovery |
| --- | --- | --- |
| GitHub search cap or incomplete results | `total_count` near cap, 1000 returned, `incomplete_results=true` | Shard by exact stars/date; log shards; avoid overlap. |
| GitHub rate/secondary limit | 403/200 with rate message, reset headers | Back off until reset or exponential retry; reduce concurrency. |
| Unknown/missing license | license filter rejection | Reject by default; do not manually allow unless coordinator says so. |
| Language extension unsupported | selected rows zero despite raw data | Update `filter_prs_output.py` under lock; rerun core filter. |
| Annotation schema invalid | meta summary schema issue count | Rerun `annotate_meta.py --retry-errors`; if validator insufficient, update core validator. |
| Base image lacks runtime/tooling | auditor/validation cannot run tests | Build versioned language base; do not push over `latest`. |
| Auditor tries to install runtime | install config includes runtime/package-manager setup that belongs in base | Normalize/drop row; if common need, rebuild base image. |
| Base commit not checkout-able | git checkout/reset fails | Mark repo rows failed; skip unless a systematic mirror/source issue is found. |
| Auditor unfinished | still running after 90 min | Treat as failed for this pass; extract only clean submits. |
| Auditor LLM quota/rate error | 429 or misleading `tokens quota` text, especially with some real completions present | Treat as API rate/concurrency pressure first; lower auditor concurrency/back off; do not apply this cap to YT-only EV/image/SWAN work. |
| Docker invalid reference format | uppercase stage/tag/image names | Lowercase `instance_id` before validation/image build and propagate consistently. |
| EV silently ignores `install_config.build` | audited rows need a build, but the active template/harness only consumes `test_cmd` | Derive a run-local EV input that prepends the ordered build list to `test_cmd` under `set -e`, clears `build`, validates shell syntax and provenance, and propagates the effective config downstream. Do not transform runners that already execute `build`. |
| YT validation slow tail | completed count stalls | Use large queued batches and call `yt.complete_operation(OP_ID)` when the tail dominates; download committed stdout and rerun only missing IDs. Avoid `abort_operation` for normal recovery because it may discard structured stdout. |
| Empty `FAIL_TO_PASS` | validation summary | Reject row before image build. |
| Non-empty `PASS_TO_FAIL` | validation summary | Reject row before image build. |
| Parser mismatch in SWAN | expected passes missing but logs show equivalent names | Use normalized comparator or parser fix with fixture; do not edit buckets manually. |
| Image missing after build | registry inspection fails | Rerun failed image build subset; do not publish row until image exists. |
| SWAN job error | SWAN summary | Fix image/config/parser if systematic; otherwise skip row. |
| Accidental duplicate remote operation | duplicate operation ID/log | Abort duplicate if safe; document in `COMMAND_LOG.md` and `CHANGES.md`. |
| Repo lock stuck | lock dir exists too long | Follow stale-lock policy; document removal. |

## Minimum Final Checklist

Before declaring the language run complete:

- [ ] `runs/LANGUAGE_NAME/final/LANGUAGE_NAME_rebench_camera_ready.json` exists.
- [ ] JSON validates with `python -m json.tool`.
- [ ] Row count is at least target or undershoot is documented.
- [ ] All rows have non-empty `FAIL_TO_PASS`.
- [ ] No final row exposes `PASS_TO_FAIL` or `FAIL_TO_FAIL`.
- [ ] All final image names exist in the registry check artifact.
- [ ] All final rows are SWAN-resolved under the chosen comparison rule.
- [ ] Final artifact matches and casts to `nebius/SWE-rebench-V2` features.
- [ ] `COMMAND_LOG.md` is complete.
- [ ] `CHANGES.md` records all shared file changes.
- [ ] All repository changes made by the agent are committed on `vdobrovolskii/midrange`; `/papyrax` commits used `--no-verify`.
- [ ] `HANDOFF.md` and `manifest.json` exist.
- [ ] No repo locks remain held by the agent.
