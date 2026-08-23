# Launching a Matterhorn test-repair dataset

This is the handoff for launching another full dataset on Vladimir's standalone
Airflow instance. The launch-ready baseline is:

- DAG: `run-matterhorn-test-repair`
- Airflow UI: `http://127.0.0.1:8080`
- UI username/password: `admin` / `admin`
- executor: `LocalExecutor`; agent and evaluation work runs concurrently in
  Kubernetes pods
- solver: `gpt-5.6-terra`
- judge: `gpt-5.6-terra` through the Responses API
- repairer validity-attempt schedule: Kimi K3, then Terra, then Sol
- evaluation: Swan with the YT multi-model-patch pipeline
- outer repair cycles: 5
- repair correction attempts per outer cycle: 3 total (initial plus 2 retries)
- judge extraction attempts: 2 total (initial plus 1 targeted retry)

The machine-readable baseline is
[`runs/matterhorn_test_repair_airflow.example.json`](../runs/matterhorn_test_repair_airflow.example.json).
It was copied from the Haskell launch active on 2026-08-18, except that the
dataset and output paths are explicit replacement values. It contains no API
key values; pods read `REBENCH_OPENAI_API_KEY` and `IBRAGIM_TF_API_KEY` from
their environment.

## Prepare the launch

Work on the machine that hosts this repository and the standalone Airflow
process. The shared `/mnt/llm` paths must be visible from both this machine and
the Kubernetes workers.

1. Copy the baseline instead of editing it in place:

   ```bash
   cp /root/test_builder/runs/matterhorn_test_repair_airflow.example.json \
     /root/test_builder/runs/REPLACE_LANGUAGE_matterhorn_test_repair_REPLACE_TIMESTAMP.json
   ```

2. In the copied JSON, replace exactly these paths for an ordinary new run:

   - `data_path`: absolute path to the Matterhorn-compatible dataset.
   - `output_directory`: a new, nonexistent directory dedicated to this logical
     run.

   Keep the timestamp in `output_directory` aligned with the Airflow root run
   ID. A recommended root ID is:

   ```text
   matterhorn-<language>-full-terra-kimi-terra-sol-<YYYYMMDDTHHMMSSZ>
   ```

3. Validate the JSON and basic dataset contract:

   ```bash
   RUN_CONFIG=/root/test_builder/runs/REPLACE_WITH_COPIED_CONFIG.json
   jq empty "$RUN_CONFIG"
   DATA_PATH=$(jq -r .data_path "$RUN_CONFIG")
   OUTPUT_DIRECTORY=$(jq -r .output_directory "$RUN_CONFIG")
   test -f "$DATA_PATH"
   test ! -e "$OUTPUT_DIRECTORY"
   jq -e '
     type == "array" and length > 0 and
     ([.[].instance_id] | length) == ([.[].instance_id] | unique | length) and
     all(.[];
       (.instance_id | type == "string" and length > 0) and
       (.repo | type == "string" and length > 0) and
       (.base_commit | type == "string" and length > 0) and
       (.patch | type == "string" and length > 0) and
       (.test_patch | type == "string" and length > 0) and
       (.problem_statement | type == "string") and
       (.install_config | type == "object") and
       (.install_config.base_image_name | type == "string" and length > 0) and
       (.install_config.test_cmd | type == "string" and length > 0)
     )
   ' "$DATA_PATH"
   ```

4. Confirm that Airflow sees the unpaused DAG:

   ```bash
   AIRFLOW_HOME=/root/airflow \
     /root/airflow/airflow-env/bin/airflow dags list --output plain \
     | grep '^run-matterhorn-test-repair '
   ```

   The final column must be `False`, meaning the DAG is not paused.

The example pins the exact Papyrax image and Git revision used by the current
language runs. This avoids another GitHub image build. If new Papyrax code is
required, push that code first, set `revision` to its commit SHA, and remove
`papyrax_image_id` so the DAG builds a matching image. Never point a changed
`revision` at the old pinned image.

## Trigger from the command line

Set a unique run ID and trigger the DAG with the complete JSON object:

```bash
RUN_CONFIG=/root/test_builder/runs/REPLACE_WITH_COPIED_CONFIG.json
RUN_ID=matterhorn-REPLACE_LANGUAGE-full-terra-kimi-terra-sol-REPLACE_TIMESTAMP
AIRFLOW_HOME=/root/airflow \
  /root/airflow/airflow-env/bin/airflow dags trigger \
  --run-id "$RUN_ID" \
  --conf "$(jq -c . "$RUN_CONFIG")" \
  run-matterhorn-test-repair
```

The command should print a new run in `queued` or `running` state. Do not
restart Airflow. The DAG automatically triggers deterministic continuation
runs named `<RUN_ID>_round-1`, `<RUN_ID>_round-2`, and so on.

## Trigger from the UI

1. Open `http://127.0.0.1:8080` and sign in with `admin` / `admin`.
2. Open `run-matterhorn-test-repair`.
3. Choose **Trigger DAG w/ config**.
4. Paste the entire copied JSON file and supply the unique root run ID.
5. Trigger it. Follow later rounds by their `_round-N` run IDs.

## Monitor it

Use the UI for the graph and pod logs. From the shell:

```bash
AIRFLOW_HOME=/root/airflow \
  /root/airflow/airflow-env/bin/airflow dags list-runs \
  --dag-id run-matterhorn-test-repair --output table

kubectl get pods -n default \
  -l dag_id=run-matterhorn-test-repair \
  -o custom-columns='NAME:.metadata.name,PHASE:.status.phase,READY:.status.containerStatuses[*].ready,RUN:.metadata.labels.run_id,TASK:.metadata.labels.task_id'
```

Normal behavior includes skipped branch nodes, long-running repairer/evaluation
pods, and automatic `_round-N` runs. A healthy active Kubernetes pod is
`Running`, ready, and continues to emit log activity. Airflow Kubernetes tasks
have two task retries with exponential backoff. Per-row environment failures
and the repairer's correction loop are separate from those task retries.

The logical output appears under `output_directory`:

```text
rounds/round_N/...
final/tasks.json
final/model_scores.json
final/eval_results.yaml
```

`final/` appears only when the logical workflow reaches finalization.

## Failure and continuation rules

- Do not reuse an output directory for a new logical dataset run.
- Do not edit files under `rounds/` manually.
- If Airflow fails during an incomplete round, launch a new Airflow run with
  the same model/evaluation configuration and output directory, set
  `resume_existing_run=true`, `allow_existing_output_directory=true`, and set
  `round_index` to the failed round. Cached agent output is reused only when its
  execution-contract hash matches.
- If a completed logical run has nonconverged rows and you want more outer
  cycles, use the same configuration and output directory with
  `extend_nonconverged=true` and a larger total `max_repair_cycles`. Leave
  `extension_instance_ids=[]` to select all eligible nonconverged rows. Already
  converged rows remain frozen.
- Never combine `resume_existing_run=true` with
  `extend_nonconverged=true`.

The canonical, exhaustive DAG and artifact reference remains
`/papyrax/pipelines/dags/README_matterhorn_test_repair.md`.
