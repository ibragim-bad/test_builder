#!/usr/bin/env bash
set -euo pipefail

RUN_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
: "${DATASET:?Set DATASET to the JSON dataset to run.}"
: "${RUN_NAME:?Set RUN_NAME to distinguish this run output.}"
OUTPUT_DIR="${OUTPUT_DIR:-$RUN_DIR/output/$RUN_NAME}"
RUN_TAG_BASE="${RUN_TAG:-$(date -u +%Y%m%d_%H%M%S)}"
OUTPUT_PATH_TEMPLATE="${OUTPUT_PATH:-$OUTPUT_DIR/${RUN_NAME}_${RUN_TAG_BASE}.jsonl}"
PENDING_DATASET="${PENDING_DATASET:-$OUTPUT_DIR/${RUN_NAME}_pending.json}"
RESTART_DELAY_SECONDS="${AUTO_RESTART_DELAY_SECONDS:-60}"

[[ -f "$DATASET" ]] || { echo "Missing dataset: $DATASET" >&2; exit 1; }
mkdir -p "$OUTPUT_DIR"
attempt=0
while true; do
  remaining_count="$(python3 "$RUN_DIR/prepare_remaining_dataset.py" "$DATASET" "$PENDING_DATASET" "$OUTPUT_DIR")"
  if [[ "$remaining_count" -eq 0 ]]; then
    echo "No remaining rows to process; exiting."
    exit 0
  fi
  attempt=$((attempt + 1))
  if [[ "$attempt" -eq 1 ]]; then
    OUTPUT_PATH="$OUTPUT_PATH_TEMPLATE"
  else
    OUTPUT_PATH="${OUTPUT_PATH_TEMPLATE%.jsonl}_restart_${attempt}.jsonl"
  fi
  echo "Starting $RUN_NAME SWAN attempt $attempt with $remaining_count remaining rows."
  set +e
  cd /papyrax
  python -m swan.cli run "$PENDING_DATASET" "$OUTPUT_PATH" -p "$RUN_DIR/swan_pipeline.yaml" -f
  swan_status=$?
  set -e
  if [[ "$swan_status" -eq 0 ]]; then
    echo "SWAN attempt $attempt finished; checking for remaining rows."
  else
    echo "SWAN attempt $attempt exited with status $swan_status; restarting."
  fi
  sleep "$RESTART_DELAY_SECONDS"
done
