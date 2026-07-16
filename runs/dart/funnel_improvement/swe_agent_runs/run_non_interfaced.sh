#!/usr/bin/env bash
set -euo pipefail
RUN_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
export DATASET="$RUN_DIR/dart_funnel95_non_interfaced.json"
export RUN_NAME="dart_funnel95_non_interfaced_qwen3_6_27b"
exec "$RUN_DIR/run_dataset.sh" "$@"
