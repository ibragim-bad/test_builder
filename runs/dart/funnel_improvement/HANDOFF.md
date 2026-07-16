# Dart funnel-improvement handoff

The standalone repair funnel is complete through strict EV, image manifests,
SWAN, public export, and Qwen launch.

- Strict EV repaired: 118 rows, including all 18 rows above the required
  100-row threshold. Every retained row has non-empty `FAIL_TO_PASS` and empty
  `PASS_TO_FAIL`.
- Images: all 118 candidate tags are built and have verified registry
  manifests. The tag suffix is `v2026-07-15-dart-funnel-repair`.
- SWAN: 95 rows resolved (92 on the full run and 3 on the unchanged retry).
  The remaining 23 are excluded with exact retry evidence in
  `swan_validation/dart_funnel_repair_swan_final_skipped.json`; the final
  Matterhorn-order test-patch retry did not recover another row.
- Public export: `final/dart_funnel_repair_camera_ready.json` has exactly 95
  standalone rows and has no ID overlap with the pre-existing 56-row
  `runs/dart/final/dart_rebench_camera_ready.json`. Historical SPDX evidence
  is 89 BSD-3-Clause and 6 MIT. The V2 schema cast passed.

Key evidence is linked from `final/dart_funnel_repair_camera_ready.summary.json`
and integrity hashes are in `manifest.json`.

## Qwen completion and collection

Both detached Kubernetes jobs completed and their persisted outputs have now
been collected with exact ID coverage and no duplicates:

- Non-interfaced: 25/95 resolved (26.32%); 70 unresolved.
- Interfaced: 1/7 resolved (14.29%); 6 unresolved.

The collected records and paired seven-row comparison are under
`swe_agent_runs/results/`; their summary is `swe_agent_runs/results/summary.json`.
The original raw output directories and redacted launch logs remain excluded
from version control.

## Shared change

The only shared `/papyrax` change is parser support committed as
`e460bc1e1b39e0dd154d553534046012aece631b`. Details and focused test evidence
are in `CHANGES.md`.
