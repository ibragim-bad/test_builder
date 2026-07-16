# Dart Funnel Improvement Changes

The run is otherwise self-contained under `runs/dart/funnel_improvement/`.

## 2026-07-16 — Dart expanded-reporter parser support

- Shared files changed under the `/papyrax` lock: `swebench_matterhorn/lib/agent/swe_log_parsers.py`, `swan/src/swan/evaluation/parsers/other.py`, and paired parser fixtures at `swebench_matterhorn/tests/test_dart_log_parser.py` and `swan/tests/test_dart_log_parser.py`.
- Reason: Flutter's expanded reporter omits a source path for single-file test commands. Parse those stable bare test names and successful `loading /path/to/test.dart` lines, while preserving file-qualified lines and treating the cumulative `-N` counter as non-test-specific.
- Type: shared Dart parser support; no task patch or bucket was manually changed.
- Validation: both focused parser fixtures pass; replay of the 30 retained completed attempt-05 logs predicts 29 strict rows and zero `PASS_TO_FAIL` rows. The remaining web-ui row reports `No tests were found` before and after.
- Commit: `/papyrax` `e460bc1e1b39e0dd154d553534046012aece631b` (`Support Dart expanded reporter parsing`).
