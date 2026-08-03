# How to Audit an SWE-Agent Dataset

The purpose of this audit is to decide whether each benchmark row has a fair test contract. A fair suite tests the task the agent was given, accepts behaviorally correct alternative implementations, and covers enough of the requested behavior to distinguish a real solution from a stub.

## Evaluation Model

Audit against the benchmark as it is actually evaluated:

1. The agent receives only `problem_statement` and may inspect the repository and run commands.
2. Its patch is applied to a fresh checkout at `base_commit`.
3. Agent changes to tests are discarded.
4. `test_patch` is applied.
5. Only `install_config.test_cmd` determines which tests affect the result.

Do not assume every test in `test_patch` runs. Conversely, remember that the command may run pre-existing tests outside the patch.

## Validity Standard

Mark `tests_valid` as `true` when the effective tests:

- check behavior stated in the problem;
- check a documented API or an established repository convention;
- permit materially different correct implementations; and
- cover the important requested behavior rather than only parsing, help text, or an incidental helper.

Mark it as `false` when a reasonable solution can fail because the tests require something not inferable from the statement or repository, or when the suite does not meaningfully test the task. Common problems include:

- exact new private helper names or internal function boundaries;
- an undocumented return field, payload key, error string, or numeric rule;
- the reference patch's architecture when other designs solve the task;
- unrelated features bundled into the executed tests;
- silently choosing one option when the statement explicitly permits several;
- imposing a global behavior change for a narrowly scoped bug; or
- severe undercoverage that allows a non-solution to pass.

Exact output is not automatically unfair. It can be necessary for formatters, serializers, protocols, or compatibility fixes when the expected form follows from the task or established practice.

## Audit Procedure

For each row:

1. Read the complete `problem_statement` and list the observable requirements.
2. Inspect relevant base-repository code, documentation, tests, and conventions. The agent is allowed to discover these.
3. Read `install_config.test_cmd` first, then inspect only the portions of `test_patch` and existing tests that it executes.
4. Compare each effective assertion with the public requirements and repository practice.
5. Use the golden `patch` to understand intent, but never treat its helper names or design choices as the contract by themselves.
6. Inspect all recorded trajectories, submitted patches, and evaluation logs. Look for solutions that satisfy the stated behavior but fail only a hidden requirement, and for incomplete solutions correctly rejected by broad behavioral tests.
7. Judge test validity separately from model correctness. A bad test does not make the model's patch correct, and a model failure does not make a good test invalid.

Trajectories are evidence, not a vote. Repeated failures on the same missing private var are strong evidence of overfitting; repeated behavioral failures can instead show that the model made the same real mistake several times.

## Model Counterfactual

Record `model_would_pass_if_tests_valid` for every row. With five recorded attempts, use:

- `true` when at least one submitted patch appears to satisfy the stated task under a fair, behavior-focused suite;
- `false` when no submitted patch does.

For a row whose tests are already valid, base this field on the actual outcomes and failure details. For an invalid suite, make the counterfactual from the patch and logs, ignoring only the unfair or unrelated assertions.

The `comment` is the combined rationale for both fields. It must explain:

1. why the effective tests are valid or invalid; and
2. why at least one model patch would pass a fair suite, or why none would.

Do not use `comment` only for the model counterfactual. When the two judgments depend on different evidence, discuss them separately in the same comment.

## Output

Write `<dataset-basename>.audit.json` as an object keyed by `instance_id`:

```json
{
  "owner__repo-123": {
    "tests_valid": false,
    "model_would_pass_if_tests_valid": true,
    "comment": "The tests are invalid because they require an unstated private helper name instead of checking the requested behavior. At least one model patch implements that behavior and fails only because the helper is absent, so it would pass a fair suite."
  }
}
```

The output must contain every dataset `instance_id` exactly once. Validate that the JSON parses, all required fields are present, both judgments are booleans, every comment addresses both judgments, and the input/output ID sets are identical.
