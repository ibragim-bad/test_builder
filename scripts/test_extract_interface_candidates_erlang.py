"""Focused regression coverage for Erlang Tree-sitter interface extraction."""

from extract_interface_candidates import (
    TreeSitterRegistry,
    detect_language,
    find_interface_candidates,
)


def test_erlang_function_referenced_by_eunit_test_is_an_interface_candidate() -> None:
    patch = """diff --git a/src/rebench_example.erl b/src/rebench_example.erl
--- a/src/rebench_example.erl
+++ b/src/rebench_example.erl
@@ -1,2 +1,3 @@
 -module(rebench_example).
 -export([run/1]).
+run(Value) -> Value.
"""
    test_patch = """diff --git a/test/rebench_example_tests.erl b/test/rebench_example_tests.erl
--- /dev/null
+++ b/test/rebench_example_tests.erl
@@ -0,0 +1 @@
+run_test() -> rebench_example:run(answer).
"""
    assert detect_language("src/rebench_example.erl") == "erlang"
    candidates = find_interface_candidates(patch, test_patch, TreeSitterRegistry())
    assert [(candidate.name, candidate.type, candidate.args) for candidate in candidates] == [
        ("run", "Function", ("Value",)),
    ]
