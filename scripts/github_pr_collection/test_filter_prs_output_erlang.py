"""Focused regression checks for Erlang source and inline-test detection."""

from filter_prs_output import (
    count_supported_source_files,
    has_inline_tests,
    source_suffixes_for_language,
)


def test_erlang_source_suffixes_are_language_specific() -> None:
    suffixes = source_suffixes_for_language("Erlang")
    assert suffixes == {".erl", ".hrl"}
    diff = """diff --git a/src/server.erl b/src/server.erl
+++ b/src/server.erl
@@ -1 +1 @@
-old().
+new().
diff --git a/src/other.py b/src/other.py
+++ b/src/other.py
@@ -1 +1 @@
-old = 1
+new = 2
"""
    assert count_supported_source_files(diff, suffixes) == 1


def test_erlang_eunit_added_to_non_test_source_is_inline_test() -> None:
    diff = """diff --git a/src/server.erl b/src/server.erl
+++ b/src/server.erl
@@ -1 +1 @@
+-include_lib(\"eunit/include/eunit.hrl\").
+server_test() -> ?assertEqual(ok, server()).
"""
    assert has_inline_tests(diff)


def test_erlang_eunit_under_test_path_is_not_inline_test() -> None:
    diff = """diff --git a/test/server_tests.erl b/test/server_tests.erl
+++ b/test/server_tests.erl
@@ -1 +1 @@
+server_test() -> ?assertEqual(ok, server()).
"""
    assert not has_inline_tests(diff)
