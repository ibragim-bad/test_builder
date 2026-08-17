"""Focused regression checks for Emacs Lisp source and inline-test detection."""

from filter_prs_output import (
    count_supported_source_files,
    has_inline_tests,
    source_suffixes_for_language,
)


def test_emacs_lisp_source_suffixes_are_language_specific() -> None:
    suffixes = source_suffixes_for_language("Emacs Lisp")
    assert suffixes == {".el"}
    diff = """diff --git a/lisp/widget.el b/lisp/widget.el
+++ b/lisp/widget.el
@@ -1 +1 @@
-(defun old () nil)
+(defun new () t)
diff --git a/lib/other.py b/lib/other.py
+++ b/lib/other.py
@@ -1 +1 @@
-old = 1
+new = 2
"""
    assert count_supported_source_files(diff, suffixes) == 1


def test_ert_added_to_non_test_source_is_inline_test() -> None:
    diff = """diff --git a/lisp/widget.el b/lisp/widget.el
+++ b/lisp/widget.el
@@ -1 +1 @@
+(ert-deftest widget-works () (should t))
"""
    assert has_inline_tests(diff)


def test_ert_under_test_path_is_not_inline_test() -> None:
    diff = """diff --git a/test/widget-test.el b/test/widget-test.el
+++ b/test/widget-test.el
@@ -1 +1 @@
+(ert-deftest widget-works () (should t))
"""
    assert not has_inline_tests(diff)
