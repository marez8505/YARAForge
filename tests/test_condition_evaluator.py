"""
test_condition_evaluator.py — Tests for YARA condition evaluation.

Tests cover all condition operators and expressions:
- Boolean: and, or, not
- Quantifiers: any of them, all of them, N of them
- Wildcards: any of ($s*)
- Filesize comparisons
- String count (#name)
- Arithmetic expressions
"""

import sys
import os
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from yaraforge.engine.condition_evaluator import ConditionEvaluator, EvalContext


def make_ctx(
    matched: list = None,
    filesize: int = 1024,
    entrypoint: int = -1,
) -> EvalContext:
    """Create an EvalContext with specified matched strings."""
    matched = matched or []
    string_matches = {}
    for name in matched:
        if not name.startswith("$"):
            name = "$" + name
        string_matches[name] = [(0, b"match")]
    return EvalContext(string_matches, filesize, entrypoint)


def make_ctx_with_counts(
    string_data: dict,
    filesize: int = 1024,
) -> EvalContext:
    """
    Create EvalContext with specific match counts.
    string_data: {"$s1": [(0, b"m"), (10, b"m")], ...}
    """
    return EvalContext(string_data, filesize)


class TestBooleanOperators(unittest.TestCase):

    def setUp(self):
        self.ev = ConditionEvaluator()

    def test_true_literal(self):
        ctx = make_ctx()
        self.assertTrue(self.ev.evaluate("true", ctx))

    def test_false_literal(self):
        ctx = make_ctx()
        self.assertFalse(self.ev.evaluate("false", ctx))

    def test_string_present(self):
        ctx = make_ctx(["$s1"])
        self.assertTrue(self.ev.evaluate("$s1", ctx))

    def test_string_absent(self):
        ctx = make_ctx()
        self.assertFalse(self.ev.evaluate("$s1", ctx))

    def test_and_both_true(self):
        ctx = make_ctx(["$s1", "$s2"])
        self.assertTrue(self.ev.evaluate("$s1 and $s2", ctx))

    def test_and_one_false(self):
        ctx = make_ctx(["$s1"])
        self.assertFalse(self.ev.evaluate("$s1 and $s2", ctx))

    def test_or_one_true(self):
        ctx = make_ctx(["$s1"])
        self.assertTrue(self.ev.evaluate("$s1 or $s2", ctx))

    def test_or_both_false(self):
        ctx = make_ctx()
        self.assertFalse(self.ev.evaluate("$s1 or $s2", ctx))

    def test_not_false(self):
        ctx = make_ctx()
        self.assertTrue(self.ev.evaluate("not $s1", ctx))

    def test_not_true(self):
        ctx = make_ctx(["$s1"])
        self.assertFalse(self.ev.evaluate("not $s1", ctx))

    def test_complex_and_or(self):
        ctx = make_ctx(["$s1", "$s3"])
        # s1 and (s2 or s3) => True and (False or True) => True
        self.assertTrue(self.ev.evaluate("$s1 and ($s2 or $s3)", ctx))

    def test_nested_not(self):
        ctx = make_ctx(["$s1"])
        # not (s1 and s2) => not (True and False) => not False => True
        self.assertTrue(self.ev.evaluate("not ($s1 and $s2)", ctx))


class TestQuantifiers(unittest.TestCase):

    def setUp(self):
        self.ev = ConditionEvaluator()

    def test_any_of_them_match(self):
        ctx = make_ctx(["$s1"])
        ctx.string_matches["$s2"] = []
        ctx.string_matches["$s3"] = []
        self.assertTrue(self.ev.evaluate("any of them", ctx))

    def test_any_of_them_no_match(self):
        ctx = EvalContext({"$s1": [], "$s2": [], "$s3": []}, 100)
        self.assertFalse(self.ev.evaluate("any of them", ctx))

    def test_all_of_them_all_match(self):
        ctx = make_ctx(["$s1", "$s2", "$s3"])
        self.assertTrue(self.ev.evaluate("all of them", ctx))

    def test_all_of_them_partial_match(self):
        ctx = make_ctx(["$s1", "$s2"])
        ctx.string_matches["$s3"] = []
        self.assertFalse(self.ev.evaluate("all of them", ctx))

    def test_n_of_them_exact(self):
        ctx = make_ctx(["$s1", "$s2"])
        ctx.string_matches["$s3"] = []
        # 2 of them match, condition requires 2
        self.assertTrue(self.ev.evaluate("2 of them", ctx))

    def test_n_of_them_not_enough(self):
        ctx = make_ctx(["$s1"])
        ctx.string_matches["$s2"] = []
        ctx.string_matches["$s3"] = []
        # Only 1 matches, need 2
        self.assertFalse(self.ev.evaluate("2 of them", ctx))

    def test_wildcard_any_of_group(self):
        # any of ($s*) should match $s1 and $s2 but not $hex1
        string_matches = {
            "$s1": [(0, b"m")],
            "$s2": [],
            "$hex1": [(0, b"h")],
        }
        ctx = EvalContext(string_matches, 1024)
        # $s1 matches, so any of ($s*) should be True
        self.assertTrue(self.ev.evaluate("any of ($s*)", ctx))

    def test_n_of_group(self):
        string_matches = {
            "$s1": [(0, b"m")],
            "$s2": [(0, b"m")],
            "$s3": [],
            "$s4": [],
        }
        ctx = EvalContext(string_matches, 1024)
        self.assertTrue(self.ev.evaluate("2 of ($s*)", ctx))
        self.assertFalse(self.ev.evaluate("3 of ($s*)", ctx))


class TestFileSizeConditions(unittest.TestCase):

    def setUp(self):
        self.ev = ConditionEvaluator()

    def test_filesize_less_than(self):
        ctx = EvalContext({}, filesize=500)
        self.assertTrue(self.ev.evaluate("filesize < 1000", ctx))
        self.assertFalse(self.ev.evaluate("filesize < 100", ctx))

    def test_filesize_greater_than(self):
        ctx = EvalContext({}, filesize=500)
        self.assertTrue(self.ev.evaluate("filesize > 100", ctx))
        self.assertFalse(self.ev.evaluate("filesize > 1000", ctx))

    def test_filesize_equals(self):
        ctx = EvalContext({}, filesize=1024)
        self.assertTrue(self.ev.evaluate("filesize == 1024", ctx))
        self.assertFalse(self.ev.evaluate("filesize == 512", ctx))

    def test_filesize_kb(self):
        ctx = EvalContext({}, filesize=2048)
        self.assertTrue(self.ev.evaluate("filesize > 1KB", ctx))
        self.assertFalse(self.ev.evaluate("filesize > 4KB", ctx))

    def test_filesize_mb(self):
        ctx = EvalContext({}, filesize=2 * 1024 * 1024)
        self.assertTrue(self.ev.evaluate("filesize > 1MB", ctx))
        self.assertFalse(self.ev.evaluate("filesize > 5MB", ctx))

    def test_filesize_combined_with_strings(self):
        ctx = make_ctx(["$s1"])
        ctx.filesize = 500
        self.assertTrue(self.ev.evaluate("$s1 and filesize < 1000", ctx))
        self.assertFalse(self.ev.evaluate("$s1 and filesize < 100", ctx))


class TestStringCounts(unittest.TestCase):

    def setUp(self):
        self.ev = ConditionEvaluator()

    def test_count_greater_than(self):
        string_matches = {
            "$s1": [(0, b"m"), (10, b"m"), (20, b"m")]
        }
        ctx = EvalContext(string_matches, 1024)
        self.assertTrue(self.ev.evaluate("#s1 >= 3", ctx))
        self.assertFalse(self.ev.evaluate("#s1 >= 4", ctx))

    def test_count_equals(self):
        string_matches = {"$s1": [(0, b"m"), (5, b"m")]}
        ctx = EvalContext(string_matches, 1024)
        self.assertTrue(self.ev.evaluate("#s1 == 2", ctx))
        self.assertFalse(self.ev.evaluate("#s1 == 1", ctx))

    def test_zero_count(self):
        ctx = EvalContext({"$s1": []}, 1024)
        self.assertTrue(self.ev.evaluate("#s1 == 0", ctx))
        self.assertFalse(self.ev.evaluate("#s1 > 0", ctx))

    def test_count_with_other_conditions(self):
        string_matches = {
            "$s1": [(0, b"m"), (10, b"m"), (20, b"m")],
            "$s2": [(5, b"x")],
        }
        ctx = EvalContext(string_matches, 1024)
        self.assertTrue(self.ev.evaluate("#s1 >= 2 and $s2", ctx))


class TestArithmetic(unittest.TestCase):

    def setUp(self):
        self.ev = ConditionEvaluator()

    def test_addition(self):
        ctx = EvalContext({}, 1024)
        self.assertTrue(self.ev.evaluate("filesize == 512 + 512", ctx))

    def test_comparison_chain(self):
        ctx = EvalContext({}, 1024)
        self.assertTrue(self.ev.evaluate("filesize >= 1000 and filesize <= 2000", ctx))


if __name__ == "__main__":
    unittest.main(verbosity=2)
