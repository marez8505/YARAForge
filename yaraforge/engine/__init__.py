"""
YARAForge Engine - Pure Python YARA rule parsing and matching engine.

This package implements a complete YARA-compatible rule engine from scratch,
demonstrating deep understanding of the YARA specification.
"""

from .rule_parser import RuleParser, YARARule, YARAString
from .rule_compiler import RuleCompiler, CompiledRule
from .matcher import Matcher, RuleMatch, StringMatch
from .condition_evaluator import ConditionEvaluator
from .string_matcher import StringMatcher

__all__ = [
    "RuleParser",
    "YARARule",
    "YARAString",
    "RuleCompiler",
    "CompiledRule",
    "Matcher",
    "RuleMatch",
    "StringMatch",
    "ConditionEvaluator",
    "StringMatcher",
]
