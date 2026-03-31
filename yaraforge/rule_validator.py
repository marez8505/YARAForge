"""
rule_validator.py — Validates YARA rules for correctness, quality, and performance.

Performs:
1. Syntax validation (structure, braces, required sections)
2. Quality checks (overly broad conditions, too-short strings, generic patterns)
3. Performance warnings (complex regexes, very long string lists)
4. Meta completeness checks (required fields present)
5. False positive risk assessment

Returns a ValidationResult with severity-graded findings.
"""

import re
from dataclasses import dataclass, field
from enum import Enum
from typing import List, Optional

from .engine.rule_parser import RuleParser, YARARule, YARAString, YARASyntaxError
from .engine.rule_compiler import RuleCompiler, CompiledRule


class Severity(str, Enum):
    """Severity levels for validation findings."""
    INFO = "info"
    WARNING = "warning"
    ERROR = "error"


@dataclass
class ValidationFinding:
    """A single validation finding."""
    severity: Severity
    rule_name: str
    message: str
    suggestion: Optional[str] = None

    def __str__(self) -> str:
        prefix = {Severity.INFO: "INFO", Severity.WARNING: "WARN", Severity.ERROR: "ERROR"}
        parts = [f"[{prefix[self.severity]}] {self.rule_name}: {self.message}"]
        if self.suggestion:
            parts.append(f"  Suggestion: {self.suggestion}")
        return "\n".join(parts)


@dataclass
class ValidationResult:
    """Aggregate result of validating a set of YARA rules."""
    rules_parsed: int = 0
    rules_valid: int = 0
    rules_with_errors: int = 0
    rules_with_warnings: int = 0
    findings: List[ValidationFinding] = field(default_factory=list)

    def add(self, finding: ValidationFinding) -> None:
        self.findings.append(finding)

    @property
    def errors(self) -> List[ValidationFinding]:
        return [f for f in self.findings if f.severity == Severity.ERROR]

    @property
    def warnings(self) -> List[ValidationFinding]:
        return [f for f in self.findings if f.severity == Severity.WARNING]

    @property
    def infos(self) -> List[ValidationFinding]:
        return [f for f in self.findings if f.severity == Severity.INFO]

    def summary(self) -> str:
        lines = [
            f"Validation Summary:",
            f"  Rules parsed:        {self.rules_parsed}",
            f"  Valid rules:         {self.rules_valid}",
            f"  Rules with errors:   {self.rules_with_errors}",
            f"  Rules with warnings: {self.rules_with_warnings}",
            f"  Total findings:      {len(self.findings)}",
            f"    Errors:   {len(self.errors)}",
            f"    Warnings: {len(self.warnings)}",
            f"    Info:     {len(self.infos)}",
        ]
        return "\n".join(lines)

    def is_clean(self) -> bool:
        """True if no errors were found."""
        return len(self.errors) == 0


class RuleValidator:
    """
    Validates YARA rules for syntax correctness, quality, and performance.
    """

    # Required meta fields for a complete rule
    REQUIRED_META = {"author", "description", "severity", "date"}
    RECOMMENDED_META = {"mitre_attack", "reference"}

    # Strings shorter than this are likely to cause false positives
    MIN_STRING_LENGTH_TEXT = 6
    MIN_STRING_LENGTH_HEX = 4   # bytes

    # Conditions considered too broad
    BROAD_CONDITIONS = {"true", "any of them", "all of them"}

    def validate_file(self, filepath: str) -> ValidationResult:
        """
        Validate all rules in a YARA file.

        Args:
            filepath: Path to .yar/.yara file.

        Returns:
            ValidationResult with all findings.
        """
        result = ValidationResult()
        parser = RuleParser()
        compiler = RuleCompiler()

        try:
            rules = parser.parse_file(filepath)
        except YARASyntaxError as e:
            result.add(ValidationFinding(
                severity=Severity.ERROR,
                rule_name=filepath,
                message=f"Parse error: {e}",
            ))
            return result

        result.rules_parsed = len(rules)

        for rule in rules:
            rule_findings: List[ValidationFinding] = []

            # Syntax/structural checks
            self._check_structure(rule, rule_findings)
            self._check_meta(rule, rule_findings)
            self._check_strings(rule, rule_findings)
            self._check_condition(rule, rule_findings)
            self._check_performance(rule, rule_findings)

            # Try compiling
            try:
                compiled = compiler.compile_rule(rule)
                for warning in compiled.warnings:
                    rule_findings.append(ValidationFinding(
                        severity=Severity.WARNING,
                        rule_name=rule.name,
                        message=f"Compiler warning: {warning}",
                    ))
            except Exception as e:
                rule_findings.append(ValidationFinding(
                    severity=Severity.ERROR,
                    rule_name=rule.name,
                    message=f"Compilation failed: {e}",
                ))

            result.findings.extend(rule_findings)

            has_error = any(f.severity == Severity.ERROR for f in rule_findings)
            has_warning = any(f.severity == Severity.WARNING for f in rule_findings)

            if has_error:
                result.rules_with_errors += 1
            elif has_warning:
                result.rules_with_warnings += 1
                result.rules_valid += 1
            else:
                result.rules_valid += 1

        return result

    def validate_string(self, rule_text: str) -> ValidationResult:
        """Validate rules from a string."""
        parser = RuleParser()
        compiler = RuleCompiler()
        result = ValidationResult()

        try:
            rules = parser.parse_string(rule_text)
        except YARASyntaxError as e:
            result.add(ValidationFinding(
                severity=Severity.ERROR,
                rule_name="<string>",
                message=f"Parse error: {e}",
            ))
            return result

        result.rules_parsed = len(rules)

        for rule in rules:
            rule_findings: List[ValidationFinding] = []
            self._check_structure(rule, rule_findings)
            self._check_meta(rule, rule_findings)
            self._check_strings(rule, rule_findings)
            self._check_condition(rule, rule_findings)
            self._check_performance(rule, rule_findings)

            try:
                compiled = compiler.compile_rule(rule)
                for warning in compiled.warnings:
                    rule_findings.append(ValidationFinding(
                        severity=Severity.WARNING,
                        rule_name=rule.name,
                        message=f"Compiler warning: {warning}",
                    ))
            except Exception as e:
                rule_findings.append(ValidationFinding(
                    severity=Severity.ERROR,
                    rule_name=rule.name,
                    message=f"Compilation failed: {e}",
                ))

            result.findings.extend(rule_findings)
            has_error = any(f.severity == Severity.ERROR for f in rule_findings)
            has_warning = any(f.severity == Severity.WARNING for f in rule_findings)
            if has_error:
                result.rules_with_errors += 1
            elif has_warning:
                result.rules_with_warnings += 1
                result.rules_valid += 1
            else:
                result.rules_valid += 1

        return result

    # ------------------------------------------------------------------
    # Individual checks
    # ------------------------------------------------------------------

    def _check_structure(
        self, rule: YARARule, findings: List[ValidationFinding]
    ) -> None:
        """Check structural requirements."""
        if not rule.name:
            findings.append(ValidationFinding(
                severity=Severity.ERROR,
                rule_name="<unnamed>",
                message="Rule has no name",
            ))

        if not rule.condition:
            findings.append(ValidationFinding(
                severity=Severity.ERROR,
                rule_name=rule.name,
                message="Rule has no condition section",
                suggestion="Add a condition: section",
            ))

        # Check rule name follows conventions
        if rule.name and not re.match(r"^[A-Za-z_][A-Za-z0-9_]*$", rule.name):
            findings.append(ValidationFinding(
                severity=Severity.ERROR,
                rule_name=rule.name,
                message=f"Rule name {rule.name!r} contains invalid characters",
                suggestion="Rule names must match [A-Za-z_][A-Za-z0-9_]*",
            ))

    def _check_meta(
        self, rule: YARARule, findings: List[ValidationFinding]
    ) -> None:
        """Check meta section completeness."""
        if not rule.meta:
            findings.append(ValidationFinding(
                severity=Severity.WARNING,
                rule_name=rule.name,
                message="Rule has no meta section",
                suggestion="Add meta with at least: author, description, severity, date",
            ))
            return

        # Required fields
        for field in self.REQUIRED_META:
            if field not in rule.meta:
                findings.append(ValidationFinding(
                    severity=Severity.WARNING,
                    rule_name=rule.name,
                    message=f"Meta is missing required field: {field!r}",
                    suggestion=f"Add '{field} = \"...\"' to the meta section",
                ))

        # Recommended fields
        for field in self.RECOMMENDED_META:
            if field not in rule.meta:
                findings.append(ValidationFinding(
                    severity=Severity.INFO,
                    rule_name=rule.name,
                    message=f"Meta is missing recommended field: {field!r}",
                ))

        # Severity value check
        severity = rule.meta.get("severity", "").lower()
        valid_severities = {"critical", "high", "medium", "low", "info", "unknown"}
        if severity and severity not in valid_severities:
            findings.append(ValidationFinding(
                severity=Severity.WARNING,
                rule_name=rule.name,
                message=f"Unusual severity value: {severity!r}",
                suggestion=f"Use one of: {', '.join(sorted(valid_severities))}",
            ))

    def _check_strings(
        self, rule: YARARule, findings: List[ValidationFinding]
    ) -> None:
        """Check string definitions for quality issues."""
        for s in rule.strings:
            if s.string_type == "text":
                # Check for short strings
                value = s.value.replace('\\"', '').replace('\\\\', '\\')
                # Remove YARA escape sequences for length check
                real_len = len(value.replace('\\n', '.').replace('\\t', '.'))
                if real_len < self.MIN_STRING_LENGTH_TEXT:
                    findings.append(ValidationFinding(
                        severity=Severity.WARNING,
                        rule_name=rule.name,
                        message=(
                            f"String {s.name!r} is very short ({real_len} chars): "
                            f"{s.value!r}"
                        ),
                        suggestion="Short strings often cause false positives. Use at least 6 chars.",
                    ))

                # Check for single-character strings
                if len(s.value.strip()) == 1:
                    findings.append(ValidationFinding(
                        severity=Severity.ERROR,
                        rule_name=rule.name,
                        message=f"String {s.name!r} is a single character — will match everything",
                    ))

            elif s.string_type == "hex":
                # Check for all-wildcard hex strings
                stripped = re.sub(r"[{}?\s]", "", s.value)
                if len(stripped) < self.MIN_STRING_LENGTH_HEX * 2:
                    findings.append(ValidationFinding(
                        severity=Severity.WARNING,
                        rule_name=rule.name,
                        message=(
                            f"Hex string {s.name!r} is very short or mostly wildcards"
                        ),
                        suggestion="Hex strings should have at least 4 fixed bytes",
                    ))

            elif s.string_type == "regex":
                # Check for highly generic regex patterns
                if re.search(r"^\.\*$|^\.\+$|^\.$", s.value.strip("/")):
                    findings.append(ValidationFinding(
                        severity=Severity.ERROR,
                        rule_name=rule.name,
                        message=f"Regex {s.name!r} is too generic: {s.value!r}",
                        suggestion="Make regex patterns more specific",
                    ))

    def _check_condition(
        self, rule: YARARule, findings: List[ValidationFinding]
    ) -> None:
        """Check condition for overly broad or problematic patterns."""
        if not rule.condition:
            return

        cond_lower = rule.condition.strip().lower()

        # Overly broad conditions
        if cond_lower in ("true", "1"):
            findings.append(ValidationFinding(
                severity=Severity.ERROR,
                rule_name=rule.name,
                message="Condition 'true' matches every file",
                suggestion="Add meaningful string matches to the condition",
            ))

        # "any of them" with no qualifying conditions
        if cond_lower == "any of them" and len(rule.strings) < 3:
            findings.append(ValidationFinding(
                severity=Severity.WARNING,
                rule_name=rule.name,
                message="'any of them' with few strings risks false positives",
                suggestion="Use more specific conditions or add more qualifying strings",
            ))

        # Single string match with no other qualifiers
        if re.match(r"^\$\w+$", cond_lower) and len(rule.strings) > 5:
            findings.append(ValidationFinding(
                severity=Severity.INFO,
                rule_name=rule.name,
                message="Condition references only one string despite many being defined",
                suggestion="Consider using more strings in the condition for precision",
            ))

    def _check_performance(
        self, rule: YARARule, findings: List[ValidationFinding]
    ) -> None:
        """Check for patterns likely to cause performance issues."""
        for s in rule.strings:
            if s.string_type == "regex":
                # Catastrophic backtracking patterns
                if re.search(r"\(\.\*\)\+|\(\.\+\)\+|(\*\+|\+\*)", s.value):
                    findings.append(ValidationFinding(
                        severity=Severity.WARNING,
                        rule_name=rule.name,
                        message=(
                            f"Regex {s.name!r} may have catastrophic backtracking: "
                            f"{s.value[:50]!r}"
                        ),
                        suggestion="Avoid nested quantifiers like (.*)+",
                    ))

                # Very long regex patterns
                if len(s.value) > 500:
                    findings.append(ValidationFinding(
                        severity=Severity.INFO,
                        rule_name=rule.name,
                        message=f"Regex {s.name!r} is very long ({len(s.value)} chars)",
                        suggestion="Long regexes can slow scanning. Consider splitting into multiple patterns.",
                    ))

        # Too many strings
        if len(rule.strings) > 50:
            findings.append(ValidationFinding(
                severity=Severity.INFO,
                rule_name=rule.name,
                message=f"Rule has {len(rule.strings)} strings — consider splitting into multiple rules",
            ))
