"""
rule_compiler.py — Compiles parsed YARA rules into efficient matching objects.

Takes YARARule objects from the parser and pre-compiles:
  - Regex patterns (avoid recompiling per-file)
  - Hex patterns converted to regex byte patterns
  - Text strings prepared for case-insensitive searching
  - Validates all string references exist in conditions

Returns CompiledRule objects ready for the matcher.
"""

import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Pattern, Tuple

from .rule_parser import YARARule, YARAString


@dataclass
class CompiledString:
    """A compiled YARA string ready for fast matching."""

    name: str                          # e.g. "$s1"
    original_value: str                # Raw value from rule
    string_type: str                   # "text", "hex", "regex"
    modifiers: List[str]               # e.g. ["nocase", "wide"]

    # Pre-compiled artifacts
    compiled_regex: Optional[re.Pattern] = None  # For hex/regex types
    search_bytes: Optional[bytes] = None          # For fast literal text search
    search_bytes_nocase: Optional[bytes] = None   # Lowercase version for nocase
    wide_bytes: Optional[bytes] = None            # UTF-16LE encoded

    def __repr__(self) -> str:
        return (f"CompiledString({self.name!r}, type={self.string_type!r}, "
                f"mods={self.modifiers})")


@dataclass
class CompiledRule:
    """A fully compiled YARA rule ready for scanning."""

    name: str
    tags: List[str]
    meta: Dict[str, str]
    compiled_strings: List[CompiledString]
    condition: str
    source_file: Optional[str] = None
    private: bool = False
    global_rule: bool = False
    imports: List[str] = field(default_factory=list)

    # Validation warnings collected during compilation
    warnings: List[str] = field(default_factory=list)

    @property
    def severity(self) -> str:
        """Extract severity from meta, default to 'unknown'."""
        return self.meta.get("severity", "unknown").lower()

    @property
    def description(self) -> str:
        return self.meta.get("description", "")

    @property
    def author(self) -> str:
        return self.meta.get("author", "")

    def __repr__(self) -> str:
        return f"CompiledRule({self.name!r}, strings={len(self.compiled_strings)})"


class CompilationError(Exception):
    """Raised when a rule cannot be compiled."""
    pass


class RuleCompiler:
    """
    Compiles YARARule objects into CompiledRule objects.

    Pre-compiles all patterns for efficient repeated use during scanning.
    """

    def compile_rules(self, rules: List[YARARule]) -> List[CompiledRule]:
        """
        Compile a list of parsed rules.

        Args:
            rules: List of YARARule objects from the parser.

        Returns:
            List of CompiledRule objects. Rules that fail compilation
            are logged and skipped.
        """
        compiled = []
        for rule in rules:
            try:
                compiled.append(self.compile_rule(rule))
            except CompilationError as e:
                # Return a placeholder with the error as a warning
                cr = CompiledRule(
                    name=rule.name,
                    tags=rule.tags,
                    meta=rule.meta,
                    compiled_strings=[],
                    condition=rule.condition,
                    source_file=rule.source_file,
                    warnings=[f"Compilation error: {e}"],
                )
                compiled.append(cr)
        return compiled

    def compile_rule(self, rule: YARARule) -> CompiledRule:
        """
        Compile a single YARARule into a CompiledRule.

        Raises:
            CompilationError: If the rule has unrecoverable errors.
        """
        warnings: List[str] = []
        compiled_strings: List[CompiledString] = []

        for yara_str in rule.strings:
            try:
                cs = self._compile_string(yara_str)
                compiled_strings.append(cs)
            except Exception as e:
                warnings.append(
                    f"Could not compile string {yara_str.name!r}: {e}"
                )

        # Validate condition references
        string_names = {cs.name for cs in compiled_strings}
        self._validate_condition(rule.condition, string_names, warnings)

        return CompiledRule(
            name=rule.name,
            tags=rule.tags,
            meta=rule.meta,
            compiled_strings=compiled_strings,
            condition=rule.condition,
            source_file=rule.source_file,
            private=rule.private,
            global_rule=rule.global_rule,
            imports=rule.imports,
            warnings=warnings,
        )

    # ------------------------------------------------------------------
    # String compilation
    # ------------------------------------------------------------------

    def _compile_string(self, s: YARAString) -> CompiledString:
        """Compile a single YARA string definition."""
        cs = CompiledString(
            name=s.name,
            original_value=s.value,
            string_type=s.string_type,
            modifiers=list(s.modifiers),
        )

        if s.string_type == "text":
            self._compile_text_string(cs, s.value)
        elif s.string_type == "hex":
            self._compile_hex_string(cs, s.value)
        elif s.string_type == "regex":
            self._compile_regex_string(cs, s.value)

        return cs

    def _compile_text_string(self, cs: CompiledString, value: str) -> None:
        """Pre-process a text string for fast searching."""
        # Unescape YARA escape sequences
        text = self._unescape(value)

        # Store as bytes for BMH searching
        try:
            cs.search_bytes = text.encode("latin-1", errors="replace")
        except Exception:
            cs.search_bytes = text.encode("utf-8", errors="replace")

        if "nocase" in cs.modifiers:
            cs.search_bytes_nocase = cs.search_bytes.lower()

        if "wide" in cs.modifiers:
            try:
                cs.wide_bytes = text.encode("utf-16-le")
            except Exception:
                pass

    def _compile_hex_string(self, cs: CompiledString, value: str) -> None:
        """Convert hex pattern to compiled regex."""
        regex_bytes = self._hex_to_regex(value)
        if regex_bytes:
            try:
                cs.compiled_regex = re.compile(regex_bytes, re.DOTALL)
            except re.error as e:
                raise CompilationError(f"Invalid hex pattern {value!r}: {e}")

    def _compile_regex_string(self, cs: CompiledString, value: str) -> None:
        """Pre-compile regex pattern."""
        # Strip surrounding /.../ and extract flags
        raw = value
        re_flags = re.DOTALL | re.MULTILINE

        if raw.startswith("/"):
            last_slash = raw.rfind("/")
            if last_slash > 0:
                flags_str = raw[last_slash + 1:]
                raw = raw[1:last_slash]
                if "i" in flags_str:
                    re_flags |= re.IGNORECASE

        if "nocase" in cs.modifiers:
            re_flags |= re.IGNORECASE

        try:
            # Try as bytes pattern first
            pattern_bytes = raw.encode("latin-1", errors="replace")
            cs.compiled_regex = re.compile(pattern_bytes, re_flags)
        except re.error:
            # Fallback: store raw for text-mode matching
            try:
                cs.compiled_regex = re.compile(raw.encode("utf-8", errors="replace"), re_flags)
            except re.error as e:
                raise CompilationError(f"Invalid regex {value!r}: {e}")

    # ------------------------------------------------------------------
    # Hex pattern compiler
    # ------------------------------------------------------------------

    def _hex_to_regex(self, hex_string: str) -> Optional[bytes]:
        """
        Convert a YARA hex string to a bytes regex pattern.
        Handles: fixed bytes, ??, ?X, X?, alternation (A|B), jumps [n-m].
        """
        # Remove outer braces
        inner = hex_string.strip()
        if inner.startswith("{"):
            inner = inner[1:]
        if inner.endswith("}"):
            inner = inner[:-1]

        # Strip comments
        inner = re.sub(r"/\*.*?\*/", "", inner, flags=re.DOTALL)
        inner = inner.strip()

        # Remove all whitespace for processing
        chars = re.sub(r"\s+", "", inner)

        parts: List[bytes] = []
        idx = 0

        while idx < len(chars):
            c = chars[idx]

            if c == "(":
                # Alternation: (4D|5A 90)
                end = chars.find(")", idx)
                if end == -1:
                    idx += 1
                    continue
                group = chars[idx + 1:end]
                alts = group.split("|")
                alt_patterns: List[bytes] = []
                for alt in alts:
                    alt = alt.strip()
                    try:
                        alt_bytes = bytes.fromhex(alt.replace("?", "0"))
                        alt_patterns.append(re.escape(alt_bytes))
                    except ValueError:
                        alt_patterns.append(b".")
                if alt_patterns:
                    parts.append(b"(?:" + b"|".join(alt_patterns) + b")")
                idx = end + 1

            elif c == "[":
                # Jump range: [n] or [n-m] or [-] meaning any
                end = chars.find("]", idx)
                if end == -1:
                    idx += 1
                    continue
                jump = chars[idx + 1:end]
                if jump == "-":
                    parts.append(b".{0,}")
                elif "-" in jump:
                    lo, hi = jump.split("-", 1)
                    try:
                        parts.append(
                            b".{" + str(int(lo)).encode() + b","
                            + str(int(hi)).encode() + b"}"
                        )
                    except ValueError:
                        parts.append(b".{0,128}")
                else:
                    try:
                        n = int(jump)
                        parts.append(b".{" + str(n).encode() + b"}")
                    except ValueError:
                        parts.append(b".{0,128}")
                idx = end + 1

            elif c == "?" and idx + 1 < len(chars):
                next_c = chars[idx + 1]
                if next_c == "?":
                    parts.append(b".")
                    idx += 2
                elif next_c in "0123456789ABCDEFabcdef":
                    low = int(next_c, 16)
                    byte_opts = [bytes([h << 4 | low]) for h in range(16)]
                    parts.append(b"(?:" + b"|".join(re.escape(b) for b in byte_opts) + b")")
                    idx += 2
                else:
                    parts.append(b".")
                    idx += 1

            elif c in "0123456789ABCDEFabcdef" and idx + 1 < len(chars):
                next_c = chars[idx + 1]
                if next_c == "?":
                    high = int(c, 16)
                    byte_opts = [bytes([high << 4 | l]) for l in range(16)]
                    parts.append(b"(?:" + b"|".join(re.escape(b) for b in byte_opts) + b")")
                    idx += 2
                elif next_c in "0123456789ABCDEFabcdef":
                    byte_val = int(chars[idx:idx + 2], 16)
                    parts.append(re.escape(bytes([byte_val])))
                    idx += 2
                else:
                    idx += 1
            else:
                idx += 1

        if not parts:
            return None
        return b"".join(parts)

    # ------------------------------------------------------------------
    # Utility
    # ------------------------------------------------------------------

    def _unescape(self, s: str) -> str:
        """Process YARA string escape sequences."""
        result = []
        i = 0
        while i < len(s):
            if s[i] == "\\" and i + 1 < len(s):
                esc = s[i + 1]
                if esc == "n":
                    result.append("\n"); i += 2
                elif esc == "t":
                    result.append("\t"); i += 2
                elif esc == "r":
                    result.append("\r"); i += 2
                elif esc == "\\":
                    result.append("\\"); i += 2
                elif esc == '"':
                    result.append('"'); i += 2
                elif esc == "x" and i + 3 < len(s):
                    try:
                        result.append(chr(int(s[i + 2:i + 4], 16)))
                        i += 4
                    except ValueError:
                        result.append(s[i]); i += 1
                else:
                    result.append(s[i]); i += 1
            else:
                result.append(s[i]); i += 1
        return "".join(result)

    def _validate_condition(
        self,
        condition: str,
        known_strings: set,
        warnings: List[str],
    ) -> None:
        """Check that all $string references in condition are defined."""
        # Find all $name references (not wildcards)
        refs = re.findall(r"\$[A-Za-z_][A-Za-z0-9_]*(?!\*)", condition)
        refs += re.findall(r"#[A-Za-z_][A-Za-z0-9_]*", condition)
        refs += re.findall(r"@[A-Za-z_][A-Za-z0-9_]*", condition)

        for ref in refs:
            # Normalize: #name and @name reference $name
            if ref.startswith("#") or ref.startswith("@"):
                canonical = "$" + ref[1:]
            else:
                canonical = ref

            if canonical not in known_strings:
                warnings.append(
                    f"Condition references undefined string {ref!r}"
                )
