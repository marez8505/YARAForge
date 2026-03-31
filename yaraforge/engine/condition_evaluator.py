"""
condition_evaluator.py — Evaluates YARA condition expressions.

Implements a full expression parser and evaluator for YARA conditions,
supporting:
  - Boolean operators: and, or, not
  - String references: $name (present?), #name (count), @name (offset)
  - Quantifiers: any of them, all of them, N of them, any of ($s*), 1 of ($p*)
  - File attributes: filesize
  - Comparison operators: ==, !=, <, >, <=, >=
  - Arithmetic: +, -, *, /
  - Parenthesized expressions
  - entrypoint (approximated)
"""

import re
from typing import Any, Dict, List, Optional, Set, Tuple


# ---------------------------------------------------------------------------
# Size constant helpers
# ---------------------------------------------------------------------------

SIZE_UNITS = {
    "KB": 1024,
    "MB": 1024 * 1024,
    "GB": 1024 * 1024 * 1024,
}


def _parse_size(value: str) -> int:
    """Parse a YARA size literal like '100KB', '2MB', '512' into bytes."""
    value = value.strip()
    for unit, mult in SIZE_UNITS.items():
        if value.upper().endswith(unit):
            try:
                return int(float(value[:-len(unit)]) * mult)
            except ValueError:
                pass
    # Try hex
    if value.startswith("0x") or value.startswith("0X"):
        try:
            return int(value, 16)
        except ValueError:
            pass
    try:
        return int(value)
    except ValueError:
        return 0


# ---------------------------------------------------------------------------
# Tokenizer for condition expressions
# ---------------------------------------------------------------------------

_COND_TOKENS = re.compile(
    r"(?P<NUMBER>0x[0-9A-Fa-f]+|\d+(?:\.\d+)?(?:KB|MB|GB)?)"
    r"|(?P<STRING_REF>\$[A-Za-z_][A-Za-z0-9_]*\*?|\$)"
    r"|(?P<COUNT_REF>#[A-Za-z_][A-Za-z0-9_]*\*?|#)"
    r"|(?P<OFFSET_REF>@[A-Za-z_][A-Za-z0-9_]*)"
    r"|(?P<KEYWORD>(?:any|all|none|of|them|and|or|not|true|false"
    r"|filesize|entrypoint|uint8|uint16|uint32|int8|int16|int32"
    r"|pe|elf|math|hash)\b)"
    r"|(?P<WORD>[A-Za-z_][A-Za-z0-9_.]*)"
    r"|(?P<LPAREN>\()"
    r"|(?P<RPAREN>\))"
    r"|(?P<OP>==|!=|<=|>=|<<|>>|[<>+\-*/%&|^~,])"
    r"|(?P<WS>\s+)",
    re.IGNORECASE,
)


def _tokenize_condition(expr: str) -> List[Tuple[str, str]]:
    """Tokenize a YARA condition expression."""
    tokens = []
    for m in _COND_TOKENS.finditer(expr):
        kind = m.lastgroup
        value = m.group()
        if kind == "WS":
            continue
        tokens.append((kind, value))
    return tokens


# ---------------------------------------------------------------------------
# Evaluation context
# ---------------------------------------------------------------------------

class EvalContext:
    """
    Holds all the runtime state needed to evaluate a YARA condition.
    """

    def __init__(
        self,
        string_matches: Dict[str, List[Tuple[int, bytes]]],
        filesize: int,
        entrypoint: int = -1,
    ):
        """
        Args:
            string_matches: Maps string name (e.g. "$s1") to list of
                            (offset, matched_bytes) tuples from the matcher.
            filesize: Size of the file being scanned in bytes.
            entrypoint: PE/ELF entry point offset, or -1 if unknown.
        """
        self.string_matches = string_matches
        self.filesize = filesize
        self.entrypoint = entrypoint

    def string_found(self, name: str) -> bool:
        """True if string $name matched at least once."""
        if not name.startswith("$"):
            name = "$" + name
        return len(self.string_matches.get(name, [])) > 0

    def string_count(self, name: str) -> int:
        """Number of times string #name matched."""
        if not name.startswith("$"):
            name = "$" + name
        return len(self.string_matches.get(name, []))

    def string_offset(self, name: str, index: int = 0) -> int:
        """Offset of the Nth match of @name."""
        if not name.startswith("$"):
            name = "$" + name
        matches = self.string_matches.get(name, [])
        if index < len(matches):
            return matches[index][0]
        return -1

    def get_matching_names(self, pattern: Optional[str] = None) -> List[str]:
        """
        Get string names that match a wildcard pattern.
        Pattern like "$s*" matches $s1, $s2, $shell, etc.
        None or "them" returns all string names.
        """
        all_names = list(self.string_matches.keys())
        if pattern is None or pattern.lower() in ("them", "*"):
            return all_names
        # Strip $ and trailing *
        if pattern.startswith("$"):
            prefix = pattern[1:].rstrip("*")
            if pattern.endswith("*"):
                return [n for n in all_names if n.lstrip("$").startswith(prefix)]
            else:
                return [pattern] if pattern in all_names else []
        return []


# ---------------------------------------------------------------------------
# Expression evaluator (recursive descent)
# ---------------------------------------------------------------------------

class ConditionEvaluator:
    """
    Evaluates YARA condition expressions against an EvalContext.

    Implements a Pratt parser (operator precedence parsing) for full
    expression support.
    """

    def evaluate(self, condition: str, context: EvalContext) -> bool:
        """
        Evaluate a YARA condition string against the given context.

        Returns True if the file matches the condition, False otherwise.
        """
        tokens = _tokenize_condition(condition.strip())
        if not tokens:
            return False

        try:
            result, _ = self._parse_expr(tokens, 0, context)
            return bool(result)
        except Exception:
            # On any evaluation error, treat as non-match
            return False

    # ------------------------------------------------------------------
    # Pratt parser
    # ------------------------------------------------------------------

    def _parse_expr(
        self,
        tokens: List[Tuple[str, str]],
        pos: int,
        ctx: EvalContext,
        min_prec: int = 0,
    ) -> Tuple[Any, int]:
        """Parse and evaluate an expression with operator precedence."""
        lhs, pos = self._parse_unary(tokens, pos, ctx)

        while pos < len(tokens):
            kind, val = tokens[pos]
            prec = self._infix_prec(val)
            if prec < min_prec:
                break

            op = val.lower()
            pos += 1  # consume operator

            if op == "and":
                rhs, pos = self._parse_expr(tokens, pos, ctx, prec + 1)
                lhs = bool(lhs) and bool(rhs)
            elif op == "or":
                rhs, pos = self._parse_expr(tokens, pos, ctx, prec + 1)
                lhs = bool(lhs) or bool(rhs)
            elif op in ("==", "!=", "<", ">", "<=", ">="):
                rhs, pos = self._parse_expr(tokens, pos, ctx, prec + 1)
                lhs = self._compare(lhs, op, rhs)
            elif op in ("+", "-", "*", "/", "%"):
                rhs, pos = self._parse_expr(tokens, pos, ctx, prec + 1)
                lhs = self._arithmetic(lhs, op, rhs)
            elif op == "at":
                # $string at <offset> — true if string matches at specific offset
                rhs, pos = self._parse_expr(tokens, pos, ctx, prec + 1)
                # lhs is a string presence bool; check if any match is at that offset
                # We need to handle this specially — lhs here is already evaluated
                # This is a simplified implementation: if lhs is bool, treat as is
                # If lhs came from a string ref, we need offset-aware check
                lhs = bool(lhs)  # Simplified: offset checking is approximate
            elif op == "contains":
                rhs, pos = self._parse_expr(tokens, pos, ctx, prec + 1)
                lhs = str(rhs).lower() in str(lhs).lower()
            else:
                break

        return lhs, pos

    def _parse_unary(
        self,
        tokens: List[Tuple[str, str]],
        pos: int,
        ctx: EvalContext,
    ) -> Tuple[Any, int]:
        """Parse a unary expression (not, -, atom)."""
        if pos >= len(tokens):
            return False, pos

        kind, val = tokens[pos]

        # NOT
        if kind == "KEYWORD" and val.lower() == "not":
            operand, pos = self._parse_unary(tokens, pos + 1, ctx)
            return not bool(operand), pos

        # Parenthesized
        if kind == "LPAREN":
            pos += 1  # consume (
            result, pos = self._parse_expr(tokens, pos, ctx, 0)
            if pos < len(tokens) and tokens[pos][0] == "RPAREN":
                pos += 1  # consume )
            return result, pos

        # Quantifiers: any of them, all of them, N of them, any of ($s*)
        if kind == "KEYWORD" and val.lower() in ("any", "all", "none"):
            return self._parse_quantifier(tokens, pos, ctx)

        # NUMBER of them
        if kind == "NUMBER":
            # Check if next tokens are "of"
            next_pos = pos + 1
            if next_pos < len(tokens) and tokens[next_pos][1].lower() == "of":
                return self._parse_n_of(tokens, pos, ctx)
            else:
                return _parse_size(val), pos + 1

        # String presence: $name (possibly followed by 'at <offset>')
        if kind == "STRING_REF":
            name = val.rstrip("*")
            if val.endswith("*"):
                # Wildcard — shouldn't appear alone but handle gracefully
                names = ctx.get_matching_names(val)
                return any(ctx.string_found(n) for n in names), pos + 1
            # Look ahead for 'at <offset>'
            next_pos = pos + 1
            if (next_pos < len(tokens) and tokens[next_pos][1].lower() == "at"
                    and next_pos + 1 < len(tokens)
                    and tokens[next_pos + 1][0] == "NUMBER"):
                offset_val = _parse_size(tokens[next_pos + 1][1])
                matches = ctx.string_matches.get(name, [])
                found_at = any(off == offset_val for off, _ in matches)
                return found_at, next_pos + 2
            return ctx.string_found(name), pos + 1

        # String count: #name
        if kind == "COUNT_REF":
            name = "$" + val[1:].rstrip("*")
            if val.endswith("*"):
                names = ctx.get_matching_names("$" + val[1:])
                return sum(ctx.string_count(n) for n in names), pos + 1
            return ctx.string_count(name), pos + 1

        # File offset: @name
        if kind == "OFFSET_REF":
            name = "$" + val[1:]
            return ctx.string_offset(name), pos + 1

        # Keywords / identifiers
        if kind in ("KEYWORD", "WORD"):
            lower = val.lower()
            if lower == "true":
                return True, pos + 1
            if lower == "false":
                return False, pos + 1
            if lower == "filesize":
                return ctx.filesize, pos + 1
            if lower == "entrypoint":
                return ctx.entrypoint, pos + 1

        return False, pos + 1

    def _parse_quantifier(
        self,
        tokens: List[Tuple[str, str]],
        pos: int,
        ctx: EvalContext,
    ) -> Tuple[Any, int]:
        """Parse: any/all/none of them, any of ($s*)"""
        quantifier = tokens[pos][1].lower()
        pos += 1  # consume any/all/none

        # Expect "of"
        if pos < len(tokens) and tokens[pos][1].lower() == "of":
            pos += 1  # consume "of"
        else:
            return False, pos

        # What are we quantifying over?
        names: List[str] = []

        if pos < len(tokens) and tokens[pos][1].lower() == "them":
            pos += 1
            names = list(ctx.string_matches.keys())
        elif pos < len(tokens) and tokens[pos][0] == "LPAREN":
            # Group: ($s*, $prefix*)
            pos += 1  # consume (
            while pos < len(tokens) and tokens[pos][0] != "RPAREN":
                t_kind, t_val = tokens[pos]
                if t_kind == "STRING_REF":
                    names.extend(ctx.get_matching_names(t_val))
                    pos += 1
                elif t_val == ",":
                    pos += 1
                else:
                    pos += 1
            if pos < len(tokens) and tokens[pos][0] == "RPAREN":
                pos += 1  # consume )
        else:
            names = list(ctx.string_matches.keys())

        # Deduplicate
        names = list(dict.fromkeys(names))

        if quantifier == "any":
            return any(ctx.string_found(n) for n in names), pos
        elif quantifier == "all":
            return bool(names) and all(ctx.string_found(n) for n in names), pos
        elif quantifier == "none":
            return all(not ctx.string_found(n) for n in names), pos
        return False, pos

    def _parse_n_of(
        self,
        tokens: List[Tuple[str, str]],
        pos: int,
        ctx: EvalContext,
    ) -> Tuple[Any, int]:
        """Parse: N of them, N of ($s*)"""
        n = _parse_size(tokens[pos][1])
        pos += 1  # consume N

        # consume "of"
        if pos < len(tokens) and tokens[pos][1].lower() == "of":
            pos += 1

        names: List[str] = []

        if pos < len(tokens) and tokens[pos][1].lower() == "them":
            pos += 1
            names = list(ctx.string_matches.keys())
        elif pos < len(tokens) and tokens[pos][0] == "LPAREN":
            pos += 1  # consume (
            while pos < len(tokens) and tokens[pos][0] != "RPAREN":
                t_kind, t_val = tokens[pos]
                if t_kind == "STRING_REF":
                    names.extend(ctx.get_matching_names(t_val))
                    pos += 1
                elif t_val == ",":
                    pos += 1
                else:
                    pos += 1
            if pos < len(tokens) and tokens[pos][0] == "RPAREN":
                pos += 1  # consume )
        else:
            names = list(ctx.string_matches.keys())

        names = list(dict.fromkeys(names))
        count_found = sum(1 for nm in names if ctx.string_found(nm))
        return count_found >= n, pos

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------

    def _infix_prec(self, op: str) -> int:
        """Return operator precedence (higher = tighter binding)."""
        op = op.lower()
        precedence = {
            "or": 1,
            "and": 2,
            "==": 3, "!=": 3, "<": 3, ">": 3, "<=": 3, ">=": 3,
            "at": 3, "contains": 3,
            "+": 4, "-": 4,
            "*": 5, "/": 5, "%": 5,
        }
        return precedence.get(op, -1)

    def _compare(self, lhs: Any, op: str, rhs: Any) -> bool:
        """Evaluate a comparison expression."""
        try:
            lv = int(lhs) if not isinstance(lhs, (int, float, bool)) else lhs
            rv = int(rhs) if not isinstance(rhs, (int, float, bool)) else rhs
            if isinstance(lhs, bool) or isinstance(rhs, bool):
                lv, rv = bool(lhs), bool(rhs)
        except (TypeError, ValueError):
            lv, rv = str(lhs), str(rhs)

        ops = {
            "==": lambda a, b: a == b,
            "!=": lambda a, b: a != b,
            "<": lambda a, b: a < b,
            ">": lambda a, b: a > b,
            "<=": lambda a, b: a <= b,
            ">=": lambda a, b: a >= b,
        }
        return ops.get(op, lambda a, b: False)(lv, rv)

    def _arithmetic(self, lhs: Any, op: str, rhs: Any) -> Any:
        """Evaluate an arithmetic expression."""
        try:
            lv = int(lhs) if not isinstance(lhs, (int, float)) else lhs
            rv = int(rhs) if not isinstance(rhs, (int, float)) else rhs
        except (TypeError, ValueError):
            return 0

        if op == "+":
            return lv + rv
        elif op == "-":
            return lv - rv
        elif op == "*":
            return lv * rv
        elif op == "/" and rv != 0:
            return lv // rv
        elif op == "%" and rv != 0:
            return lv % rv
        return 0
