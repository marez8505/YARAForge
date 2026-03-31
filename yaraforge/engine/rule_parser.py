"""
rule_parser.py — Parses YARA rule files into structured Python objects.

Implements a hand-written recursive-descent parser for the YARA rule format.
Handles: rule headers, meta sections, strings sections (text/hex/regex),
condition sections, imports, tags, and comments.
"""

import re
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple


# ---------------------------------------------------------------------------
# Data classes representing parsed YARA structures
# ---------------------------------------------------------------------------

@dataclass
class YARAString:
    """Represents a single string definition within a YARA rule."""

    name: str                          # e.g. "$s1", "$hex_payload"
    value: str                         # Raw value as it appears in the rule
    string_type: str                   # "text", "hex", "regex"
    modifiers: List[str] = field(default_factory=list)
    # Modifiers: nocase, wide, ascii, fullword, xor, base64

    def __repr__(self) -> str:
        mods = " ".join(self.modifiers)
        return f"YARAString({self.name}={self.value!r} [{self.string_type}] {mods})"


@dataclass
class YARARule:
    """Represents a fully parsed YARA rule."""

    name: str
    tags: List[str] = field(default_factory=list)
    meta: Dict[str, str] = field(default_factory=dict)
    strings: List[YARAString] = field(default_factory=list)
    condition: str = ""
    imports: List[str] = field(default_factory=list)
    private: bool = False
    global_rule: bool = False
    source_file: Optional[str] = None
    line_number: int = 0

    def get_string(self, name: str) -> Optional[YARAString]:
        """Look up a string by name (with or without $ prefix)."""
        if not name.startswith("$"):
            name = "$" + name
        for s in self.strings:
            if s.name == name:
                return s
        return None

    def __repr__(self) -> str:
        return f"YARARule({self.name}, strings={len(self.strings)}, tags={self.tags})"


# ---------------------------------------------------------------------------
# Tokenizer
# ---------------------------------------------------------------------------

class Token:
    """Represents a single lexer token."""

    __slots__ = ("type", "value", "line")

    def __init__(self, type_: str, value: str, line: int = 0):
        self.type = type_
        self.value = value
        self.line = line

    def __repr__(self) -> str:
        return f"Token({self.type}, {self.value!r}, line={self.line})"


class YARASyntaxError(Exception):
    """Raised when a YARA rule cannot be parsed."""

    def __init__(self, message: str, line: int = 0, source: str = ""):
        self.line = line
        self.source = source
        super().__init__(f"[Line {line}] {message}" if line else message)


class Tokenizer:
    """
    Lexer for YARA rule files. Strips comments and produces a flat
    list of tokens for the parser to consume.
    """

    # Token patterns in priority order
    TOKEN_PATTERNS = [
        ("COMMENT_BLOCK",  r"/\*.*?\*/"),
        ("COMMENT_LINE",   r"//[^\n]*"),
        ("IMPORT",         r"\bimport\b"),
        ("PRIVATE",        r"\bprivate\b"),
        ("GLOBAL",         r"\bglobal\b"),
        ("RULE",           r"\brule\b"),
        ("META",           r"\bmeta\b"),
        ("STRINGS",        r"\bstrings\b"),
        ("CONDITION",      r"\bcondition\b"),
        ("HEX_STRING",     r"\{[\s0-9A-Fa-f?|\[\]()+\-*/\\\^,]+\}"),
        ("LBRACE",         r"\{"),
        ("RBRACE",         r"\}"),
        ("LPAREN",         r"\("),
        ("RPAREN",         r"\)"),
        ("COLON",          r":"),
        ("ASSIGN",         r"="),
        ("REGEX_STRING",   r"/(?:[^/\\]|\\.)+/[isgm]*"),
        ("DQUOTE_STRING",  r'"(?:[^"\\]|\\.)*"'),
        ("NUMBER",         r"0x[0-9A-Fa-f]+|\d+(?:\.\d+)?(?:[KMG]B)?"),
        ("IDENTIFIER",     r"\$[A-Za-z_][A-Za-z0-9_]*\*?|\$[0-9]+|\$"),
        ("KEYWORD",        r"\b(?:and|or|not|any|all|none|of|them|true|false|"
                           r"nocase|wide|ascii|fullword|xor|base64|"
                           r"filesize|entrypoint|uint8|uint16|uint32|"
                           r"int8|int16|int32|pe|elf|math|hash)\b"),
        ("WORD",           r"[A-Za-z_][A-Za-z0-9_]*"),
        ("OPERATOR",       r"==|!=|<=|>=|<<|>>|[<>+\-*/%&|^~]"),
        ("NEWLINE",        r"\n"),
        ("WHITESPACE",     r"[ \t\r]+"),
        ("DOT",            r"\."),
        ("AT",             r"@"),
        ("HASH",           r"#"),
    ]

    _MASTER_RE: Optional[re.Pattern] = None

    @classmethod
    def _get_master_re(cls) -> re.Pattern:
        if cls._MASTER_RE is None:
            parts = []
            for name, pat in cls.TOKEN_PATTERNS:
                parts.append(f"(?P<{name}>{pat})")
            cls._MASTER_RE = re.compile(
                "|".join(parts), re.DOTALL | re.MULTILINE
            )
        return cls._MASTER_RE

    def tokenize(self, text: str) -> List[Token]:
        """Convert raw YARA text into a list of meaningful tokens."""
        tokens: List[Token] = []
        line = 1
        master_re = self._get_master_re()

        for m in master_re.finditer(text):
            kind = m.lastgroup
            value = m.group()

            # Track line numbers
            line += value.count("\n")

            # Skip whitespace, newlines, and comments
            if kind in ("WHITESPACE", "NEWLINE", "COMMENT_LINE", "COMMENT_BLOCK"):
                continue

            tokens.append(Token(kind, value, line))

        return tokens


# ---------------------------------------------------------------------------
# Parser
# ---------------------------------------------------------------------------

class RuleParser:
    """
    Recursive-descent parser for YARA rule files.

    Converts tokenized YARA source into a list of YARARule objects.
    """

    def __init__(self):
        self._tokens: List[Token] = []
        self._pos: int = 0
        self._source_file: str = ""

    # ------------------------------------------------------------------
    # Public interface
    # ------------------------------------------------------------------

    def parse_file(self, filepath: str) -> List[YARARule]:
        """Parse a .yar/.yara file and return all rules found within."""
        try:
            with open(filepath, "r", encoding="utf-8", errors="replace") as fh:
                text = fh.read()
        except OSError as exc:
            raise YARASyntaxError(f"Cannot read file: {exc}")
        return self.parse_string(text, source_file=filepath)

    def parse_string(
        self, text: str, source_file: str = "<string>"
    ) -> List[YARARule]:
        """Parse a YARA rule string and return all rules found."""
        tokenizer = Tokenizer()
        self._tokens = tokenizer.tokenize(text)
        self._pos = 0
        self._source_file = source_file

        rules: List[YARARule] = []
        pending_imports: List[str] = []

        while self._pos < len(self._tokens):
            tok = self._peek()
            if tok is None:
                break
            if tok.type == "IMPORT":
                pending_imports.append(self._parse_import())
            elif tok.type in ("PRIVATE", "GLOBAL", "RULE"):
                rule = self._parse_rule()
                rule.imports.extend(pending_imports)
                rule.source_file = source_file
                rules.append(rule)
            else:
                # Skip unexpected top-level tokens
                self._advance()

        return rules

    # ------------------------------------------------------------------
    # Token helpers
    # ------------------------------------------------------------------

    def _peek(self, offset: int = 0) -> Optional[Token]:
        idx = self._pos + offset
        if idx < len(self._tokens):
            return self._tokens[idx]
        return None

    def _advance(self) -> Optional[Token]:
        tok = self._peek()
        self._pos += 1
        return tok

    def _expect(self, *types: str) -> Token:
        tok = self._peek()
        if tok is None:
            raise YARASyntaxError(
                f"Unexpected end of input; expected {types}",
                source=self._source_file,
            )
        if tok.type not in types:
            raise YARASyntaxError(
                f"Expected {types}, got {tok.type!r} ({tok.value!r})",
                line=tok.line,
                source=self._source_file,
            )
        return self._advance()

    def _expect_value(self, value: str) -> Token:
        tok = self._peek()
        if tok is None or tok.value != value:
            got = tok.value if tok else "EOF"
            raise YARASyntaxError(
                f"Expected {value!r}, got {got!r}",
                line=(tok.line if tok else 0),
                source=self._source_file,
            )
        return self._advance()

    # ------------------------------------------------------------------
    # Grammar rules
    # ------------------------------------------------------------------

    def _parse_import(self) -> str:
        """import "module_name" """
        self._expect("IMPORT")
        tok = self._expect("DQUOTE_STRING")
        return tok.value.strip('"')

    def _parse_rule(self) -> YARARule:
        """
        rule_decl :=
            ['private'] ['global'] 'rule' IDENTIFIER [':' tag+]
            '{' [meta_section] [strings_section] condition_section '}'
        """
        private = False
        global_rule = False
        line = 0

        # Optional modifiers
        if self._peek() and self._peek().type == "PRIVATE":
            self._advance()
            private = True
        if self._peek() and self._peek().type == "GLOBAL":
            self._advance()
            global_rule = True

        tok = self._expect("RULE")
        line = tok.line

        # Rule name
        name_tok = self._peek()
        if name_tok is None:
            raise YARASyntaxError("Expected rule name after 'rule'")
        self._advance()
        name = name_tok.value

        # Optional tags
        tags: List[str] = []
        if self._peek() and self._peek().type == "COLON":
            self._advance()  # consume ':'
            while self._peek() and self._peek().type not in ("LBRACE",):
                tags.append(self._advance().value)

        # Rule body
        self._expect("LBRACE")

        meta: Dict[str, str] = {}
        strings: List[YARAString] = []
        condition = ""

        while self._peek() and self._peek().type != "RBRACE":
            section = self._peek()
            if section is None:
                break
            if section.type == "META":
                meta = self._parse_meta_section()
            elif section.type == "STRINGS":
                strings = self._parse_strings_section()
            elif section.type == "CONDITION":
                condition = self._parse_condition_section()
            else:
                # Unknown token inside rule body — skip
                self._advance()

        self._expect("RBRACE")

        rule = YARARule(
            name=name,
            tags=tags,
            meta=meta,
            strings=strings,
            condition=condition,
            private=private,
            global_rule=global_rule,
            line_number=line,
        )
        return rule

    def _parse_meta_section(self) -> Dict[str, str]:
        """
        meta_section := 'meta' ':' (IDENTIFIER '=' (STRING | NUMBER | BOOL))*
        """
        self._expect("META")
        self._expect("COLON")
        meta: Dict[str, str] = {}

        while self._peek() and self._peek().type not in (
            "STRINGS", "CONDITION", "RBRACE"
        ):
            # Key
            key_tok = self._peek()
            if key_tok is None or key_tok.type not in ("WORD", "KEYWORD", "IDENTIFIER"):
                break
            key = self._advance().value

            # '='
            if self._peek() and self._peek().type == "ASSIGN":
                self._advance()
            else:
                continue

            # Value
            val_tok = self._peek()
            if val_tok is None:
                break
            if val_tok.type == "DQUOTE_STRING":
                # Strip surrounding quotes and unescape
                raw = self._advance().value
                value = raw[1:-1].replace('\\"', '"').replace("\\\\", "\\")
            elif val_tok.type == "NUMBER":
                value = self._advance().value
            elif val_tok.type in ("WORD", "KEYWORD"):
                value = self._advance().value
            else:
                value = self._advance().value

            meta[key] = value

        return meta

    def _parse_strings_section(self) -> List[YARAString]:
        """
        strings_section := 'strings' ':' string_def*
        string_def := IDENTIFIER '=' (TEXT_STRING | HEX_STRING | REGEX_STRING) modifier*
        """
        self._expect("STRINGS")
        self._expect("COLON")
        strings: List[YARAString] = []

        while self._peek() and self._peek().type not in ("CONDITION", "RBRACE"):
            tok = self._peek()
            if tok is None:
                break

            # String name must start with $
            if tok.type != "IDENTIFIER" or not tok.value.startswith("$"):
                # Skip unexpected tokens in strings section
                self._advance()
                continue

            name = self._advance().value

            # '='
            if not (self._peek() and self._peek().type == "ASSIGN"):
                continue
            self._advance()

            # Value
            val_tok = self._peek()
            if val_tok is None:
                break

            if val_tok.type == "DQUOTE_STRING":
                raw = self._advance().value
                # Strip surrounding quotes
                value = raw[1:-1]
                string_type = "text"
            elif val_tok.type == "HEX_STRING":
                value = self._advance().value
                string_type = "hex"
            elif val_tok.type == "REGEX_STRING":
                value = self._advance().value
                string_type = "regex"
            else:
                value = self._advance().value
                string_type = "text"

            # Parse modifiers
            modifiers: List[str] = []
            modifier_keywords = {
                "nocase", "wide", "ascii", "fullword", "xor", "base64",
                "private",
            }
            while self._peek() and self._peek().value in modifier_keywords:
                modifiers.append(self._advance().value)

            strings.append(YARAString(
                name=name,
                value=value,
                string_type=string_type,
                modifiers=modifiers,
            ))

        return strings

    def _parse_condition_section(self) -> str:
        """
        Consume everything between 'condition :' and the closing '}'
        of the rule, preserving the raw condition text.

        Special handling: '#name', '@name', '$name' must NOT have spaces
        injected between the sigil and the identifier.
        """
        self._expect("CONDITION")
        self._expect("COLON")

        parts: List[str] = []
        depth = 0

        while self._peek():
            tok = self._peek()
            if tok.type == "LBRACE":
                depth += 1
                parts.append(tok.value)
                self._advance()
            elif tok.type == "RBRACE":
                if depth == 0:
                    # This closes the rule — stop before consuming it
                    break
                depth -= 1
                parts.append(tok.value)
                self._advance()
            elif tok.type in ("HASH", "AT") and self._peek(1) and self._peek(1).type in ("WORD", "KEYWORD", "IDENTIFIER"):
                # Reconstruct #name or @name without spaces
                sigil = self._advance().value
                name = self._advance().value
                parts.append(sigil + name)
            else:
                parts.append(tok.value)
                self._advance()

        return " ".join(parts)
