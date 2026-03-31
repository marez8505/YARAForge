"""
string_matcher.py — String, hex, and regex matching implementations.

Provides efficient byte-level searching for YARA string patterns against
raw file content. Supports all YARA string modifiers:
  - nocase: case-insensitive matching
  - wide: UTF-16LE encoding
  - ascii: standard ASCII (default)
  - fullword: word boundary enforcement

Each matcher returns a list of (offset, matched_bytes) tuples.
"""

import re
import struct
from typing import List, Optional, Tuple

# A match result: (offset_in_file, matched_bytes_slice)
MatchResult = Tuple[int, bytes]


# ---------------------------------------------------------------------------
# Boyer-Moore-Horspool substring search (fast literal matching)
# ---------------------------------------------------------------------------

def _bmh_search(haystack: bytes, needle: bytes) -> List[int]:
    """
    Boyer-Moore-Horspool algorithm for substring search.
    Returns list of all starting offsets where needle occurs in haystack.
    Significantly faster than naive O(n*m) for large files.
    """
    n = len(haystack)
    m = len(needle)
    if m == 0 or m > n:
        return []

    # Build bad-character skip table
    skip = [m] * 256
    for i in range(m - 1):
        skip[needle[i]] = m - 1 - i

    results: List[int] = []
    i = m - 1
    while i < n:
        j = m - 1
        k = i
        while j >= 0 and haystack[k] == needle[j]:
            j -= 1
            k -= 1
        if j == -1:
            results.append(k + 1)
        i += skip[haystack[i]]
    return results


def _is_word_boundary(data: bytes, start: int, end: int) -> bool:
    """
    Check if match at [start:end] is on a word boundary.
    Word characters: alphanumeric + underscore.
    """
    def is_word_char(b: int) -> bool:
        return (b'a'[0] <= b <= b'z'[0] or
                b'A'[0] <= b <= b'Z'[0] or
                b'0'[0] <= b <= b'9'[0] or
                b == b'_'[0])

    before_ok = (start == 0) or not is_word_char(data[start - 1])
    after_ok = (end >= len(data)) or not is_word_char(data[end])
    return before_ok and after_ok


# ---------------------------------------------------------------------------
# Text string matching
# ---------------------------------------------------------------------------

def match_text_string(
    data: bytes,
    pattern: str,
    nocase: bool = False,
    wide: bool = False,
    ascii_: bool = True,
    fullword: bool = False,
) -> List[MatchResult]:
    """
    Match a literal text string against binary data.

    Handles nocase, wide (UTF-16LE), ascii, and fullword modifiers.
    When both wide and ascii are specified, both encodings are tried.
    """
    results: List[MatchResult] = []

    # Handle escape sequences in pattern
    pattern = _unescape_string(pattern)

    encodings = []
    if ascii_:
        encodings.append(("ascii", pattern.encode("latin-1", errors="replace")))
    if wide:
        encodings.append(("wide", pattern.encode("utf-16-le")))

    if not encodings:
        encodings.append(("ascii", pattern.encode("latin-1", errors="replace")))

    for enc_name, needle in encodings:
        if nocase:
            # Case-insensitive: search using regex
            flags = re.IGNORECASE
            if enc_name == "wide":
                # Build wide-char regex: each char surrounded by \x00
                re_pattern = b"".join(
                    rb"(?:" + re.escape(bytes([b])) + rb"[\x00]|"
                    + re.escape(bytes([b ^ 0x20])) + rb"[\x00])"
                    if chr(b).isalpha() else re.escape(bytes([b])) + rb"[\x00]"
                    for b in pattern.encode("ascii", errors="replace")
                )
                try:
                    for m in re.finditer(re_pattern, data, re.IGNORECASE):
                        offset = m.start()
                        matched = data[offset: offset + len(needle)]
                        if fullword and not _is_word_boundary(data, offset, offset + len(matched)):
                            continue
                        results.append((offset, matched))
                except re.error:
                    pass
            else:
                try:
                    for m in re.finditer(re.escape(needle), data, re.IGNORECASE):
                        offset = m.start()
                        matched = data[offset: offset + len(needle)]
                        if fullword and not _is_word_boundary(data, offset, offset + len(matched)):
                            continue
                        results.append((offset, matched))
                except re.error:
                    pass
        else:
            # Case-sensitive: use BMH for speed
            offsets = _bmh_search(data, needle)
            for offset in offsets:
                if fullword and not _is_word_boundary(data, offset, offset + len(needle)):
                    continue
                results.append((offset, data[offset: offset + len(needle)]))

    return results


def _unescape_string(s: str) -> str:
    """Process YARA escape sequences in string literals."""
    result = []
    i = 0
    while i < len(s):
        if s[i] == "\\" and i + 1 < len(s):
            next_char = s[i + 1]
            if next_char == "n":
                result.append("\n")
                i += 2
            elif next_char == "t":
                result.append("\t")
                i += 2
            elif next_char == "r":
                result.append("\r")
                i += 2
            elif next_char == "\\":
                result.append("\\")
                i += 2
            elif next_char == '"':
                result.append('"')
                i += 2
            elif next_char == "x" and i + 3 < len(s):
                hex_val = s[i + 2: i + 4]
                try:
                    result.append(chr(int(hex_val, 16)))
                    i += 4
                except ValueError:
                    result.append(s[i])
                    i += 1
            else:
                result.append(s[i])
                i += 1
        else:
            result.append(s[i])
            i += 1
    return "".join(result)


# ---------------------------------------------------------------------------
# Hex string matching
# ---------------------------------------------------------------------------

def _hex_pattern_to_regex(hex_string: str) -> Optional[bytes]:
    """
    Convert a YARA hex string pattern to a compiled bytes regex.

    Supports:
    - Fixed bytes: 4D 5A → \\x4d\\x5a
    - Wildcards: ?? → .
    - Nibble wildcards: ?A → [\\x0a\\x1a\\x2a...]
    - Alternation: (4D | 5A) → (?:\\x4d|\\x5a)
    - Jump ranges: [3-5] → .{3,5}
    """
    # Remove outer braces and whitespace
    inner = hex_string.strip()
    if inner.startswith("{"):
        inner = inner[1:]
    if inner.endswith("}"):
        inner = inner[:-1]
    inner = inner.strip()

    # Remove comments (YARA hex strings can have /* */ comments)
    inner = re.sub(r"/\*.*?\*/", "", inner)

    pattern = b""
    i = 0
    tokens = inner.split()
    token_stream = iter(tokens)

    regex_parts: List[bytes] = []

    # We need a more robust tokenizer for hex strings
    # Re-tokenize character by character
    chars = inner.replace(" ", "").replace("\t", "")
    idx = 0
    while idx < len(chars):
        c = chars[idx]
        if c == "?":
            if idx + 1 < len(chars) and chars[idx + 1] == "?":
                # Full wildcard: ??
                regex_parts.append(b".")
                idx += 2
            elif idx + 1 < len(chars) and chars[idx + 1] in "0123456789ABCDEFabcdef":
                # Low nibble wildcard: ?X — matches ?0..?F
                low_nibble = int(chars[idx + 1], 16)
                # Matches bytes X0, X1, ..., XF for any X
                byte_range = [bytes([high << 4 | low_nibble]) for high in range(16)]
                regex_parts.append(b"(?:" + b"|".join(re.escape(b) for b in byte_range) + b")")
                idx += 2
            else:
                regex_parts.append(b".")
                idx += 1
        elif c in "0123456789ABCDEFabcdef" and idx + 1 < len(chars) and chars[idx + 1] in "0123456789ABCDEFabcdef?":
            if chars[idx + 1] == "?":
                # High nibble wildcard: X? — matches X0..XF
                high_nibble = int(c, 16)
                byte_range = [bytes([high_nibble << 4 | low]) for low in range(16)]
                regex_parts.append(b"(?:" + b"|".join(re.escape(b) for b in byte_range) + b")")
                idx += 2
            else:
                # Full byte: XY
                byte_val = int(chars[idx: idx + 2], 16)
                regex_parts.append(re.escape(bytes([byte_val])))
                idx += 2
        elif c == "(":
            # Alternation group: (4D | 5A 90)
            end_paren = chars.find(")", idx)
            if end_paren == -1:
                idx += 1
                continue
            group_content = chars[idx + 1: end_paren]
            alts = group_content.split("|")
            compiled_alts = []
            for alt in alts:
                alt = alt.strip()
                alt_bytes = b""
                j = 0
                while j < len(alt):
                    if alt[j] in "0123456789ABCDEFabcdef" and j + 1 < len(alt):
                        alt_bytes += bytes([int(alt[j: j + 2], 16)])
                        j += 2
                    elif alt[j] == "?":
                        alt_bytes += b"."  # approximation
                        j += 1
                    else:
                        j += 1
                if alt_bytes:
                    compiled_alts.append(re.escape(alt_bytes) if b"." not in alt_bytes else alt_bytes)
            if compiled_alts:
                regex_parts.append(b"(?:" + b"|".join(compiled_alts) + b")")
            idx = end_paren + 1
        elif c == "[":
            # Jump: [min-max] or [exact]
            end_bracket = chars.find("]", idx)
            if end_bracket == -1:
                idx += 1
                continue
            jump_content = chars[idx + 1: end_bracket]
            if "-" in jump_content:
                parts = jump_content.split("-", 1)
                try:
                    min_j = int(parts[0]) if parts[0] else 0
                    max_j = int(parts[1]) if parts[1] else min_j
                    regex_parts.append(b".{" + str(min_j).encode() + b"," + str(max_j).encode() + b"}")
                except ValueError:
                    regex_parts.append(b".{0,100}")
            else:
                try:
                    exact = int(jump_content)
                    regex_parts.append(b".{" + str(exact).encode() + b"}")
                except ValueError:
                    regex_parts.append(b".{0,100}")
            idx = end_bracket + 1
        else:
            idx += 1

    if not regex_parts:
        return None

    return b"".join(regex_parts)


def match_hex_string(data: bytes, hex_pattern: str) -> List[MatchResult]:
    """
    Match a YARA hex string pattern against binary data.
    Returns list of (offset, matched_bytes) tuples.
    """
    regex_bytes = _hex_pattern_to_regex(hex_pattern)
    if regex_bytes is None:
        return []

    try:
        compiled = re.compile(regex_bytes, re.DOTALL)
    except re.error:
        return []

    results: List[MatchResult] = []
    for m in compiled.finditer(data):
        results.append((m.start(), data[m.start(): m.end()]))

    return results


# ---------------------------------------------------------------------------
# Regex string matching
# ---------------------------------------------------------------------------

def match_regex_string(
    data: bytes,
    yara_regex: str,
    nocase: bool = False,
    wide: bool = False,
) -> List[MatchResult]:
    """
    Match a YARA regex string against binary data.

    YARA regex patterns are Perl-compatible; we use Python's re module
    which supports the majority of common patterns.
    """
    # Strip surrounding slashes and extract flags
    raw = yara_regex
    if raw.startswith("/"):
        last_slash = raw.rfind("/")
        flags_str = raw[last_slash + 1:] if last_slash > 0 else ""
        raw = raw[1:last_slash]
    else:
        flags_str = ""

    re_flags = re.DOTALL | re.MULTILINE
    if "i" in flags_str or nocase:
        re_flags |= re.IGNORECASE
    if "s" in flags_str:
        re_flags |= re.DOTALL

    results: List[MatchResult] = []

    # Try matching against raw bytes
    try:
        # Encode pattern as bytes pattern for binary matching
        pattern_bytes = raw.encode("latin-1", errors="replace")
        compiled = re.compile(pattern_bytes, re_flags)

        for m in compiled.finditer(data):
            results.append((m.start(), data[m.start(): m.end()]))
    except (re.error, UnicodeDecodeError):
        # Fallback: try as text against decoded content
        try:
            decoded = data.decode("latin-1")
            compiled_text = re.compile(raw, re_flags)
            for m in compiled_text.finditer(decoded):
                offset = m.start()
                # Convert text offset to byte offset (latin-1 is 1:1)
                results.append((offset, data[offset: m.end()]))
        except (re.error, Exception):
            pass

    # Also try wide encoding if requested
    if wide:
        wide_results = _match_regex_wide(data, raw, re_flags)
        results.extend(wide_results)

    return results


def _match_regex_wide(
    data: bytes, pattern: str, flags: int
) -> List[MatchResult]:
    """Match regex pattern against UTF-16LE encoded data."""
    try:
        # Decode data as UTF-16LE and search
        # We decode in overlapping windows to handle partial data
        try:
            decoded_wide = data.decode("utf-16-le", errors="replace")
            compiled = re.compile(pattern, flags)
            wide_results = []
            for m in compiled.finditer(decoded_wide):
                # Convert character offset back to byte offset
                byte_offset = m.start() * 2
                byte_len = len(m.group()) * 2
                wide_results.append((byte_offset, data[byte_offset: byte_offset + byte_len]))
            return wide_results
        except Exception:
            return []
    except Exception:
        return []


# ---------------------------------------------------------------------------
# Unified matcher
# ---------------------------------------------------------------------------

class StringMatcher:
    """
    Unified interface for matching all YARA string types against file data.
    """

    @staticmethod
    def match(
        data: bytes,
        pattern: str,
        string_type: str,
        modifiers: List[str],
    ) -> List[MatchResult]:
        """
        Match a YARA string against binary data.

        Args:
            data: Raw file bytes
            pattern: The string pattern (value from YARA rule)
            string_type: "text", "hex", or "regex"
            modifiers: List of modifier strings (nocase, wide, ascii, etc.)

        Returns:
            List of (offset, matched_bytes) tuples
        """
        nocase = "nocase" in modifiers
        wide = "wide" in modifiers
        ascii_ = "ascii" in modifiers or not wide  # ascii is default unless only wide
        fullword = "fullword" in modifiers

        if string_type == "hex":
            return match_hex_string(data, pattern)
        elif string_type == "regex":
            return match_regex_string(data, pattern, nocase=nocase, wide=wide)
        else:
            # Text string
            return match_text_string(
                data,
                pattern,
                nocase=nocase,
                wide=wide,
                ascii_=ascii_,
                fullword=fullword,
            )

    @staticmethod
    def count_matches(
        data: bytes,
        pattern: str,
        string_type: str,
        modifiers: List[str],
    ) -> int:
        """Return the number of times a pattern matches in data."""
        return len(StringMatcher.match(data, pattern, string_type, modifiers))
