"""
test_matcher.py — Tests for the core matching engine.

Tests cover:
- Text string matching (exact, nocase, wide)
- Hex string matching (fixed bytes, wildcards)
- Regex string matching
- Full rule matching against synthetic data
- Multiple match offsets
- Edge cases (empty files, binary data)
"""

import sys
import os
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from yaraforge.engine.string_matcher import (
    StringMatcher, match_text_string, match_hex_string, match_regex_string
)
from yaraforge.engine.rule_parser import RuleParser
from yaraforge.engine.rule_compiler import RuleCompiler
from yaraforge.engine.matcher import Matcher


class TestTextStringMatching(unittest.TestCase):
    """Test ASCII and wide string matching."""

    def test_exact_match(self):
        """Simple exact string match."""
        data = b"Hello malware World"
        matches = match_text_string(data, "malware")
        self.assertEqual(len(matches), 1)
        offset, matched = matches[0]
        self.assertEqual(offset, 6)
        self.assertEqual(matched, b"malware")

    def test_no_match(self):
        """String not present in data."""
        data = b"This is clean data"
        matches = match_text_string(data, "malware")
        self.assertEqual(len(matches), 0)

    def test_multiple_matches(self):
        """String appears multiple times."""
        data = b"abc malware def malware ghi"
        matches = match_text_string(data, "malware")
        self.assertEqual(len(matches), 2)

    def test_nocase_match(self):
        """Case-insensitive matching."""
        data = b"MALWARE malware MaLwArE"
        matches = match_text_string(data, "malware", nocase=True)
        self.assertEqual(len(matches), 3)

    def test_wide_match(self):
        """UTF-16LE wide string matching."""
        # Encode "malware" as UTF-16LE
        wide_data = b"\x00" * 8 + "malware".encode("utf-16-le") + b"\x00" * 8
        matches = match_text_string(wide_data, "malware", wide=True, ascii_=False)
        self.assertEqual(len(matches), 1)

    def test_fullword_match(self):
        """Fullword modifier prevents partial matches."""
        data = b"cmd.exe cmdexec excmd"
        # "cmd" should match only as a full word
        matches = match_text_string(data, "cmd", fullword=True)
        # "cmdexec" and "excmd" should not match; "cmd" at start might
        # None of these should match fully since cmd is adjacent to . or letters
        for offset, _ in matches:
            # Verify boundary conditions
            before = data[offset - 1] if offset > 0 else 0
            after = data[offset + 3] if offset + 3 < len(data) else 0
            # Before and after should not be word characters
            self.assertFalse(chr(before).isalnum() or chr(before) == '_')

    def test_empty_data(self):
        """Matching against empty data returns no results."""
        matches = match_text_string(b"", "test")
        self.assertEqual(len(matches), 0)

    def test_binary_data(self):
        """String within binary noise."""
        data = bytes(range(256)) + b"shellcode" + bytes(range(128))
        matches = match_text_string(data, "shellcode")
        self.assertEqual(len(matches), 1)


class TestHexStringMatching(unittest.TestCase):
    """Test hex pattern matching."""

    def test_exact_hex(self):
        """Match exact hex bytes."""
        data = b"\x00\x00\x4D\x5A\x90\x00\x00\x00"
        matches = match_hex_string(data, "{ 4D 5A 90 00 }")
        self.assertEqual(len(matches), 1)
        self.assertEqual(matches[0][0], 2)

    def test_wildcard_bytes(self):
        """Match with ?? wildcards."""
        data = b"\x4D\x5A\x90\x00\xFF\xFF\x00\x00"
        matches = match_hex_string(data, "{ 4D 5A ?? ?? ?? ?? 00 00 }")
        self.assertEqual(len(matches), 1)

    def test_no_hex_match(self):
        """Hex pattern not present."""
        data = b"\x00" * 16
        matches = match_hex_string(data, "{ 4D 5A 90 00 }")
        self.assertEqual(len(matches), 0)

    def test_mz_header(self):
        """Detect MZ (PE) header."""
        pe_data = b"MZ\x90\x00" + b"\x00" * 60
        matches = match_hex_string(pe_data, "{ 4D 5A }")
        self.assertEqual(len(matches), 1)
        self.assertEqual(matches[0][0], 0)


class TestRegexMatching(unittest.TestCase):
    """Test regex string matching."""

    def test_simple_regex(self):
        """Basic regex match."""
        data = b"evil.exe is a malware file"
        matches = match_regex_string(data, "/evil\\.exe/")
        self.assertEqual(len(matches), 1)

    def test_regex_no_match(self):
        """Regex not matching."""
        data = b"clean content here"
        matches = match_regex_string(data, "/malware/")
        self.assertEqual(len(matches), 0)

    def test_regex_multiple(self):
        """Regex matching multiple times."""
        data = b"abc123 def456 ghi789"
        matches = match_regex_string(data, r"/[a-z]{3}[0-9]{3}/")
        self.assertGreaterEqual(len(matches), 3)

    def test_ip_address_regex(self):
        """Detect IP address patterns."""
        data = b"connecting to 192.168.1.100:4444 for C2"
        matches = match_regex_string(
            data,
            r"/\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}/"
        )
        self.assertEqual(len(matches), 1)


class TestFullRuleMatching(unittest.TestCase):
    """Integration tests: parse rule, compile, match."""

    def setUp(self):
        self.parser = RuleParser()
        self.compiler = RuleCompiler()
        self.matcher = Matcher()

    def _compile_rules(self, rule_text: str):
        rules = self.parser.parse_string(rule_text)
        return self.compiler.compile_rules(rules)

    def test_simple_rule_matches(self):
        """Rule fires when strings are present."""
        rule_text = '''
        rule TestMatch {
            strings:
                $s1 = "malware"
                $s2 = "payload"
            condition:
                any of them
        }
        '''
        data = b"this contains malware strings"
        compiled = self._compile_rules(rule_text)
        matches = self.matcher.scan_bytes(data, compiled)
        self.assertEqual(len(matches), 1)
        self.assertEqual(matches[0].rule_name, "TestMatch")

    def test_rule_no_match_clean_data(self):
        """Rule does not fire on clean data."""
        rule_text = '''
        rule TestNoMatch {
            strings:
                $s1 = "malware"
                $s2 = "exploit"
            condition:
                all of them
        }
        '''
        data = b"This is completely clean data with no threats"
        compiled = self._compile_rules(rule_text)
        matches = self.matcher.scan_bytes(data, compiled)
        self.assertEqual(len(matches), 0)

    def test_all_of_them_condition(self):
        """'all of them' requires all strings to match."""
        rule_text = '''
        rule AllOfThem {
            strings:
                $s1 = "hello"
                $s2 = "world"
                $s3 = "test"
            condition:
                all of them
        }
        '''
        # Only 2 of 3 strings present
        data = b"hello world -- missing the third string"
        compiled = self._compile_rules(rule_text)
        matches = self.matcher.scan_bytes(data, compiled)
        self.assertEqual(len(matches), 0)

        # All 3 present
        data2 = b"hello world test everything"
        matches2 = self.matcher.scan_bytes(data2, compiled)
        self.assertEqual(len(matches2), 1)

    def test_filesize_condition(self):
        """Filesize condition works correctly."""
        rule_text = '''
        rule FileSizeTest {
            condition:
                filesize < 100
        }
        '''
        small_data = b"A" * 50
        large_data = b"A" * 200

        compiled = self._compile_rules(rule_text)

        small_matches = self.matcher.scan_bytes(small_data, compiled)
        self.assertEqual(len(small_matches), 1)

        large_matches = self.matcher.scan_bytes(large_data, compiled)
        self.assertEqual(len(large_matches), 0)

    def test_hex_string_in_rule(self):
        """Hex string matching within a full rule."""
        rule_text = '''
        rule HexRuleTest {
            strings:
                $mz = { 4D 5A }
            condition:
                $mz at 0
        }
        '''
        pe_data = b"MZ" + b"\x00" * 62
        non_pe = b"\x00" * 64

        compiled = self._compile_rules(rule_text)

        pe_matches = self.matcher.scan_bytes(pe_data, compiled)
        self.assertEqual(len(pe_matches), 1)

        non_pe_matches = self.matcher.scan_bytes(non_pe, compiled)
        self.assertEqual(len(non_pe_matches), 0)

    def test_string_count_condition(self):
        """String count (#name) condition."""
        rule_text = '''
        rule CountTest {
            strings:
                $s1 = "repeat"
            condition:
                #s1 >= 3
        }
        '''
        data = b"repeat once, repeat twice, repeat thrice"
        compiled = self._compile_rules(rule_text)
        matches = self.matcher.scan_bytes(data, compiled)
        self.assertEqual(len(matches), 1)

    def test_nocase_rule(self):
        """Nocase modifier works in rule matching."""
        rule_text = '''
        rule NocaseTest {
            strings:
                $cmd = "powershell" nocase
            condition:
                $cmd
        }
        '''
        data = b"POWERSHELL.EXE -Command invoke"
        compiled = self._compile_rules(rule_text)
        matches = self.matcher.scan_bytes(data, compiled)
        self.assertEqual(len(matches), 1)

    def test_match_offsets_reported(self):
        """Matched string offsets are correctly reported."""
        rule_text = '''
        rule OffsetTest {
            strings:
                $s1 = "marker"
            condition:
                $s1
        }
        '''
        data = b"AAAA marker AAAA"
        compiled = self._compile_rules(rule_text)
        matches = self.matcher.scan_bytes(data, compiled)
        self.assertEqual(len(matches), 1)
        self.assertEqual(len(matches[0].string_matches), 1)
        self.assertEqual(matches[0].string_matches[0].offset, 5)

    def test_empty_file_no_match(self):
        """Empty file does not match rules requiring strings."""
        rule_text = '''
        rule EmptyFileTest {
            strings:
                $s1 = "anything"
            condition:
                $s1
        }
        '''
        compiled = self._compile_rules(rule_text)
        matches = self.matcher.scan_bytes(b"", compiled)
        self.assertEqual(len(matches), 0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
