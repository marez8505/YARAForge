"""
test_rule_parser.py — Tests for the YARA rule parser.

Tests cover:
- Basic rule parsing (name, tags, meta, strings, condition)
- String type detection (text, hex, regex)
- Modifier parsing (nocase, wide, ascii, fullword)
- Import parsing
- Comment handling
- Error handling
"""

import sys
import os
import unittest

# Add parent directory to path
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from yaraforge.engine.rule_parser import RuleParser, YARARule, YARAString, YARASyntaxError


class TestRuleParserBasic(unittest.TestCase):
    """Basic rule parsing tests."""

    def setUp(self):
        self.parser = RuleParser()

    def test_minimal_rule(self):
        """Parse a minimal valid rule."""
        rule_text = """
        rule MinimalRule {
            condition:
                true
        }
        """
        rules = self.parser.parse_string(rule_text)
        self.assertEqual(len(rules), 1)
        self.assertEqual(rules[0].name, "MinimalRule")
        self.assertEqual(rules[0].condition.strip(), "true")

    def test_rule_with_tags(self):
        """Parse a rule with tag declarations."""
        rule_text = """
        rule TaggedRule : malware trojan critical {
            condition:
                true
        }
        """
        rules = self.parser.parse_string(rule_text)
        self.assertEqual(len(rules), 1)
        rule = rules[0]
        self.assertIn("malware", rule.tags)
        self.assertIn("trojan", rule.tags)
        self.assertIn("critical", rule.tags)

    def test_rule_with_meta(self):
        """Parse a rule with meta section."""
        rule_text = '''
        rule MetaRule {
            meta:
                author = "Edward Marez"
                description = "Test rule"
                severity = "high"
                date = "2026-03-31"
            condition:
                true
        }
        '''
        rules = self.parser.parse_string(rule_text)
        rule = rules[0]
        self.assertEqual(rule.meta["author"], "Edward Marez")
        self.assertEqual(rule.meta["description"], "Test rule")
        self.assertEqual(rule.meta["severity"], "high")

    def test_rule_with_text_strings(self):
        """Parse text string definitions."""
        rule_text = '''
        rule StringsRule {
            strings:
                $s1 = "hello world"
                $s2 = "malware" nocase
                $s3 = "payload" wide ascii
            condition:
                any of them
        }
        '''
        rules = self.parser.parse_string(rule_text)
        rule = rules[0]
        self.assertEqual(len(rule.strings), 3)

        names = [s.name for s in rule.strings]
        self.assertIn("$s1", names)
        self.assertIn("$s2", names)
        self.assertIn("$s3", names)

        # Check types
        for s in rule.strings:
            self.assertEqual(s.string_type, "text")

        # Check modifiers
        s2 = rule.get_string("$s2")
        self.assertIn("nocase", s2.modifiers)

        s3 = rule.get_string("$s3")
        self.assertIn("wide", s3.modifiers)
        self.assertIn("ascii", s3.modifiers)

    def test_rule_with_hex_strings(self):
        """Parse hex string definitions."""
        rule_text = '''
        rule HexRule {
            strings:
                $h1 = { 4D 5A 90 00 }
                $h2 = { DE AD BE EF ?? ?? 00 00 }
            condition:
                any of them
        }
        '''
        rules = self.parser.parse_string(rule_text)
        rule = rules[0]
        self.assertEqual(len(rule.strings), 2)

        h1 = rule.get_string("$h1")
        self.assertEqual(h1.string_type, "hex")

        h2 = rule.get_string("$h2")
        self.assertEqual(h2.string_type, "hex")

    def test_rule_with_regex_strings(self):
        """Parse regex string definitions."""
        rule_text = '''
        rule RegexRule {
            strings:
                $r1 = /malware\\.exe/i
                $r2 = /[0-9]{1,3}\\.[0-9]{1,3}\\.[0-9]{1,3}\\.[0-9]{1,3}/
            condition:
                any of them
        }
        '''
        rules = self.parser.parse_string(rule_text)
        rule = rules[0]
        self.assertEqual(len(rule.strings), 2)

        r1 = rule.get_string("$r1")
        self.assertEqual(r1.string_type, "regex")

    def test_multiple_rules(self):
        """Parse multiple rules from one file."""
        rule_text = '''
        rule FirstRule {
            condition: true
        }
        rule SecondRule {
            condition: false
        }
        rule ThirdRule : tag1 {
            condition: true
        }
        '''
        rules = self.parser.parse_string(rule_text)
        self.assertEqual(len(rules), 3)
        names = [r.name for r in rules]
        self.assertIn("FirstRule", names)
        self.assertIn("SecondRule", names)
        self.assertIn("ThirdRule", names)

    def test_import_parsing(self):
        """Parse import statements."""
        rule_text = '''
        import "pe"
        import "elf"

        rule ImportRule {
            condition: true
        }
        '''
        rules = self.parser.parse_string(rule_text)
        self.assertEqual(len(rules), 1)
        self.assertIn("pe", rules[0].imports)
        self.assertIn("elf", rules[0].imports)

    def test_comment_handling(self):
        """Comments should not affect parsing."""
        rule_text = '''
        // This is a line comment
        rule CommentRule {
            meta:
                /* Block comment */
                author = "test"
            strings:
                // String comment
                $s1 = "hello"  // inline comment
            condition:
                $s1
        }
        '''
        rules = self.parser.parse_string(rule_text)
        self.assertEqual(len(rules), 1)
        self.assertEqual(len(rules[0].strings), 1)

    def test_private_rule(self):
        """Parse private rule modifier."""
        rule_text = '''
        private rule PrivateRule {
            condition: true
        }
        '''
        rules = self.parser.parse_string(rule_text)
        self.assertEqual(len(rules), 1)
        self.assertTrue(rules[0].private)

    def test_complex_condition(self):
        """Parse complex condition expressions."""
        rule_text = '''
        rule ComplexRule {
            strings:
                $s1 = "hello"
                $s2 = "world"
                $s3 = "test"
            condition:
                any of ($s*) and filesize < 1MB
        }
        '''
        rules = self.parser.parse_string(rule_text)
        self.assertEqual(len(rules), 1)
        self.assertIn("any of", rules[0].condition)

    def test_empty_rule_file(self):
        """Empty rule text returns no rules."""
        rules = self.parser.parse_string("")
        self.assertEqual(len(rules), 0)

    def test_parse_file_not_found(self):
        """Parsing non-existent file raises error."""
        with self.assertRaises(YARASyntaxError):
            self.parser.parse_file("/nonexistent/path/rules.yar")

    def test_get_string_helper(self):
        """Test YARARule.get_string() helper."""
        rule_text = '''
        rule GetStringTest {
            strings:
                $payload = "test"
            condition:
                $payload
        }
        '''
        rules = self.parser.parse_string(rule_text)
        rule = rules[0]
        s = rule.get_string("$payload")
        self.assertIsNotNone(s)
        self.assertEqual(s.name, "$payload")

        # Without $ prefix
        s2 = rule.get_string("payload")
        self.assertIsNotNone(s2)


class TestRuleParserRealRules(unittest.TestCase):
    """Test parsing of the actual YARAForge rule files."""

    def test_parse_ransomware_rules(self):
        """Parse the ransomware.yar file successfully."""
        parser = RuleParser()
        rules_path = os.path.join(
            os.path.dirname(os.path.dirname(__file__)),
            "yaraforge", "rules", "malware", "ransomware.yar"
        )
        if os.path.exists(rules_path):
            rules = parser.parse_file(rules_path)
            self.assertGreater(len(rules), 0)
            for rule in rules:
                self.assertIsNotNone(rule.name)
                self.assertIsNotNone(rule.condition)

    def test_parse_all_rule_files(self):
        """Parse all .yar files without errors."""
        parser = RuleParser()
        rules_dir = os.path.join(
            os.path.dirname(os.path.dirname(__file__)),
            "yaraforge", "rules"
        )
        if not os.path.exists(rules_dir):
            self.skipTest("Rules directory not found")

        total_rules = 0
        for dirpath, _, files in os.walk(rules_dir):
            for fname in files:
                if fname.endswith(".yar"):
                    filepath = os.path.join(dirpath, fname)
                    rules = parser.parse_file(filepath)
                    total_rules += len(rules)

        # We should have at least 40 rules
        self.assertGreaterEqual(total_rules, 40,
            f"Expected at least 40 rules, found {total_rules}")


if __name__ == "__main__":
    unittest.main(verbosity=2)
