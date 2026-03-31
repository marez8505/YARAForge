"""
rule_generator.py — Automatically generate YARA rules from suspicious file samples.

Given a suspicious file, this module:
1. Extracts unique ASCII and Unicode strings
2. Extracts interesting hex byte patterns
3. Calculates entropy and file type
4. Generates a draft YARA rule with:
   - Most unique/interesting strings as rule strings
   - Condition based on found indicators and file type
   - Meta section with auto-detected properties and timestamp
"""

import os
import re
from datetime import datetime, timezone
from typing import List, Optional, Tuple

from .utils import (
    calculate_entropy,
    detect_file_type,
    entropy_label,
    extract_ascii_strings,
    extract_hex_patterns,
    extract_unicode_strings,
    filter_interesting_strings,
    format_file_size,
    hash_bytes,
    is_pe_file,
    is_elf_file,
    now_date,
)


class RuleGenerator:
    """
    Generates draft YARA rules from suspicious file samples.

    The generated rules provide a starting point that security analysts
    can refine into production-quality rules.
    """

    DEFAULT_AUTHOR = "Edward Marez"
    MAX_STRINGS = 20       # Maximum strings to include in generated rule
    MIN_STRING_LEN = 6     # Minimum string length to consider
    MAX_HEX_PATTERNS = 3   # Maximum hex patterns in generated rule

    def generate_from_file(
        self,
        filepath: str,
        rule_name: Optional[str] = None,
        author: Optional[str] = None,
        output_path: Optional[str] = None,
    ) -> str:
        """
        Generate a YARA rule from a file.

        Args:
            filepath: Path to the suspicious file to analyze.
            rule_name: Optional name for the generated rule. If None,
                       derived from the filename.
            author: Author name for meta section.
            output_path: If provided, write the rule to this file.

        Returns:
            Generated YARA rule as a string.
        """
        if not os.path.isfile(filepath):
            raise FileNotFoundError(f"File not found: {filepath!r}")

        with open(filepath, "rb") as fh:
            data = fh.read()

        rule = self.generate_from_bytes(
            data=data,
            filename=os.path.basename(filepath),
            rule_name=rule_name,
            author=author,
        )

        if output_path:
            with open(output_path, "w", encoding="utf-8") as fh:
                fh.write(rule)
            print(f"[+] Rule written to: {output_path}")

        return rule

    def generate_from_bytes(
        self,
        data: bytes,
        filename: str = "sample",
        rule_name: Optional[str] = None,
        author: Optional[str] = None,
    ) -> str:
        """
        Generate a YARA rule from raw bytes.

        Args:
            data: File content to analyze.
            filename: Source filename (used for naming and analysis).
            rule_name: Override for rule name.
            author: Author name.

        Returns:
            Complete YARA rule as a formatted string.
        """
        author = author or self.DEFAULT_AUTHOR

        # Derive rule name from filename
        if not rule_name:
            base = os.path.splitext(filename)[0]
            rule_name = "Generated_" + re.sub(r"[^A-Za-z0-9_]", "_", base)
            rule_name = rule_name[:64]  # YARA rule names are limited in practice

        # Analysis
        hashes = hash_bytes(data, ["md5", "sha256"])
        file_type = detect_file_type(data)
        entropy = calculate_entropy(data)
        file_size = len(data)
        is_pe = is_pe_file(data)
        is_elf = is_elf_file(data)

        # String extraction
        ascii_strings = extract_ascii_strings(data, min_length=self.MIN_STRING_LEN)
        unicode_strings = extract_unicode_strings(data, min_length=self.MIN_STRING_LEN)
        interesting = filter_interesting_strings(ascii_strings, min_score=2)

        # Select top strings for the rule
        selected_strings = interesting[:self.MAX_STRINGS]

        # Also extract wide strings
        selected_wide = unicode_strings[:5] if unicode_strings else []

        # Hex patterns
        hex_patterns = extract_hex_patterns(data, max_patterns=self.MAX_HEX_PATTERNS)

        # Build rule
        lines = []

        # Header comment
        lines.append(f"/*")
        lines.append(f" * Auto-generated YARA rule by YARAForge")
        lines.append(f" * Source file: {filename}")
        lines.append(f" * Generated: {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')}")
        lines.append(f" * File type: {file_type}")
        lines.append(f" * File size: {format_file_size(file_size)}")
        lines.append(f" * Entropy: {entropy:.4f} ({entropy_label(entropy)})")
        lines.append(f" * MD5: {hashes['md5']}")
        lines.append(f" * SHA-256: {hashes['sha256']}")
        lines.append(f" *")
        lines.append(f" * NOTE: This is a draft rule. Review and refine before use in production.")
        lines.append(f" * Remove overly broad patterns and test for false positives.")
        lines.append(f" */")
        lines.append("")

        # Determine tags
        tags = self._determine_tags(file_type, entropy, selected_strings, is_pe, is_elf)
        tag_str = " : " + " ".join(tags) if tags else ""

        lines.append(f"rule {rule_name}{tag_str} {{")

        # Meta section
        lines.append("    meta:")
        lines.append(f'        author = "{author}"')
        lines.append(f'        description = "Auto-generated rule from sample: {filename}"')
        lines.append(f'        date = "{now_date()}"')
        lines.append(f'        severity = "unknown"')
        lines.append(f'        source_file = "{filename}"')
        lines.append(f'        source_md5 = "{hashes["md5"]}"')
        lines.append(f'        source_sha256 = "{hashes["sha256"]}"')
        lines.append(f'        file_type = "{file_type}"')
        lines.append(f'        file_size = "{format_file_size(file_size)}"')
        lines.append(f'        entropy = "{entropy:.4f}"')
        lines.append(f'        mitre_attack = "unknown - analyst review required"')
        lines.append(f'        reference = "internal"')
        lines.append("")

        # Strings section
        lines.append("    strings:")

        string_idx = 1
        hex_string_names = []
        text_string_names = []
        wide_string_names = []

        # Add hex patterns first (most precise)
        for i, (offset, hex_pat) in enumerate(hex_patterns):
            name = f"$hex_{i + 1}"
            hex_string_names.append(name)
            comment = "file header" if offset == 0 else f"bytes at offset 0x{offset:X}"
            lines.append(f"        // Byte pattern ({comment})")
            lines.append(f"        {name} = {hex_pat}")
        if hex_patterns:
            lines.append("")

        # Add text strings
        for offset, s, score in selected_strings:
            if not s.strip() or len(s) < self.MIN_STRING_LEN:
                continue
            name = f"$s{string_idx}"
            text_string_names.append(name)

            # Escape special characters for YARA
            escaped = self._escape_for_yara(s)
            modifier = " nocase" if self._should_be_nocase(s) else ""
            lines.append(f"        // Score: {score}, offset: 0x{offset:X}")
            lines.append(f'        {name} = "{escaped}"{modifier}')
            string_idx += 1
        if text_string_names:
            lines.append("")

        # Add wide strings
        for i, (offset, ws) in enumerate(selected_wide):
            if not ws.strip():
                continue
            name = f"$wide_{i + 1}"
            wide_string_names.append(name)
            escaped = self._escape_for_yara(ws)
            lines.append(f"        // Wide string at offset 0x{offset:X}")
            lines.append(f'        {name} = "{escaped}" wide')

        # Condition section
        lines.append("")
        lines.append("    condition:")

        condition_parts = self._build_condition(
            file_type=file_type,
            entropy=entropy,
            file_size=file_size,
            hex_names=hex_string_names,
            text_names=text_string_names,
            wide_names=wide_string_names,
            is_pe=is_pe,
            is_elf=is_elf,
        )

        # Add entropy comment if high
        if entropy > 7.0:
            lines.append(
                f"        // NOTE: File entropy is {entropy:.2f} — possible "
                f"packing/encryption"
            )

        lines.append(f"        {condition_parts}")
        lines.append("}")
        lines.append("")

        return "\n".join(lines)

    # ------------------------------------------------------------------
    # Private helpers
    # ------------------------------------------------------------------

    def _determine_tags(
        self,
        file_type: str,
        entropy: float,
        strings: List[Tuple],
        is_pe: bool,
        is_elf: bool,
    ) -> List[str]:
        """Determine YARA tags based on analysis."""
        tags = ["generated"]

        if is_pe:
            tags.append("pe")
        if is_elf:
            tags.append("elf")
        if entropy > 7.0:
            tags.append("packed")
        if "PHP" in file_type or "Script" in file_type:
            tags.append("script")
        if "Document" in file_type:
            tags.append("document")

        return tags

    def _build_condition(
        self,
        file_type: str,
        entropy: float,
        file_size: int,
        hex_names: List[str],
        text_names: List[str],
        wide_names: List[str],
        is_pe: bool,
        is_elf: bool,
    ) -> str:
        """Build an appropriate YARA condition based on analysis."""
        parts = []

        # File type anchor
        if is_pe:
            parts.append("uint16(0) == 0x5A4D")
        elif is_elf:
            parts.append("uint32(0) == 0x464C457F")

        # File size bounds (within 50% of actual)
        if file_size > 0:
            min_size = max(0, int(file_size * 0.5))
            max_size = int(file_size * 2.0)
            parts.append(f"filesize > {min_size} and filesize < {max_size}")

        # Hex patterns (very precise — use first one as anchor)
        if hex_names:
            parts.append(f"{hex_names[0]} at 0")
            if len(hex_names) > 1:
                parts.append(f"any of ({', '.join(hex_names[1:])})")

        # String requirements
        all_str_names = text_names + wide_names
        if all_str_names:
            if len(all_str_names) <= 3:
                parts.append(f"all of ({', '.join(all_str_names)})")
            elif len(all_str_names) <= 6:
                threshold = max(2, len(all_str_names) // 2)
                names_sample = all_str_names[:8]
                parts.append(
                    f"{threshold} of ({', '.join(names_sample)})"
                )
            else:
                # For many strings, use "N of ($s*)"
                threshold = max(3, len(all_str_names) // 3)
                parts.append(f"{threshold} of ($s*)")

        if not parts:
            parts.append("true")

        if len(parts) == 1:
            return parts[0]
        return " and\n        ".join(parts)

    def _escape_for_yara(self, s: str) -> str:
        """Escape a string for use in a YARA text string."""
        result = []
        for c in s:
            if c == '"':
                result.append('\\"')
            elif c == '\\':
                result.append('\\\\')
            elif c == '\n':
                result.append('\\n')
            elif c == '\t':
                result.append('\\t')
            elif c == '\r':
                result.append('\\r')
            elif ord(c) < 0x20 or ord(c) > 0x7e:
                result.append(f"\\x{ord(c):02x}")
            else:
                result.append(c)
        return "".join(result)

    def _should_be_nocase(self, s: str) -> bool:
        """Determine if a string should use the nocase modifier."""
        # Paths, commands, and keywords benefit from nocase
        if re.search(r"[A-Z]", s) and re.search(r"[a-z]", s):
            # Mixed case — could be case-sensitive
            return False
        lower = s.lower()
        nocase_indicators = [
            "exe", "dll", "sys", "cmd", "powershell", "wscript",
            "http", "ftp", "smtp", ".php", ".asp", ".py", ".sh",
        ]
        return any(ind in lower for ind in nocase_indicators)
