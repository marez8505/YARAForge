"""
matcher.py — Core file matching engine.

Scans file bytes against compiled YARA rules.
Reads files in chunks for memory efficiency, runs all string matchers,
evaluates conditions, and returns RuleMatch objects.
"""

import hashlib
import os
import stat
from dataclasses import dataclass, field
from typing import Dict, Generator, List, Optional, Tuple

from .rule_compiler import CompiledRule, CompiledString
from .condition_evaluator import ConditionEvaluator, EvalContext
from .string_matcher import StringMatcher


# ---------------------------------------------------------------------------
# Result data structures
# ---------------------------------------------------------------------------

@dataclass
class StringMatch:
    """Records a single string match within a file."""

    string_name: str       # e.g. "$s1"
    string_type: str       # "text", "hex", "regex"
    offset: int            # Byte offset in file
    matched_data: bytes    # The actual matched bytes (truncated to 128 bytes)
    matched_preview: str = field(init=False)  # Human-readable preview

    def __post_init__(self):
        # Create a readable preview of matched bytes
        try:
            preview = self.matched_data[:64].decode("utf-8", errors="replace")
            # Replace non-printable characters
            self.matched_preview = "".join(
                c if c.isprintable() else f"\\x{ord(c):02x}" for c in preview
            )
        except Exception:
            self.matched_preview = repr(self.matched_data[:32])

    def __repr__(self) -> str:
        return (f"StringMatch({self.string_name} @ 0x{self.offset:08X}: "
                f"{self.matched_preview!r})")


@dataclass
class RuleMatch:
    """Records a full rule match against a file."""

    rule_name: str
    tags: List[str]
    meta: Dict[str, str]
    severity: str
    file_path: str
    file_size: int
    file_md5: str
    file_sha256: str
    string_matches: List[StringMatch]

    @property
    def description(self) -> str:
        return self.meta.get("description", "")

    @property
    def mitre_attack(self) -> str:
        return self.meta.get("mitre_attack", "")

    def __repr__(self) -> str:
        return (f"RuleMatch(rule={self.rule_name!r}, "
                f"file={os.path.basename(self.file_path)!r}, "
                f"strings={len(self.string_matches)})")


@dataclass
class FileMetadata:
    """Metadata about a scanned file."""

    path: str
    size: int
    md5: str
    sha256: str
    file_type: str = "unknown"
    is_pe: bool = False
    is_elf: bool = False
    entropy: float = 0.0


# ---------------------------------------------------------------------------
# Matcher
# ---------------------------------------------------------------------------

class Matcher:
    """
    Core scanning engine. Matches compiled YARA rules against file bytes.

    Design principles:
    - Memory-efficient: reads large files in chunks, but passes the full
      content for pattern matching (up to MAX_SCAN_SIZE).
    - Per-file: evaluate all rules against one file at a time.
    - Returns only positive matches.
    """

    MAX_SCAN_SIZE = 50 * 1024 * 1024   # 50 MB max file size to scan
    CHUNK_SIZE = 4 * 1024 * 1024        # 4 MB read chunks

    def __init__(self):
        self._evaluator = ConditionEvaluator()

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def scan_file(
        self,
        filepath: str,
        rules: List[CompiledRule],
        max_size: Optional[int] = None,
    ) -> Tuple[List[RuleMatch], FileMetadata]:
        """
        Scan a single file against all compiled rules.

        Args:
            filepath: Path to the file to scan.
            rules: List of compiled rules to match against.
            max_size: Optional override for maximum file size to scan.

        Returns:
            (matches, metadata) tuple. matches is empty if no rules triggered.
        """
        max_size = max_size or self.MAX_SCAN_SIZE

        # Gather file metadata first
        try:
            stat_info = os.stat(filepath)
            file_size = stat_info.st_size
        except OSError as e:
            raise IOError(f"Cannot access file {filepath!r}: {e}")

        # Read file content
        data = self._read_file(filepath, max_size)
        metadata = self._compute_metadata(filepath, data, file_size)

        # Run all rules
        matches: List[RuleMatch] = []
        for rule in rules:
            match = self._match_rule(rule, data, filepath, metadata)
            if match is not None:
                matches.append(match)

        return matches, metadata

    def scan_bytes(
        self,
        data: bytes,
        rules: List[CompiledRule],
        label: str = "<bytes>",
    ) -> List[RuleMatch]:
        """
        Scan a bytes object directly (useful for testing).

        Returns list of RuleMatch objects for all triggered rules.
        """
        metadata = FileMetadata(
            path=label,
            size=len(data),
            md5=hashlib.md5(data).hexdigest(),
            sha256=hashlib.sha256(data).hexdigest(),
        )
        matches: List[RuleMatch] = []
        for rule in rules:
            match = self._match_rule(rule, data, label, metadata)
            if match is not None:
                matches.append(match)
        return matches

    # ------------------------------------------------------------------
    # Internal: file reading
    # ------------------------------------------------------------------

    def _read_file(self, filepath: str, max_size: int) -> bytes:
        """
        Read file content up to max_size bytes.
        Uses chunked reading to handle large files efficiently.
        """
        chunks: List[bytes] = []
        total = 0

        try:
            with open(filepath, "rb") as fh:
                while total < max_size:
                    remaining = max_size - total
                    chunk = fh.read(min(self.CHUNK_SIZE, remaining))
                    if not chunk:
                        break
                    chunks.append(chunk)
                    total += len(chunk)
        except (OSError, PermissionError) as e:
            raise IOError(f"Cannot read file {filepath!r}: {e}")

        return b"".join(chunks)

    # ------------------------------------------------------------------
    # Internal: rule matching
    # ------------------------------------------------------------------

    def _match_rule(
        self,
        rule: CompiledRule,
        data: bytes,
        filepath: str,
        metadata: FileMetadata,
    ) -> Optional[RuleMatch]:
        """
        Evaluate a single rule against file data.

        Returns a RuleMatch if the rule fires, None otherwise.
        """
        # Collect all string matches
        string_results: Dict[str, List[Tuple[int, bytes]]] = {}

        for cs in rule.compiled_strings:
            matches = self._match_string(cs, data)
            string_results[cs.name] = [(off, dat) for off, dat in matches]

        # Build evaluation context
        ctx = EvalContext(
            string_matches=string_results,
            filesize=len(data),
            entrypoint=self._detect_entrypoint(data),
        )

        # Evaluate condition
        try:
            fired = self._evaluator.evaluate(rule.condition, ctx)
        except Exception:
            fired = False

        if not fired:
            return None

        # Build StringMatch objects for reporting
        string_match_list: List[StringMatch] = []
        for cs in rule.compiled_strings:
            for offset, matched_bytes in string_results.get(cs.name, []):
                string_match_list.append(StringMatch(
                    string_name=cs.name,
                    string_type=cs.string_type,
                    offset=offset,
                    matched_data=matched_bytes[:128],
                ))

        return RuleMatch(
            rule_name=rule.name,
            tags=rule.tags,
            meta=dict(rule.meta),
            severity=rule.severity,
            file_path=filepath,
            file_size=metadata.size,
            file_md5=metadata.md5,
            file_sha256=metadata.sha256,
            string_matches=string_match_list,
        )

    def _match_string(
        self,
        cs: CompiledString,
        data: bytes,
    ) -> List[Tuple[int, bytes]]:
        """
        Run a compiled string against file data.
        Delegates to the appropriate matching strategy.
        """
        return StringMatcher.match(
            data=data,
            pattern=cs.original_value,
            string_type=cs.string_type,
            modifiers=cs.modifiers,
        )

    # ------------------------------------------------------------------
    # Internal: metadata
    # ------------------------------------------------------------------

    def _compute_metadata(
        self, filepath: str, data: bytes, real_size: int
    ) -> FileMetadata:
        """Compute file hashes, type detection, and entropy."""
        md5 = hashlib.md5(data).hexdigest()
        sha256 = hashlib.sha256(data).hexdigest()

        # File type detection from magic bytes
        file_type = "unknown"
        is_pe = False
        is_elf = False

        if len(data) >= 2:
            if data[:2] == b"MZ":
                file_type = "PE executable"
                is_pe = True
            elif data[:4] == b"\x7fELF":
                file_type = "ELF executable"
                is_elf = True
            elif data[:4] == b"%PDF":
                file_type = "PDF document"
            elif data[:4] in (b"PK\x03\x04", b"PK\x05\x06"):
                file_type = "ZIP archive"
            elif data[:3] == b"\xff\xfe\xff" or data[:2] == b"\xff\xfe":
                file_type = "Unicode text"
            elif data[:4] == b"Rar!":
                file_type = "RAR archive"
            elif data[:2] == b"GZ" or data[:2] == b"\x1f\x8b":
                file_type = "GZIP archive"
            else:
                # Check if mostly text
                printable = sum(1 for b in data[:512] if 0x20 <= b <= 0x7e or b in (9, 10, 13))
                if len(data) > 0 and printable / min(len(data), 512) > 0.7:
                    file_type = "text/script"

        entropy = self._calculate_entropy(data)

        return FileMetadata(
            path=filepath,
            size=real_size,
            md5=md5,
            sha256=sha256,
            file_type=file_type,
            is_pe=is_pe,
            is_elf=is_elf,
            entropy=entropy,
        )

    def _calculate_entropy(self, data: bytes) -> float:
        """
        Calculate Shannon entropy of data.
        High entropy (> 7.0) suggests encryption, compression, or packing.
        """
        if not data:
            return 0.0

        import math
        freq = [0] * 256
        for b in data:
            freq[b] += 1

        entropy = 0.0
        n = len(data)
        for count in freq:
            if count > 0:
                p = count / n
                entropy -= p * math.log2(p)

        return round(entropy, 4)

    def _detect_entrypoint(self, data: bytes) -> int:
        """
        Attempt to find the executable entry point from magic bytes.
        Returns byte offset or -1 if unknown.
        """
        # For PE files, parse the e_lfanew and optional header
        if len(data) < 64 or data[:2] != b"MZ":
            return -1

        try:
            import struct
            e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
            if e_lfanew + 28 > len(data):
                return -1
            # PE signature
            if data[e_lfanew:e_lfanew + 4] != b"PE\x00\x00":
                return -1
            # AddressOfEntryPoint is at offset 40 from PE signature (in optional header)
            if e_lfanew + 40 + 4 > len(data):
                return -1
            ep_rva = struct.unpack_from("<I", data, e_lfanew + 40)[0]
            return ep_rva
        except Exception:
            return -1
