"""
utils.py — Shared utilities for YARAForge.

Provides: entropy calculation, file hashing, magic-byte file type detection,
string extraction, byte frequency analysis, and general helper functions.
"""

import hashlib
import math
import os
import re
import struct
import time
from datetime import datetime, timezone
from typing import Dict, List, Optional, Tuple


# ---------------------------------------------------------------------------
# File hashing
# ---------------------------------------------------------------------------

def hash_file(filepath: str, algorithms: Optional[List[str]] = None) -> Dict[str, str]:
    """
    Compute multiple hash digests for a file.

    Args:
        filepath: Path to the file.
        algorithms: List of algorithm names ('md5', 'sha1', 'sha256', 'sha512').
                    Defaults to md5 + sha256.

    Returns:
        Dict mapping algorithm name to hex digest.
    """
    if algorithms is None:
        algorithms = ["md5", "sha256"]

    hashers = {alg: hashlib.new(alg) for alg in algorithms}
    chunk_size = 65536

    try:
        with open(filepath, "rb") as fh:
            while True:
                chunk = fh.read(chunk_size)
                if not chunk:
                    break
                for h in hashers.values():
                    h.update(chunk)
    except OSError:
        return {alg: "" for alg in algorithms}

    return {alg: h.hexdigest() for alg, h in hashers.items()}


def hash_bytes(data: bytes, algorithms: Optional[List[str]] = None) -> Dict[str, str]:
    """Compute hash digests for a bytes object."""
    if algorithms is None:
        algorithms = ["md5", "sha256"]
    return {alg: hashlib.new(alg, data).hexdigest() for alg in algorithms}


# ---------------------------------------------------------------------------
# Entropy calculation
# ---------------------------------------------------------------------------

def calculate_entropy(data: bytes) -> float:
    """
    Calculate Shannon entropy of binary data.

    Returns a float in range [0.0, 8.0].
    - 0.0 = all same bytes (highly repetitive)
    - 8.0 = perfectly uniform distribution (encrypted/compressed)
    - Normal executables: 5.0–6.5
    - Packed/encrypted: typically > 7.0
    """
    if not data:
        return 0.0

    freq = [0] * 256
    for b in data:
        freq[b] += 1

    n = len(data)
    entropy = 0.0
    for count in freq:
        if count > 0:
            p = count / n
            entropy -= p * math.log2(p)

    return round(entropy, 4)


def entropy_label(entropy: float) -> str:
    """Return a human-readable label for an entropy value."""
    if entropy < 1.0:
        return "very low (repetitive/text)"
    elif entropy < 4.0:
        return "low (text/source code)"
    elif entropy < 6.0:
        return "medium (normal executable)"
    elif entropy < 7.0:
        return "high (possibly packed)"
    else:
        return "very high (encrypted/compressed)"


# ---------------------------------------------------------------------------
# File type detection
# ---------------------------------------------------------------------------

# Magic byte signatures: (offset, signature, file_type)
_MAGIC_SIGNATURES = [
    (0, b"MZ",              "PE Executable"),
    (0, b"\x7fELF",         "ELF Executable"),
    (0, b"%PDF-",           "PDF Document"),
    (0, b"PK\x03\x04",      "ZIP Archive (DOCX/XLSX/JAR/APK)"),
    (0, b"PK\x05\x06",      "ZIP Archive (empty)"),
    (0, b"Rar!\x1a\x07\x00","RAR Archive (v4)"),
    (0, b"Rar!\x1a\x07\x01","RAR Archive (v5)"),
    (0, b"\x1f\x8b",        "GZIP Archive"),
    (0, b"BZh",             "BZIP2 Archive"),
    (0, b"\xfd7zXZ\x00",    "XZ Archive"),
    (0, b"7z\xbc\xaf'<",    "7-Zip Archive"),
    (0, b"\xd0\xcf\x11\xe0","OLE2 Compound (DOC/XLS/PPT)"),
    (0, b"\x4d\x53\x43\x46","Microsoft Cabinet (CAB)"),
    (0, b"\xca\xfe\xba\xbe","Java Class File / Mach-O FAT"),
    (0, b"\xce\xfa\xed\xfe","Mach-O 32-bit"),
    (0, b"\xcf\xfa\xed\xfe","Mach-O 64-bit"),
    (0, b"<!DOCTYPE html",  "HTML Document"),
    (0, b"<html",           "HTML Document"),
    (0, b"<?php",           "PHP Script"),
    (0, b"#!/",             "Shell Script"),
    (0, b"#!python",        "Python Script"),
    (0, b"\xff\xd8\xff",    "JPEG Image"),
    (0, b"\x89PNG\r\n",     "PNG Image"),
    (0, b"GIF87a",          "GIF Image"),
    (0, b"GIF89a",          "GIF Image"),
    (0, b"RIFF",            "RIFF (WAV/AVI)"),
]


def detect_file_type(data: bytes) -> str:
    """
    Detect file type from magic bytes.

    Args:
        data: First few hundred bytes of a file.

    Returns:
        Human-readable file type string.
    """
    for offset, signature, file_type in _MAGIC_SIGNATURES:
        end = offset + len(signature)
        if data[offset:end] == signature:
            return file_type

    # Check if it looks like text
    if data:
        printable = sum(1 for b in data[:512] if 0x09 <= b <= 0x0d or 0x20 <= b <= 0x7e)
        ratio = printable / min(len(data), 512)
        if ratio > 0.85:
            # Try to identify script type
            text_sample = data[:200].decode("latin-1", errors="replace").lower()
            if "import " in text_sample or "def " in text_sample or "class " in text_sample:
                return "Python Script"
            if "function " in text_sample or "var " in text_sample or "let " in text_sample:
                return "JavaScript"
            if "@echo" in text_sample or "rem " in text_sample:
                return "Batch Script"
            if "<?" in text_sample:
                return "PHP/XML Script"
            return "Text File"

    return "Unknown Binary"


def is_pe_file(data: bytes) -> bool:
    """Check if data is a Windows PE executable."""
    return len(data) >= 2 and data[:2] == b"MZ"


def is_elf_file(data: bytes) -> bool:
    """Check if data is a Linux ELF executable."""
    return len(data) >= 4 and data[:4] == b"\x7fELF"


def get_pe_architecture(data: bytes) -> str:
    """Return PE file architecture (x86, x64, ARM, etc.)."""
    if not is_pe_file(data):
        return "unknown"
    try:
        e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
        if e_lfanew + 6 > len(data):
            return "unknown"
        # Skip PE\0\0 signature (4 bytes) + Machine field (2 bytes)
        machine = struct.unpack_from("<H", data, e_lfanew + 4)[0]
        arch_map = {
            0x014C: "x86 (32-bit)",
            0x8664: "x86-64 (64-bit)",
            0x01C4: "ARM (Thumb-2)",
            0xAA64: "ARM64 (64-bit)",
            0x0200: "IA-64 (Itanium)",
        }
        return arch_map.get(machine, f"unknown (0x{machine:04X})")
    except Exception:
        return "unknown"


# ---------------------------------------------------------------------------
# String extraction
# ---------------------------------------------------------------------------

def extract_ascii_strings(
    data: bytes,
    min_length: int = 6,
    max_count: int = 500,
) -> List[Tuple[int, str]]:
    """
    Extract printable ASCII strings from binary data.

    Args:
        data: Raw binary data.
        min_length: Minimum string length to include.
        max_count: Maximum number of strings to return.

    Returns:
        List of (offset, string) tuples.
    """
    pattern = re.compile(rb"[\x20-\x7e]{" + str(min_length).encode() + rb",}")
    results = []
    for m in pattern.finditer(data):
        if len(results) >= max_count:
            break
        results.append((m.start(), m.group().decode("ascii")))
    return results


def extract_unicode_strings(
    data: bytes,
    min_length: int = 6,
    max_count: int = 200,
) -> List[Tuple[int, str]]:
    """
    Extract UTF-16LE (wide) strings from binary data.

    Args:
        data: Raw binary data.
        min_length: Minimum character count.
        max_count: Maximum number of strings to return.

    Returns:
        List of (offset, string) tuples.
    """
    # UTF-16LE: each ASCII char is followed by \x00
    pattern = re.compile(
        b"(?:[\x20-\x7e]\x00){" + str(min_length).encode() + b",}"
    )
    results = []
    for m in pattern.finditer(data):
        if len(results) >= max_count:
            break
        try:
            text = m.group().decode("utf-16-le")
            results.append((m.start(), text))
        except Exception:
            pass
    return results


# ---------------------------------------------------------------------------
# Interesting string filtering
# ---------------------------------------------------------------------------

# Common benign strings to filter out during rule generation
_BENIGN_STRINGS_LOWER = frozenset([
    "microsoft", "windows", "program files", "system32", "kernel32.dll",
    "ntdll.dll", "user32.dll", "advapi32.dll", "msvcrt.dll",
    "this program cannot be run in dos mode",
    "rich", ".rdata", ".text", ".data", ".rsrc",
    "runtime library", "visual c++",
    "getprocaddress", "loadlibrary",
    "invalid parameter", "not enough memory",
    "getlasterror",
])


def filter_interesting_strings(
    strings: List[Tuple[int, str]],
    min_score: int = 2,
) -> List[Tuple[int, str, int]]:
    """
    Score and filter strings for inclusion in auto-generated YARA rules.

    Scoring:
    +3: Contains IP address or URL pattern
    +3: Looks like a file path
    +2: Contains suspicious keywords
    +1: Not a common library string
    -2: Common benign library string

    Returns:
        List of (offset, string, score) sorted by score descending.
    """
    suspicious_keywords = {
        "passwd", "password", "login", "username", "admin", "token",
        "secret", "key", "crypt", "encrypt", "decrypt", "exec", "shell",
        "cmd", "payload", "inject", "hook", "debug", "virtual", "alloc",
        "exploit", "overflow", "shellcode", "malware", "backdoor", "rat",
        "keylog", "download", "upload", "connect", "socket", "http", "ftp",
        "smtp", "onion", "tor", "proxy", "bypass", "disable", "delete",
    }

    scored = []
    for offset, s in strings:
        score = 0
        s_lower = s.lower()

        # Check against known benign strings
        if any(b in s_lower for b in _BENIGN_STRINGS_LOWER):
            score -= 2

        # IP address pattern
        if re.search(r"\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b", s):
            score += 3

        # URL pattern
        if re.search(r"https?://|ftp://", s, re.IGNORECASE):
            score += 3

        # File path pattern
        if re.search(r"[C-Z]:\\|/etc/|/tmp/|/var/|/usr/", s):
            score += 2

        # Registry path
        if re.search(r"HKLM|HKCU|HKEY_", s, re.IGNORECASE):
            score += 2

        # Suspicious keywords
        if any(kw in s_lower for kw in suspicious_keywords):
            score += 2

        # Long strings are often more unique
        if len(s) > 30:
            score += 1

        if score >= min_score:
            scored.append((offset, s, score))

    return sorted(scored, key=lambda x: x[2], reverse=True)


# ---------------------------------------------------------------------------
# Hex pattern extraction
# ---------------------------------------------------------------------------

def extract_hex_patterns(
    data: bytes,
    pattern_length: int = 16,
    max_patterns: int = 10,
) -> List[Tuple[int, str]]:
    """
    Extract interesting byte sequences suitable for hex YARA strings.

    Focuses on file header, high-entropy regions, and unusual byte sequences.

    Returns:
        List of (offset, hex_string) tuples.
    """
    patterns = []

    # Always include file header (first 16 bytes)
    if len(data) >= pattern_length:
        header = data[:pattern_length]
        patterns.append((0, _bytes_to_yara_hex(header)))

    # Sliding window: find regions with interesting entropy
    window_size = 64
    step = 256

    for offset in range(16, min(len(data) - window_size, 4096), step):
        window = data[offset:offset + window_size]
        ent = calculate_entropy(window)

        # Interesting entropy range: not too uniform, not too high
        if 3.5 < ent < 7.0:
            # Extract a representative chunk
            chunk = data[offset:offset + pattern_length]
            # Skip if mostly null bytes
            if chunk.count(0) < pattern_length * 0.5:
                patterns.append((offset, _bytes_to_yara_hex(chunk)))
                if len(patterns) >= max_patterns:
                    break

    return patterns[:max_patterns]


def _bytes_to_yara_hex(data: bytes) -> str:
    """Convert bytes to YARA hex string format: { 4D 5A 90 00 ?? 00 }"""
    parts = []
    for b in data:
        parts.append(f"{b:02X}")
    return "{ " + " ".join(parts) + " }"


# ---------------------------------------------------------------------------
# File size utilities
# ---------------------------------------------------------------------------

def format_file_size(size_bytes: int) -> str:
    """Format a byte count as a human-readable size string."""
    if size_bytes < 1024:
        return f"{size_bytes} B"
    elif size_bytes < 1024 * 1024:
        return f"{size_bytes / 1024:.1f} KB"
    elif size_bytes < 1024 * 1024 * 1024:
        return f"{size_bytes / (1024 * 1024):.1f} MB"
    else:
        return f"{size_bytes / (1024 * 1024 * 1024):.1f} GB"


def now_iso() -> str:
    """Return current UTC time in ISO 8601 format."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def now_date() -> str:
    """Return current date as YYYY-MM-DD."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%d")
