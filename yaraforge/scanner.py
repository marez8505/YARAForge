"""
scanner.py — Orchestrates file and directory scanning against YARA rules.

Provides:
- Load rules from files or directories
- Scan single files or recursively scan directories
- Filter by file extension, size, and rule tags
- Progress reporting
- Aggregated results
"""

import os
import time
from dataclasses import dataclass, field
from typing import Callable, Dict, List, Optional, Set, Tuple

from .engine.rule_parser import RuleParser, YARASyntaxError
from .engine.rule_compiler import RuleCompiler, CompiledRule
from .engine.matcher import Matcher, RuleMatch, FileMetadata


# ---------------------------------------------------------------------------
# Scan configuration
# ---------------------------------------------------------------------------

@dataclass
class ScanConfig:
    """Configuration for a scan operation."""

    # File size limits
    max_file_size: int = 50 * 1024 * 1024   # 50 MB

    # Extensions to skip (lowercase, with dot)
    skip_extensions: Set[str] = field(default_factory=lambda: {
        ".jpg", ".jpeg", ".png", ".gif", ".bmp", ".tiff",
        ".mp3", ".mp4", ".avi", ".mkv", ".wav", ".flac",
        ".zip", ".tar", ".gz", ".bz2", ".7z", ".rar",
        ".iso", ".img", ".vmdk",
    })

    # Only scan these extensions (empty = scan all)
    include_extensions: Set[str] = field(default_factory=set)

    # Rule tag filtering (empty = scan all tags)
    include_tags: Set[str] = field(default_factory=set)
    exclude_tags: Set[str] = field(default_factory=set)

    # Recursion
    recursive: bool = False

    # Max files to scan
    max_files: Optional[int] = None

    # Follow symlinks
    follow_symlinks: bool = False


@dataclass
class ScanProgress:
    """Live progress tracking during a scan."""
    files_total: int = 0
    files_scanned: int = 0
    files_skipped: int = 0
    files_errored: int = 0
    matches_found: int = 0
    start_time: float = field(default_factory=time.time)

    def elapsed_seconds(self) -> float:
        return time.time() - self.start_time

    def files_per_second(self) -> float:
        elapsed = self.elapsed_seconds()
        if elapsed < 0.001:
            return 0.0
        return self.files_scanned / elapsed


@dataclass
class ScanResult:
    """Complete results from a scan operation."""
    rules_loaded: int = 0
    files_scanned: int = 0
    files_skipped: int = 0
    files_errored: int = 0
    matches: List[RuleMatch] = field(default_factory=list)
    file_metadata: Dict[str, FileMetadata] = field(default_factory=dict)
    scan_time_seconds: float = 0.0
    errors: List[str] = field(default_factory=list)

    @property
    def total_matches(self) -> int:
        return len(self.matches)

    @property
    def matched_files(self) -> Set[str]:
        return {m.file_path for m in self.matches}

    def matches_by_severity(self) -> Dict[str, List[RuleMatch]]:
        """Group matches by severity level."""
        by_severity: Dict[str, List[RuleMatch]] = {}
        for match in self.matches:
            by_severity.setdefault(match.severity, []).append(match)
        return by_severity

    def matches_by_rule(self) -> Dict[str, List[RuleMatch]]:
        """Group matches by rule name."""
        by_rule: Dict[str, List[RuleMatch]] = {}
        for match in self.matches:
            by_rule.setdefault(match.rule_name, []).append(match)
        return by_rule

    def summary(self) -> str:
        lines = [
            "Scan Summary:",
            f"  Rules loaded:   {self.rules_loaded}",
            f"  Files scanned:  {self.files_scanned}",
            f"  Files skipped:  {self.files_skipped}",
            f"  Errors:         {self.files_errored}",
            f"  Total matches:  {self.total_matches}",
            f"  Matched files:  {len(self.matched_files)}",
            f"  Scan time:      {self.scan_time_seconds:.2f}s",
        ]
        if self.matches:
            by_sev = self.matches_by_severity()
            lines.append("  By severity:")
            for sev in ["critical", "high", "medium", "low", "unknown"]:
                count = len(by_sev.get(sev, []))
                if count:
                    lines.append(f"    {sev.upper():10} {count}")
        return "\n".join(lines)


# ---------------------------------------------------------------------------
# Scanner
# ---------------------------------------------------------------------------

class Scanner:
    """
    Orchestrates YARA rule loading and file scanning.

    Usage:
        scanner = Scanner()
        scanner.load_rules("./rules/")
        result = scanner.scan("./evidence/", recursive=True)
    """

    def __init__(self, config: Optional[ScanConfig] = None):
        self.config = config or ScanConfig()
        self._compiled_rules: List[CompiledRule] = []
        self._parser = RuleParser()
        self._compiler = RuleCompiler()
        self._matcher = Matcher()
        self._rule_files_loaded: List[str] = []

    # ------------------------------------------------------------------
    # Rule loading
    # ------------------------------------------------------------------

    def load_rules(
        self,
        path: str,
        recursive: bool = True,
    ) -> int:
        """
        Load YARA rules from a file or directory.

        Args:
            path: Path to a .yar file or directory containing .yar files.
            recursive: If True, recursively search directories.

        Returns:
            Number of rules loaded.
        """
        rule_files = self._collect_rule_files(path, recursive)
        loaded_before = len(self._compiled_rules)

        for rule_file in rule_files:
            self._load_rule_file(rule_file)

        return len(self._compiled_rules) - loaded_before

    def _collect_rule_files(self, path: str, recursive: bool) -> List[str]:
        """Collect .yar/.yara files from a path."""
        if os.path.isfile(path):
            return [path]

        if not os.path.isdir(path):
            raise FileNotFoundError(f"Path not found: {path!r}")

        result = []
        for dirpath, dirs, files in os.walk(path):
            for fname in sorted(files):
                if fname.endswith((".yar", ".yara", ".rules")):
                    result.append(os.path.join(dirpath, fname))
            if not recursive:
                break  # Don't recurse into subdirectories

        return result

    def _load_rule_file(self, filepath: str) -> None:
        """Parse and compile rules from a single file."""
        try:
            rules = self._parser.parse_file(filepath)
            compiled = self._compiler.compile_rules(rules)

            # Apply tag filters
            if self.config.include_tags:
                compiled = [
                    r for r in compiled
                    if any(t in self.config.include_tags for t in r.tags)
                ]
            if self.config.exclude_tags:
                compiled = [
                    r for r in compiled
                    if not any(t in self.config.exclude_tags for t in r.tags)
                ]

            self._compiled_rules.extend(compiled)
            self._rule_files_loaded.append(filepath)

        except YARASyntaxError as e:
            print(f"[!] Syntax error in {filepath}: {e}")
        except Exception as e:
            print(f"[!] Error loading {filepath}: {e}")

    def clear_rules(self) -> None:
        """Clear all loaded rules."""
        self._compiled_rules = []
        self._rule_files_loaded = []

    @property
    def rule_count(self) -> int:
        """Number of compiled rules currently loaded."""
        return len(self._compiled_rules)

    # ------------------------------------------------------------------
    # Scanning
    # ------------------------------------------------------------------

    def scan(
        self,
        target: str,
        recursive: bool = False,
        progress_callback: Optional[Callable[[ScanProgress], None]] = None,
    ) -> ScanResult:
        """
        Scan a file or directory.

        Args:
            target: Path to file or directory to scan.
            recursive: Scan subdirectories recursively.
            progress_callback: Optional callback called after each file.

        Returns:
            ScanResult with all matches and statistics.
        """
        start_time = time.time()
        result = ScanResult(rules_loaded=self.rule_count)
        progress = ScanProgress()

        if not self._compiled_rules:
            print("[!] No rules loaded. Call load_rules() first.")
            return result

        # Collect files to scan
        files = self._collect_files(target, recursive)
        progress.files_total = len(files)

        for filepath in files:
            if self.config.max_files and progress.files_scanned >= self.config.max_files:
                break

            # Apply extension filter
            if not self._should_scan_file(filepath):
                progress.files_skipped += 1
                result.files_skipped += 1
                continue

            # Scan the file
            try:
                matches, metadata = self._matcher.scan_file(
                    filepath,
                    self._compiled_rules,
                    max_size=self.config.max_file_size,
                )
                result.matches.extend(matches)
                result.file_metadata[filepath] = metadata
                progress.matches_found += len(matches)
                progress.files_scanned += 1
                result.files_scanned += 1

            except IOError as e:
                result.errors.append(f"{filepath}: {e}")
                progress.files_errored += 1
                result.files_errored += 1
            except Exception as e:
                result.errors.append(f"{filepath}: Unexpected error: {e}")
                progress.files_errored += 1
                result.files_errored += 1

            if progress_callback:
                progress_callback(progress)

        result.scan_time_seconds = time.time() - start_time
        return result

    def scan_bytes(
        self,
        data: bytes,
        label: str = "<bytes>",
    ) -> List[RuleMatch]:
        """Scan raw bytes against loaded rules."""
        if not self._compiled_rules:
            return []
        return self._matcher.scan_bytes(data, self._compiled_rules, label=label)

    def _collect_files(self, path: str, recursive: bool) -> List[str]:
        """Collect all files to scan from a path."""
        if os.path.isfile(path):
            return [path]

        if not os.path.isdir(path):
            raise FileNotFoundError(f"Target not found: {path!r}")

        files = []
        for dirpath, dirs, filenames in os.walk(path, followlinks=self.config.follow_symlinks):
            for fname in sorted(filenames):
                files.append(os.path.join(dirpath, fname))
            if not recursive:
                break

        return files

    def _should_scan_file(self, filepath: str) -> bool:
        """Check if a file should be scanned based on filters."""
        _, ext = os.path.splitext(filepath.lower())

        # Skip by extension
        if ext in self.config.skip_extensions:
            return False

        # Include filter (whitelist)
        if self.config.include_extensions and ext not in self.config.include_extensions:
            return False

        # Check file size
        try:
            size = os.path.getsize(filepath)
            if size > self.config.max_file_size:
                return False
            if size == 0:
                return False  # Skip empty files
        except OSError:
            return False

        return True

    def list_rules(self) -> List[Dict]:
        """Return a list of all loaded rules with their metadata."""
        return [
            {
                "name": r.name,
                "tags": r.tags,
                "severity": r.severity,
                "description": r.description,
                "author": r.author,
                "source": r.source_file or "",
                "strings_count": len(r.compiled_strings),
                "mitre_attack": r.meta.get("mitre_attack", ""),
            }
            for r in self._compiled_rules
        ]
