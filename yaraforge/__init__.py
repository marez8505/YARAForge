"""
YARAForge — Custom YARA Rule Collection and File Scanner for Malware Detection

A comprehensive toolkit demonstrating deep understanding of:
- YARA rule specification and parsing
- Static malware analysis
- Indicator of Compromise (IOC) detection
- File entropy and binary analysis
- Forensic reporting

Author: Edward Marez (marez8505)
License: MIT
"""

__version__ = "1.0.0"
__author__ = "Edward Marez"
__email__ = "marez8505@github"
__license__ = "MIT"

from .scanner import Scanner, ScanConfig, ScanResult
from .rule_generator import RuleGenerator
from .rule_validator import RuleValidator, ValidationResult
from .report_generator import ReportGenerator

__all__ = [
    "Scanner",
    "ScanConfig",
    "ScanResult",
    "RuleGenerator",
    "RuleValidator",
    "ValidationResult",
    "ReportGenerator",
]
