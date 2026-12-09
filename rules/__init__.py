"""Rules package for deterministic vulnerability detection.

This package provides:
- Typed Rule definitions with language grouping
- CWE catalog validation
- A RuleDetector for scanning files
- Language-specific rule packs (Java, Python, JavaScript, Go, C#, Generic)

Usage:
    from SentriX.rules import get_detector, build_all_rules

    detector = get_detector()
    findings = detector.scan_file(Path("example.java"), source_code)
"""

from .base import Rule, Finding, RuleDetector, build_all_rules, get_detector
from .registry import (
    load_cwe_catalog,
    validate_cwe,
    get_cwe_info,
    validate_all_rules,
    get_unknown_cwes,
)

__all__ = [
    "Rule",
    "Finding",
    "RuleDetector",
    "build_all_rules",
    "get_detector",
    "load_cwe_catalog",
    "validate_cwe",
    "get_cwe_info",
    "validate_all_rules",
    "get_unknown_cwes",
]