"""Rule definitions and base detector for deterministic vulnerability detection."""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


@dataclass(frozen=True)
class Rule:
    """A single deterministic detection rule.

    Attributes:
        lang: Language or 'generic' this rule applies to.
        pattern: Compiled regex pattern to match.
        category: Human-readable vulnerability category.
        cwe: Canonical CWE identifier (e.g., 'CWE-89').
        severity: Finding severity (CRITICAL, HIGH, MEDIUM, LOW, INFO).
        confidence: Detection confidence (HIGH, MEDIUM, LOW).
        negative: Optional regex that, if matched, suppresses the finding (for false positive reduction).
        requires: Optional regex that must also be present in the file for the rule to fire.
        max_hits_per_file: Maximum findings this rule can produce per file (default 3).
    """
    lang: str
    pattern: re.Pattern
    category: str
    cwe: str
    severity: str
    confidence: str
    negative: re.Pattern | None = None
    requires: re.Pattern | None = None
    max_hits_per_file: int = 3


@dataclass(frozen=True)
class Finding:
    """A deterministic rule match."""
    rule: Rule
    file: str
    line_start: int
    line_end: int
    evidence: str


class RuleDetector:
    """Applies a set of rules to source files."""

    def __init__(self, rules: list[Rule]):
        self.rules = rules
        # Group by language for efficient filtering
        self._by_lang: dict[str, list[Rule]] = {}
        for rule in rules:
            self._by_lang.setdefault(rule.lang, []).append(rule)

    def scan_file(self, file_path: Path, content: str, rel_path: str | None = None) -> list[Finding]:
        """Scan a single file with rules matching its language.

        Args:
            file_path: Absolute path to the file (used for language detection).
            content: File content to scan.
            rel_path: Optional repository-relative path to use in findings.
        """
        lang = self._detect_language(file_path)
        applicable = self._by_lang.get(lang, []) + self._by_lang.get("generic", [])
        if not applicable:
            return []

        findings: list[Finding] = []
        lines = content.splitlines()
        hits_per_rule: dict[str, int] = {}
        output_path = rel_path or str(file_path)

        for i, line in enumerate(lines):
            line_num = i + 1
            for rule in applicable:
                key = f"{rule.cwe}:{rule.category}"
                if hits_per_rule.get(key, 0) >= rule.max_hits_per_file:
                    continue
                if not rule.pattern.search(line):
                    continue
                if rule.negative and rule.negative.search(line):
                    continue
                if rule.requires and not rule.requires.search(content):
                    continue

                findings.append(Finding(
                    rule=rule,
                    file=output_path,
                    line_start=line_num,
                    line_end=line_num,
                    evidence=line.strip()[:1500],
                ))
                hits_per_rule[key] = hits_per_rule.get(key, 0) + 1

        return findings

    def scan_files(self, files: list[Path], read_func) -> list[Finding]:
        """Scan multiple files using a read function."""
        all_findings: list[Finding] = []
        for file_path in files:
            try:
                data = read_func(file_path)
                content = data.get("content", "")
                all_findings.extend(self.scan_file(file_path, content))
            except Exception:
                continue
        return all_findings

    def _detect_language(self, file_path: Path) -> str:
        """Detect language from file extension."""
        suffix = file_path.suffix.lower()
        name = file_path.name.lower()

        # Special filenames
        if name in {"dockerfile", "makefile", "jenkinsfile"}:
            return "generic"
        if name in {"pom.xml", "build.gradle"}:
            return "java"
        if name in {"package.json", "requirements.txt", "go.mod", "cargo.toml"}:
            return "generic"

        # Extension mapping
        ext_map = {
            ".java": "java",
            ".py": "python",
            ".js": "javascript",
            ".jsx": "javascript",
            ".ts": "javascript",
            ".tsx": "javascript",
            ".go": "go",
            ".cs": "csharp",
            ".cpp": "cpp",
            ".c": "c",
            ".h": "c",
            ".hpp": "cpp",
            ".rb": "ruby",
            ".php": "php",
            ".rs": "rust",
            ".kt": "kotlin",
            ".scala": "scala",
            ".swift": "swift",
            ".sql": "sql",
            ".sh": "shell",
            ".bash": "shell",
            ".yaml": "yaml",
            ".yml": "yaml",
            ".json": "json",
            ".xml": "xml",
            ".html": "html",
            ".vue": "javascript",
            ".tf": "terraform",
        }
        return ext_map.get(suffix, "generic")


def build_all_rules() -> list[Rule]:
    """Build the complete rule set from all language packs."""
    from .languages import java, python, javascript, go, csharp, generic
    all_rules = []
    all_rules.extend(java.RULES)
    all_rules.extend(python.RULES)
    all_rules.extend(javascript.RULES)
    all_rules.extend(go.RULES)
    all_rules.extend(csharp.RULES)
    all_rules.extend(generic.RULES)
    return all_rules


# Global detector instance
_DETECTOR: RuleDetector | None = None


def get_detector() -> RuleDetector:
    """Get or create the global rule detector."""
    global _DETECTOR
    if _DETECTOR is None:
        _DETECTOR = RuleDetector(build_all_rules())
    return _DETECTOR