"""C# vulnerability detection rules."""
from __future__ import annotations

import re

from ..base import Rule


RULES: list[Rule] = [
    # SqlCommand with string concatenation
    Rule(
        lang="csharp",
        pattern=re.compile(r"SqlCommand\s*\(\s*[^)]*\+"),
        category="SQL Injection via SqlCommand Concatenation",
        cwe="CWE-89",
        severity="CRITICAL",
        confidence="HIGH",
        max_hits_per_file=3,
    ),
    # String interpolation in SQL
    Rule(
        lang="csharp",
        pattern=re.compile(r"\$\s*[\"'](?:SELECT|INSERT|UPDATE|DELETE)"),
        category="SQL Injection via String Interpolation",
        cwe="CWE-89",
        severity="CRITICAL",
        confidence="HIGH",
        max_hits_per_file=3,
    ),
    # XmlDocument with XmlResolver
    Rule(
        lang="csharp",
        pattern=re.compile(r"XmlDocument\s*\{[^}]*XmlResolver\s*="),
        category="XXE via XmlDocument XmlResolver",
        cwe="CWE-611",
        severity="CRITICAL",
        confidence="MEDIUM",
        max_hits_per_file=2,
    ),
    # XmlReaderSettings with DtdProcessing
    Rule(
        lang="csharp",
        pattern=re.compile(r"DtdProcessing\s*=\s*DtdProcessing\.Parse"),
        category="XXE via XmlReaderSettings DtdProcessing",
        cwe="CWE-611",
        severity="CRITICAL",
        confidence="MEDIUM",
        max_hits_per_file=2,
    ),
    # BinaryFormatter deserialization
    Rule(
        lang="csharp",
        pattern=re.compile(r"BinaryFormatter\s*\("),
        category="Insecure Deserialization via BinaryFormatter",
        cwe="CWE-502",
        severity="CRITICAL",
        confidence="HIGH",
        max_hits_per_file=3,
    ),
    # Random for security tokens
    Rule(
        lang="csharp",
        pattern=re.compile(r"new\s+Random\s*\(\s*\)"),
        category="Weak PRNG via Random",
        cwe="CWE-338",
        severity="MEDIUM",
        confidence="HIGH",
        max_hits_per_file=3,
    ),
    # Hardcoded secrets
    Rule(
        lang="csharp",
        pattern=re.compile(
            r"(?i)(?:password|secret|api[_-]?key|token|passwd)\s*=\s*[\"'][^\"']{8,}[\"']"
        ),
        category="Hardcoded Credential",
        cwe="CWE-798",
        severity="HIGH",
        confidence="HIGH",
        max_hits_per_file=3,
    ),
    # Missing [Authorize] on controller
    Rule(
        lang="csharp",
        pattern=re.compile(r"public\s+class\s+\w+Controller\s*:\s*ControllerBase\s*\{"),
        category="Controller Missing Authorization",
        cwe="CWE-862",
        severity="MEDIUM",
        confidence="LOW",
        requires=re.compile(r"\[Authorize\]"),
        negative=re.compile(r"\[Authorize\]"),
        max_hits_per_file=2,
    ),
    # DisableRequestSizeLimit
    Rule(
        lang="csharp",
        pattern=re.compile(r"\[DisableRequestSizeLimit\]"),
        category="Request Size Limit Disabled",
        cwe="CWE-770",
        severity="MEDIUM",
        confidence="MEDIUM",
        max_hits_per_file=2,
    ),
    # ValidateAntiForgeryToken missing on POST
    Rule(
        lang="csharp",
        pattern=re.compile(r"\[HttpPost\](?!\s*\[ValidateAntiForgeryToken\])"),
        category="CSRF Protection Missing on POST",
        cwe="CWE-352",
        severity="HIGH",
        confidence="MEDIUM",
        max_hits_per_file=3,
    ),
]