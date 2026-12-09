"""Go vulnerability detection rules."""
from __future__ import annotations

import re

from ..base import Rule


RULES: list[Rule] = [
    # template.Execute with user input
    Rule(
        lang="go",
        pattern=re.compile(r"template\.(Execute|ExecuteTemplate)\s*\("),
        category="XSS via text/template Execute",
        cwe="CWE-79",
        severity="HIGH",
        confidence="MEDIUM",
        max_hits_per_file=3,
    ),
    # SQL string concatenation
    Rule(
        lang="go",
        pattern=re.compile(r"(?:db\.(Query|Exec)|sql\.(Query|Exec))\s*\([^)]*\+\s*"),
        category="SQL Injection via String Concatenation",
        cwe="CWE-89",
        severity="CRITICAL",
        confidence="HIGH",
        max_hits_per_file=3,
    ),
    # fmt.Sprintf for SQL
    Rule(
        lang="go",
        pattern=re.compile(r"fmt\.Sprintf\s*\([^)]*(?:SELECT|INSERT|UPDATE|DELETE).*%"),
        category="SQL Injection via fmt.Sprintf",
        cwe="CWE-89",
        severity="CRITICAL",
        confidence="HIGH",
        max_hits_per_file=3,
    ),
    # os/exec with sh -c
    Rule(
        lang="go",
        pattern=re.compile(r"exec\.Command\s*\(\s*[\"']sh[\"']\s*,\s*[\"']-c[\"']"),
        category="Command Injection via sh -c",
        cwe="CWE-78",
        severity="CRITICAL",
        confidence="HIGH",
        max_hits_per_file=3,
    ),
    # InsecureSkipVerify
    Rule(
        lang="go",
        pattern=re.compile(r"InsecureSkipVerify\s*:\s*true"),
        category="TLS Verification Disabled",
        cwe="CWE-295",
        severity="HIGH",
        confidence="HIGH",
        max_hits_per_file=3,
    ),
    # Hardcoded secrets
    Rule(
        lang="go",
        pattern=re.compile(
            r"(?i)(?:password|secret|api[_-]?key|token|passwd)\s*[:=]\s*[\"'][^\"']{8,}[\"']"
        ),
        category="Hardcoded Credential",
        cwe="CWE-798",
        severity="HIGH",
        confidence="HIGH",
        max_hits_per_file=3,
    ),
    # crypto/md5 or crypto/sha1 for passwords
    Rule(
        lang="go",
        pattern=re.compile(r"(?:md5|sha1)\.New\s*\("),
        category="Weak Hash for Password Storage",
        cwe="CWE-328",
        severity="HIGH",
        confidence="HIGH",
        max_hits_per_file=2,
    ),
    # reflect for deserialization
    Rule(
        lang="go",
        pattern=re.compile(r"reflect\.(Unmarshal|ValueOf)\s*\("),
        category="Insecure Deserialization via reflect",
        cwe="CWE-502",
        severity="HIGH",
        confidence="MEDIUM",
        max_hits_per_file=2,
    ),
    # xml.Decoder with external entities
    Rule(
        lang="go",
        pattern=re.compile(r"xml\.Decoder\s*\{[^}]*Entity\s*:"),
        category="XXE via xml.Decoder",
        cwe="CWE-611",
        severity="CRITICAL",
        confidence="MEDIUM",
        max_hits_per_file=2,
    ),
]