"""Java vulnerability detection rules."""
from __future__ import annotations

import re

from ..base import Rule


RULES: list[Rule] = [
    # SQL Injection via string concatenation
    Rule(
        lang="java",
        pattern=re.compile(
            r"(?i)(?:\bselect\b|\binsert\b|\bupdate\b|\bdelete\b|\bwhere\b|\bfrom\b|\bjdbc\b)"
            r".*(?:[\"']\s*\+\s*\w+|\+\s*\w+\s*\+\s*[\"'])"
        ),
        category="SQL Injection via String Concatenation",
        cwe="CWE-89",
        severity="CRITICAL",
        confidence="HIGH",
        max_hits_per_file=5,
    ),
    # SQL Injection via data-access annotations
    Rule(
        lang="java",
        pattern=re.compile(r"@(?:Select|Insert|Update|Delete)\s*\("),
        category="SQL Injection via Data-Access Annotation",
        cwe="CWE-89",
        severity="CRITICAL",
        confidence="MEDIUM",
        max_hits_per_file=3,
    ),
    # Hardcoded credentials
    Rule(
        lang="java",
        pattern=re.compile(
            r"(?:bindPassword|password|secret|api[_-]?key|token|passwd|TEST_PASSWORD)\s*=\s*\"[^\"]+\"",
            re.IGNORECASE,
        ),
        category="Hardcoded Credential",
        cwe="CWE-798",
        severity="HIGH",
        confidence="HIGH",
        max_hits_per_file=3,
    ),
    # Missing authorization (permitAll)
    Rule(
        lang="java",
        pattern=re.compile(r"\.permitAll\(\)"),
        category="Missing Authorization",
        cwe="CWE-862",
        severity="HIGH",
        confidence="MEDIUM",
        max_hits_per_file=3,
    ),
    # XXE - XML External Entity
    Rule(
        lang="java",
        pattern=re.compile(
            r"DocumentBuilderFactory|disallow-doctype-decl|external-general-entities|"
            r"external-parameter-entities|setXIncludeAware\s*\(true\)|"
            r"FEATURE_SECURE_PROCESSING\s*,\s*false",
            re.IGNORECASE,
        ),
        category="XML External Entity (XXE)",
        cwe="CWE-611",
        severity="CRITICAL",
        confidence="HIGH",
        max_hits_per_file=3,
    ),
    # Insecure deserialization
    Rule(
        lang="java",
        pattern=re.compile(r"ObjectInputStream\s*\(|\.readObject\(\s*\)"),
        category="Insecure Deserialization",
        cwe="CWE-502",
        severity="CRITICAL",
        confidence="HIGH",
        max_hits_per_file=3,
    ),
    # LDAP Injection
    Rule(
        lang="java",
        pattern=re.compile(r"uid\s*=\s*[\"']\s*\+\s*\w+|\+\s*\w+\s*\+\s*[\"']\s*\)"),
        category="LDAP Injection",
        cwe="CWE-90",
        severity="HIGH",
        confidence="HIGH",
        max_hits_per_file=3,
    ),
    # Sensitive info in logs
    Rule(
        lang="java",
        pattern=re.compile(r"logger\.(?:debug|info|warn|error)\([^)]*password[^)]*\)", re.IGNORECASE),
        category="Sensitive Information in Logs",
        cwe="CWE-532",
        severity="MEDIUM",
        confidence="HIGH",
        max_hits_per_file=3,
    ),
    # Weak PRNG
    Rule(
        lang="java",
        pattern=re.compile(r"java\.util\.Random|new Random\(\s*\)|Math\.random\(\s*\)"),
        category="Weak Pseudo-Random Number Generator",
        cwe="CWE-330",
        severity="MEDIUM",
        confidence="HIGH",
        max_hits_per_file=3,
    ),
    # Reflected XSS
    Rule(
        lang="java",
        pattern=re.compile(r"\+\s*\w+\s*\+\s*[\"']?\s*</\w+>|<\w+[^>]*>[^<]*\+\s*\w+"),
        category="Reflected Cross-Site Scripting (XSS)",
        cwe="CWE-79",
        severity="HIGH",
        confidence="HIGH",
        max_hits_per_file=3,
    ),
    # Security misconfiguration - CORS
    Rule(
        lang="java",
        pattern=re.compile(r"allowedOrigins\s*\(\s*\"?\*\s*\"?\)|allowedOrigins.*\*"),
        category="CORS Misconfiguration (Wildcard Origin)",
        cwe="CWE-942",
        severity="MEDIUM",
        confidence="MEDIUM",
        max_hits_per_file=2,
    ),
    # CSRF disabled
    Rule(
        lang="java",
        pattern=re.compile(r"csrf\s*\(\s*\)\.disable\(\)|csrf\(\)\.disable"),
        category="CSRF Protection Disabled",
        cwe="CWE-352",
        severity="HIGH",
        confidence="MEDIUM",
        max_hits_per_file=2,
    ),
    # HTTP Basic auth
    Rule(
        lang="java",
        pattern=re.compile(r"httpBasic\s*\(\s*\)|BasicAuthenticationFilter"),
        category="HTTP Basic Authentication",
        cwe="CWE-521",
        severity="MEDIUM",
        confidence="MEDIUM",
        max_hits_per_file=2,
    ),
]