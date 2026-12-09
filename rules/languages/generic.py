"""Generic/language-agnostic vulnerability detection rules."""
from __future__ import annotations

import re

from ..base import Rule


RULES: list[Rule] = [
    # Path traversal
    Rule(
        lang="generic",
        pattern=re.compile(r"(?:\.\./|\.\.\\)"),
        category="Path Traversal",
        cwe="CWE-22",
        severity="HIGH",
        confidence="HIGH",
        max_hits_per_file=3,
    ),
    # SSRF - internal HTTP requests
    Rule(
        lang="generic",
        pattern=re.compile(
            r"(?i)https?://(?:localhost|127\.0\.0\.1|10\.\d+\.\d+\.\d+|172\.(?:1[6-9]|2[0-9]|3[0-1])\.\d+\.\d+|192\.168\.\d+\.\d+)"
        ),
        category="SSRF to Internal Address",
        cwe="CWE-918",
        severity="HIGH",
        confidence="MEDIUM",
        max_hits_per_file=3,
    ),
    # Weak crypto - MD5
    Rule(
        lang="generic",
        pattern=re.compile(r"(?i)\bmd5\b"),
        category="Weak Cryptographic Hash (MD5)",
        cwe="CWE-327",
        severity="MEDIUM",
        confidence="MEDIUM",
        negative=re.compile(r"(?i)checksum|integrity|etag|fingerprint"),  # legitimate non-crypto uses
        max_hits_per_file=3,
    ),
    # Weak crypto - SHA1
    Rule(
        lang="generic",
        pattern=re.compile(r"(?i)\bsha1\b"),
        category="Weak Cryptographic Hash (SHA1)",
        cwe="CWE-327",
        severity="MEDIUM",
        confidence="MEDIUM",
        negative=re.compile(r"(?i)checksum|integrity|etag|fingerprint|git"),
        max_hits_per_file=3,
    ),
    # Disabled TLS verification
    Rule(
        lang="generic",
        pattern=re.compile(r"(?i)verify\s*=\s*false|verify_ssl\s*=\s*false"),
        category="TLS Verification Disabled",
        cwe="CWE-295",
        severity="HIGH",
        confidence="HIGH",
        max_hits_per_file=3,
    ),
    # Hardcoded secrets (generic)
    Rule(
        lang="generic",
        pattern=re.compile(
            r"(?i)(?:password|secret|api[_-]?key|token|passwd|access[_-]?key)\s*[:=]\s*[\"'][^\"']{8,}[\"']"
        ),
        category="Hardcoded Credential",
        cwe="CWE-798",
        severity="HIGH",
        confidence="HIGH",
        max_hits_per_file=5,
    ),
    # Private keys in source
    Rule(
        lang="generic",
        pattern=re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
        category="Private Key in Source",
        cwe="CWE-798",
        severity="CRITICAL",
        confidence="HIGH",
        max_hits_per_file=2,
    ),
    # AWS access keys
    Rule(
        lang="generic",
        pattern=re.compile(r"AKIA[0-9A-Z]{16}"),
        category="AWS Access Key in Source",
        cwe="CWE-798",
        severity="CRITICAL",
        confidence="HIGH",
        max_hits_per_file=2,
    ),
    # Generic SQL injection patterns
    Rule(
        lang="generic",
        pattern=re.compile(
            r"(?i)(?:SELECT|INSERT|UPDATE|DELETE|WHERE|FROM|JDBC).*[\+\|]{1,2}\s*\w+"
        ),
        category="SQL Injection via Concatenation",
        cwe="CWE-89",
        severity="CRITICAL",
        confidence="MEDIUM",
        max_hits_per_file=3,
    ),
    # Insecure random
    Rule(
        lang="generic",
        pattern=re.compile(r"(?i)(?:math\.random|java\.util\.random|random\.random|rand\(\))"),
        category="Weak Pseudo-Random Number Generator",
        cwe="CWE-338",
        severity="MEDIUM",
        confidence="MEDIUM",
        max_hits_per_file=3,
    ),
]