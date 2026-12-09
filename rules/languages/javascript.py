"""JavaScript/TypeScript vulnerability detection rules."""
from __future__ import annotations

import re

from ..base import Rule


RULES: list[Rule] = [
    # eval() usage
    Rule(
        lang="javascript",
        pattern=re.compile(r"\beval\s*\("),
        category="Code Injection via eval()",
        cwe="CWE-95",
        severity="CRITICAL",
        confidence="HIGH",
        max_hits_per_file=3,
    ),
    # new Function() constructor
    Rule(
        lang="javascript",
        pattern=re.compile(r"new\s+Function\s*\("),
        category="Code Injection via Function Constructor",
        cwe="CWE-95",
        severity="CRITICAL",
        confidence="HIGH",
        max_hits_per_file=3,
    ),
    # innerHTML assignment
    Rule(
        lang="javascript",
        pattern=re.compile(r"\.innerHTML\s*="),
        category="XSS via innerHTML",
        cwe="CWE-79",
        severity="HIGH",
        confidence="HIGH",
        max_hits_per_file=3,
    ),
    # dangerouslySetInnerHTML (React)
    Rule(
        lang="javascript",
        pattern=re.compile(r"dangerouslySetInnerHTML"),
        category="XSS via dangerouslySetInnerHTML",
        cwe="CWE-79",
        severity="HIGH",
        confidence="HIGH",
        max_hits_per_file=3,
    ),
    # document.write
    Rule(
        lang="javascript",
        pattern=re.compile(r"document\.write\s*\("),
        category="XSS via document.write",
        cwe="CWE-79",
        severity="HIGH",
        confidence="MEDIUM",
        max_hits_per_file=3,
    ),
    # child_process.exec with interpolation
    Rule(
        lang="javascript",
        pattern=re.compile(r"child_process\.exec\s*\([^)]*\$\{"),
        category="Command Injection via child_process.exec",
        cwe="CWE-78",
        severity="CRITICAL",
        confidence="HIGH",
        max_hits_per_file=3,
    ),
    # Prototype pollution via Object.assign
    Rule(
        lang="javascript",
        pattern=re.compile(r"Object\.assign\s*\(\s*\{\}\s*,\s*req\.(body|query|params)"),
        category="Prototype Pollution via Object.assign",
        cwe="CWE-1321",
        severity="HIGH",
        confidence="MEDIUM",
        max_hits_per_file=2,
    ),
    # JWT decode without verification
    Rule(
        lang="javascript",
        pattern=re.compile(r"jwt\.decode\s*\([^)]*\{[^}]*verify\s*:\s*false"),
        category="JWT Verification Disabled",
        cwe="CWE-347",
        severity="HIGH",
        confidence="HIGH",
        max_hits_per_file=2,
    ),
    # Hardcoded secrets
    Rule(
        lang="javascript",
        pattern=re.compile(
            r"(?i)(?:password|secret|api[_-]?key|token|passwd)\s*[:=]\s*[\"'][^\"']{8,}[\"']"
        ),
        category="Hardcoded Credential",
        cwe="CWE-798",
        severity="HIGH",
        confidence="HIGH",
        max_hits_per_file=3,
    ),
    # SQL injection via string concatenation
    Rule(
        lang="javascript",
        pattern=re.compile(
            r"(?i)(?:query|execute)\s*\(\s*[`\"'].*\$\{"
        ),
        category="SQL Injection via Template String",
        cwe="CWE-89",
        severity="CRITICAL",
        confidence="HIGH",
        max_hits_per_file=3,
    ),
    # CORS wildcard with credentials
    Rule(
        lang="javascript",
        pattern=re.compile(
            r"(?:origin|Access-Control-Allow-Origin)\s*:\s*[\"']\*[\"'].*credentials\s*:\s*true",
            re.IGNORECASE,
        ),
        category="CORS Wildcard with Credentials",
        cwe="CWE-942",
        severity="HIGH",
        confidence="MEDIUM",
        max_hits_per_file=2,
    ),
    # disable eval in CSP
    Rule(
        lang="javascript",
        pattern=re.compile(r"Content-Security-Policy.*'unsafe-eval'"),
        category="CSP Allows unsafe-eval",
        cwe="CWE-693",
        severity="MEDIUM",
        confidence="MEDIUM",
        max_hits_per_file=2,
    ),
    # WebSocket without origin check
    Rule(
        lang="javascript",
        pattern=re.compile(r"new\s+WebSocket\s*\([^)]*\)"),
        category="WebSocket Without Origin Validation",
        cwe="CWE-346",
        severity="MEDIUM",
        confidence="LOW",
        max_hits_per_file=2,
    ),
    # MD5/SHA1 for passwords
    Rule(
        lang="javascript",
        pattern=re.compile(r"crypto\.createHash\s*\(\s*[\"'](md5|sha1)[\"']"),
        category="Weak Hash for Password Storage",
        cwe="CWE-328",
        severity="HIGH",
        confidence="HIGH",
        max_hits_per_file=2,
    ),
]