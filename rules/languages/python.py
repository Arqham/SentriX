"""Python vulnerability detection rules."""
from __future__ import annotations

import re

from ..base import Rule


RULES: list[Rule] = [
    # eval() usage
    Rule(
        lang="python",
        pattern=re.compile(r"\beval\s*\("),
        category="Code Injection via eval()",
        cwe="CWE-95",
        severity="CRITICAL",
        confidence="HIGH",
        negative=re.compile(r"#\s*eval\s*\(|eval\s*\(\s*[\"']\s*[\"']\s*\)"),  # comments or empty eval
        max_hits_per_file=3,
    ),
    # exec() usage
    Rule(
        lang="python",
        pattern=re.compile(r"\bexec\s*\("),
        category="Code Injection via exec()",
        cwe="CWE-95",
        severity="CRITICAL",
        confidence="HIGH",
        negative=re.compile(r"#\s*exec\s*\("),
        max_hits_per_file=3,
    ),
    # pickle.load() - insecure deserialization
    Rule(
        lang="python",
        pattern=re.compile(r"pickle\.loads?\s*\("),
        category="Insecure Deserialization via pickle",
        cwe="CWE-502",
        severity="CRITICAL",
        confidence="HIGH",
        max_hits_per_file=3,
    ),
    # yaml.load() without SafeLoader
    Rule(
        lang="python",
        pattern=re.compile(r"yaml\.load\s*\("),
        category="Insecure YAML Deserialization",
        cwe="CWE-502",
        severity="HIGH",
        confidence="MEDIUM",
        negative=re.compile(r"yaml\.load\s*\([^)]*\bSafeLoader\b"),
        max_hits_per_file=3,
    ),
    # subprocess with shell=True
    Rule(
        lang="python",
        pattern=re.compile(r"subprocess\.(run|Popen|call)\s*\([^)]*shell\s*=\s*True"),
        category="Command Injection via shell=True",
        cwe="CWE-78",
        severity="CRITICAL",
        confidence="HIGH",
        max_hits_per_file=3,
    ),
    # os.system() with user input
    Rule(
        lang="python",
        pattern=re.compile(r"os\.system\s*\("),
        category="Command Injection via os.system",
        cwe="CWE-78",
        severity="CRITICAL",
        confidence="HIGH",
        max_hits_per_file=3,
    ),
    # render_template_string (Flask SSTI)
    Rule(
        lang="python",
        pattern=re.compile(r"render_template_string\s*\("),
        category="Server-Side Template Injection (Flask)",
        cwe="CWE-1336",
        severity="CRITICAL",
        confidence="HIGH",
        max_hits_per_file=3,
    ),
    # Django mark_safe / |safe filter
    Rule(
        lang="python",
        pattern=re.compile(r"mark_safe\s*\(|\|\s*safe\b"),
        category="XSS via Django mark_safe/|safe",
        cwe="CWE-79",
        severity="HIGH",
        confidence="MEDIUM",
        max_hits_per_file=3,
    ),
    # assert for authorization (removed in production)
    Rule(
        lang="python",
        pattern=re.compile(r"assert\s+.*(?:user|auth|perm|role)"),
        category="Authorization Check via assert (Removed in Production)",
        cwe="CWE-862",
        severity="HIGH",
        confidence="MEDIUM",
        max_hits_per_file=3,
    ),
    # Hardcoded secrets
    Rule(
        lang="python",
        pattern=re.compile(
            r"(?i)(?:password|secret|api[_-]?key|token|passwd)\s*=\s*[\"'][^\"']{8,}[\"']"
        ),
        category="Hardcoded Credential",
        cwe="CWE-798",
        severity="HIGH",
        confidence="HIGH",
        max_hits_per_file=3,
    ),
    # SQL injection via string formatting
    Rule(
        lang="python",
        pattern=re.compile(
            r"(?i)(?:execute|executemany|cursor)\s*\(\s*[f\"']"
        ),
        category="SQL Injection via f-string/format",
        cwe="CWE-89",
        severity="CRITICAL",
        confidence="HIGH",
        max_hits_per_file=3,
    ),
    # SQL injection via % formatting
    Rule(
        lang="python",
        pattern=re.compile(
            r"(?i)(?:execute|executemany|cursor)\s*\(\s*[\"'].*%.*[\"']"
        ),
        category="SQL Injection via % formatting",
        cwe="CWE-89",
        severity="CRITICAL",
        confidence="MEDIUM",
        max_hits_per_file=3,
    ),
    # verify=False in requests (TLS verification disabled)
    Rule(
        lang="python",
        pattern=re.compile(r"requests\.\w+\s*\([^)]*verify\s*=\s*False"),
        category="TLS Verification Disabled",
        cwe="CWE-295",
        severity="HIGH",
        confidence="HIGH",
        max_hits_per_file=3,
    ),
    # ssl._create_unverified_context
    Rule(
        lang="python",
        pattern=re.compile(r"ssl\._create_unverified_context"),
        category="TLS Verification Bypassed",
        cwe="CWE-295",
        severity="HIGH",
        confidence="HIGH",
        max_hits_per_file=2,
    ),
    # Pickle.loads from untrusted source
    Rule(
        lang="python",
        pattern=re.compile(r"pickle\.loads?\s*\(\s*(?:request|input|socket|network)"),
        category="Insecure Deserialization of Network Data",
        cwe="CWE-502",
        severity="CRITICAL",
        confidence="MEDIUM",
        max_hits_per_file=2,
    ),
]