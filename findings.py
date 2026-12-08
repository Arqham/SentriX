"""Finding identity, semantic de-duplication, CWE normalisation, noise filter."""
from __future__ import annotations

import re
from pathlib import PurePosixPath
from typing import Any

from .utils import _merge_unique_strings


def _finding_dedup_key(item: dict[str, Any]) -> tuple[str, Any, str]:
    """Findings at the same file+start line are the same issue, even if the
    model worded the title differently or only one copy carried a CWE."""
    file_path = str(item.get("file", "")).replace("\\", "/").strip()
    line_start = item.get("line_start")
    if line_start is not None and (not isinstance(line_start, int) or line_start < 1):
        line_start = None
    if line_start is not None:
        return (file_path, line_start, "")
    raw_cwe = item.get("cwe")
    cwe = str(raw_cwe).strip().upper() if isinstance(raw_cwe, str) and raw_cwe.strip() else ""
    if cwe:
        return (file_path, None, f"cwe:{cwe}")
    title_words = sorted(
        w for w in re.findall(r"[a-z0-9]+", str(item.get("title", "")).lower())
        if len(w) > 2
    )
    return (file_path, None, "title:" + " ".join(title_words[:6]))


# Semantic issue families. Two reports of the same weakness in the same file at
# overlapping/nearby lines are one finding, even when the model worded the title
# differently or reported a sub-range of the same method.
_FAMILY_PATTERNS: list[tuple[str, str]] = [
    (r"cross[- ]site scripting|\bxss\b", "xss"),
    (r"\bldap injection\b", "ldap-injection"),
    (r"\bsql injection\b|\bsqli\b", "sql-injection"),
    (r"command injection|\bos command\b", "command-injection"),
    (r"path traversal|directory traversal", "path-traversal"),
    (r"open redirect|unvalidated redirect", "open-redirect"),
    (r"log injection|log forging", "log-injection"),
    (r"deserializ", "deserialization"),
    (r"\bxxe\b|external entit", "xxe"),
    (r"\bssrf\b|server[- ]side request forgery", "ssrf"),
    (r"mass assignment", "mass-assignment"),
    (r"deprecated websecurityconfigureradapter", "deprecated-adapter"),
    (r"\bcsrf\b|cross[- ]site request forgery", "csrf"),
    (r"\bcors\b|cross[- ]origin resource sharing", "cors"),
    (r"security header", "security-headers"),
    (r"hardcoded|hard-coded", "hardcoded-secret"),
    (r"insecure direct object|\bidor\b|missing authoriz|broken access control|"
     r"role-based authoriz|no role|authorization check", "access-control"),
    (r"vulnerable depend|vulnerable and outdated|log4shell|outdated component|\blog4j\b",
     "vulnerable-component"),
    (r"\bmd5\b", "crypto-md5"),
    (r"\becb\b", "crypto-ecb"),
    (r"predictable|java\.util\.random", "crypto-random"),
    (r"trust[- ]all|certificate.*verif|hostname verif", "tls-validation"),
    (r"cleartext|sensitive data|information exposure|password exposed|"
     r"logging sensitive|sensitive.*logging", "info-exposure"),
]

_CWE_RE = re.compile(r"CWE[-_ ]?(\d{1,4})", re.IGNORECASE)
_RECON_RE = re.compile(
    r"entry point|controller advice|application entry|reconnaiss", re.IGNORECASE
)
# Meta-observations ("high-risk entry point requiring review", "unreviewed
# filter", "may introduce ...") are not evidence of a vulnerability. They are
# reconnaissance text that must never reach the finding list.
_SPECULATION_RE = re.compile(
    r"high[- ]risk .*entry point|entry point .*requir|unreviewed|"
    r"requires? (?:further |manual )?(?:review|inspection)|"
    r"may (?:introduce|contain)",
    re.IGNORECASE,
)


def _normalize_cwe(item: dict[str, Any]) -> str:
    """Return a canonical CWE-<n> string, recovering it from category/title/
    evidence when the model put it there instead of the dedicated field."""
    for key in ("cwe", "category", "title", "evidence", "description", "references"):
        raw = item.get(key)
        chunks = raw if isinstance(raw, list) else [raw]
        for chunk in chunks:
            text = str(chunk or "")
            match = _CWE_RE.search(text)
            if match:
                return f"CWE-{int(match.group(1))}"
            stripped = text.strip()
            if key == "cwe" and stripped.isdigit():
                return f"CWE-{int(stripped)}"
    return ""


def _finding_family(item: dict[str, Any]) -> str:
    text = " ".join(
        str(item.get(key) or "") for key in ("title", "category", "cwe")
    ).lower()
    for pattern, family in _FAMILY_PATTERNS:
        if re.search(pattern, text):
            return family
    cwe = _normalize_cwe(item)
    if cwe:
        return cwe.lower()
    words = sorted(
        w for w in re.findall(r"[a-z0-9]+", text)
        if len(w) > 2
    )
    return "title:" + " ".join(words[:6])


def _line_range(item: dict[str, Any]) -> tuple[int, int] | None:
    try:
        start = int(item.get("line_start"))
        end = int(item.get("line_end", start))
    except (TypeError, ValueError):
        return None
    if start < 1:
        return None
    return (start, max(start, end))


def _ranges_near(a: tuple[int, int], b: tuple[int, int], tolerance: int = 2) -> bool:
    if max(a[0], b[0]) <= min(a[1], b[1]):
        return True
    gap = b[0] - a[1] if b[0] > a[1] else a[0] - b[1]
    return gap <= tolerance


def _findings_equivalent(a: dict[str, Any], b: dict[str, Any]) -> bool:
    """Same weakness reported twice: same file, same semantic family, and the
    cited lines overlap or sit within a couple of lines of each other."""
    a_file = str(a.get("file", "")).replace("\\", "/").strip()
    b_file = str(b.get("file", "")).replace("\\", "/").strip()
    if not a_file or a_file != b_file:
        return False
    if _finding_family(a) != _finding_family(b):
        return False
    a_range, b_range = _line_range(a), _line_range(b)
    if a_range is None or b_range is None:
        return True
    return _ranges_near(a_range, b_range)


def _is_recon_observation(item: dict[str, Any]) -> bool:
    """Entry-point/inventory notes are useful reconnaissance but are not
    vulnerabilities; they must never inflate the finding counts. The same
    applies to speculative "requires review" meta-findings."""
    text = f"{item.get('title', '')} {item.get('category', '')}"
    if str(item.get("severity", "")).upper() == "INFO" and _RECON_RE.search(text):
        return True
    return bool(_SPECULATION_RE.search(text))


_SEVERITY_RANK = {"INFO": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}


def _merge_two_findings(prev: dict[str, Any], item: dict[str, Any]) -> dict[str, Any]:
    def keep_score(entry: dict[str, Any]) -> tuple[int, int, int, int]:
        # Prefer a model-authored narrative over the deterministic fallback
        # text, then severity, then detail length. Without this, a longer
        # rule-based description can win and the report loses the LLM's
        # impact/attack context.
        description = str(entry.get("description", ""))
        llm_authored = 0 if "detected by deterministic analysis" in description else 1
        return (
            llm_authored,
            _SEVERITY_RANK.get(str(entry.get("severity", "")).upper(), 0),
            len(description),
            len(str(entry.get("evidence", ""))),
        )

    base, other = (prev, item) if keep_score(prev) >= keep_score(item) else (item, prev)
    merged = dict(base)
    a_range, b_range = _line_range(prev), _line_range(item)
    if a_range and b_range:
        merged["line_start"] = min(a_range[0], b_range[0])
        merged["line_end"] = max(a_range[1], b_range[1])
    merged["cwe"] = _normalize_cwe(base) or _normalize_cwe(other) or None
    # A location that has both a verified and an unverified report is verified.
    if str(prev.get("status", "")).upper() == "VERIFIED" or str(item.get("status", "")).upper() == "VERIFIED":
        merged["status"] = "VERIFIED"
    merged["references"] = _merge_unique_strings(
        prev.get("references", []) if isinstance(prev.get("references"), list) else [],
        item.get("references", []) if isinstance(item.get("references"), list) else [],
        limit=20,
    )
    return merged


def _merge_findings(existing_findings: list[dict[str, Any]],
                    new_findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    combined: list[dict[str, Any]] = []
    for item in list(existing_findings) + list(new_findings):
        if not isinstance(item, dict):
            continue
        file_path = str(item.get("file", "")).replace("\\", "/")
        posix = PurePosixPath(file_path)
        if posix.is_absolute() or ".." in posix.parts or not file_path:
            continue
        candidate = dict(item)
        candidate["file"] = posix.as_posix()
        candidate["cwe"] = _normalize_cwe(candidate) or None
        if _is_recon_observation(candidate):
            continue
        match = next(
            (idx for idx, kept in enumerate(combined)
             if _findings_equivalent(candidate, kept)),
            None,
        )
        if match is None:
            combined.append(candidate)
        else:
            combined[match] = _merge_two_findings(combined[match], candidate)
    for idx, item in enumerate(combined, start=1):
        item["id"] = f"VULN-{idx:03d}"
    return combined
