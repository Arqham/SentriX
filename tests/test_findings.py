"""Finding normalisation, de-duplication and noise filtering."""
from __future__ import annotations

from SentriX.findings import (
    _is_recon_observation,
    _merge_findings,
    _normalize_cwe,
)


def finding(**overrides) -> dict:
    base = {
        "title": "SQL injection in user lookup",
        "category": "SQL Injection",
        "cwe": "CWE-89",
        "severity": "HIGH",
        "confidence": "HIGH",
        "file": "src/UserService.java",
        "line_start": 10,
        "line_end": 10,
        "evidence": "executeQuery(sql + id)",
        "description": "Concatenated SQL.",
        "status": "VERIFIED",
        "references": [],
    }
    base.update(overrides)
    return base


def test_normalize_cwe_from_field_category_and_title() -> None:
    assert _normalize_cwe({"cwe": "89"}) == "CWE-89"
    assert _normalize_cwe({"cwe": "cwe-79"}) == "CWE-79"
    assert _normalize_cwe({"category": "SQL Injection (CWE-89)"}) == "CWE-89"
    assert _normalize_cwe({"title": "Reflected CWE_79 issue"}) == "CWE-79"
    assert _normalize_cwe({"title": "Hardcoded credential"}) == ""


def test_merge_collapses_nearby_reports_of_same_weakness() -> None:
    first = finding(line_start=10, line_end=10)
    second = finding(
        title="SQLi in the same method",
        line_start=12,
        line_end=12,
        description="Same concatenation, reported a few lines lower.",
    )

    merged = _merge_findings([first], [second])

    assert len(merged) == 1
    assert merged[0]["line_start"] == 10
    assert merged[0]["line_end"] == 12


def test_merge_keeps_distant_locations_apart() -> None:
    first = finding(line_start=10, line_end=10)
    second = finding(line_start=90, line_end=90)

    assert len(_merge_findings([first], [second])) == 2


def test_merge_keeps_different_weakness_families_apart() -> None:
    sqli = finding(line_start=10, line_end=10)
    xss = finding(
        title="Reflected cross-site scripting",
        category="XSS",
        cwe="CWE-79",
        line_start=10,
        line_end=10,
    )

    assert len(_merge_findings([sqli], [xss])) == 2


def test_merge_drops_paths_that_escape_the_repository() -> None:
    assert _merge_findings([], [finding(file="../../etc/passwd")]) == []
    assert _merge_findings([], [finding(file="/etc/passwd")]) == []
    assert _merge_findings([], [finding(file="")]) == []


def test_merge_prefers_model_narrative_over_rule_based_text() -> None:
    rule = finding(description="detected by deterministic analysis of the file.")
    model = finding(description="The id parameter reaches the query unfiltered.")

    merged = _merge_findings([rule], [model])

    assert len(merged) == 1
    assert merged[0]["description"] == model["description"]


def test_recon_and_speculation_are_not_findings() -> None:
    assert _is_recon_observation(
        {"title": "Application entry point inventory", "category": "recon", "severity": "INFO"}
    )
    assert _is_recon_observation(
        {"title": "High-risk entry point requiring review", "category": "note", "severity": "LOW"}
    )
    assert not _is_recon_observation(finding())
