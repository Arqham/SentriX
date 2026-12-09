"""Rule registry with CWE catalog validation."""
from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from .base import Rule, build_all_rules, get_detector, RuleDetector


# CWE catalog loaded from JSON
_CWE_CATALOG: dict[str, dict[str, Any]] = {}
_CATALOG_LOADED = False


def load_cwe_catalog(catalog_path: Path | None = None) -> dict[str, dict[str, Any]]:
    """Load the CWE catalog from JSON file."""
    global _CWE_CATALOG, _CATALOG_LOADED
    if _CATALOG_LOADED:
        return _CWE_CATALOG

    if catalog_path is None:
        catalog_path = Path(__file__).parent / "cwe.json"

    try:
        with catalog_path.open("r", encoding="utf-8") as f:
            _CWE_CATALOG = json.load(f)
    except Exception:
        _CWE_CATALOG = {}
    _CATALOG_LOADED = True
    return _CWE_CATALOG


def validate_cwe(cwe_id: str) -> tuple[str, bool]:
    """Validate a CWE ID against the catalog.

    Returns:
        (canonical_cwe_id, is_known): canonical ID and whether it's in the catalog.
    """
    load_cwe_catalog()

    # Normalize input
    match = re.search(r"CWE[-_ ]?(\d{1,4})", cwe_id, re.IGNORECASE)
    if not match:
        return cwe_id, False

    canonical = f"CWE-{int(match.group(1))}"
    is_known = canonical in _CWE_CATALOG
    return canonical, is_known


def get_cwe_info(cwe_id: str) -> dict[str, Any] | None:
    """Get CWE metadata from catalog."""
    load_cwe_catalog()
    canonical, _ = validate_cwe(cwe_id)
    return _CWE_CATALOG.get(canonical)


def validate_all_rules(rules: list[Rule] | None = None) -> list[tuple[Rule, str, bool]]:
    """Validate all rules against CWE catalog.

    Returns list of (rule, canonical_cwe, is_known).
    """
    if rules is None:
        rules = build_all_rules()

    results = []
    for rule in rules:
        canonical, is_known = validate_cwe(rule.cwe)
        results.append((rule, canonical, is_known))
    return results


def get_unknown_cwes(rules: list[Rule] | None = None) -> list[str]:
    """Get list of CWE IDs used by rules but not in catalog."""
    return [canonical for _, canonical, is_known in validate_all_rules(rules) if not is_known]


# Re-export for convenience
__all__ = [
    "Rule",
    "build_all_rules",
    "get_detector",
    "RuleDetector",
    "load_cwe_catalog",
    "validate_cwe",
    "get_cwe_info",
    "validate_all_rules",
    "get_unknown_cwes",
]