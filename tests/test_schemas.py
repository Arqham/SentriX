"""Pydantic boundary contracts and the fail-loudly normalisation helpers."""
from __future__ import annotations

import json

import pytest
from pydantic import ValidationError

from SentriX.schemas import (
    CandidateFinding,
    HumanApprovalPayload,
    ScanPlan,
    StepResult,
    validate_model_json,
)

CANDIDATE = {
    "title": "SQL injection in user lookup",
    "category": "SQL Injection",
    "cwe": "CWE-89",
    "severity": "HIGH",
    "confidence": "HIGH",
    "file": "src/main/java/UserService.java",
    "line_start": 27,
    "line_end": 27,
    "evidence": 'statement.executeQuery("SELECT * FROM users WHERE id=" + id)',
    "description": "User input is concatenated into a SQL string.",
    "impact": "An attacker can read or modify arbitrary rows.",
    "attack_scenario": "Supply id=1 OR 1=1 in the request parameter.",
    "recommendation": "Use a parameterised query.",
}


def test_candidate_normalises_windows_path() -> None:
    finding = CandidateFinding(**{**CANDIDATE, "file": "src\\main\\UserService.java"})
    assert finding.file == "src/main/UserService.java"


def test_candidate_rejects_reversed_line_range() -> None:
    with pytest.raises(ValidationError):
        CandidateFinding(**{**CANDIDATE, "line_start": 30, "line_end": 10})


@pytest.mark.parametrize("bad_file", ["/etc/passwd", "../../secrets.py", "C:/Windows/win.ini"])
def test_candidate_rejects_escaping_paths(bad_file: str) -> None:
    with pytest.raises(ValidationError):
        CandidateFinding(**{**CANDIDATE, "file": bad_file})


def test_candidate_rejects_unknown_severity() -> None:
    with pytest.raises(ValidationError):
        CandidateFinding(**{**CANDIDATE, "severity": "SEVERE"})


def test_candidate_requires_positive_line_numbers() -> None:
    with pytest.raises(ValidationError):
        CandidateFinding(**{**CANDIDATE, "line_start": 0})


def _step(step_id: str) -> dict:
    return {
        "step_id": step_id,
        "step_type": "triage",
        "objective": "Map entry points.",
        "target_paths": [],
        "search_queries": [],
    }


def test_scan_plan_bounds_step_count() -> None:
    eleven = [_step(f"s{i}") for i in range(11)]
    with pytest.raises(ValidationError):
        ScanPlan(repository_summary="s", rationale="r", steps=eleven)

    plan = ScanPlan(repository_summary="s", rationale="r", steps=[_step("s1")])
    assert len(plan.steps) == 1


def test_validate_model_json_strips_markdown_fence() -> None:
    raw = "```json\n" + json.dumps({"approved": True, "reviewer": "lead"}) + "\n```"
    payload = validate_model_json(raw, HumanApprovalPayload)
    assert payload.approved is True
    assert payload.reviewer == "lead"


def test_validate_model_json_recovers_from_surrounding_prose() -> None:
    raw = 'Here is the verdict:\n{"approved": false, "comment": "needs work"}\nDone.'
    payload = validate_model_json(raw, HumanApprovalPayload)
    assert payload.approved is False


def test_validate_model_json_rejects_empty_output() -> None:
    with pytest.raises(ValidationError):
        validate_model_json("   ", StepResult)


def test_step_result_normalises_aliases_and_defaults() -> None:
    payload = {
        "step_id": "s1",
        "status": "COMPLETED",
        "candidate_findings": [{**CANDIDATE, "severity": "SEVERE", "confidence": "CERTAIN"}],
    }
    step = validate_model_json(json.dumps(payload), StepResult)

    assert step.status == "completed"
    assert step.notes
    assert step.candidate_findings[0].severity == "HIGH"
    assert step.candidate_findings[0].confidence == "HIGH"


def test_step_result_drops_placeholder_findings() -> None:
    payload = {
        "step_id": "s1",
        "status": "completed",
        "candidate_findings": [CANDIDATE, {}, {"title": "no evidence at all"}],
        "notes": "Reviewed the service layer.",
    }
    step = validate_model_json(json.dumps(payload), StepResult)

    assert len(step.candidate_findings) == 1
    assert step.candidate_findings[0].title == CANDIDATE["title"]


def test_step_result_fails_loudly_when_every_finding_is_empty() -> None:
    payload = {
        "step_id": "s1",
        "status": "completed",
        "candidate_findings": [{}, {"title": "no evidence"}],
        "notes": "nothing usable",
    }
    with pytest.raises(ValueError):
        validate_model_json(json.dumps(payload), StepResult)


def test_step_result_fills_missing_narrative_fields_only() -> None:
    payload = {
        "step_id": "s1",
        "status": "partial",
        "notes": "partial read",
        "candidate_findings": [
            {
                key: value
                for key, value in CANDIDATE.items()
                if key not in {"impact", "attack_scenario", "recommendation"}
            }
        ],
    }
    step = validate_model_json(json.dumps(payload), StepResult)
    finding = step.candidate_findings[0]

    assert "Not stated by the reviewing model" in finding.impact
    assert "detected by deterministic analysis" not in finding.description
