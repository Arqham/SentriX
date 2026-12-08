"""Pydantic boundary schemas and strict JSON validation/normalisation."""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path, PurePosixPath
from typing import Any, Literal

from pydantic import BaseModel, Field, ValidationError, model_validator


SeverityLiteral = Literal["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
ConfidenceLiteral = Literal["HIGH", "MEDIUM", "LOW"]
StepTypeLiteral = Literal["triage", "auth_boundary", "data_flow", "config_secrets", "pr_diff", "coverage_sweep"]
ReplanActionLiteral = Literal["continue", "add_steps", "retry_modified", "conclude"]


class InspectionStep(BaseModel):
    step_id: str = Field(..., min_length=1, max_length=40)
    step_type: StepTypeLiteral
    objective: str = Field(..., min_length=1, max_length=500)
    target_paths: list[str] = Field(default_factory=list, max_length=25)
    search_queries: list[str] = Field(default_factory=list, max_length=20)


class ScanPlan(BaseModel):
    repository_summary: str = Field(..., min_length=1, max_length=1000)
    rationale: str = Field(..., min_length=1, max_length=1000)
    steps: list[InspectionStep] = Field(..., min_length=1, max_length=10)


class CandidateFinding(BaseModel):
    title: str = Field(..., min_length=1, max_length=180)
    category: str = Field(..., min_length=1, max_length=100)
    cwe: str | None = None
    severity: SeverityLiteral
    confidence: ConfidenceLiteral
    file: str = Field(..., min_length=1, max_length=300)
    line_start: int = Field(..., ge=1)
    line_end: int = Field(..., ge=1)
    evidence: str = Field(..., min_length=1, max_length=1500)
    description: str = Field(..., min_length=1, max_length=3000)
    impact: str = Field(..., min_length=1, max_length=1500)
    attack_scenario: str = Field(..., min_length=1, max_length=1500)
    recommendation: str = Field(..., min_length=1, max_length=2000)
    references: list[str] = Field(default_factory=list, max_length=15)

    @model_validator(mode="after")
    def validate_lines_and_path(self) -> "CandidateFinding":
        if self.line_end < self.line_start:
            raise ValueError("line_end must be greater than or equal to line_start")
        posix = PurePosixPath(self.file.replace("\\", "/"))
        if posix.is_absolute() or ".." in posix.parts:
            raise ValueError("Finding file path must be repository-relative without '..'")
        if re.match(r"^[A-Za-z]:", self.file):
            raise ValueError("Finding file path must be repository-relative without a drive letter")
        self.file = posix.as_posix()
        return self


class StepResult(BaseModel):
    step_id: str = Field(..., min_length=1)
    status: Literal["completed", "partial", "failed"]
    reviewed_files: list[str] = Field(default_factory=list, max_length=50)
    candidate_findings: list[CandidateFinding] = Field(default_factory=list, max_length=30)
    discovered_targets: list[str] = Field(default_factory=list, max_length=30)
    notes: str = Field(..., min_length=1, max_length=1500)


class ReplanDecision(BaseModel):
    action: ReplanActionLiteral
    reason: str = Field(..., min_length=1, max_length=1000)
    updated_steps: list[InspectionStep] = Field(default_factory=list, max_length=8)


class VerificationVerdict(BaseModel):
    finding_id: str = Field(..., min_length=1)
    verified: bool
    verification_notes: str = Field(..., min_length=1, max_length=4_000)
    adjusted_severity: SeverityLiteral | None = None
    adjusted_confidence: ConfidenceLiteral | None = None


class VerificationBatch(BaseModel):
    """A batch of verification verdicts, one per candidate ID in the prompt."""

    verdicts: list[VerificationVerdict] = Field(default_factory=list, max_length=40)


class HumanApprovalPayload(BaseModel):
    approved: bool
    reviewer: str = Field(default="human_operator", min_length=1, max_length=120)
    comment: str = Field(default="", max_length=500)
    # A human may explicitly accept a merge even when CRITICAL/HIGH findings exist.
    override_blockers: bool = False


class VerifiedFinding(BaseModel):
    """A finding that passed the independent verification pass."""

    id: str = Field(..., min_length=1, max_length=20)
    title: str = Field(..., min_length=1, max_length=180)
    category: str = Field(..., min_length=1, max_length=100)
    cwe: str | None = None
    severity: SeverityLiteral
    confidence: ConfidenceLiteral
    file: str = Field(..., min_length=1, max_length=300)
    line_start: int = Field(..., ge=1)
    line_end: int = Field(..., ge=1)
    evidence: str = Field(..., min_length=1, max_length=1500)
    description: str = Field(..., min_length=1, max_length=3000)
    impact: str = Field(..., min_length=1, max_length=1500)
    attack_scenario: str = Field(..., min_length=1, max_length=1500)
    recommendation: str = Field(..., min_length=1, max_length=2000)
    references: list[str] = Field(default_factory=list, max_length=15)
    status: Literal["VERIFIED", "UNVERIFIED"] = "VERIFIED"
    verification_notes: str = Field(default="", max_length=1500)

    @model_validator(mode="after")
    def validate_lines_and_path(self) -> "VerifiedFinding":
        if self.line_end < self.line_start:
            raise ValueError("line_end must be greater than or equal to line_start")
        posix = PurePosixPath(self.file.replace("\\", "/"))
        if posix.is_absolute() or ".." in posix.parts:
            raise ValueError("Finding file path must be repository-relative without '..'")
        if re.match(r"^[A-Za-z]:", self.file):
            raise ValueError("Finding file path must be repository-relative without a drive letter")
        self.file = posix.as_posix()
        return self


class ScanSummary(BaseModel):
    """Severity counts are always computed in Python from verified findings."""

    total_findings: int = Field(..., ge=0)
    critical: int = Field(..., ge=0)
    high: int = Field(..., ge=0)
    medium: int = Field(..., ge=0)
    low: int = Field(..., ge=0)
    info: int = Field(..., ge=0)
    overall_risk: Literal["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO", "NONE"]


class Coverage(BaseModel):
    areas_reviewed: list[str] = Field(default_factory=list)
    areas_not_fully_reviewed: list[str] = Field(default_factory=list)
    notes: list[str] = Field(default_factory=list)


class FinalReport(BaseModel):
    """Validated contract for everything written to disk."""

    scan_metadata: dict[str, Any]
    summary: ScanSummary
    verified_findings: list[VerifiedFinding]
    unverified_findings: list[VerifiedFinding] = Field(default_factory=list)
    unverified_or_rejected_count: int = Field(..., ge=0)
    coverage: Coverage
    disclaimer: str


def _raise_empty_output(schema: type[BaseModel], raw_text: str) -> None:
    raise ValidationError.from_exception_data(
        title=schema.__name__,
        line_errors=[
            {
                "type": "value_error",
                "loc": (),
                "input": raw_text,
                "ctx": {"error": "Model returned empty output"},
            }
        ],
    )


# Fields a candidate finding cannot survive without: they carry the actual evidence.
_FINDING_CORE_FIELDS = (
    "title", "category", "severity", "confidence", "file",
    "line_start", "line_end", "evidence", "description",
)
# Narrative fields can be filled with an explicit "model omitted this" note,
# but nothing evidential is ever invented.
_FINDING_NARRATIVE_DEFAULTS = {
    "impact": "Not stated by the reviewing model; confirm impact manually.",
    "attack_scenario": "Not stated by the reviewing model; confirm preconditions manually.",
    "recommendation": "Review and remediate this issue using standard defensive guidance for the category.",
}


def _coerce_positive_int(value: Any) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, float) and value.is_integer():
        return int(value)
    if isinstance(value, str) and re.fullmatch(r"\d+", value.strip()):
        return int(value.strip())
    return None


def _normalize_candidate(item: dict[str, Any]) -> dict[str, Any] | None:
    """Coerce harmless formatting variations; return None if the item is unusable."""
    candidate = dict(item)
    # Some models wrap the real object in a single named key, e.g. {"finding": {...}}.
    if len(candidate) == 1:
        only_value = next(iter(candidate.values()))
        if isinstance(only_value, dict):
            candidate = dict(only_value)
    _SEVERITY_ALIASES = {
        "MODERATE": "MEDIUM",
        "SEVERE": "HIGH",
        "INFORMATIONAL": "INFO",
        "NONE": "INFO",
        "UNKNOWN": "MEDIUM",
    }
    _CONFIDENCE_ALIASES = {
        "MODERATE": "MEDIUM",
        "CERTAIN": "HIGH",
        "UNKNOWN": "MEDIUM",
    }
    for key, aliases in (("severity", _SEVERITY_ALIASES), ("confidence", _CONFIDENCE_ALIASES)):
        if isinstance(candidate.get(key), str):
            value = candidate[key].strip().upper()
            candidate[key] = aliases.get(value, value)
    # Coerce numeric/null-ish narrative fields to strings so a model that emits
    # `"category": 7` does not invalidate an otherwise usable finding.
    for key in ("title", "category", "file", "evidence", "description",
                "impact", "attack_scenario", "recommendation"):
        value = candidate.get(key)
        if value is not None and not isinstance(value, str):
            candidate[key] = str(value)
    for key in ("line_start", "line_end"):
        coerced = _coerce_positive_int(candidate.get(key))
        if coerced is not None:
            candidate[key] = coerced
    # Accept common key-name variations from different models.
    if "remediation" in candidate and "recommendation" not in candidate:
        candidate["recommendation"] = candidate.pop("remediation")
    if "cwe" in candidate and not isinstance(candidate["cwe"], str):
        candidate["cwe"] = None

    for field in _FINDING_CORE_FIELDS:
        value = candidate.get(field)
        if value is None or (isinstance(value, str) and not value.strip()):
            return None
    for field, fallback in _FINDING_NARRATIVE_DEFAULTS.items():
        value = candidate.get(field)
        if not isinstance(value, str) or not value.strip():
            candidate[field] = fallback
    candidate.setdefault("references", [])
    if not isinstance(candidate["references"], list):
        candidate["references"] = []
    return candidate


def _normalize_step_payload(data: dict[str, Any]) -> dict[str, Any]:
    """
    Drop placeholder/incomplete candidate findings instead of failing an entire step.
    Models occasionally emit `candidate_findings: [{}, ...]`; those carry no evidence.
    """
    payload = dict(data)
    # Accept the common key-name variants some models use for the findings list.
    for alias in ("findings", "vulnerabilities"):
        if "candidate_findings" not in payload and isinstance(payload.get(alias), list):
            payload["candidate_findings"] = payload.pop(alias)
            break
    raw_findings = payload.get("candidate_findings")
    if isinstance(raw_findings, list):
        kept: list[dict[str, Any]] = []
        dropped = 0
        for item in raw_findings:
            if not isinstance(item, dict):
                dropped += 1
                continue
            normalized = _normalize_candidate(item)
            if normalized is None:
                dropped += 1
                continue
            kept.append(normalized)
        payload["candidate_findings"] = kept
        if dropped:
            print(
                f"[boundary] Dropped {dropped} incomplete/placeholder candidate finding(s) "
                "that had no usable evidence.",
                file=sys.stderr,
                flush=True,
            )
            if not kept:
                # Everything was placeholder data: force the bounded repair retry
                # instead of silently treating the step as "no findings".
                raise ValueError(
                    f"All {dropped} candidate finding(s) were empty or incomplete; "
                    "re-emit every finding with all required fields."
                )
    status = payload.get("status")
    status = status.strip().lower() if isinstance(status, str) else ""
    payload["status"] = status if status in {"completed", "partial", "failed"} else "partial"
    step_id = payload.get("step_id")
    if not isinstance(step_id, str) or not step_id.strip():
        payload["step_id"] = "unknown_step"
    if not isinstance(payload.get("notes"), str) or not payload["notes"].strip():
        payload["notes"] = "Model did not provide step notes."
    return payload


def _candidate_json_texts(cleaned: str) -> list[str]:
    texts = [cleaned]
    start, end = cleaned.find("{"), cleaned.rfind("}")
    if start >= 0 and end > start:
        sliced = cleaned[start:end + 1]
        if sliced != cleaned:
            texts.append(sliced)
    return texts


def validate_model_json(raw_text: str, schema: type[BaseModel]) -> BaseModel:
    cleaned = raw_text.strip()
    if not cleaned:
        _raise_empty_output(schema, raw_text)
    if cleaned.startswith("```"):
        cleaned = re.sub(r"^```(?:json)?\s*", "", cleaned, flags=re.I)
        cleaned = re.sub(r"\s*```$", "", cleaned)

    last_error: Exception | None = None
    for text in _candidate_json_texts(cleaned):
        if schema is StepResult:
            # StepResult embeds a nested list of findings, so normalize once at the
            # step boundary before applying strict Pydantic validation.
            try:
                data = json.loads(text)
            except json.JSONDecodeError as exc:
                last_error = exc
                continue
            if not isinstance(data, dict):
                last_error = ValueError("StepResult must be a JSON object")
                continue
            try:
                return StepResult.model_validate(_normalize_step_payload(data))
            except ValidationError as exc:
                last_error = exc
                continue
        try:
            return schema.model_validate_json(text)
        except ValidationError as exc:
            last_error = exc
            continue

    if isinstance(last_error, ValidationError):
        raise last_error
    if last_error is not None:
        raise ValueError(f"Could not parse {schema.__name__} JSON: {last_error}")
    _raise_empty_output(schema, raw_text)


def log_validation_failure(schema_name: str, exc: Exception) -> str:
    if isinstance(exc, ValidationError):
        details = "; ".join(
            f"{'.'.join(str(x) for x in err.get('loc', ()))}: {err.get('msg', '')}"
            for err in exc.errors()
        )
    else:
        details = str(exc)
    msg = f"[{schema_name} ValidationError] {details}"
    print(msg, file=sys.stderr, flush=True)
    return msg
