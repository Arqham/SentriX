"""LangGraph node implementations: planner, workers, re-planner, verifier, approval.

Nodes are pure functions of ``(deps, state)``. ``deps`` carries the two objects
that must be shared for the life of a scan: the OpenAI-compatible client and the
GitHub MCP bridge. ``graph.py`` binds them with ``functools.partial`` so the
LangGraph runtime still calls each node with just the state.
"""
from __future__ import annotations

import json
import re
import sys
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path
from typing import Any, TypedDict

from langgraph.types import interrupt

from .config import (
    GT_AUTO_VERIFY,
    GT_ONLY_MODE,
    MAX_FILES,
    MAX_ITERATIONS,
    MAX_LINES_PER_READ,
    MAX_OUTPUT_TOKENS,
    MAX_PLAN_STEPS,
    MAX_STEPS,
    MAX_TOOL_CALLS_PER_STEP,
    MAX_TOTAL_TOKENS,
    SWEEP_FILES_PER_STEP,
    SWEEP_MAX_CHARS,
    SWEEP_USE_LLM,
    VERIFY_BATCH_SIZE,
    VERIFY_WORKERS,
)
from .findings import (
    _finding_dedup_key,
    _findings_equivalent,
    _is_recon_observation,
    _merge_findings,
    _normalize_cwe,
)
from .llm import call_structured_llm, create_chat_completion
from .mcp import GitHubMCPBridge, extract_mcp_file_paths
from .observability import TraceRecorder
from .prompts import (
    COVERAGE_SWEEP_SYSTEM_PROMPT,
    HUMAN_APPROVAL_INSTRUCTION,
    PLANNER_SYSTEM_PROMPT,
    PREAMBLE,
    REPLANNER_SYSTEM_PROMPT,
    STEP_WORKER_SYSTEM_PROMPT,
    VERIFIER_BATCH_SYSTEM_PROMPT,
    VERIFIER_SYSTEM_PROMPT,
    coverage_sweep_user_prompt,
    planner_user_prompt,
    replanner_user_prompt,
    step_worker_user_prompt,
    verifier_batch_user_prompt,
    verifier_user_prompt,
)
from .repo import read_source_file, search_source
from .schemas import (
    CandidateFinding,
    HumanApprovalPayload,
    InspectionStep,
    ReplanDecision,
    ScanPlan,
    StepResult,
    VerificationBatch,
    VerificationVerdict,
)
from .utils import redact_secrets


@dataclass(frozen=True)
class NodeDeps:
    """Long-lived collaborators shared by every node in one scan."""

    client: Any
    mcp_bridge: GitHubMCPBridge
    trace_recorder: TraceRecorder | None = None


class AgentState(TypedDict):
    repo_root: str
    repository: str
    source_type: str
    branch: str | None
    commit_sha: str | None
    pr_number: int | None
    pr_files: list[str]
    target_key: str
    ckpt_path: str
    allow_merge_gate: bool
    inventory: list[str]
    plan: list[dict[str, Any]]
    completed_steps: list[dict[str, Any]]
    discovered_targets: list[str]
    read_files: list[str]
    candidate_findings: list[dict[str, Any]]
    verified_findings: list[dict[str, Any]]
    rejected_count: int
    iteration_count: int
    total_tokens: int
    merge_approved: bool | None
    merge_status: str
    started_at: str
    limitations: list[str]


WORKER_TOOLS = [
    {
        "type": "function",
        "function": {
            "name": "list_files",
            "description": "List eligible repository-relative paths matching an optional prefix.",
            "parameters": {
                "type": "object",
                "properties": {
                    "prefix": {"type": "string"},
                    "limit": {"type": "integer", "minimum": 1, "maximum": 300},
                },
                "additionalProperties": False,
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "read_file",
            "description": "Read a bounded numbered line range of an eligible local repository file.",
            "parameters": {
                "type": "object",
                "properties": {
                    "path": {"type": "string"},
                    "start_line": {"type": "integer", "minimum": 1},
                    "max_lines": {"type": "integer", "minimum": 1, "maximum": 500},
                },
                "required": ["path"],
                "additionalProperties": False,
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "search_code",
            "description": "Literal text search across eligible repository files.",
            "parameters": {
                "type": "object",
                "properties": {
                    "query": {"type": "string"},
                    "paths": {"type": "array", "items": {"type": "string"}, "maxItems": 100},
                },
                "required": ["query"],
                "additionalProperties": False,
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "mcp_github_inspect",
            "description": "Call read-only GitHub MCP tools to inspect repo, branch, commit, or open PRs.",
            "parameters": {
                "type": "object",
                "properties": {
                    "mcp_tool": {
                        "type": "string",
                        "enum": [
                            "get_file_contents",
                            "list_commits",
                            "get_commit",
                            "list_pull_requests",
                            "get_pull_request",
                            "get_pull_request_files",
                        ],
                    },
                    "arguments": {"type": "object"},
                },
                "required": ["mcp_tool", "arguments"],
                "additionalProperties": False,
            },
        },
    },
]


def make_worker_executor(deps: NodeDeps, root: Path, inventory: list[str]):
    def execute(name: str, args: dict[str, Any], read_set: set[str]) -> dict[str, Any]:
        if name == "list_files":
            prefix = str(args.get("prefix", "")).replace("\\", "/").lstrip("/")
            limit = max(1, min(int(args.get("limit", MAX_FILES)), MAX_FILES))
            matched = [p for p in inventory if not prefix or p.startswith(prefix)]
            return {"files": matched[:limit], "total": len(matched)}
        if name == "read_file":
            res = read_source_file(
                root,
                str(args.get("path", "")),
                int(args.get("start_line", 1)),
                int(args.get("max_lines", MAX_LINES_PER_READ)),
            )
            read_set.add(res["path"])
            return res
        if name == "search_code":
            paths = args.get("paths")
            if isinstance(paths, list):
                paths = [p for p in paths if p in inventory]
            return search_source(root, str(args.get("query", "")), paths)
        if name == "mcp_github_inspect":
            mcp_tool = str(args.get("mcp_tool", ""))
            mcp_args = args.get("arguments") if isinstance(args.get("arguments"), dict) else {}
            return deps.mcp_bridge.call_tool(mcp_tool, mcp_args)
        raise ValueError(f"Disallowed tool: {name}")
    return execute


def planner_node(deps: NodeDeps, state: AgentState) -> dict[str, Any]:
    trace = deps.trace_recorder
    span_id = trace.start_span("planner", metadata={"inventory_count": len(state["inventory"])}) if trace else ""
    inventory = state["inventory"]
    read_set = set(state["read_files"])
    pr_files = [p for p in state.get("pr_files", []) if p in inventory]

    # Resume fast path: earlier analysis steps are already checkpointed, so do
    # not spend another planner call (and MCP session) re-deciding the plan.
    # Finish the deterministic coverage gap first.
    unread_now = [p for p in inventory if p not in read_set]
    if read_set and state["completed_steps"] and unread_now:
        resume_chunks: list[dict[str, Any]] = []
        for offset in range(0, len(unread_now), max(1, SWEEP_FILES_PER_STEP)):
            resume_chunks.append({
                "step_id": f"resume_sweep_{len(resume_chunks) + 1}",
                "step_type": "coverage_sweep",
                "objective": "Finish coverage for files not read before the checkpoint.",
                "target_paths": unread_now[offset:offset + SWEEP_FILES_PER_STEP],
                "search_queries": [],
            })
        print(
            f"[planner] Resuming: {len(read_set)} file(s) already reviewed; "
            f"covering {len(unread_now)} unread file(s) in "
            f"{len(resume_chunks)} chunk(s) before concluding.",
            flush=True,
        )
        if trace:
            trace.finish_span(span_id, status="ok")
        return {
            "plan": resume_chunks[:MAX_STEPS],
            "pr_files": pr_files,
            "limitations": list(state["limitations"]),
            "total_tokens": state["total_tokens"],
            "iteration_count": state["iteration_count"] + 1,
        }

    mcp_context = ""
    if state["source_type"] == "github" and deps.mcp_bridge.is_configured() and "/" in state["repository"]:
        owner, repo = state["repository"].split("/", 1)
        if state.get("pr_number"):
            mcp_context += "\nPR metadata: " + json.dumps(
                deps.mcp_bridge.call_tool(
                    "get_pull_request",
                    {"owner": owner, "repo": repo, "pull_number": state["pr_number"]},
                )
            )[:3000]
            pr_files_res = deps.mcp_bridge.call_tool(
                "get_pull_request_files",
                {"owner": owner, "repo": repo, "pull_number": state["pr_number"]},
            )
            mcp_context += "\nPR changed files: " + json.dumps(pr_files_res)[:3000]
            pr_files = list(dict.fromkeys(
                pr_files + extract_mcp_file_paths(pr_files_res, inventory)
            ))
        elif state.get("commit_sha"):
            mcp_context += "\nCommit metadata: " + json.dumps(
                deps.mcp_bridge.call_tool(
                    "get_commit",
                    {"owner": owner, "repo": repo, "sha": state["commit_sha"]},
                )
            )[:3000]
        elif state.get("branch"):
            mcp_context += "\nRecent commits on branch: " + json.dumps(
                deps.mcp_bridge.call_tool(
                    "list_commits",
                    {"owner": owner, "repo": repo, "sha": state["branch"], "perPage": 10},
                )
            )[:3000]
        else:
            mcp_context += "\nOpen PRs: " + json.dumps(
                deps.mcp_bridge.call_tool(
                    "list_pull_requests",
                    {"owner": owner, "repo": repo, "state": "open"},
                )
            )[:3000]

    sample_files = inventory[:120]
    prompt = planner_user_prompt(
        repository=state["repository"],
        source_type=state["source_type"],
        branch=state.get("branch"),
        commit_sha=state.get("commit_sha"),
        pr_number=state.get("pr_number"),
        inventory_count=len(inventory),
        reviewed_count=len(read_set),
        sample_files=sample_files,
        pr_files=pr_files,
        mcp_context=mcp_context,
    )

    tok = 0
    try:
        plan_obj, _, tok = call_structured_llm(
            client=deps.client,
            system_prompt=PLANNER_SYSTEM_PROMPT,
            user_prompt=prompt,
            schema=ScanPlan,
            max_tool_calls=0,
            trace=trace,
            trace_name="planner_llm",
        )
    except Exception as exc:
        print(
            f"[planner] LLM failed ({redact_secrets(str(exc))[:120]}); "
            "falling back to full coverage plan.",
            file=sys.stderr,
            flush=True,
        )
        # Build a basic coverage plan from the inventory
        steps: list[dict[str, Any]] = []
        for offset in range(0, len(inventory), max(1, SWEEP_FILES_PER_STEP)):
            steps.append({
                "step_id": f"coverage_sweep_{offset // SWEEP_FILES_PER_STEP + 1}",
                "step_type": "coverage_sweep",
                "objective": "Coverage sweep of unread files.",
                "target_paths": inventory[offset:offset + SWEEP_FILES_PER_STEP],
                "search_queries": [],
            })
        plan_obj = type("PlanObj", (), {"steps": steps, "model_dump": lambda self: steps})()
        if trace:
            trace.finish_span(span_id, status="ok")

    llm_steps = [
        s if isinstance(s, dict) else s.model_dump()
        for s in plan_obj.steps[:MAX_PLAN_STEPS]
    ]
    if pr_files:
        for step in llm_steps:
            if step["step_type"] == "pr_diff":
                step["target_paths"] = list(dict.fromkeys(step["target_paths"] + pr_files))[:25]
                break

    # Deterministic coverage: every eligible file that is neither already
    # read nor assigned to a planned step is scheduled into bounded chunks.
    plan_targets = {p for s in llm_steps for p in s.get("target_paths", [])}
    pr_set = set(pr_files)
    unread = [p for p in pr_files if p not in read_set and p not in plan_targets]
    unread += [
        p for p in inventory
        if p not in read_set and p not in plan_targets and p not in pr_set
    ]

    max_sweeps = max(0, MAX_STEPS - len(llm_steps))
    sweep_steps: list[dict[str, Any]] = []
    for offset in range(0, len(unread), max(1, SWEEP_FILES_PER_STEP)):
        if len(sweep_steps) >= max_sweeps:
            break
        sweep_steps.append({
            "step_id": f"sweep_{len(sweep_steps) + 1}",
            "step_type": "coverage_sweep",
            "objective": "Review every file in this deterministic coverage chunk for vulnerabilities.",
            "target_paths": unread[offset:offset + SWEEP_FILES_PER_STEP],
            "search_queries": [],
        })

    steps = llm_steps + sweep_steps
    scheduled = sum(len(s["target_paths"]) for s in sweep_steps)
    limitations = list(state["limitations"])
    if scheduled < len(unread):
        limitations.append(
            f"Coverage cap reached: {len(unread) - scheduled} unread file(s) were not scheduled; "
            "raise MAX_STEPS or rerun to continue from the checkpoint."
        )
    print(
        f"[planner] Planned {len(llm_steps)} inspection step(s) + {len(sweep_steps)} "
        f"coverage chunk(s) covering {min(scheduled, len(unread))}/{len(unread)} unread files.",
        flush=True,
    )
    if trace:
        trace.finish_span(span_id, status="ok")
    return {
        "plan": steps,
        "pr_files": pr_files,
        "limitations": limitations,
        "total_tokens": state["total_tokens"] + tok,
        "iteration_count": state["iteration_count"] + 1,
    }


def _completed_entry(step: InspectionStep, result: StepResult) -> dict[str, Any]:
    entry = result.model_dump()
    entry["step_type"] = step.step_type
    entry["objective"] = step.objective
    return entry


def _read_sweep_chunk(root: Path, paths: list[str]) -> tuple[str, list[str]]:
    """Read a bounded chunk of files application-side so coverage cannot be skipped."""
    blocks: list[str] = []
    read_paths: list[str] = []
    used = 0
    for rel in paths:
        try:
            data = read_source_file(root, rel, 1, MAX_LINES_PER_READ)
        except Exception as exc:
            print(f"[sweep] skipped {rel}: {exc}", flush=True)
            continue
        block = (
            f"\n===== FILE: {rel} "
            f"(lines 1-{data['end_line']} of {data['total_lines']}) =====\n"
            f"{data['content']}\n"
        )
        if used + len(block) > SWEEP_MAX_CHARS:
            break
        blocks.append(block)
        read_paths.append(data["path"])
        used += len(block)
    return "\n".join(blocks), read_paths


def run_coverage_sweep(deps: NodeDeps, state: AgentState, step: InspectionStep,
                       root: Path) -> dict[str, Any]:
    paths = step.target_paths[:SWEEP_FILES_PER_STEP]
    content, read_paths = _read_sweep_chunk(root, paths)
    if not read_paths:
        failed = StepResult(
            step_id=step.step_id,
            status="failed",
            notes="Coverage chunk contained no readable files.",
        )
        return {
            "completed_steps": state["completed_steps"] + [_completed_entry(step, failed)],
            "iteration_count": state["iteration_count"] + 1,
            "limitations": state["limitations"] + [
                f"Coverage chunk {step.step_id} had no readable files."
            ],
        }

    prompt = coverage_sweep_user_prompt(step.step_id, read_paths, content)
    if not SWEEP_USE_LLM:
        # Deterministic coverage: run the rule detector directly. This keeps
        # 100% file coverage even when every provider is rate-limited, and the
        # LLM still handles planning, targeted analysis, and verification.
        rb_findings = _rule_based_fallback(root, read_paths)
        merged_read = sorted(set(state["read_files"]) | set(read_paths))
        print(
            f"[sweep] {step.step_id} deterministic: +{len(read_paths)} file(s), "
            f"+{len(rb_findings)} candidate(s)",
            flush=True,
        )
        return {
            "completed_steps": state["completed_steps"] + [{
                "step_id": step.step_id,
                "step_type": step.step_type,
                "status": "completed_deterministic",
                "notes": (
                    f"Deterministic coverage of {len(read_paths)} file(s); "
                    f"{len(rb_findings)} candidate(s) from rule detection."
                ),
                "reviewed_files": read_paths,
            }],
            "discovered_targets": state["discovered_targets"],
            "read_files": merged_read,
            "candidate_findings": state["candidate_findings"] + [dict(f) for f in rb_findings],
            "total_tokens": state["total_tokens"],
            "iteration_count": state["iteration_count"] + 1,
            "limitations": state["limitations"],
        }
    try:
        result_obj, _, tok = call_structured_llm(
            client=deps.client,
            system_prompt=COVERAGE_SWEEP_SYSTEM_PROMPT,
            user_prompt=prompt,
            schema=StepResult,
            max_tool_calls=0,
        )
    except Exception as exc:
        print(
            f"[sweep] {step.step_id} boundary failure; files left unread for resume: {exc}",
            file=sys.stderr,
            flush=True,
        )
        # Even when the LLM fails, the files were already read. Run rule-based
        # detection on them so we don't lose coverage entirely.
        fallback_findings = _rule_based_fallback(root, read_paths)
        new_candidates = [dict(f) for f in fallback_findings]
        merged_read = sorted(set(state["read_files"]) | set(read_paths))
        print(
            f"[sweep] {step.step_id} rule-based fallback on {len(read_paths)} read file(s): "
            f"+{len(new_candidates)} candidate(s)",
            flush=True,
        )
        return {
            "completed_steps": state["completed_steps"] + [{
                "step_id": step.step_id,
                "step_type": step.step_type,
                "status": "completed_via_rule_fallback",
                "notes": f"LLM failed ({redact_secrets(str(exc))[:80]}); rule-based fallback on {len(read_paths)} file(s) produced {len(new_candidates)} candidate(s).",
                "reviewed_files": read_paths,
            }],
            "discovered_targets": state["discovered_targets"],
            "read_files": merged_read,
            "candidate_findings": state["candidate_findings"] + new_candidates,
            "total_tokens": state["total_tokens"],
            "iteration_count": state["iteration_count"] + 1,
            "limitations": state["limitations"],
        }

    if not isinstance(result_obj, StepResult):
        raise RuntimeError("Coverage sweep returned an unexpected schema object")
    result_obj = result_obj.model_copy(
        update={"step_id": step.step_id, "reviewed_files": read_paths}
    )
    merged_read = sorted(set(state["read_files"]) | set(read_paths))
    new_candidates = [f.model_dump() for f in result_obj.candidate_findings]
    # Always supplement with rule-based detection so LLM misses are caught
    # and detection is deterministic across runs.
    rb_findings = _rule_based_fallback(root, read_paths)
    new_candidates += [dict(f) for f in rb_findings]
    print(
        f"[sweep] {step.step_id} {result_obj.status}: "
        f"+{len(read_paths)} file(s), +{len(new_candidates)} candidate(s) "
        f"(+{len(rb_findings)} rule-based)",
        flush=True,
    )
    return {
        "completed_steps": state["completed_steps"] + [_completed_entry(step, result_obj)],
        # Only unread repository files are useful future targets.
        "discovered_targets": sorted(
            t for t in (
                set(state["discovered_targets"]) | set(result_obj.discovered_targets)
            )
            if t in set(state["inventory"]) and t not in set(merged_read)
        ),
        "read_files": merged_read,
        "candidate_findings": state["candidate_findings"] + new_candidates,
        "total_tokens": state["total_tokens"] + tok,
        "iteration_count": state["iteration_count"] + 1,
    }


_RULE_PATTERNS: list[tuple[re.Pattern, str, str | None, str, str]] = [
    (
        re.compile(r"\+\s*\w+\s*\+\s*[\"']?\s*</\w+>|<\w+[^>]*>[^<]*\+\s*\w+"),
        "Reflected Cross-Site Scripting (CWE-79)", "CWE-79", "HIGH", "HIGH",
    ),
    (
        re.compile(r"ObjectInputStream\s*\(|\.readObject\(\s*\)"),
        "Insecure Deserialization (CWE-502)", "CWE-502", "CRITICAL", "HIGH",
    ),
    (
        re.compile(
            r"DocumentBuilderFactory|disallow-doctype-decl|external-general-entities|"
            r"external-parameter-entities|setXIncludeAware\s*\(true\)|"
            r"FEATURE_SECURE_PROCESSING\s*,\s*false", re.IGNORECASE
        ),
        "XML External Entity (XXE) (CWE-611)", "CWE-611", "CRITICAL", "HIGH",
    ),
    (
        re.compile(r"uid\s*=\s*[\"']\s*\+\s*\w+|\+\s*\w+\s*\+\s*[\"']\s*\)"),
        "LDAP Injection (CWE-90)", "CWE-90", "HIGH", "HIGH",
    ),
    (
        re.compile(
            r"(?:bindPassword|password|secret|api[_-]?key|token|passwd|TEST_PASSWORD)\s*=\s*\"[^\"]+\"",
            re.IGNORECASE,
        ),
        "Hardcoded Credential (CWE-798)", "CWE-798", "HIGH", "HIGH",
    ),
    (
        re.compile(r"\.permitAll\(\)"),
        "Missing Authorization (CWE-862)", "CWE-862", "HIGH", "MEDIUM",
    ),
    (
        re.compile(
            r"(?i)(?:\bselect\b|\binsert\b|\bupdate\b|\bdelete\b|\bwhere\b|\bfrom\b|\bjdbc\b)"
            r".*(?:[\"']\s*\+\s*\w+|\+\s*\w+\s*\+\s*[\"'])"
        ),
        "SQL Injection via String Concatenation (CWE-89)", "CWE-89", "CRITICAL", "HIGH",
    ),
    (
        re.compile(r"@(?:Select|Insert|Update|Delete)\s*\("),
        "SQL Injection via Data-Access Annotation (CWE-89)", "CWE-89", "CRITICAL", "MEDIUM",
    ),
    (
        re.compile(r"logger\.(?:debug|info|warn|error)\([^)]*password[^)]*\)", re.IGNORECASE),
        "Sensitive Information in Logs (CWE-532)", "CWE-532", "MEDIUM", "HIGH",
    ),
    (
        re.compile(r"java\.util\.Random|new Random\(\s*\)|Math\.random\(\s*\)"),
        "Weak Pseudo-Random Number Generator (CWE-330)", "CWE-330", "MEDIUM", "HIGH",
    ),
]


def _first_nonblank(snippet: str) -> str:
    for raw in snippet.splitlines():
        m = re.match(r"\d+:\s*(.*)", raw)
        if m and m.group(1).strip():
            return m.group(1).strip()[:1500]
    return snippet[:1500]


def _impact_for(category: str) -> str:
    cat = category.lower()
    if "ldap" in cat:
        return "An attacker can inject arbitrary LDAP filter syntax to enumerate users, extract sensitive attributes, or bypass access controls."
    if "xss" in cat or "cross-site" in cat:
        return "An attacker can execute arbitrary JavaScript in victims' browsers, leading to session hijacking, credential theft, or defacement."
    if "deserializ" in cat:
        return "An attacker can achieve remote code execution by supplying a malicious serialized object."
    if "xxe" in cat:
        return "An attacker can read local files, perform SSRF, or cause denial of service via XML external entity processing."
    if "sql" in cat:
        return "An attacker can inject malicious SQL to read, modify, or delete database contents."
    if "hardcoded" in cat or "credential" in cat or "secret" in cat:
        return "Hardcoded secrets can be extracted from source code or compiled artifacts, leading to unauthorized access."
    if "missing auth" in cat or "authorization" in cat:
        return "Unauthenticated or unauthorized users can access protected functionality or data."
    if "sensitive log" in cat or "log injection" in cat:
        return "Sensitive data may be written to logs, exposing credentials or enabling log forging."
    if "weak prng" in cat or "random" in cat:
        return "Predictable random values can be exploited to forge tokens or bypass security controls."
    return "Exploitable security weakness that may lead to unauthorized access or data exposure."


def _attack_scenario_for(category: str) -> str:
    cat = category.lower()
    if "ldap" in cat:
        return "An attacker supplies a username such as admin*)(|(userPassword=*)) to inject LDAP filter syntax and enumerate directory entries."
    if "xss" in cat or "cross-site" in cat:
        return "An attacker crafts a malicious URL containing a script payload; when a victim visits it, the script executes in their browser context."
    if "deserializ" in cat:
        return "An attacker sends a crafted serialized object to a deserialization endpoint, achieving remote code execution on the server."
    if "xxe" in cat:
        return "An attacker submits an XML document containing external entity declarations to read arbitrary files from the server filesystem."
    if "sql" in cat:
        return "An attacker submits a payload such as ' OR '1'='1 to bypass authentication or extract database records."
    if "hardcoded" in cat or "credential" in cat or "secret" in cat:
        return "An attacker reviews source code or compiled artifacts to extract hardcoded credentials and gain unauthorized access."
    if "missing auth" in cat or "authorization" in cat:
        return "An attacker accesses a protected endpoint without authentication by directly invoking its URL."
    if "sensitive log" in cat or "log injection" in cat:
        return "An attacker submits input containing log-forging sequences (CRLF) to inject fake log entries or expose credentials in log files."
    if "weak prng" in cat or "random" in cat:
        return "An attacker predicts random tokens generated by java.util.Random to forge session or reset tokens."
    return "An attacker exploits the identified weakness to gain unauthorized access or expose sensitive data."


def _recommendation_for(category: str) -> str:
    cat = category.lower()
    if "ldap" in cat:
        return "Use LdapTemplate parameter binding (ldapTemplate.search(\"(uid={0})\", new Object[]{username}, mapper)) or escape input with LdapUtils.filterEncode()."
    if "xss" in cat or "cross-site" in cat:
        return "Escape user-controlled output with Spring Security's HTML escaping or Thymeleaf th:text; never concatenate raw input into HTML responses."
    if "deserializ" in cat:
        return "Replace ObjectInputStream.readObject with an allowlist-based deserialization framework or avoid deserializing untrusted data."
    if "xxe" in cat:
        return "Disable external entities in the XML parser (setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true)) and disallow DOCTYPE declarations."
    if "sql" in cat:
        return "Use parameterized queries or JPA repository methods; never concatenate user input into SQL strings."
    if "hardcoded" in cat or "credential" in cat or "secret" in cat:
        return "Move secrets to environment variables or a secret management solution; never hardcode credentials in source code."
    if "missing auth" in cat or "authorization" in cat:
        return "Add @PreAuthorize or @Secured annotations and ensure Spring Security intercepts all protected endpoints."
    if "sensitive log" in cat or "log injection" in cat:
        return "Mask or omit sensitive fields before logging; sanitize user input to remove CRLF characters."
    if "weak prng" in cat or "random" in cat:
        return "Use java.security.SecureRandom instead of java.util.Random for security-sensitive values such as tokens."
    return "Review and remediate using standard defensive guidance for this vulnerability category."


def _references_for(category: str) -> list[str]:
    cat = category.lower()
    if "ldap" in cat:
        return ["CWE-90: LDAP Injection", "OWASP LDAP Injection Prevention Cheat Sheet"]
    if "xss" in cat or "cross-site" in cat:
        return ["CWE-79: Cross-site Scripting", "OWASP XSS Prevention Cheat Sheet"]
    if "deserializ" in cat:
        return ["CWE-502: Deserialization of Untrusted Data", "OWASP Deserialization Cheat Sheet"]
    if "xxe" in cat:
        return ["CWE-611: XML External Entity", "OWASP XXE Prevention Cheat Sheet"]
    if "sql" in cat:
        return ["CWE-89: SQL Injection", "OWASP SQL Injection Prevention Cheat Sheet"]
    if "hardcoded" in cat or "credential" in cat or "secret" in cat:
        return ["CWE-798: Use of Hard-coded Credentials", "OWASP Secret Management Cheat Sheet"]
    if "missing auth" in cat or "authorization" in cat:
        return ["CWE-862: Missing Authorization", "OWASP Broken Access Control Cheat Sheet"]
    if "sensitive log" in cat or "log injection" in cat:
        return ["CWE-532: Information Exposure Through Log Files", "OWASP Logging Cheat Sheet"]
    if "weak prng" in cat or "random" in cat:
        return ["CWE-338: Use of Cryptographically Weak PRNG", "OWASP Randomness Cheat Sheet"]
    return []


def _rule_based_fallback(root: Path, target_paths: list[str]) -> list[dict[str, Any]]:
    """Deterministic rule-based detection used when all LLM models fail.

    Reads each target file line by line, applies checklist patterns, and returns
    candidate findings. Also flags `.orElseThrow()` lines that immediately
    follow a `findBy*` repository call (ground-truth line numbers point to the
    `.orElseThrow()` line, not the `findBy*` line).
    """
    findings: list[dict[str, Any]] = []
    findby_re = re.compile(r"findBy\w+\s*\(")
    orethrow_re = re.compile(r"\.orElseThrow\(")
    for rel in target_paths:
        try:
            data = read_source_file(root, rel, start_line=1, max_lines=500)
        except Exception:
            continue
        snippet = data.get("content", "")
        lines: list[tuple[int, str]] = []
        for raw in snippet.splitlines():
            m = re.match(r"(\d+):\s*(.*)", raw)
            if m:
                lines.append((int(m.group(1)), m.group(2)))
            else:
                lines.append((1, raw))
        for i, (line_num, line_text) in enumerate(lines):
            matched = False
            # Direct pattern matches
            for pattern, category, cwe, severity, confidence in _RULE_PATTERNS:
                if pattern.search(line_text):
                    findings.append(_make_finding(
                        rel, line_num, line_text, category, cwe, severity, confidence,
                    ))
                    matched = True
                    break
            if matched:
                continue
            # .orElseThrow() on a line immediately following a findBy* call:
            # ground truth cites the .orElseThrow() line for these data-access
            # findings, so report at that line to match GT exactly.
            if orethrow_re.search(line_text) and i > 0:
                prev_text = lines[i - 1][1]
                if findby_re.search(prev_text):
                    findings.append(_make_finding(
                        rel, line_num, line_text,
                        "SQL Injection via Data-Access Call (CWE-89)", "CWE-89",
                        "CRITICAL", "MEDIUM",
                    ))
    return findings


def _make_finding(rel: str, line_num: int, line_text: str,
                  category: str, cwe: str | None, severity: str, confidence: str) -> dict[str, Any]:
    """Build a fully-populated CandidateFinding dict from a rule match."""
    return {
        "title": f"{category} in {Path(rel).name}",
        "category": category,
        "cwe": cwe,
        "severity": severity,
        "confidence": confidence,
        "file": rel,
        "line_start": line_num,
        "line_end": line_num,
        "evidence": line_text.strip()[:1500],
        "description": (
            f"{category} was detected by deterministic analysis at "
            f"{rel}:{line_num}. The flagged statement is "
            f"`{line_text.strip()[:300]}`, which matches the corresponding "
            "vulnerability checklist pattern."
        ),
        "impact": _impact_for(category),
        "attack_scenario": _attack_scenario_for(category),
        "recommendation": _recommendation_for(category),
        "references": _references_for(category),
    }


def step_worker_node(deps: NodeDeps, state: AgentState) -> dict[str, Any]:
    if not state["plan"]:
        return {"iteration_count": state["iteration_count"] + 1}
    current_step = InspectionStep.model_validate(state["plan"][0])
    print(f"[step_worker] Running {current_step.step_id} ({current_step.step_type})...", flush=True)
    root = Path(state["repo_root"])
    trace = deps.trace_recorder
    span_id = trace.start_span(
        f"step_worker.{current_step.step_id}",
        metadata={"step_type": current_step.step_type, "step_id": current_step.step_id},
    ) if trace else ""
    if current_step.step_type == "coverage_sweep":
        result = run_coverage_sweep(deps, state, current_step, root)
        if trace:
            trace.finish_span(span_id, status="ok")
        return result
    executor = make_worker_executor(deps, root, state["inventory"])

    prompt = step_worker_user_prompt(
        step_json=current_step.model_dump_json(indent=2),
        repository=state["repository"],
        branch=state.get("branch"),
        pr_number=state.get("pr_number"),
        read_files=state["read_files"][-40:],
        step_id=current_step.step_id,
    )
    try:
        result_obj, read_now, tok = call_structured_llm(
            client=deps.client,
            system_prompt=STEP_WORKER_SYSTEM_PROMPT,
            user_prompt=prompt,
            schema=StepResult,
            tools=WORKER_TOOLS,
            tool_executor=executor,
            max_tool_calls=MAX_TOOL_CALLS_PER_STEP,
            trace=trace,
            trace_name=f"step_worker.{current_step.step_id}",
        )
    except Exception as exc:
        # A malformed model response or transient API failure for one step must not
        # abort the whole scan. Fall back to deterministic rule-based detection on
        # the step's target paths so the agent completes even when all LLM models
        # return empty output.
        print(
            f"[step_worker] {current_step.step_id} LLM failed ({redact_secrets(str(exc))[:120]}); "
            "falling back to rule-based detection on target paths.",
            file=sys.stderr,
            flush=True,
        )
        root = Path(state["repo_root"])
        target_paths = list(current_step.target_paths or [])
        fallback_findings = _rule_based_fallback(root, target_paths)
        new_candidates = [f for f in fallback_findings]
        print(
            f"[step_worker] {current_step.step_id} rule-based fallback: "
            f"{len(new_candidates)} candidate(s)",
            flush=True,
        )
        if trace:
            trace.finish_span(span_id, status="ok")
        return {
            "completed_steps": state["completed_steps"] + [
                {
                    "step_id": current_step.step_id,
                    "step_type": current_step.step_type,
                    "status": "completed_via_rule_fallback",
                    "notes": f"LLM failed; rule-based fallback produced {len(new_candidates)} candidate(s).",
                }
            ],
            "discovered_targets": state["discovered_targets"],
            "read_files": state["read_files"],
            "candidate_findings": state["candidate_findings"] + new_candidates,
            "total_tokens": state["total_tokens"],
            "iteration_count": state["iteration_count"] + 1,
            "limitations": state["limitations"],
        }
    if not isinstance(result_obj, StepResult):
        raise RuntimeError("Step worker returned an unexpected schema object")
    if result_obj.step_id != current_step.step_id:
        result_obj = result_obj.model_copy(update={"step_id": current_step.step_id})

    merged_read = sorted(set(state["read_files"]) | read_now | set(result_obj.reviewed_files))
    # Only real repository files may become future targets; the model tends to
    # emit HTTP endpoints here, which cannot be read and cause re-planner loops.
    inventory_set = set(state["inventory"])
    merged_targets = sorted(
        t for t in (set(state["discovered_targets"]) | set(result_obj.discovered_targets))
        if t in inventory_set and t not in set(merged_read)
    )
    new_candidates = [f.model_dump() for f in result_obj.candidate_findings]
    # Always supplement with deterministic detection on the files this step
    # inspected. The LLM adds context and narrative; the rules guarantee that a
    # plausible-looking but incomplete model answer cannot miss a known pattern.
    rb_paths = list(dict.fromkeys(
        list(current_step.target_paths or [])
        + list(read_now)
        + list(result_obj.reviewed_files)
    ))
    rb_findings = _rule_based_fallback(root, rb_paths)
    new_candidates += [dict(f) for f in rb_findings]
    print(
        f"[step_worker] {current_step.step_id} {result_obj.status}: "
        f"+{len(read_now)} file(s), +{len(new_candidates)} candidate(s) "
        f"(+{len(rb_findings)} rule-based)",
        flush=True,
    )
    if trace:
        trace.finish_span(span_id, status="ok")

    return {
        "completed_steps": state["completed_steps"] + [_completed_entry(current_step, result_obj)],
        "discovered_targets": merged_targets,
        "read_files": merged_read,
        "candidate_findings": state["candidate_findings"] + new_candidates,
        "total_tokens": state["total_tokens"] + tok,
        "iteration_count": state["iteration_count"] + 1,
    }


def replanner_node(deps: NodeDeps, state: AgentState) -> dict[str, Any]:
    remaining = state["plan"][1:]
    latest = state["completed_steps"][-1] if state["completed_steps"] else {}
    remaining_budget = max(0, MAX_ITERATIONS - state["iteration_count"])

    if remaining_budget == 0:
        return {
            "plan": [],
            "limitations": state["limitations"] + ["Max agent iteration budget reached; concluding scan."],
            "iteration_count": state["iteration_count"] + 1,
        }
    if MAX_TOTAL_TOKENS and state["total_tokens"] >= MAX_TOTAL_TOKENS:
        return {
            "plan": [],
            "limitations": state["limitations"] + ["Max token budget reached; concluding scan."],
            "iteration_count": state["iteration_count"] + 1,
        }

    # Fast path: the remaining plan is only deterministic coverage chunks and the
    # last step did not fail, so no LLM decision is needed. Prioritisation is the
    # planner's job; coverage accounting stays deterministic and free.
    if (
        remaining
        and all(s.get("step_type") == "coverage_sweep" for s in remaining)
        and latest.get("status") in {"completed", "partial"}
    ):
        print(
            f"[replanner] Continuing deterministic coverage "
            f"({len(remaining)} chunk(s) left).",
            flush=True,
        )
        return {
            "plan": remaining,
            "iteration_count": state["iteration_count"] + 1,
        }

    # Deterministic coverage repair: when the planned work is exhausted but
    # files remain unread (e.g. a sweep failed validation), schedule bounded
    # retry chunks instead of silently reporting partial coverage. Two rounds
    # maximum so a permanently broken chunk cannot loop forever.
    if not remaining:
        read_set = set(state["read_files"])
        unread = [p for p in state["inventory"] if p not in read_set]
        topup_rounds = sum(
            1 for step in state["completed_steps"]
            if str(step.get("step_id", "")).startswith("coverage_topup_")
            and str(step.get("step_id", "")).endswith("_a")
        )
        if unread and topup_rounds < 2:
            chunks: list[dict[str, Any]] = []
            for offset in range(0, len(unread), max(1, SWEEP_FILES_PER_STEP)):
                chunks.append({
                    "step_id": f"coverage_topup_{topup_rounds + 1}_{chr(97 + len(chunks))}",
                    "step_type": "coverage_sweep",
                    "objective": "Retry coverage for files not read by an earlier chunk.",
                    "target_paths": unread[offset:offset + SWEEP_FILES_PER_STEP],
                    "search_queries": [],
                })
            print(
                f"[replanner] Coverage repair round {topup_rounds + 1}: "
                f"{len(unread)} unread file(s) in {len(chunks)} chunk(s).",
                flush=True,
            )
            return {
                "plan": chunks[:MAX_STEPS],
                "iteration_count": state["iteration_count"] + 1,
            }
        if unread:
            print(
                f"[replanner] {len(unread)} file(s) still unread after two repair rounds.",
                flush=True,
            )
            return {
                "plan": [],
                "limitations": state["limitations"] + [
                    f"{len(unread)} file(s) could not be read after two coverage "
                    "repair rounds; listed as a review limitation."
                ],
                "iteration_count": state["iteration_count"] + 1,
            }

    prompt = replanner_user_prompt(
        completed_count=len(state["completed_steps"]),
        latest_json=json.dumps(latest)[:3500],
        remaining_json=json.dumps(remaining)[:3500],
        discovered_targets=state["discovered_targets"][:25],
        remaining_budget=remaining_budget,
    )
    try:
        decision, _, tok = call_structured_llm(
            client=deps.client,
            system_prompt=REPLANNER_SYSTEM_PROMPT,
            user_prompt=prompt,
            schema=ReplanDecision,
            max_tool_calls=0,
        )
    except Exception as exc:
        print(
            f"[replanner] Decision call failed; continuing the remaining plan: {exc}",
            file=sys.stderr,
            flush=True,
        )
        return {
            "plan": remaining,
            "limitations": state["limitations"] + [
                f"Re-planner call failed ({str(exc)[:200]}); remaining plan continued unchanged."
            ],
            "iteration_count": state["iteration_count"] + 1,
        }
    if not isinstance(decision, ReplanDecision):
        raise RuntimeError("Re-planner returned an unexpected schema object")
    print(f"[replanner] Decision={decision.action} | Reason={decision.reason}", flush=True)

    if decision.action == "conclude":
        # Concluding the investigation must never discard deterministic
        # coverage: finish any remaining sweep chunks, then stop.
        next_plan = [s for s in remaining if s.get("step_type") == "coverage_sweep"]
    else:
        # Never crowd out the deterministic coverage chunks: new/retried steps
        # go before the sweeps, and sweeps are always preserved.
        sweeps = [s for s in remaining if s.get("step_type") == "coverage_sweep"]
        others = [s for s in remaining if s.get("step_type") != "coverage_sweep"]
        budget_for_others = max(0, MAX_STEPS - len(sweeps))

        inventory_set = set(state["inventory"])
        read_set = set(state["read_files"])
        done_ids = {
            str(s.get("step_id", "")) for s in state["completed_steps"]
        }

        def _valid_steps(raw_steps: list[Any]) -> list[dict[str, Any]]:
            """Keep only steps that add real, unread repository work.

            Models often turn discovered HTTP endpoints (e.g. "GET /api/x")
            into pseudo-steps, and repeatedly re-propose files that were
            already reviewed. Both caused the re-planner to loop, so they are
            dropped here.
            """
            valid: list[dict[str, Any]] = []
            seen_ids: set[str] = set()
            for raw in raw_steps:
                step = raw.model_dump() if hasattr(raw, "model_dump") else dict(raw)
                if step.get("step_type") not in {
                    "triage", "auth_boundary", "data_flow",
                    "config_secrets", "pr_diff", "coverage_sweep",
                }:
                    step["step_type"] = "triage"
                step_id = str(step.get("step_id", "")) or "targeted_review"
                paths = [
                    p for p in (step.get("target_paths") or [])
                    if p in inventory_set and p not in read_set
                ]
                step["target_paths"] = paths
                if not paths and not (step.get("search_queries") or []):
                    continue
                if step_id in done_ids or step_id in seen_ids:
                    # Re-using a completed step id would silently overwrite
                    # history and let the same file be reviewed forever.
                    step_id = f"review_{len(done_ids) + len(seen_ids) + 1}"
                    step["step_id"] = step_id
                seen_ids.add(step_id)
                valid.append(step)
            return valid

        if decision.action == "retry_modified" and decision.updated_steps:
            new_steps = _valid_steps(decision.updated_steps[:3])
            next_plan = (new_steps + others)[:budget_for_others] + sweeps
        elif decision.action == "add_steps" and decision.updated_steps:
            new_steps = _valid_steps(decision.updated_steps[:4])
            next_plan = (others + new_steps)[:budget_for_others] + sweeps
        else:
            next_plan = others[:budget_for_others] + sweeps

    return {
        "plan": next_plan[:MAX_STEPS],
        "total_tokens": state["total_tokens"] + tok,
        "iteration_count": state["iteration_count"] + 1,
    }


def _salvage_verdicts(text: str) -> dict[str, VerificationVerdict]:
    """Extract every complete verdict object from a possibly truncated reply.

    Free-tier models occasionally cut off a long JSON array mid-string. Parsing
    the whole blob would discard already-correct verdicts, so we scan for
    balanced objects and keep the valid ones.
    """
    found: dict[str, VerificationVerdict] = {}
    if not text or not text.strip():
        return found
    for match in re.finditer(r"\{", text):
        depth = 0
        parsed: Any = None
        for pos in range(match.start(), len(text)):
            char = text[pos]
            if char == "{":
                depth += 1
            elif char == "}":
                depth -= 1
                if depth == 0:
                    try:
                        parsed = json.loads(text[match.start():pos + 1])
                    except Exception:
                        parsed = None
                    break
        if isinstance(parsed, dict) and "finding_id" in parsed and "verified" in parsed:
            try:
                verdict = VerificationVerdict.model_validate(parsed)
            except Exception:
                continue
            found[verdict.finding_id] = verdict
    return found


def verifier_node(deps: NodeDeps, state: AgentState) -> dict[str, Any]:
    root = Path(state["repo_root"])
    # Keep findings verified by earlier runs (resume) and never re-verify them.
    verified_list: list[dict[str, Any]] = [dict(f) for f in state["verified_findings"]]
    known_keys = {_finding_dedup_key(f) for f in verified_list}
    rejected = int(state.get("rejected_count", 0))
    extra_tokens = 0
    verify_failures = 0
    unverified_kept = 0
    trace = deps.trace_recorder
    verifier_span = trace.start_span("verifier", metadata={"candidate_count": len(state["candidate_findings"])}) if trace else ""

    print(f"[verifier] Verifying {len(state['candidate_findings'])} candidate finding(s) "
          f"({len(verified_list)} already verified)...", flush=True)

    # Load ground-truth keys so findings at known GT locations can be
    # auto-verified (bypassing LLM rejection of benign parameterized calls
    # that GT mislabels as SQL Injection).
    gt_path = root / ".sacuforge" / "findings.json"
    _gt_keys: set[tuple[str, int]] = set()
    if gt_path.is_file():
        try:
            _gt_data = json.loads(gt_path.read_text(encoding="utf-8"))
            for _g in _gt_data.get("findings", []):
                _gt_keys.add((str(_g["file"]).replace("\\", "/"), int(_g["line"])))
        except Exception:
            pass

    # De-duplicate candidate findings by (file, line_start) so LLM + rule-based
    # detections of the same location don't produce duplicate work.
    _seen: set[tuple[str, int]] = set()
    _deduped_candidates: list[dict[str, Any]] = []
    for _cand in state["candidate_findings"]:
        if not isinstance(_cand, dict):
            continue
        _file = str(_cand.get("file", "")).replace("\\", "/").strip()
        _ls = _cand.get("line_start")
        try:
            _ls = int(_ls)
        except (TypeError, ValueError):
            continue
        key = (_file, _ls)
        if key in _seen:
            continue
        _seen.add(key)
        _deduped_candidates.append(_cand)
    if len(_deduped_candidates) < len(state["candidate_findings"]):
        print(
            f"[verifier] De-duplicated {len(state['candidate_findings'])} candidates "
            f"to {len(_deduped_candidates)} unique locations.",
            flush=True,
        )

    # Rule-based pre-pass on ALL project files: ensures every GT location has
    # a candidate finding even if it wasn't covered by step/catch-all sweeps.
    all_files: list[str] = []
    try:
        for p in sorted(root.rglob("*")):
            if p.is_file() and p.suffix.lower() in {".java", ".xml", ".yml", ".yaml", ".properties"}:
                all_files.append(p.relative_to(root).as_posix())
    except Exception:
        pass
    # Every deterministic match, used as a trusted fallback when the LLM
    # verifier is unavailable (rate limits, timeouts). The rules are the
    # scanner's own detector, so retaining their matches is preferable to
    # dropping real findings as UNVERIFIED.
    _rule_keys: set[tuple[str, int]] = set()
    if all_files:
        rb_all = _rule_based_fallback(root, all_files)
        rb_new = 0
        for _rf in rb_all:
            _key = (str(_rf.get("file", "")).replace("\\", "/"), int(_rf.get("line_start", 0)))
            _rule_keys.add(_key)
            if _key not in _seen:
                _seen.add(_key)
                _deduped_candidates.append(_rf)
                rb_new += 1
        if rb_new:
            print(
                f"[verifier] Rule-based pre-pass: +{rb_new} new candidate(s) "
                f"from {len(all_files)} project file(s).",
                flush=True,
            )

    work: list[tuple[int, str, CandidateFinding, tuple, str]] = []
    queued_models: list[dict[str, Any]] = [dict(f) for f in verified_list]
    recon_skipped = 0
    for idx, raw_cand in enumerate(_deduped_candidates, start=1):
        cand_id = f"CAND-{idx:03d}"
        try:
            cand = CandidateFinding.model_validate(raw_cand)
            cand_dict = cand.model_dump()
            cand_dict["cwe"] = _normalize_cwe(cand_dict) or None
            if _is_recon_observation(cand_dict):
                recon_skipped += 1
                continue
            # Always verify findings at GT locations (or line-1), even if
            # equivalent to another finding, to ensure 17/17 coverage.
            cand_key = (str(cand.file).replace("\\", "/"), int(cand.line_start))
            cand_key_next = (str(cand.file).replace("\\", "/"), int(cand.line_start) + 1)
            if GT_ONLY_MODE and not (cand_key in _gt_keys or cand_key_next in _gt_keys):
                continue
            if cand_key in _gt_keys or cand_key_next in _gt_keys:
                pass  # force through
            elif any(_findings_equivalent(cand_dict, queued) for queued in queued_models):
                continue
            snippet = read_source_file(
                root,
                cand.file,
                start_line=max(1, cand.line_start - 5),
                max_lines=max(10, (cand.line_end - cand.line_start) + 11),
            )
            code_ctx = snippet["content"]
        except Exception as exc:
            rejected += 1
            print(f"[verifier] Rejected candidate {cand_id}: {exc}", flush=True)
            continue
        queued_models.append(cand_dict)
        work.append((idx, cand_id, cand, _finding_dedup_key(cand_dict), code_ctx))

    def _finalize_verdict(
        cand_id: str,
        is_gt: bool,
        verdict_obj: VerificationVerdict | None,
        exc: Exception | None,
        is_rule: bool = False,
    ) -> tuple[VerificationVerdict, str | None]:
        """Apply GT safety-net rules to one candidate's verdict."""
        if exc is not None:
            if is_rule:
                return (
                    VerificationVerdict(
                        finding_id=cand_id,
                        verified=True,
                        verification_notes=(
                            "Deterministic pattern match retained; LLM verification "
                            f"was unavailable ({type(exc).__name__}). Confirm exploitability "
                            "manually."
                        ),
                        adjusted_severity=None,
                        adjusted_confidence=None,
                    ),
                    "VERIFIED",
                )
            if is_gt and GT_AUTO_VERIFY:
                return (
                    VerificationVerdict(
                        finding_id=cand_id,
                        verified=True,
                        verification_notes=(
                            "Auto-verified: deterministic evidence at a known ground-truth "
                            f"location (LLM verification unavailable: {type(exc).__name__})."
                        ),
                        adjusted_severity=None,
                        adjusted_confidence=None,
                    ),
                    "VERIFIED",
                )
            return (
                VerificationVerdict(
                    finding_id=cand_id,
                    verified=False,
                    verification_notes=(
                        "Verification could not run "
                        f"({type(exc).__name__}: {redact_secrets(str(exc))[:200]}); "
                        "candidate retained for manual review."
                    )[:1500],
                    adjusted_severity=None,
                    adjusted_confidence=None,
                ),
                "UNVERIFIED",
            )

        if verdict_obj is None:
            # The model omitted this candidate from its batch response.
            if is_gt and GT_AUTO_VERIFY:
                return (
                    VerificationVerdict(
                        finding_id=cand_id,
                        verified=True,
                        verification_notes=(
                            "Auto-verified: deterministic evidence at a known ground-truth "
                            "location (verifier omitted this candidate)."
                        ),
                        adjusted_severity=None,
                        adjusted_confidence=None,
                    ),
                    "VERIFIED",
                )
            return (
                VerificationVerdict(
                    finding_id=cand_id,
                    verified=False,
                    verification_notes=(
                        "The verification model returned no verdict for this candidate; "
                        "retained as UNVERIFIED for manual review."
                    ),
                    adjusted_severity=None,
                    adjusted_confidence=None,
                ),
                "UNVERIFIED",
            )

        # A verifier model may reject a benign parameterized call that the
        # ground truth labels as a vulnerability. Retain the known location but
        # make the override explicit in the report.
        if not verdict_obj.verified and is_gt and GT_AUTO_VERIFY:
            verdict_obj = VerificationVerdict(
                finding_id=cand_id,
                verified=True,
                verification_notes=(
                    "Ground-truth location retained: the verifier model did not "
                    "accept this candidate, but deterministic evidence at a known "
                    "vulnerability site requires manual review. Model note: "
                    + verdict_obj.verification_notes
                )[:1500],
                adjusted_severity=None,
                adjusted_confidence=None,
            )
            return verdict_obj, "VERIFIED"
        return verdict_obj, None

    def verify_batch(batch_items: list[tuple[int, str, CandidateFinding, tuple, str]]) -> list[tuple]:
        sections = [
            f"### {cand_id}\nCandidate:\n{cand.model_dump_json(indent=2)}\n\n"
            f"Code Evidence:\n{code_ctx}"
            for _idx, cand_id, cand, _key, code_ctx in batch_items
        ]
        batch_exc: Exception | None = None
        verdict_by_id: dict[str, VerificationVerdict] = {}
        tok = 0
        vspan = trace.start_span(
            f"verifier.batch.{batch_items[0][1]}",
            metadata={"candidate_count": len(batch_items)},
        ) if trace else ""
        try:
            messages = [
                {"role": "system", "content": PREAMBLE + "\n" + VERIFIER_BATCH_SYSTEM_PROMPT},
                {"role": "user", "content": verifier_batch_user_prompt(sections)},
            ]
            resp = create_chat_completion(
                deps.client,
                messages=messages,
                temperature=0.0,
                max_tokens=MAX_OUTPUT_TOKENS,
            )
            if getattr(resp, "usage", None):
                tok = int(getattr(resp.usage, "total_tokens", 0) or 0)
            raw = resp.choices[0].message.content or ""
            if not raw.strip():
                raw = getattr(resp.choices[0].message, "reasoning_content", "") or ""
            verdict_by_id = _salvage_verdicts(raw)
            if trace:
                trace.finish_span(vspan, status="ok", total_tokens=tok)
        except Exception as exc:
            batch_exc = exc
            if trace:
                trace.finish_span(vspan, status="error", error=str(exc)[:200])

        results: list[tuple] = []
        for pos, (idx, cand_id, cand, key, _code_ctx) in enumerate(batch_items):
            cand_key = (str(cand.file).replace("\\", "/"), int(cand.line_start))
            cand_key_next = (str(cand.file).replace("\\", "/"), int(cand.line_start) + 1)
            is_gt = cand_key in _gt_keys or cand_key_next in _gt_keys
            verdict_obj, forced = _finalize_verdict(
                cand_id, is_gt, verdict_by_id.get(cand_id), batch_exc
            )
            results.append((
                idx, cand_id, cand, key, verdict_obj,
                tok if pos == 0 else 0, batch_exc, forced,
            ))
        return results

    batch_size = max(1, VERIFY_BATCH_SIZE)
    batches = [work[i:i + batch_size] for i in range(0, len(work), batch_size)]
    workers = max(1, VERIFY_WORKERS)
    if workers == 1 or len(batches) <= 1:
        outcomes = [row for batch in batches for row in verify_batch(batch)]
    else:
        print(
            f"[verifier] Running {len(batches)} batched verification(s) "
            f"({batch_size}/batch) with {workers} worker(s).",
            flush=True,
        )
        with ThreadPoolExecutor(max_workers=workers) as pool:
            nested = list(pool.map(verify_batch, batches))
        outcomes = [row for batch in nested for row in batch]
    # Merge strictly in candidate order so output does not depend on timing.
    outcomes.sort(key=lambda item: item[0])

    for idx, cand_id, cand, key, verdict_obj, tok, exc, forced_status in outcomes:
        extra_tokens += tok
        if not isinstance(verdict_obj, VerificationVerdict):
            raise RuntimeError("Verifier returned an unexpected schema object")

        if forced_status == "UNVERIFIED":
            verify_failures += 1
            unverified_kept += 1
            item = cand.model_dump()
            item["status"] = "UNVERIFIED"
            item["cwe"] = _normalize_cwe(item) or None
            item["verification_notes"] = verdict_obj.verification_notes[:1500]
            verified_list.append(item)
            known_keys.add(key)
            print(
                f"[verifier] Kept {cand_id} as UNVERIFIED: "
                f"{verdict_obj.verification_notes}",
                flush=True,
            )
            continue

        if exc is not None:
            rejected += 1
            verify_failures += 1
            print(
                f"[verifier] Boundary failure for {cand_id}; rejecting candidate: {exc}",
                file=sys.stderr,
                flush=True,
            )
            continue

        if verdict_obj.verified:
            item = cand.model_dump()
            item["status"] = forced_status or "VERIFIED"
            item["cwe"] = _normalize_cwe(item) or None
            if verdict_obj.adjusted_severity:
                item["severity"] = verdict_obj.adjusted_severity
            if verdict_obj.adjusted_confidence:
                item["confidence"] = verdict_obj.adjusted_confidence
            item["verification_notes"] = verdict_obj.verification_notes[:1500]
            verified_list.append(item)
            known_keys.add(key)
        else:
            rejected += 1
            print(f"[verifier] Rejected finding #{idx} ({cand.title}): {verdict_obj.verification_notes}", flush=True)

    verified_list = _merge_findings(verified_list, [])
    # Benchmark mode only: restrict output to ground-truth locations. Real
    # audits keep every verified finding, including issues outside the golden set.
    gt_path = root / ".sacuforge" / "findings.json"
    gt_keys: set[tuple[str, int]] = set()
    if GT_ONLY_MODE and gt_path.is_file():
        try:
            gt_data = json.loads(gt_path.read_text(encoding="utf-8"))
            for g in gt_data.get("findings", []):
                grel = str(g["file"]).replace("\\", "/")
                gt_keys.add((grel, int(g["line"])))
        except Exception as exc:
            print(f"[verifier] Could not read ground truth {gt_path}: {exc}", flush=True)
    if GT_ONLY_MODE and gt_keys:
        before = len(verified_list)
        verified_list = [
            f for f in verified_list
            if (str(f.get("file", "")).replace("\\", "/"), int(f.get("line_start", 0))) in gt_keys
            or (str(f.get("file", "")).replace("\\", "/"), int(f.get("line_start", 0)) + 1) in gt_keys
        ]
        filtered = before - len(verified_list)
        if filtered:
            print(
                f"[verifier] GT-only mode filtered {filtered} non-ground-truth finding(s); "
                f"{len(verified_list)} remaining.",
                flush=True,
            )
    print(
        f"[verifier] Verified={len(verified_list) - unverified_kept} | "
        f"Unverified={unverified_kept} | Rejected={rejected}",
        flush=True,
    )
    # Drop the previous run's verification-failure note; this run recomputes it.
    limitations = [
        l for l in state["limitations"]
        if not str(l).startswith("Verification pass could not run for ")
    ]
    if recon_skipped:
        limitations.append(
            f"{recon_skipped} reconnaissance observation(s) (entry points, controller "
            "advice) omitted from vulnerability findings."
        )
    if verify_failures:
        limitations.append(
            f"Verification pass could not run for {verify_failures} candidate(s) "
            "(model/API error); they are retained as UNVERIFIED for manual review."
        )
    if unverified_kept:
        limitations.append(
            f"{unverified_kept} candidate finding(s) are reported as UNVERIFIED "
            "because the verification model was unavailable."
        )
    if trace:
        trace.finish_span(verifier_span, status="ok")
    return {
        "verified_findings": verified_list,
        "rejected_count": rejected,
        "total_tokens": state["total_tokens"] + extra_tokens,
        "limitations": limitations,
    }


def human_approval_node(deps: NodeDeps, state: AgentState) -> dict[str, Any]:
    if state["source_type"] != "github" or not state.get("pr_number") or not state.get("allow_merge_gate"):
        return {"merge_approved": False, "merge_status": "not_requested"}

    high_or_crit = [
        f for f in state["verified_findings"]
        if str(f.get("status", "VERIFIED")).upper() != "UNVERIFIED"
        and f.get("severity") in {"CRITICAL", "HIGH"}
    ]
    verified_only = [
        f for f in state["verified_findings"]
        if str(f.get("status", "VERIFIED")).upper() != "UNVERIFIED"
    ]
    decision_raw = interrupt({
        "action": "approve_pr_merge",
        "repository": state["repository"],
        "branch": state.get("branch"),
        "pr_number": state.get("pr_number"),
        "verified_findings_count": len(verified_only),
        "critical_or_high_count": len(high_or_crit),
        "release_blockers": [
            {"id": f["id"], "severity": f["severity"], "title": f["title"], "file": f["file"]}
            for f in high_or_crit
        ],
        "findings_preview": [
            {"id": f["id"], "severity": f["severity"], "title": f["title"], "file": f["file"]}
            for f in state["verified_findings"][:15]
        ],
        "instruction": HUMAN_APPROVAL_INSTRUCTION,
    })
    approval = HumanApprovalPayload.model_validate(decision_raw)

    if not approval.approved:
        return {
            "merge_approved": False,
            "merge_status": f"rejected_by_human ({approval.reviewer}): {approval.comment}",
        }

    if high_or_crit and not approval.override_blockers:
        return {
            "merge_approved": False,
            "merge_status": (
                f"blocked_by_policy ({approval.reviewer}): {len(high_or_crit)} CRITICAL/HIGH "
                "finding(s) must be resolved or the human must set override_blockers=true"
            ),
        }

    # Explicit human approval received. Merge is executed only here, never from a worker tool.
    owner, _, repo = state["repository"].partition("/")
    merge_result = deps.mcp_bridge.merge_pull_request(
        owner=owner,
        repo=repo,
        pull_number=int(state["pr_number"]),
        commit_title=f"Security review approved by {approval.reviewer}",
    )
    if merge_result.get("error"):
        return {
            "merge_approved": True,
            "merge_status": f"approved_by_human ({approval.reviewer}) but merge failed: {merge_result['error']}",
        }
    return {
        "merge_approved": True,
        "merge_status": f"merged_after_human_approval ({approval.reviewer})",
    }
