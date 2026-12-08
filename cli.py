"""Command-line entry point and orchestration for the modular agent."""
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import sys
import tempfile
from datetime import datetime
from pathlib import Path
from typing import Any

from langgraph.types import Command

from .checkpoint import (
    build_target_key,
    checkpoint_path_for,
    load_checkpoint,
)
from .config import (
    GITHUB_MCP_ARGS,
    GITHUB_MCP_COMMAND,
    OUTPUT_DIR,
    MAX_FILE_BYTES,
    MAX_FILES,
    MAX_ITERATIONS,
    MAX_LINES_PER_READ,
    MAX_TOTAL_SOURCE_BYTES,
    MODEL_CHAIN,
)
from .graph import build_agent_graph
from .mcp import GitHubMCPBridge
from .nodes import AgentState
from .repo import clone_github_repository, discover_files
from .observability import TraceRecorder

# Windows consoles default to a legacy code page. Model output frequently
# contains characters outside it (e.g. non-breaking hyphens in "Cross-Site"),
# which previously crashed the run while printing a finding. Force UTF-8 with
# replacement so reporting can never fail on encoding.
for _stream in (sys.stdout, sys.stderr):
    try:
        _stream.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass
from .report import build_and_write_reports
from .schemas import HumanApprovalPayload
from .utils import utc_now


# ------------------------------------ CLI -------------------------------------

def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Autonomous Security Review Agent (LangGraph + Pydantic + MCP)")
    src = parser.add_mutually_exclusive_group(required=True)
    src.add_argument("--local", help="Path to local repository")
    src.add_argument("--github", help="GitHub repo as https://github.com/owner/repo or owner/repo")
    parser.add_argument("--branch", help="Optional target branch name")
    parser.add_argument("--commit", help="Optional commit SHA for context")
    parser.add_argument("--pr", type=int, help="Optional open Pull Request number to inspect via MCP")
    parser.add_argument("--allow-merge-gate", action="store_true", help="Pause at HITL approval gate before PR merge")
    parser.add_argument("--fresh", action="store_true", help="Ignore any existing checkpoint and start a new scan")
    args = parser.parse_args()

    if args.pr is not None:
        if args.pr < 1:
            parser.error("--pr must be a positive integer")
        if not args.github:
            parser.error("--pr requires --github")
        if not GITHUB_MCP_COMMAND:
            parser.error("--pr requires a configured GitHub MCP server (set GITHUB_MCP_COMMAND)")
    if args.allow_merge_gate:
        if not args.github:
            parser.error("--allow-merge-gate requires --github and --pr")
        if args.pr is None:
            parser.error("--allow-merge-gate requires --pr")
    if args.commit and not re.fullmatch(r"[0-9a-fA-F]{7,40}", args.commit):
        parser.error("--commit must be a 7-40 character hexadecimal SHA")
    return args


def validate_runtime_config(args: argparse.Namespace) -> list[str]:
    """Validate runtime configuration before scanning.

    Returns a list of soft warnings. Hard failures raise SystemExit(2).
    """
    warnings: list[str] = []

    # Hard: model chain must have at least one provider with API key
    if not MODEL_CHAIN:
        sys.stderr.write("[ERROR] No LLM models configured. Set NVIDIA_/OPENROUTER_/GROQ_*_BASE_URL, *_API_KEY, *_MODEL[_FALLBACKS] in .env, or set MODEL_PROVIDER_ORDER.\n")
        sys.exit(2)

    # Check if any provider has a resolvable API key
    has_any_key = any(ref.api_key for ref in MODEL_CHAIN)
    if not has_any_key:
        sys.stderr.write("[ERROR] No API keys found for any configured provider.\n")
        sys.exit(2)

    # Hard: git must be available for --github
    if args.github and shutil.which("git") is None:
        sys.stderr.write("[ERROR] Git is required for GitHub scans. Install Git and retry.\n")
        sys.exit(2)

    # Hard: output directory must be creatable/writable
    try:
        OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
        test_file = OUTPUT_DIR / ".write_test"
        test_file.write_text("test", encoding="utf-8")
        test_file.unlink()
    except OSError as exc:
        sys.stderr.write(f"[ERROR] Output directory not writable: {OUTPUT_DIR} ({exc})\n")
        sys.exit(2)

    # Hard: bounds checks
    if MAX_FILE_BYTES <= 0:
        sys.stderr.write("[ERROR] MAX_FILE_BYTES must be > 0\n")
        sys.exit(2)
    if MAX_LINES_PER_READ <= 0:
        sys.stderr.write("[ERROR] MAX_LINES_PER_READ must be > 0\n")
        sys.exit(2)
    if MAX_ITERATIONS <= 0:
        sys.stderr.write("[ERROR] MAX_ITERATIONS must be > 0\n")
        sys.exit(2)

    # Soft: only one provider configured (no failover)
    configured_providers = {ref.provider for ref in MODEL_CHAIN}
    if len(configured_providers) == 1:
        warnings.append(f"Only one LLM provider configured ({next(iter(configured_providers))}); no failover available")

    # Soft: Langfuse settings present but no key
    langfuse_keys = [
        os.getenv("LANGFUSE_PUBLIC_KEY", "").strip(),
        os.getenv("LANGFUSE_SECRET_KEY", "").strip(),
    ]
    langfuse_enabled = os.getenv("LANGFUSE_ENABLED", "false").strip().lower() in {"true", "1", "yes", "on"}
    if langfuse_enabled and not all(langfuse_keys):
        warnings.append("LANGFUSE_ENABLED=true but LANGFUSE_PUBLIC_KEY/SECRET_KEY not set; tracing will be local only")

    # Soft: total source bytes cap can never bind
    if MAX_TOTAL_SOURCE_BYTES > MAX_FILE_BYTES * MAX_FILES:
        warnings.append(
            f"MAX_TOTAL_SOURCE_BYTES ({MAX_TOTAL_SOURCE_BYTES}) exceeds "
            f"MAX_FILE_BYTES * MAX_FILES ({MAX_FILE_BYTES * MAX_FILES}); "
            "the total limit will never bind"
        )

    return warnings


def main() -> int:
    args = parse_args()
    warnings = validate_runtime_config(args)
    for w in warnings:
        print(f"[warning] {w}", flush=True)

    temp_dir = None

    try:
        if args.local:
            root = Path(args.local).expanduser().resolve()
            if not root.is_dir():
                raise ValueError(f"Local directory does not exist: {root}")
            repository = root.name
            source_type = "local"
        else:
            temp_dir = tempfile.TemporaryDirectory(prefix="sec_agent_", ignore_cleanup_errors=True)
            root = Path(temp_dir.name) / "repo"
            repository = clone_github_repository(
                args.github, root, branch=args.branch, pr=args.pr, commit=args.commit
            )
            source_type = "github"

        inventory = discover_files(root)
        if not inventory:
            raise RuntimeError("No eligible source files discovered.")

        target_key = build_target_key(source_type, repository, root)
        ckpt_path = checkpoint_path_for(OUTPUT_DIR, target_key)
        existing = None if args.fresh else load_checkpoint(ckpt_path)

        resumed_read: list[str] = []
        completed_steps: list[dict[str, Any]] = []
        candidate_findings: list[dict[str, Any]] = []
        verified_findings: list[dict[str, Any]] = []
        rejected_count = 0
        iteration_count = 0
        total_tokens = 0
        limitations: list[str] = []
        started_at = utc_now()

        if existing and existing.get("source_type") == source_type:
            resumed_read = sorted(set(existing.get("read_files", [])) & set(inventory))
            completed_steps = list(existing.get("completed_steps", []))
            candidate_findings = list(existing.get("candidate_findings", []))
            verified_findings = list(existing.get("verified_findings", []))
            rejected_count = int(existing.get("rejected_count", 0) or 0)
            # The iteration cap is a per-invocation safety budget: a resumed run
            # must not start with the previous run's spent budget.
            iteration_count = 0
            total_tokens = int(existing.get("total_tokens", 0) or 0)
            limitations = list(existing.get("limitations", []))
            started_at = existing.get("started_at") or started_at
            print(
                f"Resuming from checkpoint: {len(resumed_read)}/{len(inventory)} files already "
                f"reviewed, {len(verified_findings)} verified finding(s) retained.",
                flush=True,
            )
        elif args.fresh:
            print("Starting a fresh scan (--fresh).", flush=True)

        mcp_bridge = GitHubMCPBridge(
            command=GITHUB_MCP_COMMAND,
            args=GITHUB_MCP_ARGS,
            env={"GITHUB_PERSONAL_ACCESS_TOKEN": os.getenv("GITHUB_TOKEN", "")},
        )
        trace_recorder = TraceRecorder()
        app = build_agent_graph(mcp_bridge, trace_recorder=trace_recorder)
        config = {"configurable": {"thread_id": f"{target_key}_{datetime.now().strftime('%Y%m%d%H%M%S')}"}}

        initial_state: AgentState = {
            "repo_root": str(root),
            "repository": repository,
            "source_type": source_type,
            "branch": args.branch,
            "commit_sha": args.commit,
            "pr_number": args.pr,
            "pr_files": [],
            "target_key": target_key,
            "ckpt_path": str(ckpt_path),
            "allow_merge_gate": args.allow_merge_gate,
            "inventory": inventory,
            "plan": [],
            "completed_steps": completed_steps,
            "discovered_targets": [],
            "read_files": resumed_read,
            "candidate_findings": candidate_findings,
            "verified_findings": verified_findings,
            "rejected_count": rejected_count,
            "iteration_count": iteration_count,
            "total_tokens": total_tokens,
            "merge_approved": None,
            "merge_status": "not_requested",
            "started_at": started_at,
            "limitations": limitations,
        }

        state_out = app.invoke(initial_state, config=config)

        # Handle HITL interrupt if paused for PR merge approval
        while "__interrupt__" in state_out and state_out["__interrupt__"]:
            intr = state_out["__interrupt__"][0]
            print("\n=== HUMAN APPROVAL REQUIRED BEFORE PR MERGE ===", flush=True)
            print(json.dumps(intr.value, indent=2), flush=True)
            ans = input("Approve PR merge? (yes/no): ").strip().lower()
            approved = ans in {"y", "yes", "true", "1"}
            reviewer = input("Reviewer name [security_lead]: ").strip() or "security_lead"
            comment = input("Approval/rejection comment: ").strip()
            override = False
            gate = intr.value if isinstance(intr.value, dict) else {}
            if approved and int(gate.get("critical_or_high_count", 0) or 0) > 0:
                ov = input("CRITICAL/HIGH findings remain. Override blockers? (yes/no): ").strip().lower()
                override = ov in {"y", "yes", "true", "1"}
            resume_payload = HumanApprovalPayload(
                approved=approved,
                reviewer=reviewer,
                comment=comment,
                override_blockers=override,
            ).model_dump()
            state_out = app.invoke(Command(resume=resume_payload), config=config)

        json_path, md_path, html_path, report = build_and_write_reports(state_out, OUTPUT_DIR)
        print(f"\nCompleted. Verified findings: {report['summary']['total_findings']} | Risk: {report['summary']['overall_risk']}", flush=True)
        print(f"JSON report : {json_path}", flush=True)
        print(f"MD report   : {md_path}", flush=True)
        print(f"HTML report : {html_path}", flush=True)
        print(f"Checkpoint  : {ckpt_path}", flush=True)
        try:
            trace_path = trace_recorder.save()
            print(f"Trace       : {trace_path}", flush=True)
        except Exception as exc:
            print(f"[observability] trace save skipped: {exc}", flush=True)
        return 0

    except KeyboardInterrupt:
        print("\nInterrupted by user. Progress up to the last completed step is in the checkpoint.", flush=True)
        return 130
    except Exception as exc:
        print(f"\n[ERROR] {exc}", file=sys.stderr, flush=True)
        return 1
    finally:
        if temp_dir is not None:
            temp_dir.cleanup()


if __name__ == "__main__":
    raise SystemExit(main())
