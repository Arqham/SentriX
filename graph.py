"""LangGraph topology: checkpointing wrapper, routing, and graph wiring."""
from __future__ import annotations

import sys
from functools import partial
from pathlib import Path
from typing import Any

from langgraph.checkpoint.memory import MemorySaver
from langgraph.graph import END, START, StateGraph  # type: ignore[import-not-found]

from .checkpoint import save_checkpoint
from .config import MAX_ITERATIONS, MAX_TOTAL_TOKENS
from .llm import get_llm_client
from .mcp import GitHubMCPBridge
from .nodes import (
    AgentState,
    NodeDeps,
    human_approval_node,
    planner_node,
    replanner_node,
    step_worker_node,
    verifier_node,
)
from .observability import TraceRecorder
from .utils import utc_now


def route_after_worker(state: AgentState) -> str:
    if state["iteration_count"] >= MAX_ITERATIONS:
        return "verifier"
    if MAX_TOTAL_TOKENS and state["total_tokens"] >= MAX_TOTAL_TOKENS:
        return "verifier"
    return "replanner"


def route_after_replan(state: AgentState) -> str:
    if state["plan"] and state["iteration_count"] < MAX_ITERATIONS:
        return "step_worker"
    return "verifier"


def _checkpoint_payload(state_after: dict[str, Any]) -> dict[str, Any]:
    return {
        "version": 1,
        "repository": state_after["repository"],
        "source_type": state_after["source_type"],
        "branch": state_after.get("branch"),
        "commit_sha": state_after.get("commit_sha"),
        "pr_number": state_after.get("pr_number"),
        "pr_files": state_after.get("pr_files", []),
        "inventory_count": len(state_after["inventory"]),
        "read_files": state_after["read_files"],
        "plan": state_after["plan"],
        "completed_steps": state_after["completed_steps"],
        "discovered_targets": state_after["discovered_targets"],
        "candidate_findings": state_after["candidate_findings"],
        "verified_findings": state_after["verified_findings"],
        "rejected_count": state_after["rejected_count"],
        "iteration_count": state_after["iteration_count"],
        "total_tokens": state_after["total_tokens"],
        "limitations": state_after["limitations"],
        "started_at": state_after["started_at"],
        "updated_at": utc_now(),
    }


def checkpointed(node_fn: Any) -> Any:
    def wrapped(state: AgentState) -> dict[str, Any]:
        update = node_fn(state)
        ckpt_path = state.get("ckpt_path", "")
        if ckpt_path:
            try:
                save_checkpoint(Path(ckpt_path), _checkpoint_payload({**state, **update}))
            except Exception as exc:
                print(f"[checkpoint] warning: {exc}", file=sys.stderr, flush=True)
        return update

    wrapped.__name__ = getattr(node_fn, "__name__", "node")
    return wrapped


def build_agent_graph(mcp_bridge: GitHubMCPBridge, trace_recorder: TraceRecorder | None = None):
    deps = NodeDeps(client=get_llm_client(), mcp_bridge=mcp_bridge, trace_recorder=trace_recorder)

    graph = StateGraph(AgentState)
    graph.add_node("planner", checkpointed(partial(planner_node, deps)))
    graph.add_node("step_worker", checkpointed(partial(step_worker_node, deps)))
    graph.add_node("replanner", checkpointed(partial(replanner_node, deps)))
    graph.add_node("verifier", checkpointed(partial(verifier_node, deps)))
    graph.add_node("human_approval", checkpointed(partial(human_approval_node, deps)))

    graph.add_edge(START, "planner")
    graph.add_edge("planner", "step_worker")
    graph.add_conditional_edges(
        "step_worker", route_after_worker, {"replanner": "replanner", "verifier": "verifier"}
    )
    graph.add_conditional_edges(
        "replanner", route_after_replan, {"step_worker": "step_worker", "verifier": "verifier"}
    )
    graph.add_edge("verifier", "human_approval")
    graph.add_edge("human_approval", END)

    return graph.compile(checkpointer=MemorySaver())
