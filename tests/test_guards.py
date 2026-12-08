"""The guardrails that keep autonomy away from mutations."""
from __future__ import annotations

import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

from SentriX.cli import parse_args
from SentriX.mcp import GitHubMCPBridge
from SentriX.nodes import make_worker_executor


def test_mcp_bridge_blocks_mutating_tools() -> None:
    bridge = GitHubMCPBridge(command="docker", args=["run", "ghcr.io/github/github-mcp-server"])

    result = bridge.call_tool("merge_pull_request", {"pull_number": 1})

    assert "error" in result
    assert "blocked" in result["error"].lower()


@pytest.mark.parametrize(
    "tool",
    ["merge_pull_request", "create_or_update_file", "delete_file", "push_files"],
)
def test_every_mutating_tool_is_blocked(tool: str) -> None:
    assert tool in GitHubMCPBridge.BLOCKED_TOOLS


def test_mcp_bridge_returns_error_when_unconfigured() -> None:
    result = GitHubMCPBridge(command="", args=[]).call_tool("get_file_contents", {})

    assert "not configured" in result["error"]


def test_worker_rejects_tools_outside_the_allow_list(tmp_path: Path) -> None:
    executor = make_worker_executor(SimpleNamespace(mcp_bridge=None), tmp_path, ["a.py"])

    with pytest.raises(ValueError):
        executor("run_shell", {"command": "rm -rf /"}, set())


def test_worker_read_file_blocks_path_traversal(tmp_path: Path) -> None:
    (tmp_path / "a.py").write_text("x = 1\n", encoding="utf-8")
    executor = make_worker_executor(SimpleNamespace(mcp_bridge=None), tmp_path, ["a.py"])

    with pytest.raises(ValueError):
        executor("read_file", {"path": "../../etc/passwd"}, set())


def test_worker_list_files_stays_within_inventory(tmp_path: Path) -> None:
    executor = make_worker_executor(
        SimpleNamespace(mcp_bridge=None), tmp_path, ["src/a.py", "src/b.py", "web/c.js"]
    )

    result = executor("list_files", {"prefix": "src/"}, set())

    assert result["files"] == ["src/a.py", "src/b.py"]
    assert result["total"] == 2


def _argv(monkeypatch: pytest.MonkeyPatch, *args: str) -> None:
    monkeypatch.setattr(sys, "argv", ["sentrix", *args])


def test_cli_requires_a_target(monkeypatch: pytest.MonkeyPatch) -> None:
    _argv(monkeypatch)
    with pytest.raises(SystemExit):
        parse_args()


def test_cli_rejects_pr_without_github(monkeypatch: pytest.MonkeyPatch) -> None:
    _argv(monkeypatch, "--local", ".", "--pr", "1")
    with pytest.raises(SystemExit):
        parse_args()


def test_cli_rejects_merge_gate_without_pr(monkeypatch: pytest.MonkeyPatch) -> None:
    _argv(monkeypatch, "--local", ".", "--allow-merge-gate")
    with pytest.raises(SystemExit):
        parse_args()


def test_cli_rejects_non_hex_commit(monkeypatch: pytest.MonkeyPatch) -> None:
    _argv(monkeypatch, "--github", "owner/repo", "--commit", "not-a-sha")
    with pytest.raises(SystemExit):
        parse_args()


def test_cli_accepts_a_plain_local_scan(monkeypatch: pytest.MonkeyPatch) -> None:
    _argv(monkeypatch, "--local", ".", "--fresh")

    args = parse_args()

    assert args.local == "."
    assert args.fresh is True
    assert args.pr is None
