"""GitHub MCP bridge (read-only worker access; merge only after human approval)."""
from __future__ import annotations

import asyncio
import json
import os
import re
from typing import Any

from .config import MAX_CHARS_PER_READ
from .utils import redact_secrets


def extract_mcp_file_paths(payload: Any, inventory: list[str]) -> list[str]:
    """Best-effort extraction of repository-relative paths from MCP JSON/text output."""
    text = payload if isinstance(payload, str) else json.dumps(payload)
    found = re.findall(r'"(?:filename|path)"\s*:\s*"([^"]+)"', text)
    inventory_set = set(inventory)
    paths: list[str] = []
    for raw in found:
        candidate = raw.replace("\\", "/").lstrip("/")
        if candidate in inventory_set and candidate not in paths:
            paths.append(candidate)
    return paths




class GitHubMCPBridge:
    """
    Connects to a configured GitHub MCP server via stdio to inspect repository,
    branch, commit, and open PR metadata/diffs. Mutating merge tools are blocked
    from autonomous worker calls.
    """

    BLOCKED_TOOLS = {"merge_pull_request", "create_or_update_file", "delete_file", "push_files"}

    def __init__(self, command: str, args: list[str], env: dict[str, str] | None = None):
        self.command = command
        self.args = args
        self.env = env or {}

    def is_configured(self) -> bool:
        return bool(self.command)

    async def _call_tool_async(self, tool_name: str, arguments: dict[str, Any],
                               allow_mutating: bool = False) -> Any:
        if tool_name in self.BLOCKED_TOOLS and not allow_mutating:
            raise PermissionError(f"MCP tool {tool_name!r} is blocked from autonomous execution")
        from mcp import ClientSession, StdioServerParameters
        from mcp.client.stdio import stdio_client

        merged_env = {**os.environ, **self.env}
        params = StdioServerParameters(command=self.command, args=self.args, env=merged_env)
        async with stdio_client(params) as (read_stream, write_stream):
            async with ClientSession(read_stream, write_stream) as session:
                await session.initialize()
                res = await session.call_tool(tool_name, arguments=arguments)
                return res

    def call_tool(self, tool_name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        if not self.is_configured():
            return {"error": "GitHub MCP server not configured (set GITHUB_MCP_COMMAND)."}
        try:
            raw = asyncio.run(self._call_tool_async(tool_name, arguments))
            text = redact_secrets(str(raw))[:MAX_CHARS_PER_READ]
            return {"mcp_tool": tool_name, "result": text}
        except Exception as exc:
            return {"mcp_tool": tool_name, "error": redact_secrets(str(exc))[:500]}

    def merge_pull_request(self, owner: str, repo: str, pull_number: int,
                           commit_title: str = "") -> dict[str, Any]:
        """
        Execute a PR merge. This is deliberately NOT reachable through call_tool();
        it may only be invoked by the human_approval node after explicit consent.
        """
        if not self.is_configured():
            return {"error": "GitHub MCP server not configured; merge not executed."}
        arguments: dict[str, Any] = {
            "owner": owner,
            "repo": repo,
            "pull_number": pull_number,
        }
        if commit_title:
            arguments["commit_title"] = commit_title[:200]
        try:
            raw = asyncio.run(self._call_tool_async("merge_pull_request", arguments, allow_mutating=True))
            return {"mcp_tool": "merge_pull_request", "result": redact_secrets(str(raw))[:1000]}
        except Exception as exc:
            return {"mcp_tool": "merge_pull_request", "error": redact_secrets(str(exc))[:500]}
