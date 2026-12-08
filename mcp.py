"""GitHub MCP bridge (read-only worker access; merge only after human approval)."""
from __future__ import annotations

import asyncio
import json
import os
import random
import re
import time
from typing import Any

from .config import (
    MAX_CHARS_PER_READ,
    MCP_RETRIES,
    MCP_RETRY_BASE_DELAY,
    MCP_RETRY_MAX_DELAY,
    MCP_TIMEOUT_SECONDS,
)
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


def _serialize_mcp_result(res: Any) -> str:
    """Serialize MCP tool result content blocks to text."""
    # res.content is a list of TextContent, ImageContent, or EmbeddedResource
    if hasattr(res, "content") and isinstance(res.content, list):
        parts: list[str] = []
        for item in res.content:
            if hasattr(item, "text"):
                parts.append(item.text)
            elif hasattr(item, "data"):
                parts.append(str(item.data))
            else:
                parts.append(str(item))
        return "\n".join(parts)
    return str(res)


def _is_transient_mcp_error(text: str) -> bool:
    """Check if MCP error text indicates a transient failure worth retrying."""
    if not text:
        return False
    lower = text.lower()
    return any(
        marker in lower
        for marker in (
            "rate limit",
            "502",
            "503",
            "timeout",
            "timed out",
            "connection refused",
            "connection reset",
            "unavailable",
            "overloaded",
        )
    )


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

    def _call_with_retry(self, tool_name: str, arguments: dict[str, Any],
                         allow_mutating: bool = False) -> dict[str, Any]:
        """Call MCP tool with timeout and retry logic."""
        last_error: Exception | None = None

        for attempt in range(MCP_RETRIES + 1):
            try:
                async def _do_call():
                    return await asyncio.wait_for(
                        self._call_tool_async(tool_name, arguments, allow_mutating),
                        timeout=MCP_TIMEOUT_SECONDS,
                    )

                res = asyncio.run(_do_call())

                # Check for MCP-level error
                if hasattr(res, "isError") and res.isError:
                    error_text = _serialize_mcp_result(res)
                    if attempt < MCP_RETRIES and _is_transient_mcp_error(error_text):
                        delay = min(
                            MCP_RETRY_BASE_DELAY * (2 ** attempt),
                            MCP_RETRY_MAX_DELAY,
                        )
                        delay += random.uniform(0.0, min(1.0, delay * 0.25))
                        time.sleep(delay)
                        continue
                    return {"mcp_tool": tool_name, "error": redact_secrets(error_text)[:500]}

                # Success - serialize content properly
                text = redact_secrets(_serialize_mcp_result(res))[:MAX_CHARS_PER_READ]
                return {"mcp_tool": tool_name, "result": text}

            except asyncio.TimeoutError as exc:
                last_error = exc
                if attempt < MCP_RETRIES:
                    delay = min(
                        MCP_RETRY_BASE_DELAY * (2 ** attempt),
                        MCP_RETRY_MAX_DELAY,
                    )
                    delay += random.uniform(0.0, min(1.0, delay * 0.25))
                    time.sleep(delay)
                    continue
                return {"mcp_tool": tool_name, "error": f"MCP timeout after {MCP_TIMEOUT_SECONDS}s"}

            except Exception as exc:
                last_error = exc
                error_text = str(exc)
                if attempt < MCP_RETRIES and _is_transient_mcp_error(error_text):
                    delay = min(
                        MCP_RETRY_BASE_DELAY * (2 ** attempt),
                        MCP_RETRY_MAX_DELAY,
                    )
                    delay += random.uniform(0.0, min(1.0, delay * 0.25))
                    time.sleep(delay)
                    continue
                return {"mcp_tool": tool_name, "error": redact_secrets(error_text)[:500]}

        # Exhausted retries
        return {"mcp_tool": tool_name, "error": redact_secrets(str(last_error))[:500]}

    def call_tool(self, tool_name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        if not self.is_configured():
            return {"error": "GitHub MCP server not configured (set GITHUB_MCP_COMMAND)."}
        return self._call_with_retry(tool_name, arguments, allow_mutating=False)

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
        return self._call_with_retry("merge_pull_request", arguments, allow_mutating=True)