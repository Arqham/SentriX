"""SentriX — autonomous AI security-review agent.

Plans inspection steps, scans a repository with bounded read-only tools,
re-plans on discovery, verifies every candidate against real source lines and
emits JSON/Markdown/HTML reports. Changes to a GitHub PR require human approval.

Run it with either form:

    sentrix --local "C:/path/to/repo"        # after `pip install -e .`
    python -m SentriX --local "C:/path/to/repo"   # from the package's parent dir
"""
__all__ = [
    "cli",
    "config",
    "findings",
    "graph",
    "llm",
    "mcp",
    "nodes",
    "report",
    "repo",
    "schemas",
]

__version__ = "1.0.0"
