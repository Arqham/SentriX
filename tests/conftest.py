"""Shared pytest setup.

Environment variables must exist before `SentriX.config` is imported, because
the module builds the model chain at import time and raises when no provider is
configured. Tests never call a model; these values only satisfy the loader.
"""
from __future__ import annotations

import os
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
# The repo root *is* the `SentriX` package, so imports resolve when the folder
# that contains it is on sys.path. A normal `pip install -e .` makes that
# unnecessary; this keeps a plain `pytest` run working from a checkout.
PKG_PARENT = REPO_ROOT.parent
if str(PKG_PARENT) not in sys.path:
    sys.path.insert(0, str(PKG_PARENT))

os.environ.setdefault("NVIDIA_API_KEY", "test-key-not-real")
os.environ.setdefault("NVIDIA_BASE_URL", "https://example.invalid/v1")
os.environ.setdefault("NVIDIA_MODEL", "nvidia/test-model")
os.environ.setdefault("GITHUB_MCP_COMMAND", "")
os.environ.setdefault("OBSERVABILITY_ENABLED", "false")
