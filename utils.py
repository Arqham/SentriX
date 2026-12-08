"""Small deterministic helpers: time, secret redaction, safe paths, merging."""
from __future__ import annotations

import os
import re
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def redact_secrets(text: str) -> str:
    text = re.sub(
        r"(?i)((?:api[_-]?key|access[_-]?token|client[_-]?secret|password|passwd|github[_-]?token)\s*[:=]\s*['\"]?)([A-Za-z0-9_./+=-]{8,})",
        r"\1[REDACTED]",
        text,
    )
    text = re.sub(r"(?i)(AKIA[0-9A-Z]{16})", "[REDACTED_AWS_ACCESS_KEY]", text)
    # GitHub tokens appear in repos this tool scans; mask them on sight rather
    # than relying on a `key = value` shape.
    text = re.sub(
        r"\b(gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b",
        "[REDACTED_GITHUB_TOKEN]",
        text,
    )
    text = re.sub(
        r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----.*?-----END (?:RSA |EC |OPENSSH )?PRIVATE KEY-----",
        "[REDACTED_PRIVATE_KEY]",
        text,
        flags=re.DOTALL,
    )
    return text


def _reject_symlink_components(root: Path, requested: str) -> None:
    """Walk each path component with lstat and reject if any is a symlink.

    This prevents TOCTOU where an intermediate directory is a symlink
    pointing outside the root, which would pass the final `resolve()` check
    but allow escape at read time.
    """
    candidate = PurePosixPath(requested.replace("\\", "/"))
    parts = list(candidate.parts)
    current = root
    for part in parts:
        current = current / part
        try:
            if current.is_symlink():
                raise ValueError(f"Path component is a symbolic link: {current}")
        except OSError:
            # If we can't stat, be conservative and reject
            raise ValueError(f"Cannot verify path component: {current}")


def safe_rel_path(root: Path, requested: str) -> Path:
    if not isinstance(requested, str) or not requested.strip():
        raise ValueError("Path must be a non-empty string")
    candidate = PurePosixPath(requested.replace("\\", "/"))
    if candidate.is_absolute() or ".." in candidate.parts:
        raise ValueError("Absolute paths and parent traversal are not allowed")
    if re.match(r"^[A-Za-z]:", requested):
        raise ValueError("Drive-letter paths are not allowed")

    # Check each component for symlinks before resolving
    _reject_symlink_components(root, requested)

    target = (root / Path(*candidate.parts)).resolve()
    root_resolved = root.resolve()

    # Belt-and-braces: compare realpath to defeat junction points on Windows
    try:
        target_real = Path(os.path.realpath(target))
        root_real = Path(os.path.realpath(root_resolved))
        if target_real != root_real and root_real not in target_real.parents:
            raise ValueError("Path escapes the selected repository (realpath check)")
    except OSError:
        pass  # If realpath fails, fall back to resolved check

    if target != root_resolved and root_resolved not in target.parents:
        raise ValueError("Path escapes the selected repository")
    if target.is_symlink():
        raise ValueError("Symbolic links are not readable")
    return target


def _merge_unique_strings(existing: list[str], incoming: list[str], limit: int = 50) -> list[str]:
    merged: list[str] = []
    seen: set[str] = set()
    for item in list(existing) + list(incoming):
        text = str(item).strip()
        if text and text not in seen:
            seen.add(text)
            merged.append(text)
            if len(merged) >= limit:
                break
    return merged
