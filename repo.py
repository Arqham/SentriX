"""Repository access: discovery, bounded reads, search, git clone, URL parsing."""
from __future__ import annotations

import os
import re
import shutil
import subprocess
from pathlib import Path, PurePosixPath
from typing import Any
from urllib.parse import urlparse

from .config import (
    IGNORED_DIRS,
    MAX_CHARS_PER_READ,
    MAX_FILES,
    MAX_FILE_BYTES,
    MAX_LINES_PER_READ,
    MAX_TOTAL_SOURCE_BYTES,
    SENSITIVE_NAMES,
    SENSITIVE_PARTS,
    SPECIAL_FILENAMES,
    SUPPORTED_EXTENSIONS,
)
from .utils import redact_secrets, safe_rel_path


def is_sensitive_path(rel_path: str) -> bool:
    p = PurePosixPath(rel_path)
    if {part.lower() for part in p.parts} & SENSITIVE_PARTS:
        return True
    name = p.name.lower()
    if name in SENSITIVE_NAMES:
        return True
    if name.startswith(".env") or name.endswith((".pem", ".key", ".p12", ".pfx", ".jks")):
        return True
    return False



def eligible_file(path: Path, root: Path) -> bool:
    try:
        rel = path.relative_to(root).as_posix()
    except ValueError:
        return False
    if is_sensitive_path(rel) or path.is_symlink() or not path.is_file():
        return False
    if any(part.lower() in IGNORED_DIRS for part in path.relative_to(root).parts):
        return False
    return path.name in SPECIAL_FILENAMES or path.suffix.lower() in SUPPORTED_EXTENSIONS


def discover_files(root: Path) -> list[str]:
    found: list[str] = []
    total_bytes = 0
    for current, dirs, files in os.walk(root, followlinks=False):
        current_path = Path(current)
        dirs[:] = [
            d for d in dirs
            if d.lower() not in IGNORED_DIRS
            and not (current_path / d).is_symlink()
            and not is_sensitive_path((current_path / d).relative_to(root).as_posix())
        ]
        for filename in sorted(files):
            path = current_path / filename
            if not eligible_file(path, root):
                continue
            try:
                size = path.stat().st_size
            except OSError:
                continue
            if size <= 0 or size > MAX_FILE_BYTES:
                continue
            if total_bytes + size > MAX_TOTAL_SOURCE_BYTES:
                continue
            found.append(path.relative_to(root).as_posix())
            total_bytes += size
            if len(found) >= MAX_FILES:
                return found
    return found


def read_source_file(root: Path, rel_path: str, start_line: int = 1,
                     max_lines: int = MAX_LINES_PER_READ) -> dict[str, Any]:
    # Resolve the root once: Windows may return 8.3 short paths from tempfile,
    # which would otherwise break relative_to() on resolved file paths.
    root = root.resolve()
    path = safe_rel_path(root, rel_path)
    rel = path.relative_to(root).as_posix()
    if is_sensitive_path(rel) or not path.is_file() or not eligible_file(path, root):
        raise ValueError("File is not an eligible regular source file")
    if path.stat().st_size > MAX_FILE_BYTES:
        raise ValueError("File exceeds MAX_FILE_BYTES")
    if start_line < 1:
        raise ValueError("start_line must be >= 1")
    max_lines = max(1, min(int(max_lines), MAX_LINES_PER_READ))

    # Re-check immediately before read (TOCTOU hardening):
    # The file could have been replaced with a symlink after safe_rel_path returned.
    if path.is_symlink() or not path.is_file():
        raise ValueError("File was replaced or is a symbolic link")

    raw = path.read_bytes().decode("utf-8", errors="replace")
    lines = raw.splitlines()
    selected = lines[start_line - 1:start_line - 1 + max_lines]
    numbered = "\n".join(f"{start_line + i}: {line}" for i, line in enumerate(selected))
    numbered = redact_secrets(numbered)
    if len(numbered) > MAX_CHARS_PER_READ:
        numbered = numbered[:MAX_CHARS_PER_READ] + "\n[TRUNCATED: read smaller line ranges]"
    return {
        "path": rel,
        "start_line": start_line,
        "end_line": min(len(lines), start_line + len(selected) - 1) if selected else start_line,
        "total_lines": len(lines),
        "content": numbered,
    }


def search_source(root: Path, query: str, paths: list[str] | None = None) -> dict[str, Any]:
    if not isinstance(query, str) or not query.strip() or len(query) > 200:
        raise ValueError("Search query must be 1-200 characters")
    selected_paths = paths if paths else discover_files(root)
    matches: list[dict[str, str]] = []
    needle = query.lower()
    for rel in selected_paths[:MAX_FILES]:
        try:
            data = read_source_file(root, rel, 1, MAX_LINES_PER_READ)
        except (OSError, ValueError):
            continue
        for line in data["content"].splitlines():
            if needle in line.lower():
                matches.append({"file": rel, "match": line[:500]})
                if len(matches) >= 80:
                    return {"matches": matches, "truncated": True}
    return {"matches": matches, "truncated": False}



def parse_github_url(url: str) -> tuple[str, str]:
    raw = url.strip().strip("<>")
    # Accept the common "owner/repo" shorthand in addition to a full HTTPS URL.
    if "://" not in raw:
        parts = [p for p in raw.strip("/").split("/") if p]
        if len(parts) != 2:
            raise ValueError("Expected 'owner/repository' or https://github.com/owner/repository")
        owner, repo = parts[0], parts[1].removesuffix(".git")
        if not re.fullmatch(r"[A-Za-z0-9_.-]+", owner) or not re.fullmatch(r"[A-Za-z0-9_.-]+", repo):
            raise ValueError("Invalid GitHub owner or repository name")
        return owner, repo
    parsed = urlparse(raw)
    if parsed.scheme != "https" or parsed.hostname not in {"github.com", "www.github.com"}:
        raise ValueError("Only HTTPS URLs from github.com are accepted")
    if parsed.username or parsed.password or parsed.port:
        raise ValueError("Credentials and custom ports are not accepted in repository URLs")
    parts = [p for p in parsed.path.strip("/").split("/") if p]
    if len(parts) < 2:
        raise ValueError("Expected URL format: https://github.com/owner/repository")
    owner, repo = parts[0], parts[1].removesuffix(".git")
    if not re.fullmatch(r"[A-Za-z0-9_.-]+", owner) or not re.fullmatch(r"[A-Za-z0-9_.-]+", repo):
        raise ValueError("Invalid GitHub owner or repository name")
    return owner, repo


def _run_git(args: list[str], cwd: Path | None = None, timeout: int = 180) -> None:
    result = subprocess.run(
        ["git", *args],
        cwd=str(cwd) if cwd else None,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )
    if result.returncode != 0:
        detail = (result.stderr or result.stdout or "git command failed")[-1200:]
        raise RuntimeError(f"git {args[0]} failed: {detail}")


def clone_github_repository(url: str, destination: Path, branch: str | None = None,
                            pr: int | None = None,
                            commit: str | None = None) -> str:
    """
    Clone the requested GitHub revision:
    - --pr N  -> fetch refs/pull/N/head so the working tree is the PR head
    - --commit -> fetch that exact SHA
    - --branch -> shallow clone of that branch
    """
    owner, repo = parse_github_url(url)
    clean_url = f"https://github.com/{owner}/{repo}.git"
    if shutil.which("git") is None:
        raise RuntimeError("Git is required for GitHub scans. Install Git and retry.")

    if pr:
        destination.mkdir(parents=True, exist_ok=True)
        _run_git(["init", "-q"], destination)
        _run_git(["remote", "add", "origin", clean_url], destination)
        _run_git(["fetch", "--depth", "1", "--no-tags", "origin", f"pull/{pr}/head"], destination)
        _run_git(["checkout", "-q", "FETCH_HEAD"], destination)
        return f"{owner}/{repo}"

    if commit:
        destination.mkdir(parents=True, exist_ok=True)
        _run_git(["init", "-q"], destination)
        _run_git(["remote", "add", "origin", clean_url], destination)
        try:
            _run_git(["fetch", "--depth", "1", "--no-tags", "origin", commit], destination)
            _run_git(["checkout", "-q", "FETCH_HEAD"], destination)
            return f"{owner}/{repo}"
        except RuntimeError:
            # Some servers refuse fetching an arbitrary SHA; fall back to a
            # full clone of the default branch, then check out the commit.
            _run_git(["fetch", "--no-tags", "origin"], destination)
            _run_git(["checkout", "-q", commit], destination)
            return f"{owner}/{repo}"

    cmd = ["clone", "--depth", "1", "--no-tags"]
    if branch:
        cmd.extend(["--branch", branch])
    cmd.extend(["--", clean_url, str(destination)])
    _run_git(cmd)
    return f"{owner}/{repo}"
