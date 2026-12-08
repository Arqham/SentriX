"""Checkpoint naming, atomic writes and resume loading."""
from __future__ import annotations

from pathlib import Path

from SentriX.checkpoint import (
    build_target_key,
    checkpoint_path_for,
    load_checkpoint,
    save_checkpoint,
)


def test_round_trip_and_no_partial_file_left(tmp_path: Path) -> None:
    path = checkpoint_path_for(tmp_path, "repo_abc123")

    save_checkpoint(path, {"read_files": ["a.py"], "verified_findings": [{"id": "F1"}]})

    assert load_checkpoint(path) == {
        "read_files": ["a.py"],
        "verified_findings": [{"id": "F1"}],
    }
    assert list(path.parent.glob("*.tmp")) == []


def test_checkpoint_lives_under_dot_checkpoints(tmp_path: Path) -> None:
    path = checkpoint_path_for(tmp_path, "repo_abc123")
    assert path.parent.name == ".checkpoints"
    assert path.suffix == ".json"


def test_missing_checkpoint_returns_none(tmp_path: Path) -> None:
    assert load_checkpoint(tmp_path / ".checkpoints" / "nope.json") is None


def test_corrupt_checkpoint_returns_none(tmp_path: Path) -> None:
    path = checkpoint_path_for(tmp_path, "repo_abc123")
    path.parent.mkdir(parents=True)
    path.write_text("{not valid json", encoding="utf-8")

    assert load_checkpoint(path) is None


def test_target_key_is_stable_and_filesystem_safe(tmp_path: Path) -> None:
    first = build_target_key("github", "Arqham/SentriX", tmp_path)
    second = build_target_key("github", "Arqham/SentriX", tmp_path)

    assert first == second
    assert "/" not in first and "\\" not in first
    assert first.startswith("Arqham_SentriX_")


def test_target_key_differs_for_different_targets(tmp_path: Path) -> None:
    local = build_target_key("local", "SentriX", tmp_path)
    remote = build_target_key("github", "SentriX", tmp_path)

    assert local != remote
