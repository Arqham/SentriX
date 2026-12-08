"""Checkpoint naming, atomic save, and resume loading."""
from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from typing import Any

from .config import OUTPUT_DIR  # noqa: F401  (re-exported for callers)


def build_target_key(source_type: str, repository: str, root: Path) -> str:
    basis = (f"github:{repository}" if source_type == "github"
             else f"local:{root.resolve()}")
    digest = hashlib.sha256(basis.encode("utf-8")).hexdigest()[:12]
    safe_name = re.sub(r"[^A-Za-z0-9_.-]+", "_", repository).strip("_") or "repo"
    return f"{safe_name}_{digest}"


def checkpoint_path_for(output_dir: Path, target_key: str) -> Path:
    return output_dir / ".checkpoints" / f"{target_key}.json"


def load_checkpoint(ckpt_path: Path) -> dict[str, Any] | None:
    if not ckpt_path.is_file():
        return None
    try:
        data = json.loads(ckpt_path.read_text(encoding="utf-8"))
        if isinstance(data, dict):
            return data
    except Exception as exc:
        print(f"[warning] Could not load checkpoint {ckpt_path}: {exc}", flush=True)
    return None


def save_checkpoint(ckpt_path: Path, state: dict[str, Any]) -> None:
    ckpt_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = ckpt_path.with_suffix(".json.tmp")
    tmp_path.write_text(json.dumps(state, indent=2, ensure_ascii=False), encoding="utf-8")
    tmp_path.replace(ckpt_path)
