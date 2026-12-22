"""Where AgentGuard keeps its own files, and safe ways to write them."""

from __future__ import annotations

import contextlib
import json
import os
import re
import uuid
from pathlib import Path
from typing import Any


def state_dir(override: str | None = None) -> Path:
    path = Path(override or os.environ.get("AGENTGUARD_HOME") or Path.home() / ".agentguard")
    path.mkdir(parents=True, exist_ok=True)
    with contextlib.suppress(OSError):
        path.chmod(0o700)  # has no real effect on Windows, where the user profile already limits access
    return path


def safe_name(name: str) -> str:
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}", name):
        raise ValueError(f"server name {name!r} may only use letters, digits, dot, dash and underscore")
    return name


def write_json(path: Path, data: Any) -> None:
    """Write to a temporary file and rename it, so a crash cannot leave half a file."""
    path.parent.mkdir(parents=True, exist_ok=True)
    temp = path.with_name(f".{path.name}.{uuid.uuid4().hex[:8]}.tmp")
    try:
        with temp.open("w", encoding="utf-8") as handle:
            json.dump(data, handle, indent=2, sort_keys=True)
            handle.flush()
            os.fsync(handle.fileno())
        temp.replace(path)
    finally:
        temp.unlink(missing_ok=True)
