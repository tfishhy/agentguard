"""Remember each tool's definition, so a server cannot swap it later without being noticed.

This is trust on first use: a tool that is bad the first time it is seen is left to the content rules.
"""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from .state import safe_name, write_json


def fingerprint(tool: dict[str, Any]) -> str:
    """Hash everything the model can see. _meta is left out because servers may change it on every request."""
    visible = {k: v for k, v in tool.items() if k != "_meta"}
    text = json.dumps(visible, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(text.encode()).hexdigest()


class PinStore:
    def __init__(self, folder: Path, server: str) -> None:
        self.path = folder / "pins" / f"{safe_name(server)}.json"
        self.data: dict[str, Any] = {"complete": False, "tools": {}, "held": {}}
        self.reload()

    def reload(self) -> None:
        """Read the file again, so an approval given in another terminal takes effect. A damaged file raises."""
        if self.path.exists():
            data = json.loads(self.path.read_text("utf-8"))
            if set(data) != {"complete", "tools", "held"}:
                raise ValueError(f"{self.path} is damaged. Check it, then delete it to start again")
            self.data = data

    def save(self) -> None:
        write_json(self.path, self.data)

    def status(self, tool: dict[str, Any]) -> str:
        """Return same, approved, changed, new (added after the first full list) or first."""
        pinned = self.data["tools"].get(tool["name"])
        if pinned is None:
            already_held = tool["name"] in self.data["held"]
            return "new" if self.data["complete"] and not already_held else "first"
        if pinned["sha256"] != fingerprint(tool):
            return "changed"
        return "approved" if pinned["by"] == "user" else "same"

    def pin(self, tool: dict[str, Any], by: str = "first_use") -> None:
        self.data["tools"][tool["name"]] = {"sha256": fingerprint(tool), "by": by, "at": _now()}
        self.data["held"].pop(tool["name"], None)

    def hold(self, tool: dict[str, Any], reason: str) -> None:
        """Record a tool that is being kept from the client, so a person can review and approve that exact version."""
        self.data["held"][tool["name"]] = {
            "sha256": fingerprint(tool),
            "reason": reason,
            "at": _now(),
            "definition": {k: v for k, v in tool.items() if k != "_meta"},
        }

    def approve(self, name: str) -> bool:
        held = self.data["held"].pop(name, None)
        if held is None:
            return False
        self.data["tools"][name] = {"sha256": held["sha256"], "by": "user", "at": _now()}
        self.save()
        return True


def _now() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")
