"""Ask a person about one message, using small files so the answer can come from another terminal.

The MCP client owns the proxy's stdin and stdout, so the question cannot be asked there. It is also not sent through the
model, which may be the thing under attack.
"""

from __future__ import annotations

import json
import secrets
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from .state import write_json


class ApprovalQueue:
    def __init__(self, folder: Path, poll_seconds: float = 0.1) -> None:
        self.folder = folder / "approvals"
        self.folder.mkdir(parents=True, exist_ok=True)
        self.poll = poll_seconds

    def _files(self, request_id: str) -> tuple[Path, Path]:
        if not (len(request_id) == 8 and all(c in "0123456789abcdef" for c in request_id)):
            raise ValueError(f"{request_id!r} is not an approval id")
        return self.folder / f"{request_id}.request.json", self.folder / f"{request_id}.answer.json"

    def ask(self, details: dict[str, Any], timeout: float) -> tuple[str, str]:
        """Wait for an answer. Returns (id, approved | denied | timeout)."""
        request_id = secrets.token_hex(4)
        request, answer = self._files(request_id)
        deadline = time.monotonic() + timeout
        expires = datetime.fromtimestamp(time.time() + timeout, UTC).isoformat(timespec="seconds")
        write_json(request, {"id": request_id, "expires": expires, **details})
        try:
            while time.monotonic() < deadline:
                if answer.exists():
                    approved = json.loads(answer.read_text("utf-8")).get("approved") is True
                    return request_id, "approved" if approved else "denied"
                time.sleep(self.poll)
            return request_id, "timeout"
        finally:
            request.unlink(missing_ok=True)
            answer.unlink(missing_ok=True)

    def waiting(self) -> list[dict[str, Any]]:
        now = datetime.now(UTC).isoformat(timespec="seconds")
        items = []
        for path in sorted(self.folder.glob("*.request.json")):
            try:
                item = json.loads(path.read_text("utf-8"))
            except (OSError, ValueError):
                continue  # answered or removed while listing
            if item["expires"] >= now:
                items.append(item)
        return items

    def answer(self, request_id: str, approved: bool) -> bool:
        request, answer = self._files(request_id)
        if not request.exists():
            return False
        write_json(answer, {"approved": approved})
        return True
