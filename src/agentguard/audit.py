"""Security log: one JSON object per line, Elastic Common Schema names where they exist, secrets removed.

Each record holds the hash of the one before it, so an edited or deleted line is detectable. Removing lines from the end
is not, unless the log is also shipped elsewhere.
"""

from __future__ import annotations

import hashlib
import json
import os
import threading
import uuid
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from . import __version__, secrets
from .ruleset import Finding

GENESIS = "0" * 64
SEVERITY_NUMBER = {"info": 1, "low": 3, "medium": 5, "high": 8}
_ATLAS = "MITRE ATLAS"
_ATTACK = "MITRE ATT&CK"


class AuditError(RuntimeError):
    """The log could not be written. The message being handled must be blocked."""


def _digest(record: dict[str, Any]) -> str:
    return hashlib.sha256(json.dumps(record, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


class AuditLog:
    def __init__(self, path: Path, server: str) -> None:
        self.path = path
        self.server = server
        self.session = uuid.uuid4().hex
        self._previous = GENESIS
        self._sequence = 0
        self._lock = threading.Lock()
        path.parent.mkdir(parents=True, exist_ok=True)

    def write(
        self,
        action: str,
        *,
        outcome: str = "allow",
        severity: str = "info",
        reason: str = "",
        findings: list[Finding] | None = None,
        tool: str | None = None,
        method: str | None = None,
        direction: str | None = None,
        enforced: bool = True,
        payload: Any = None,
        extra: dict[str, Any] | None = None,
    ) -> None:
        findings = findings or []
        techniques = {
            f.mapping[k]: name
            for f in findings
            for k, name in (("atlas", _ATLAS), ("attack", _ATTACK))
            if k in f.mapping
        }
        record: dict[str, Any] = {
            "@timestamp": datetime.now(UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z"),
            "ecs": {"version": "8.17"},
            "event": {
                "kind": "alert" if findings else "event",
                "category": ["intrusion_detection"] if findings else ["process"],
                "type": ["denied" if outcome in ("block", "denied", "timeout") else "info" if findings else "allowed"],
                "module": "agentguard",
                "action": action,
                "severity": SEVERITY_NUMBER[severity],
                "reason": secrets.redact(reason)[0],
            },
            "log": {"level": {"info": "info", "low": "notice", "medium": "warning", "high": "alert"}[severity]},
            "observer": {"product": "AgentGuard", "type": "firewall", "version": __version__},
            "service": {"name": self.server},
            "agentguard": {
                "outcome": outcome,
                "enforced": enforced,
                "severity": severity,
                "session": self.session,
                # The same facts as flat text, because SIEM products disagree about how to search inside lists.
                "rules": ",".join(f.rule_id for f in findings),
                "categories": ",".join(sorted({f.category for f in findings})),
                "findings": [
                    {
                        "rule": f.rule_id,
                        "category": f.category,
                        "severity": f.severity,
                        "reason": f.reason,
                        "excerpt": secrets.redact(f.excerpt)[0],
                        "seen_in": f.view,
                    }
                    for f in findings
                ],
            },
        }
        guard = record["agentguard"]
        if tool is not None:
            guard["tool"] = secrets.redact(tool[:200])[0]
        if method is not None:
            guard["method"] = method[:100]
        if direction is not None:
            guard["direction"] = direction
        if payload is not None:
            raw = json.dumps(payload, sort_keys=True).encode()
            guard["payload"] = {"sha256": hashlib.sha256(raw).hexdigest(), "bytes": len(raw)}
        if extra:
            guard.update(extra)
        if findings:
            record["rule"] = {
                "id": [f.rule_id for f in findings],
                "category": sorted({f.category for f in findings}),
            }
            record["threat"] = {
                "framework": sorted(set(techniques.values())),
                "technique": {"id": sorted(techniques)},
            }
            record["tags"] = sorted(
                {f"owasp-{k}:{f.mapping[k]}" for f in findings for k in ("llm", "mcp") if k in f.mapping}
            )
        with self._lock:
            guard["sequence"] = self._sequence
            guard["previous_hash"] = self._previous
            digest = _digest(record)
            guard["hash"] = digest
            line = json.dumps(record, separators=(",", ":")) + "\n"
            try:
                descriptor = os.open(self.path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
                try:
                    os.write(descriptor, line.encode())
                finally:
                    os.close(descriptor)
            except OSError as error:
                raise AuditError(f"cannot write {self.path}: {error}") from error
            self._previous = digest
            self._sequence += 1


def read(path: Path) -> Iterator[dict[str, Any]]:
    with path.open(encoding="utf-8") as handle:
        for line in handle:
            yield json.loads(line)


def verify(path: Path) -> list[str]:
    """Check every session's hash chain and return the problems found."""
    problems = []
    state: dict[str, tuple[str, int]] = {}
    with path.open(encoding="utf-8") as handle:
        for number, line in enumerate(handle, 1):
            try:
                record = json.loads(line)
                guard = record["agentguard"]
                claimed = guard.pop("hash")
                session, previous, sequence = guard["session"], guard["previous_hash"], guard["sequence"]
            except (ValueError, KeyError, TypeError):
                problems.append(f"line {number}: not a valid record")
                continue
            expected, position = state.get(session, (GENESIS, 0))
            if _digest(record) != claimed:
                problems.append(f"line {number}: contents were changed")
            if previous != expected or sequence != position:
                problems.append(f"line {number}: a record before this one is missing or out of order")
            state[session] = (claimed, sequence + 1)
    return problems
