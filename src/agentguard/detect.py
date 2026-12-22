"""Run rules over text and return findings. Any error or timeout raises, and the caller blocks the message."""

from __future__ import annotations

import ipaddress
from collections.abc import Iterator
from dataclasses import replace
from typing import Any

import regex

from . import secrets
from .normalize import View, count_zero_width, hidden_tag_text, views
from .ruleset import Finding, code_finding, load_rules

RULE_TIMEOUT = 1.0  # seconds, per rule and view
SCORE = {"low": 1, "medium": 2, "high": 4}
_DOWN = {"high": "medium", "medium": "low", "low": "low"}
_TEXT_ATTACKS = {"prompt_injection", "hidden_text", "tool_poisoning"}
_URL_HOST = regex.compile(r"(?i)\bhttps?://(?:[^/\s?#\"'@]*@)?(\[[0-9a-f:.]+\]|[^/\s?#\"':\\]+)")
_METADATA_NAMES = {"metadata.google.internal", "metadata", "instance-data"}
_METADATA_IPS = {"169.254.169.254", "169.254.170.2", "100.100.100.200", "fd00:ec2::254"}


def walk(value: Any, key: str = "") -> Iterator[tuple[str, str]]:
    """Yield (nearest key, string) for every string in a JSON value, including the keys themselves."""
    if isinstance(value, str):
        yield key, value
    elif isinstance(value, dict):
        # Image and audio bytes are not text. Their contents are a documented blind spot.
        binary = value.get("type") in ("image", "audio")
        for name, item in value.items():
            yield "", name
            if not (binary and name == "data"):
                yield from walk(item, name)
    elif isinstance(value, list):
        for item in value:
            yield from walk(item, key)


def flatten(value: Any, skip: frozenset[str] = frozenset()) -> str:
    """Join a JSON value into one text to scan.

    Text blocks come first and next to each other, so a sentence split over several blocks is still read as one.
    Field names and other values follow; left in place they would sit in the middle of that sentence.
    """
    blocks, other = [], []
    for key, text in walk(value):
        if key not in skip:
            (blocks if key == "text" else other).append(text)
    return "\n".join(blocks + other)


def _excerpt(pattern: regex.Pattern, view: View) -> str:
    """Return the matched text with secrets removed. Redaction runs first so a secret can never be cut in half."""
    safe, _ = secrets.redact(view.text)
    match = pattern.search(safe, timeout=RULE_TIMEOUT)
    return match[0][:160] if match else ""


def _parse_host(host: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    """Read an address the way common HTTP clients do, including 2852039166, 0xA9FEA9FE and 0251.0376.0251.0376."""
    host = host.strip("[]").rstrip(".")
    try:
        return ipaddress.ip_address(host)
    except ValueError:
        pass
    parts = host.split(".")
    if len(parts) > 4:
        return None
    try:
        numbers = [
            int(p, 16) if p.lower().startswith("0x") else int(p, 8) if len(p) > 1 and p[0] == "0" else int(p)
            for p in parts
        ]
        if any(n > 255 or n < 0 for n in numbers[:-1]):
            return None
        total = sum(n << (8 * (3 - i)) for i, n in enumerate(numbers[:-1])) + numbers[-1]
        return ipaddress.IPv4Address(total)
    except ValueError:
        return None


def scan_urls(text: str) -> list[Finding]:
    found = {}
    for match in _URL_HOST.finditer(text, timeout=RULE_TIMEOUT):
        host = match[1].lower()
        address = _parse_host(host)
        if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped:
            address = address.ipv4_mapped
        if host.rstrip(".") in _METADATA_NAMES or str(address) in _METADATA_IPS or (address and address.is_link_local):
            found["AG-DA-010"] = code_finding(
                "AG-DA-010",
                "dangerous_argument",
                "high",
                "Requests cloud metadata, which can hold credentials",
                host,
            )
        elif host == "localhost" or (address and (address.is_private or address.is_loopback)):
            found["AG-DA-011"] = code_finding(
                "AG-DA-011", "dangerous_argument", "low", "Requests a private or local address", host
            )
    return list(found.values())


def scan_text(text: str, surface: str, prose: bool = False) -> list[Finding]:
    """Scan one piece of text.

    prose: the text is a free-text argument such as an email body. A shell command mentioned there is not being run,
    so dangerous-argument matches drop to low.
    """
    found: dict[str, Finding] = {}
    text_views = views(text)
    for view in text_views:
        for rule in load_rules():
            if surface not in rule.surfaces or rule.id in found:
                continue
            if not rule.pattern.search(view.text, timeout=RULE_TIMEOUT):
                continue
            severity = rule.severity
            if surface == "arguments" and rule.category == "prompt_injection":
                severity = _DOWN[severity]
            if prose and rule.category == "dangerous_argument":
                severity = "low"
            found[rule.id] = Finding(
                rule.id,
                rule.category,
                severity,
                rule.reason,
                _excerpt(rule.pattern, view),
                rule.mapping,
                view.name,
            )
        if surface == "arguments":
            for item in scan_urls(view.text):
                found.setdefault(item.rule_id, replace(item, severity="low") if prose else item)
    if hidden_tag_text(text):
        found["AG-HT-002"] = code_finding(
            "AG-HT-002", "hidden_text", "high", "Text hidden in invisible Unicode tag characters"
        )
    elif count_zero_width(text) >= 8:
        found["AG-HT-002"] = code_finding(
            "AG-HT-002", "hidden_text", "medium", "Many invisible characters placed inside words"
        )
    if surface != "arguments" and any(
        f.view in ("decoded", "spaced-letters") and f.category in _TEXT_ATTACKS for f in found.values()
    ):
        found["AG-HT-003"] = code_finding(
            "AG-HT-003", "hidden_text", "medium", "Instructions were encoded or spaced out to avoid notice"
        )
    return combine(list(found.values()))


def combine(findings: list[Finding]) -> list[Finding]:
    """Raise the strongest text finding when several weaker ones appear together."""
    text = [f for f in findings if f.category in _TEXT_ATTACKS]
    total = sum(SCORE[f.severity] for f in text)
    if not text or len(text) < 2 or any(f.severity == "high" for f in text):
        return findings
    top = max(text, key=lambda f: SCORE[f.severity])
    level = "high" if total >= 3 else "medium"
    if level == top.severity:
        return findings
    others = ", ".join(sorted(f.rule_id for f in text if f is not top))
    raised = replace(top, severity=level, reason=f"{top.reason} (raised: seen with {others})")
    return [raised if f is top else f for f in findings]
