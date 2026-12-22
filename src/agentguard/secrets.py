"""Find and redact credentials, and recognise ones seen earlier when they turn up in an outgoing call."""

from __future__ import annotations

import base64
import urllib.parse
from dataclasses import dataclass

import regex

from .normalize import encoded_tokens

TIMEOUT = 1.0

_FORMATS = {
    "private_key": r"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----[\s\S]{0,8000}?(?:-----END (?:[A-Z0-9]+ )*PRIVATE KEY-----|\Z)",
    "aws_access_key_id": r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b",
    "github_token": r"\b(?:gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{60,255})\b",
    "slack_token": r"\bxox[abposr]-[A-Za-z0-9-]{10,250}",
    "google_api_key": r"\bAIza[A-Za-z0-9_-]{35}",
    "anthropic_or_openai_key": r"\bsk-(?:ant-|proj-)?[A-Za-z0-9_-]{20,250}",
    "stripe_key": r"\b[rs]k_(?:live|test)_[A-Za-z0-9]{16,250}\b",
    "jwt": r"\beyJ[A-Za-z0-9_-]{10,2000}\.eyJ[A-Za-z0-9_-]{10,4000}\.[A-Za-z0-9_-]{10,1000}",
    "url_password": r"(?<=\b[a-z][a-z0-9+.-]{1,15}://[^\s:/@]{1,80}:)[^\s:/@]{4,120}(?=@)",
}
_NAME = r"(?:pass(?:word|wd|phrase)|pwd|secret(?:_?(?:access_?)?key)?|api[_-]?key|access[_-]?key|(?:access|auth|bearer|refresh)[_-]?token|client[_-]?secret|private[_-]?key)"
_ASSIGNMENT = regex.compile(rf"(?i)(?:\b|_){_NAME}[\"']?\s*(?:=|:)\s*[\"']?(?P<value>[^\s\"'<>{{}}$,;()\[\]]{{8,200}})")
_KEY_NAME = regex.compile(rf"(?i)(?:^|[_-]|\b){_NAME}$")
_COMPILED = {name: regex.compile(p) for name, p in _FORMATS.items()}
_PLACEHOLDER = regex.compile(
    r"(?i)^(?:x{4,}|\*{4,}|\.{4,}|your|change|example|placeholder|redacted|none|null|true|false|os\.|process\.|env\.|\[REDACTED)"
)


@dataclass(frozen=True)
class Secret:
    kind: str
    value: str


def _looks_random(value: str) -> bool:
    """Assignments are weak evidence, so the value must mix letters with digits or symbols and not be a placeholder."""
    if _PLACEHOLDER.match(value):
        return False
    return any(c.isalpha() for c in value) and any(c.isdigit() for c in value)


def find(text: str) -> list[Secret]:
    found = [Secret(kind, m[0]) for kind, p in _COMPILED.items() for m in p.finditer(text, timeout=TIMEOUT)]
    for match in _ASSIGNMENT.finditer(text, timeout=TIMEOUT):
        value = match["value"]
        if _looks_random(value) and not any(value in s.value or s.value in value for s in found):
            found.append(Secret("assigned_secret", value))
    return found


def is_secret_field(key: str, value: str) -> bool:
    """True for JSON such as {"password": "..."} where name and value are separate strings."""
    return bool(_KEY_NAME.search(key)) and len(value) >= 6 and not _PLACEHOLDER.match(value)


def redact(text: str) -> tuple[str, list[Secret]]:
    """Replace secrets with a label. An encoded token that decodes to something with a secret is replaced whole."""
    found = find(text)
    for token, decoded in list(encoded_tokens(text)):
        inner = find(decoded)
        if inner and token in text and not any(token in s.value for s in found):
            text = text.replace(token, f"[REDACTED:encoded_{inner[0].kind}]")
            found += inner
    for secret in sorted(found, key=lambda s: -len(s.value)):
        text = text.replace(secret.value, f"[REDACTED:{secret.kind}]")
    return text, found


class SeenValues:
    """Sensitive values seen in this session. Held in memory only, never written to disk."""

    def __init__(self, limit: int = 2000) -> None:
        self._forms: dict[str, str] = {}
        self._limit = limit

    def add(self, value: str, kind: str) -> None:
        if len(value) < 8:
            return
        raw = value.encode()
        forms = {value, value[::-1], raw.hex(), urllib.parse.quote(value, safe="")}
        # Base64 output depends on where the value starts within a 3-byte group, so keep the stable middle of all three.
        for pad in range(3):
            encoded = base64.b64encode(b"\0" * pad + raw).decode().rstrip("=")
            forms.add(encoded[4 if pad else 0 : -1 if len(encoded) > 12 else None])
        for form in forms:
            if len(form) >= 8 and len(self._forms) < self._limit * 7:
                self._forms[form] = kind

    def match(self, text: str) -> str | None:
        """Return the kind of the first remembered value present in the text."""
        return next((kind for form, kind in self._forms.items() if form in text), None)
