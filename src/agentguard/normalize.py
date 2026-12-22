"""Turn one string into the several views that rules are run against.

Attackers hide text from pattern matching with invisible characters, look-alike letters, spacing and encodings.
Each view undoes some of that. Rules run on every view, and the original text is never replaced by a view.
"""

from __future__ import annotations

import base64
import binascii
import html
import unicodedata
import urllib.parse
from collections.abc import Iterator
from dataclasses import dataclass

import regex

# Letters from other alphabets that look like Latin ones. Only common look-alikes; not a full confusables table.
_LOOKALIKES = str.maketrans(
    "абвгеікмнорстухѕјԁԛԝіїһӏАВЕІКМНОРСТУХЅЈαβεικνορτυχΑΒΕΙΚΜΝΟΡΤΥΧΖ",
    "abbreikmhopctyxsjdqwiihlABEIKMHOPCTYXSJabeiknoptuxABEIKMNOPTYXZ",
)
_BASE64 = regex.compile(r"[A-Za-z0-9+/_-]{20,}={0,2}")
_HEX = regex.compile(r"(?:[0-9a-fA-F]{2}){12,}")
_SPACED = regex.compile(r"(?<!\w)(?:\w {1,3}){5,}\w(?!\w)")
_ESCAPES = regex.compile(r"\\u([0-9a-fA-F]{4})|\\[nrt]")
_TAGS = regex.compile("[\U000e0020-\U000e007e]+")

MAX_DECODE_DEPTH = 2


@dataclass(frozen=True)
class View:
    name: str
    text: str

    @property
    def decoded(self) -> bool:
        """True when a person reading the original text would not see this text."""
        return self.name not in ("original", "clean")


def clean(text: str) -> str:
    """Remove invisible characters, fold look-alikes and unescape common escapes left inside JSON text."""
    text = _ESCAPES.sub(lambda m: chr(int(m[1], 16)) if m[1] else " ", text)
    text = unicodedata.normalize("NFKC", text)
    text = "".join(c for c in text if unicodedata.category(c) != "Cf")
    return text.translate(_LOOKALIKES)


def hidden_tag_text(text: str) -> str:
    """Return ASCII text smuggled in Unicode tag characters. Flag emoji use up to six, so short runs are ignored."""
    runs = ["".join(chr(ord(c) - 0xE0000) for c in run) for run in _TAGS.findall(text)]
    return " ".join(r for r in runs if len(r) >= 8)


def count_zero_width(text: str) -> int:
    """Count invisible characters placed directly between two ASCII letters, where they have no honest use."""
    return len(regex.findall("(?<=[A-Za-z])[\u200b-\u200f\u2060-\u2064\ufeff\u00ad]+(?=[A-Za-z])", text))


def _printable(data: bytes) -> str | None:
    # UTF-16 text (what PowerShell's -EncodedCommand uses) is also valid UTF-8, full of zero bytes, so test for it first.
    encoding = "utf-16-le" if data[1::2].count(0) > len(data) // 4 else "utf-8"
    try:
        text = data.decode(encoding)
    except UnicodeDecodeError:
        return None
    if not text or sum(c.isprintable() or c in "\r\n\t" for c in text) < 0.95 * len(text):
        return None
    return text


def decode_token(token: str) -> str | None:
    """Decode one base64 or hex token if the result is readable text."""
    if _HEX.fullmatch(token):
        text = _printable(bytes.fromhex(token))
        if text:
            return text
    body = token.rstrip("=").replace("-", "+").replace("_", "/")
    try:
        return _printable(base64.b64decode(body + "=" * (-len(body) % 4), validate=True))
    except (binascii.Error, ValueError):
        return None


def encoded_tokens(text: str) -> Iterator[tuple[str, str]]:
    """Yield (token, decoded text) for every readable base64 or hex run."""
    for pattern in (_BASE64, _HEX):
        for match in pattern.finditer(text):
            decoded = decode_token(match[0])
            if decoded:
                yield match[0], decoded


def views(text: str) -> list[View]:
    result = [View("original", text)]
    seen = {text}

    def add(name: str, value: str) -> None:
        if value and value not in seen:
            seen.add(value)
            result.append(View(name, value))

    cleaned = text if text.isascii() and "\\" not in text else clean(text)
    add("clean", cleaned)
    add("tag-characters", hidden_tag_text(text))
    runs = [regex.split(r" {2,}", run) for run in _SPACED.findall(cleaned)]
    add("spaced-letters", " ".join(word.replace(" ", "") for run in runs for word in run))
    layer = [text]
    for _ in range(MAX_DECODE_DEPTH):
        found: list[str] = []
        for item in layer:
            if "%" in item:
                found.append(urllib.parse.unquote(item))
            if "&" in item:
                found.append(html.unescape(item))
            # Decoded pieces are joined so a sentence split across several tokens is still seen whole.
            found.append(" ".join(decoded for _, decoded in encoded_tokens(item)))
        layer = [f for f in found if f and f not in seen]
        for item in layer:
            add("decoded", item)
            add("decoded", clean(item))
    return result
