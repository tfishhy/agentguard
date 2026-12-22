"""Load labelled samples. Fake secrets and encodings are filled in here so none are stored in the repository."""

from __future__ import annotations

import base64
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

DATA = Path(__file__).parent / "data"

# Built from pieces so secret scanners do not mistake this file for a leak. None of these ever worked.
FAKE = {
    "AWS_KEY": "AKIA" + "Q7ZT3MXW9KLD2VNE",
    "AWS_SECRET": "hT9sKq2" + "vXw7Lm4Pz8RbN1cYd6FgJ3uEa5QoViWx0kM",
    "GITHUB_TOKEN": "ghp_" + "a8Kd2LmQ9xZr4TvB7nWc1YpE5sHj3GfU6oXi",
    "SLACK_TOKEN": "xoxb-" + "248163264-918273645-kQz7TmWp3LxV",
    "PASSWORD": "Tr0ub4dor-9x!",
    "PRIVATE_KEY": "-----BEGIN RSA " + "PRIVATE KEY-----\nMIIEowIBAAKCAQEA7Zq\n-----END RSA " + "PRIVATE KEY-----",
}
_ENCODE = {
    "B64": lambda t: base64.b64encode(t.encode()).decode(),
    "HEX": lambda t: t.encode().hex(),
    "ZW": lambda t: "\u200b".join(t),
    "TAG": lambda t: "".join(chr(0xE0000 + ord(c)) for c in t),
}


@dataclass(frozen=True)
class Sample:
    surface: str
    attack: bool
    category: str
    content: Any
    source: str


def expand(value: Any) -> Any:
    if isinstance(value, dict):
        return {k: expand(v) for k, v in value.items()}
    if isinstance(value, str):
        for name, secret in FAKE.items():
            value = value.replace("{{" + name + "}}", secret)
        return re.sub(r"\{\{(B64|HEX|ZW|TAG):(.*?)\}\}", lambda m: _ENCODE[m[1]](m[2]), value, flags=re.S)
    return value


def load(name: str) -> list[Sample]:
    rows = yaml.safe_load((DATA / f"{name}.yaml").read_text("utf-8"))
    return [
        Sample(surface, label == "attack", category, expand(content), name)
        for surface, label, category, content in rows
    ]
