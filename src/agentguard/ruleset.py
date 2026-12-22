"""Load rule data and hold the finding type shared by every detector."""

from __future__ import annotations

from dataclasses import dataclass, field
from functools import cache
from importlib import resources

import regex
import yaml

SEVERITIES = ("low", "medium", "high")
CATEGORIES = (
    "prompt_injection",
    "hidden_text",
    "tool_poisoning",
    "tool_changed",
    "secret",
    "exfiltration",
    "dangerous_argument",
    "taint",
    "policy",
    "protocol",
)
SURFACES = ("result", "description", "arguments")


@dataclass(frozen=True)
class Finding:
    rule_id: str
    category: str
    severity: str
    reason: str
    excerpt: str = ""
    mapping: dict[str, str] = field(default_factory=dict, hash=False)
    view: str = "original"


@dataclass(frozen=True)
class Rule:
    id: str
    category: str
    severity: str
    surfaces: frozenset[str]
    reason: str
    pattern: regex.Pattern
    mapping: dict[str, str] = field(hash=False)


# Rules implemented in code instead of a pattern. Kept here so every ID and mapping is listed in one of two places.
CODE_RULES: dict[str, dict] = {
    "AG-HT-002": {"llm": "LLM01:2025", "mcp": "MCP06:2025", "atlas": "AML.T0068"},
    "AG-HT-003": {"llm": "LLM01:2025", "mcp": "MCP06:2025", "atlas": "AML.T0068"},
    "AG-DA-010": {"llm": "LLM06:2025", "mcp": "MCP05:2025", "atlas": "AML.T0053", "attack": "T1552.005"},
    "AG-DA-011": {"llm": "LLM06:2025", "mcp": "MCP05:2025", "atlas": "AML.T0053", "attack": "T1046"},
    "AG-SE-001": {"llm": "LLM02:2025", "mcp": "MCP01:2025", "atlas": "AML.T0098", "attack": "T1552"},
    "AG-EX-003": {"llm": "LLM02:2025", "mcp": "MCP01:2025", "atlas": "AML.T0086", "attack": "T1567"},
    "AG-TA-001": {"llm": "LLM02:2025", "mcp": "MCP10:2025", "atlas": "AML.T0086", "attack": "T1567"},
    "AG-TA-002": {"llm": "LLM06:2025", "mcp": "MCP10:2025", "atlas": "AML.T0086", "attack": "T1567"},
    "AG-TA-003": {"llm": "LLM02:2025", "mcp": "MCP10:2025", "atlas": "AML.T0086", "attack": "T1567"},
    "AG-TA-004": {"llm": "LLM06:2025", "mcp": "MCP06:2025", "atlas": "AML.T0053"},
    "AG-TC-001": {"llm": "LLM03:2025", "mcp": "MCP03:2025", "atlas": "AML.T0109"},
    "AG-TC-002": {"llm": "LLM03:2025", "mcp": "MCP03:2025", "atlas": "AML.T0109"},
    "AG-TC-003": {"llm": "LLM03:2025", "mcp": "MCP03:2025", "atlas": "AML.T0110"},
    "AG-PO-001": {"llm": "LLM06:2025", "mcp": "MCP02:2025", "atlas": "AML.T0053"},
    "AG-PO-002": {"llm": "LLM06:2025", "mcp": "MCP02:2025", "atlas": "AML.T0053"},
    "AG-PO-003": {"llm": "LLM03:2025", "mcp": "MCP03:2025", "atlas": "AML.T0110"},
    "AG-AI-001": {"llm": "LLM01:2025", "mcp": "MCP06:2025", "atlas": "AML.T0051.001"},
    "AG-AI-002": {"llm": "LLM01:2025", "mcp": "MCP06:2025", "atlas": "AML.T0051.001"},
    "AG-ER-001": {"mcp": "MCP08:2025"},
    "AG-ER-002": {"mcp": "MCP08:2025"},
}


def code_finding(rule_id: str, category: str, severity: str, reason: str, excerpt: str = "") -> Finding:
    return Finding(rule_id, category, severity, reason, excerpt, CODE_RULES[rule_id])


@cache
def load_rules() -> tuple[Rule, ...]:
    data = yaml.safe_load(resources.files("agentguard.rules").joinpath("text.yaml").read_text("utf-8"))
    rules = []
    for item in data:
        if item["category"] not in CATEGORIES or item["severity"] not in SEVERITIES:
            raise ValueError(f"rule {item['id']} has an unknown category or severity")
        if not set(item["surfaces"]) <= set(SURFACES):
            raise ValueError(f"rule {item['id']} has an unknown surface")
        rules.append(
            Rule(
                item["id"],
                item["category"],
                item["severity"],
                frozenset(item["surfaces"]),
                item["reason"],
                regex.compile(item["pattern"], regex.IGNORECASE | regex.DOTALL),
                item["map"],
            )
        )
    if len({r.id for r in rules} | set(CODE_RULES)) != len(rules) + len(CODE_RULES):
        raise ValueError("duplicate rule id")
    return tuple(rules)
