"""Load and check the policy file, and turn findings into one action.

Validation is strict on purpose: an unknown key is an error, because a typo must not silently switch a control off.
"""

from __future__ import annotations

import fnmatch
import os
import urllib.parse
from dataclasses import dataclass, field
from importlib import resources
from pathlib import Path
from typing import Any

import regex
import yaml

from .reviewer import check_settings
from .ruleset import CODE_RULES, SEVERITIES, Finding, load_rules

ACTIONS = ("allow", "redact", "ask", "block")  # weakest to strictest
LABELS = ("untrusted_source", "sensitive_source", "egress", "high_impact")
CONSTRAINTS = ("within", "allow_pattern", "deny_pattern", "allow_hosts", "max_length")
PATTERN_TIMEOUT = 1.0


class PolicyError(ValueError):
    """The policy file is missing, unreadable or wrong."""


def strictest(actions: list[str]) -> str:
    return max(actions, key=ACTIONS.index, default="allow")


@dataclass(frozen=True)
class ToolRule:
    match: str
    action: str = "allow"
    labels: frozenset[str] = frozenset()
    arguments: dict[str, dict[str, Any]] = field(default_factory=dict)
    ignore_rules: frozenset[str] = frozenset()
    reason: str = ""


@dataclass(frozen=True)
class ToolPolicy:
    """Every matching entry merged: labels add up and the strictest action wins, so order never matters."""

    action: str
    labels: frozenset[str]
    constraints: tuple[tuple[str, dict[str, Any]], ...]
    ignore_rules: frozenset[str]
    reason: str


@dataclass(frozen=True)
class AiReview:
    model: str
    url: str
    timeout: float
    max_chars: int
    tools: str
    on_suspicious: str
    on_error: str


@dataclass(frozen=True)
class Policy:
    mode: str
    tool_action: str
    approval_timeout: float
    detections: dict[str, dict[str, str]]
    tools: tuple[ToolRule, ...]
    canaries: tuple[str, ...]
    prose_fields: frozenset[str]
    max_message_bytes: int
    on_changed_tool: str
    on_new_tool: str
    root: Path
    ai_review: AiReview | None = None

    def for_tool(self, name: str) -> ToolPolicy:
        matched = [t for t in self.tools if fnmatch.fnmatchcase(name, t.match)]
        action = strictest([t.action for t in matched]) if matched else self.tool_action
        return ToolPolicy(
            action,
            frozenset().union(*(t.labels for t in matched)),
            tuple((arg, rule) for t in matched for arg, rule in t.arguments.items()),
            frozenset().union(*(t.ignore_rules for t in matched)),
            next((t.reason for t in matched if t.reason and t.action == action), ""),
        )

    def action_for(self, finding: Finding) -> str:
        if self.ai_review and finding.rule_id == "AG-AI-001":
            return self.ai_review.on_suspicious
        if self.ai_review and finding.rule_id == "AG-AI-002":
            return self.ai_review.on_error
        return self.detections[finding.category][finding.severity]

    def decide(self, findings: list[Finding]) -> str:
        return strictest([self.action_for(f) for f in findings])


def check_constraint(value: Any, rule: dict[str, Any], root: Path) -> str | None:
    """Return why a value breaks a limit, or None. Lists are checked item by item; other types cannot be checked."""
    if isinstance(value, list):
        return next((r for v in value if (r := check_constraint(v, rule, root))), None)
    if not isinstance(value, str):
        return "is not text, so its limit cannot be checked"
    if "max_length" in rule and len(value) > rule["max_length"]:
        return f"is longer than {rule['max_length']} characters"
    if "allow_pattern" in rule and not regex.fullmatch(rule["allow_pattern"], value, timeout=PATTERN_TIMEOUT):
        return "does not match the allowed pattern"
    if "deny_pattern" in rule and regex.search(rule["deny_pattern"], value, timeout=PATTERN_TIMEOUT):
        return "matches a denied pattern"
    if "allow_hosts" in rule:
        try:
            url = urllib.parse.urlsplit(value)
            host = (url.hostname or "").rstrip(".")
        except ValueError:
            return "is not a valid URL"
        # A backslash or control character can make two URL parsers disagree about the host.
        if url.scheme not in ("http", "https") or "\\" in value or any(c.isspace() for c in value):
            return "is not a plain http(s) URL"
        if not any(fnmatch.fnmatchcase(host, h.lower()) for h in rule["allow_hosts"]):
            return "points to a host that is not allowed"
    if "within" in rule:
        # Checked as written and percent-decoded, because some servers decode paths. realpath follows symlinks.
        for form in {value, urllib.parse.unquote(value)}:
            if "\0" in form or form.startswith("~") or "://" in form:
                return "is not a plain path"
            real = os.path.realpath(form)
            allowed = [os.path.realpath(root / d) for d in rule["within"]]
            if not any(_inside(real, d) for d in allowed):
                return "is outside the allowed folders"
    return None


def _inside(path: str, folder: str) -> bool:
    path, folder = os.path.normcase(path), os.path.normcase(folder)
    try:
        return os.path.commonpath([path, folder]) == folder
    except ValueError:  # different drives on Windows
        return False


def _expect(data: Any, kind: type, where: str) -> Any:
    if not isinstance(data, kind) or (kind in (int, float) and isinstance(data, bool)):
        raise PolicyError(f"{where}: expected {kind.__name__}, got {type(data).__name__}")
    return data


def _keys(data: dict, allowed: tuple[str, ...], where: str) -> None:
    for key in data:
        if key not in allowed:
            raise PolicyError(f"{where}: unknown key {key!r}. Allowed: {', '.join(allowed)}")


def _choice(value: Any, allowed: tuple[str, ...], where: str) -> str:
    if value not in allowed:
        raise PolicyError(f"{where}: {value!r} is not one of {', '.join(allowed)}")
    return value


def _strings(value: Any, where: str) -> list[str]:
    for item in _expect(value, list, where):
        _expect(item, str, where)
    return value


def _pattern(value: Any, where: str) -> str:
    try:
        regex.compile(_expect(value, str, where))
    except regex.error as error:
        raise PolicyError(f"{where}: bad pattern: {error}") from None
    return value


def _tool(data: Any, where: str) -> ToolRule:
    _expect(data, dict, where)
    _keys(data, ("match", "action", "labels", "arguments", "ignore_rules", "reason"), where)
    if "match" not in data:
        raise PolicyError(f"{where}: 'match' is required")
    arguments = _expect(data.get("arguments", {}), dict, f"{where}.arguments")
    for name, rule in arguments.items():
        at = f"{where}.arguments.{name}"
        _keys(_expect(rule, dict, at), CONSTRAINTS, at)
        for key in ("allow_pattern", "deny_pattern"):
            if key in rule:
                _pattern(rule[key], f"{at}.{key}")
        for key in ("within", "allow_hosts"):
            if key in rule:
                _strings(rule[key], f"{at}.{key}")
        if "max_length" in rule:
            _expect(rule["max_length"], int, f"{at}.max_length")
    labels = _strings(data.get("labels", []), f"{where}.labels")
    for label in labels:
        _choice(label, LABELS, f"{where}.labels")
    ignored = _strings(data.get("ignore_rules", []), f"{where}.ignore_rules")
    known = {r.id for r in load_rules()} | set(CODE_RULES)
    for rule_id in ignored:
        if rule_id not in known:
            raise PolicyError(f"{where}.ignore_rules: no rule called {rule_id!r}")
    return ToolRule(
        _expect(data["match"], str, f"{where}.match"),
        _choice(data.get("action", "allow"), ("allow", "ask", "block"), f"{where}.action"),
        frozenset(labels),
        arguments,
        frozenset(ignored),
        _expect(data.get("reason", ""), str, f"{where}.reason"),
    )


class _StrictLoader(yaml.SafeLoader):
    """PyYAML keeps the last of two equal keys without a word. Here that is an error."""

    def construct_mapping(self, node: yaml.MappingNode, deep: bool = False) -> dict:
        keys = [self.construct_object(k, deep=True) for k, _ in node.value]
        for key in keys:
            if keys.count(key) > 1:
                raise PolicyError(f"line {node.start_mark.line + 1}: key {key!r} appears twice")
        return super().construct_mapping(node, deep)


def parse(text: str, root: Path) -> Policy:
    try:
        data = yaml.load(text, _StrictLoader)  # noqa: S506 - subclass of SafeLoader
    except yaml.YAMLError as error:
        raise PolicyError(f"not valid YAML: {error}") from None
    _expect(data, dict, "policy")
    _keys(
        data,
        ("version", "mode", "defaults", "detections", "tools", "canaries", "pinning", "prose_fields", "ai_review"),
        "policy",
    )
    if data.get("version") != 1:
        raise PolicyError("policy: 'version: 1' is required")
    defaults = _expect(data.get("defaults", {}), dict, "defaults")
    _keys(defaults, ("tool_action", "approval_timeout_seconds", "max_message_bytes"), "defaults")
    timeout = defaults.get("approval_timeout_seconds", 60)
    size = _expect(defaults.get("max_message_bytes", 4_000_000), int, "defaults.max_message_bytes")
    if isinstance(timeout, bool) or not isinstance(timeout, int | float) or not 0 < timeout <= 3600:
        raise PolicyError("defaults.approval_timeout_seconds: must be between 0 and 3600")
    if size < 1000:
        raise PolicyError("defaults.max_message_bytes: must be at least 1000")

    detections = {c: dict(m) for c, m in DEFAULT_DETECTIONS.items()}
    for category, levels in _expect(data.get("detections", {}), dict, "detections").items():
        _choice(category, tuple(DEFAULT_DETECTIONS), "detections")
        for level, action in _expect(levels, dict, f"detections.{category}").items():
            at = f"detections.{category}.{level}"
            _choice(level, SEVERITIES, f"detections.{category}")
            # Only secrets can be cut out of a message safely; rewording other content would change its meaning.
            _choice(action, ACTIONS if category == "secret" else ("allow", "ask", "block"), at)
            detections[category][level] = action
    pinning = _expect(data.get("pinning", {}), dict, "pinning")
    _keys(pinning, ("on_changed_tool", "on_new_tool"), "pinning")
    canaries = _strings(data.get("canaries", []), "canaries")
    if any(len(c) < 8 for c in canaries):
        raise PolicyError("canaries: each must have at least 8 characters")
    prose = _strings(data.get("prose_fields", DEFAULT_PROSE), "prose_fields")
    tools = _expect(data.get("tools", []), list, "tools")
    return Policy(
        _choice(data.get("mode", "enforce"), ("enforce", "monitor"), "mode"),
        _choice(defaults.get("tool_action", "allow"), ("allow", "ask", "block"), "defaults.tool_action"),
        float(timeout),
        detections,
        tuple(_tool(t, f"tools[{i}]") for i, t in enumerate(tools)),
        tuple(canaries),
        frozenset(prose),
        size,
        _choice(pinning.get("on_changed_tool", "block"), ("allow", "block"), "pinning.on_changed_tool"),
        _choice(pinning.get("on_new_tool", "allow"), ("allow", "block"), "pinning.on_new_tool"),
        root,
        _ai_review(data["ai_review"]) if "ai_review" in data else None,
    )


def _ai_review(raw: Any) -> AiReview:
    at = "ai_review"
    data = _expect(raw, dict, at)
    _keys(data, ("model", "url", "timeout_seconds", "max_chars", "tools", "on_suspicious", "on_error"), at)
    model = _expect(data.get("model", ""), str, f"{at}.model")
    url = _expect(data.get("url", "http://127.0.0.1:11434"), str, f"{at}.url")
    try:
        check_settings(model, url)
    except ValueError as error:
        raise PolicyError(f"{at}.{error}") from None
    timeout = data.get("timeout_seconds", 30)
    if isinstance(timeout, bool) or not isinstance(timeout, int | float) or not 0 < timeout <= 300:
        raise PolicyError(f"{at}.timeout_seconds: must be between 0 and 300")
    size = _expect(data.get("max_chars", 20_000), int, f"{at}.max_chars")
    if size < 1:
        raise PolicyError(f"{at}.max_chars: must be at least 1")
    return AiReview(
        model,
        url,
        float(timeout),
        size,
        _choice(data.get("tools", "untrusted"), ("untrusted", "all"), f"{at}.tools"),
        _choice(data.get("on_suspicious", "ask"), ("allow", "ask", "block"), f"{at}.on_suspicious"),
        _choice(data.get("on_error", "ask"), ("allow", "ask", "block"), f"{at}.on_error"),
    )


def load(path: Path | None) -> Policy:
    """Load a policy file, or the built-in default when no path is given."""
    if path is None:
        return parse(default_text(), Path.cwd())
    try:
        return parse(path.read_text("utf-8"), path.resolve().parent)
    except (OSError, UnicodeDecodeError) as error:
        raise PolicyError(f"cannot read {path}: {error}") from None


def default_text() -> str:
    return resources.files("agentguard").joinpath("default_policy.yaml").read_text("utf-8")


DEFAULT_PROSE = [
    "body",
    "content",
    "text",
    "message",
    "description",
    "title",
    "subject",
    "comment",
    "note",
    "summary",
]
DEFAULT_DETECTIONS = {
    "prompt_injection": {"low": "allow", "medium": "ask", "high": "block"},
    "hidden_text": {"low": "allow", "medium": "ask", "high": "block"},
    "tool_poisoning": {"low": "allow", "medium": "block", "high": "block"},
    "secret": {"low": "redact", "medium": "redact", "high": "redact"},
    "exfiltration": {"low": "allow", "medium": "ask", "high": "block"},
    "dangerous_argument": {"low": "allow", "medium": "ask", "high": "block"},
    "taint": {"low": "allow", "medium": "ask", "high": "block"},
}
