import os

import pytest
from helpers import make

from agentguard import policy


@pytest.mark.parametrize(
    ("text", "message"),
    [
        ("mode: enforce", "version"),
        ("version: 1\nmod: enforce", "unknown key 'mod'"),
        ("version: 1\nmode: off", "not one of"),
        ("version: 1\nmode: enforce\nmode: monitor", "twice"),
        ("version: 1\ntools: [{match: a, action: deny}]", "not one of"),
        ("version: 1\ntools: [{match: a, labels: [egres]}]", "not one of"),
        ("version: 1\ntools: [{action: block}]", "'match' is required"),
        ("version: 1\ntools: [{match: a, ignore_rules: [AG-NOPE]}]", "no rule called"),
        ("version: 1\ntools: [{match: a, arguments: {p: {inside: [x]}}}]", "unknown key 'inside'"),
        ("version: 1\ntools: [{match: a, arguments: {p: {allow_pattern: '('}}}]", "bad pattern"),
        ("version: 1\ndetections: {prompt_injection: {high: redact}}", "not one of"),
        ("version: 1\ndetections: {injection: {high: block}}", "not one of"),
        ("version: 1\ndefaults: {approval_timeout_seconds: 0}", "between"),
        ("version: 1\ncanaries: [short]", "at least 8"),
        ("[]", "expected dict"),
        ("version: 1\ntools: {", "not valid YAML"),
        ("!!python/object/apply:os.system ['echo hi']", "not valid YAML"),
    ],
)
def test_mistakes_are_errors(tmp_path, text, message):
    with pytest.raises(policy.PolicyError, match=message):
        policy.parse(text, tmp_path)


def test_default_policy_is_valid_and_missing_file_is_an_error(tmp_path):
    assert policy.load(None).mode == "enforce"
    with pytest.raises(policy.PolicyError):
        policy.load(tmp_path / "missing.yaml")


def test_matching_entries_merge_and_the_strictest_wins(tmp_path):
    text = """
version: 1
tools:
  - {match: "send_*", action: block, reason: Not today}
  - {match: "*", labels: [egress]}
  - {match: send_email, action: allow}
"""
    merged = policy.parse(text, tmp_path).for_tool("send_email")
    assert (merged.action, merged.reason, merged.labels) == ("block", "Not today", {"egress"})


def limit(tmp_path, rule, value):
    return policy.check_constraint(value, rule, tmp_path)


def test_within_keeps_paths_inside(tmp_path):
    (tmp_path / "work").mkdir()
    (tmp_path / "work-secret").mkdir()
    rule = {"within": ["work"]}
    inside = tmp_path / "work" / "a.txt"
    assert limit(tmp_path, rule, str(inside)) is None
    assert limit(tmp_path, rule, [str(inside)]) is None
    for bad in (
        str(tmp_path / "work" / ".." / "x"),
        str(tmp_path / "work-secret" / "x"),
        f"{tmp_path}/work/%2e%2e/x",
        "~/x",
        "file:///etc/passwd",
        str(inside) + "\0.png",
        [str(inside), "/etc/passwd"],
        {"path": "/etc/passwd"},
        5,
    ):
        assert limit(tmp_path, rule, bad), bad


def test_within_follows_links(tmp_path):
    (tmp_path / "work").mkdir()
    (tmp_path / "secret").mkdir()
    try:
        os.symlink(tmp_path / "secret", tmp_path / "work" / "link", target_is_directory=True)
    except OSError:
        pytest.skip("this Windows account may not create links")
    assert limit(tmp_path, {"within": ["work"]}, str(tmp_path / "work" / "link" / "key"))


def test_hosts(tmp_path):
    rule = {"allow_hosts": ["docs.example.com", "*.wiki.example"]}
    assert limit(tmp_path, rule, "https://docs.example.com/a?b=c") is None
    assert limit(tmp_path, rule, "https://en.wiki.example/") is None
    for bad in (
        "https://evil.example/docs.example.com",
        "https://docs.example.com@evil.example/",
        "https://docs.example.com.evil.example/",
        "https://evil.example\\@docs.example.com/",
        "ftp://docs.example.com/",
        "docs.example.com",
        "http://[bad",
    ):
        assert limit(tmp_path, rule, bad), bad


def test_patterns_and_length(tmp_path):
    assert limit(tmp_path, {"allow_pattern": r"[^@]+@example\.com"}, "a@example.com") is None
    assert limit(tmp_path, {"allow_pattern": r"[^@]+@example\.com"}, "a@example.com, b@evil.example")
    assert limit(tmp_path, {"deny_pattern": "prod"}, "my-prod-db")
    assert limit(tmp_path, {"max_length": 3}, "abcd")


def test_policy_root_is_the_policy_folder(tmp_path):
    (tmp_path / "p.yaml").write_text("version: 1")
    assert policy.load(tmp_path / "p.yaml").root == tmp_path.resolve()
    assert make(tmp_path).policy.root == tmp_path
