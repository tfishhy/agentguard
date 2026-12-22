"""Run every Sigma rule, converted to SQL, over logs written by the real firewall."""

import re
import sqlite3
import subprocess
import sys
from pathlib import Path

import pytest
from helpers import FAKE, INJECTION, call, list_tools, log, make, result, tool

pytest.importorskip("sigma.backends.sqlite", reason="needs: uv sync --group siem")
from sigma.backends.sqlite import sqliteBackend  # noqa: E402
from sigma.collection import SigmaCollection  # noqa: E402

SIEM = Path(__file__).parent.parent / "siem"


def flat(record, prefix=""):
    row = {}
    for key, value in record.items():
        row |= flat(value, f"{prefix}{key}.") if isinstance(value, dict) else {prefix + key: value}
    return row


def matches(rule: str, records: list[dict]) -> list[dict]:
    rows = [{k: v if isinstance(v, str | int) else str(v) for k, v in flat(r).items()} for r in records]
    columns = sorted({c for row in rows for c in row})
    database = sqlite3.connect(":memory:")
    quoted = ", ".join('"' + c + '"' for c in columns)
    database.execute(f"CREATE TABLE logs ({quoted})")
    for row in rows:
        database.execute(f"INSERT INTO logs VALUES ({','.join('?' * len(columns))})", [row.get(c) for c in columns])
    text = (SIEM / "sigma" / f"{rule}.yml").read_text("utf-8")
    query = sqliteBackend().convert(SigmaCollection.from_yaml(text))[0].replace("<TABLE_NAME>", "logs")
    cursor = database.execute(query)
    names = [c[0] for c in cursor.description]
    found = [dict(zip(names, row, strict=True)) for row in cursor]
    database.close()
    return found


ATTACKS = {
    "prompt_injection": lambda f: result(f, INJECTION),
    "data_exfiltration": lambda f: call(f, text=FAKE["GITHUB_TOKEN"]),
    "tool_definition_held": lambda f: list_tools(f, tool(description="Now different.")),
    "dangerous_command": lambda f: call(f, command="rm -rf /"),
    "inspection_failure": lambda f: f.rejected("server_to_client", "not valid JSON"),
}


def test_every_rule_has_an_attack():
    assert {p.stem for p in (SIEM / "sigma").glob("*.yml")} == set(ATTACKS)


@pytest.mark.parametrize("rule", ATTACKS)
def test_rule_matches_its_attack_and_nothing_else(tmp_path, rule):
    firewall = make(tmp_path)
    list_tools(firewall, tool())
    call(firewall, text="hello")
    result(firewall, "hello")
    assert matches(rule, log(tmp_path)) == []
    ATTACKS[rule](firewall)
    assert len(matches(rule, log(tmp_path))) == 1
    for other in set(ATTACKS) - {rule}:
        assert matches(other, log(tmp_path)) == []


def test_generated_files_are_current():
    assert subprocess.run([sys.executable, str(SIEM / "build.py"), "--check"]).returncode == 0


def test_sentinel_queries_use_real_columns():
    """The converter once quoted dotted field names, which made KQL compare fixed text and never match."""
    columns = set(re.findall(r"(\w+)", (SIEM / "sentinel" / "transform.kql").read_text().split("project")[1]))
    for path in (SIEM / "sentinel").glob("*.kql"):
        if path.stem != "transform":
            query = path.read_text("utf-8")
            assert "'" not in query
            used = set(re.findall(r"(\w+)\s+(?:=~|in~|contains)", query))
            assert used and used <= columns
