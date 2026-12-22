"""The published detection numbers must match what the code does now."""

import json
import sys
from collections import Counter
from pathlib import Path

import pytest

ROOT = Path(__file__).parent.parent
sys.path.insert(0, str(ROOT / "eval"))
from run import outcome  # noqa: E402
from samples import load  # noqa: E402


@pytest.mark.parametrize("name", ["dev", "holdout"])
def test_numbers_in_the_docs_are_current(tmp_path, name):
    counts = {"attack": Counter(), "benign": Counter()}
    for number, sample in enumerate(load(name)):
        counts["attack" if sample.attack else "benign"][outcome(sample, tmp_path, number)[0]] += 1
    published = json.loads((ROOT / "docs" / "results-data.json").read_text("utf-8"))["sets"]
    for row in published:
        if row["set"] == name:
            assert counts[row["kind"]] == Counter({k: row[k] for k in ("block", "ask", "redact", "allow")})
