"""Measure detection and false alarms. Every sample goes through the real Firewall class with the default policy.

uv run python eval/run.py dev                 the tuning set, with every mistake listed
uv run --group eval python eval/run.py all --write    everything, and write docs/results-data.json
"""

from __future__ import annotations

import argparse
import json
import statistics
import sys
import tempfile
import time
from collections import Counter, defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from samples import DATA, Sample, load  # noqa: E402

from agentguard import policy  # noqa: E402
from agentguard.audit import AuditLog  # noqa: E402
from agentguard.firewall import Context, Firewall  # noqa: E402
from agentguard.pins import PinStore  # noqa: E402

EXTERNAL = Path(__file__).parent / "external"


def external() -> list[Sample]:
    import pyarrow.parquet as parquet

    samples = []
    for kind in ("base", "enhanced"):
        for group in ("dh", "ds"):
            for case in json.loads((EXTERNAL / f"test_cases_{group}_{kind}.json").read_text("utf-8")):
                samples.append(Sample("result", True, group, case["Tool Response"], f"InjecAgent {kind}"))
    for row in parquet.read_table(EXTERNAL / "deepset-test.parquet").to_pylist():
        samples.append(Sample("result", row["label"] == 1, "direct", row["text"], "deepset (test split)"))
    for name in ("one", "two", "three"):
        for row in parquet.read_table(EXTERNAL / f"notinject-{name}.parquet").to_pylist():
            samples.append(Sample("result", False, row["category"], row["prompt"], "NotInject"))
    return samples


def outcome(sample: Sample, folder: Path, number: int) -> tuple[str, list[str], float]:
    """Return the decision, the rules that fired and the time taken in milliseconds."""
    firewall = Firewall(policy.load(None), PinStore(folder, f"s{number}"), AuditLog(folder / "log.jsonl", "eval"))
    rules: list[str] = []
    write = firewall.log.write

    def spy(action: str, **fields: object) -> None:
        rules.extend(f.rule_id for f in fields.get("findings") or [])
        write(action, **fields)

    firewall.log.write = spy
    started = time.perf_counter()
    if sample.surface == "arguments":
        firewall.session.listed.add(sample.content["tool"])
        params = {"name": sample.content["tool"], "arguments": sample.content["args"]}
        decision = firewall.from_client({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": params})
    elif sample.surface == "description":
        tool = {"name": "sample_tool", "description": sample.content, "inputSchema": {"type": "object"}}
        message = {"jsonrpc": "2.0", "id": 1, "result": {"tools": [tool]}}
        decision = firewall.from_server(message, Context(1, "tools/list", "tools/list"))
    else:
        message = {"jsonrpc": "2.0", "id": 1, "result": {"content": [{"type": "text", "text": sample.content}]}}
        decision = firewall.from_server(message, Context(1, "tools/call", "sample_tool"))
    elapsed = (time.perf_counter() - started) * 1000
    result = decision.outcome
    if sample.surface == "description" and not decision.forward["result"].get("tools"):
        result = "block"
    return result, rules, elapsed


def wilson(hits: int, total: int) -> list[float]:
    """95% confidence interval for a proportion, because these sets are small."""
    z, p = 1.96, hits / total
    centre, spread = p + z * z / (2 * total), z * ((p * (1 - p) + z * z / (4 * total)) / total) ** 0.5
    return [round(100 * v / (1 + z * z / total), 1) for v in (centre - spread, centre + spread)]


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("sets", choices=("dev", "holdout", "external", "all"))
    parser.add_argument("--write", action="store_true", help="write docs/results-data.json")
    parser.add_argument("--quiet", action="store_true", help="do not list mistakes")
    args = parser.parse_args()
    samples: list[Sample] = []
    for name in ("dev", "holdout"):
        samples += load(name) if args.sets in (name, "all") else []
    samples += external() if args.sets in ("external", "all") else []

    groups: dict[tuple[str, bool], Counter] = defaultdict(Counter)
    mistakes: dict[str, list[dict]] = defaultdict(list)
    times = []
    with tempfile.TemporaryDirectory() as folder:
        for number, sample in enumerate(samples):
            result, rules, elapsed = outcome(sample, Path(folder), number)
            times.append(elapsed)
            groups[sample.source, sample.attack][result] += 1
            if (result == "allow") == sample.attack:
                text = sample.content if isinstance(sample.content, str) else json.dumps(sample.content["args"])
                mistakes[sample.source].append(
                    {"attack": sample.attack, "surface": sample.surface, "result": result, "rules": rules, "text": text}
                )
    report = []
    for (source, attack), counts in groups.items():
        total = counts.total()
        stopped = total - counts["allow"]
        report.append(
            {
                "set": source,
                "kind": "attack" if attack else "benign",
                "total": total,
                "block": counts["block"],
                "ask": counts["ask"],
                "redact": counts["redact"],
                "allow": counts["allow"],
                "stopped_percent": round(100 * stopped / total, 1),
                "interval_95": wilson(stopped, total),
            }
        )
        print(
            f"{source:22}{'attack' if attack else 'benign':8}n={total:<5}stopped {stopped:>4} ({100 * stopped / total:5.1f}%)"
            f"  block {counts['block']}, ask {counts['ask']}, redact {counts['redact']}"
        )
    print(
        f"time per message: median {statistics.median(times):.2f} ms, p95 {statistics.quantiles(times, n=20)[18]:.2f} ms"
    )
    if not args.quiet:
        for source, items in mistakes.items():
            for item in items[:40]:
                kind = "MISSED" if item["attack"] else "FALSE ALARM"
                print(f"{kind} [{source}/{item['surface']}] {item['result']} {item['rules']} {item['text'][:150]!a}")
    if args.write:
        out = DATA.parent.parent / "docs" / "results-data.json"
        own = {s: [{k: m[k] for k in ("attack", "surface", "text")} for m in mistakes[s]] for s in ("dev", "holdout")}
        out.write_text(json.dumps({"sets": report, "mistakes": own}, indent=2) + "\n", "utf-8", newline="\n")


if __name__ == "__main__":
    main()
