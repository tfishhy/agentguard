"""Added delay per tool call, measured through real processes: client -> server, then client -> AgentGuard -> server."""

from __future__ import annotations

import json
import platform
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path

SERVER = """
import json, sys
for line in sys.stdin:
    m = json.loads(line)
    if m["method"] == "tools/list":
        r = {"tools": [{"name": "echo", "description": "Return the text.", "inputSchema": {"type": "object"}}]}
    else:
        r = {"content": [{"type": "text", "text": m["params"]["arguments"]["text"]}]}
    print(json.dumps({"jsonrpc": "2.0", "id": m["id"], "result": r}), flush=True)
"""
WORDS = "The quarterly report shows steady growth in the northern region while costs stayed flat. "


def measure(command: list[str], text: str, calls: int) -> list[float]:
    process = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE)

    def request(number: int, method: str, params: dict) -> None:
        line = json.dumps({"jsonrpc": "2.0", "id": number, "method": method, "params": params}) + "\n"
        process.stdin.write(line.encode())
        process.stdin.flush()
        assert "blocked" not in process.stdout.readline().decode()

    request(0, "tools/list", {})
    times = []
    for number in range(1, calls + 21):
        started = time.perf_counter()
        request(number, "tools/call", {"name": "echo", "arguments": {"text": text}})
        if number > 20:  # the first calls warm up caches
            times.append((time.perf_counter() - started) * 1000)
    process.stdin.close()
    process.wait(10)
    return times


def main() -> None:
    rows = []
    with tempfile.TemporaryDirectory() as folder:
        server = [sys.executable, "-c", SERVER]
        guard = [sys.executable, "-m", "agentguard", "run", "--state-dir", folder, "--name", "latency", "--", *server]
        for label, size, calls in (("200 B", 200, 500), ("10 KB", 10_000, 200), ("100 KB", 100_000, 40)):
            text = (WORDS * (size // len(WORDS) + 1))[:size]
            direct, through = measure(server, text, calls), measure(guard, text, calls)
            row = {"payload": label, "calls": calls}
            for name, values in (("direct", direct), ("guarded", through)):
                row[f"{name}_p50_ms"] = round(statistics.median(values), 2)
                row[f"{name}_p95_ms"] = round(statistics.quantiles(values, n=20)[18], 2)
            row["added_p50_ms"] = round(row["guarded_p50_ms"] - row["direct_p50_ms"], 2)
            rows.append(row)
            print(row)
    if "--write" in sys.argv:
        out = Path(__file__).parent.parent / "docs" / "latency-data.json"
        machine = {"os": platform.platform(), "python": platform.python_version()}
        out.write_text(json.dumps({"machine": machine, "rows": rows}, indent=2) + "\n", "utf-8", newline="\n")


if __name__ == "__main__":
    main()
