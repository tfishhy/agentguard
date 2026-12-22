"""Command line."""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from . import __version__, audit, policy
from .approvals import ApprovalQueue
from .detect import scan_text
from .firewall import Firewall
from .http_proxy import HttpProxy
from .pins import PinStore
from .reviewer import Reviewer, ReviewError
from .ruleset import SURFACES, code_finding, load_rules
from .state import safe_name, state_dir
from .stdio_proxy import StdioProxy


def _firewall(args: argparse.Namespace) -> tuple[Firewall, ApprovalQueue]:
    home = state_dir(args.state_dir)
    safe_name(args.name)
    rules = policy.load(args.policy)
    load_rules()
    log_path = args.log or home / "logs" / f"{args.name}.jsonl"
    log = audit.AuditLog(log_path, args.name)
    log.write("started", reason=f"Policy {args.policy or 'built-in default'}, mode {rules.mode}")
    firewall = Firewall(rules, PinStore(home, args.name), log)
    if firewall.reviewer:
        firewall.reviewer.warm_up()
    return firewall, ApprovalQueue(home)


def _run(args: argparse.Namespace) -> int:
    command = args.command[1:] if args.command[:1] == ["--"] else args.command
    if not command:
        print("agentguard: give the server command after --", file=sys.stderr)
        return 2
    firewall, approvals = _firewall(args)
    code = StdioProxy(firewall, approvals, command, sys.stdin.buffer, sys.stdout.buffer).run()
    # A thread may still be blocked reading stdin, which would hang a normal exit.
    sys.stdout.flush()
    sys.stderr.flush()
    os._exit(code & 0xFF)


def _http(args: argparse.Namespace) -> int:
    firewall, approvals = _firewall(args)
    with HttpProxy(firewall, approvals, args.upstream, args.port) as server:
        path = server.upstream.path or "/"
        print(
            f"agentguard: listening on http://127.0.0.1:{server.server_address[1]}{path}", file=sys.stderr, flush=True
        )
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            print("agentguard: stopped", file=sys.stderr)
    return 0


def _policy_check(args: argparse.Namespace) -> int:
    rules = policy.load(args.file)
    print(f"OK: mode {rules.mode}, {len(rules.tools)} tool entries, {len(load_rules())} text rules")
    return 0


def _policy_init(args: argparse.Namespace) -> int:
    if args.file.exists():
        print(f"agentguard: {args.file} already exists", file=sys.stderr)
        return 1
    args.file.write_text(policy.default_text(), "utf-8", newline="\n")
    print(f"Wrote {args.file}")
    return 0


def _scan(args: argparse.Namespace) -> int:
    text = args.file.read_text("utf-8") if args.file else sys.stdin.buffer.read().decode("utf-8")
    findings = scan_text(text, args.surface)
    rules = policy.load(args.policy)
    if args.ai:
        try:
            review = Reviewer(args.ai, "http://127.0.0.1:11434", 120, 200_000).review(text)
        except ReviewError as error:
            print(f"agentguard: the AI reviewer {error}", file=sys.stderr)
            return 2
        print(f"AI reviewer: {'suspicious' if review.suspicious else 'safe'}. {review.explanation!a}")
        if review.suspicious:
            findings.append(code_finding("AG-AI-001", "prompt_injection", "medium", "The AI reviewer is suspicious"))
    for item in findings:
        print(f"{rules.action_for(item):6} {item.severity:6} {item.rule_id}  {item.reason}")
        if item.excerpt:
            print(f"       matched: {item.excerpt!a}")
    action = rules.decide(findings)
    print(f"Decision: {action}")
    return 0 if action == "allow" else 1


def _approvals(args: argparse.Namespace) -> int:
    queue = ApprovalQueue(state_dir(args.state_dir))
    if args.what == "list":
        items = queue.waiting()
        for item in items:
            # ascii() keeps control characters in attacker text from changing what the terminal shows
            print(f"{item['id']}  {item['server']}  {item['tool']!a}  expires {item['expires']}")
            for reason in item["why"]:
                print(f"    {reason}")
            if item.get("ai_note"):
                print(f"    AI reviewer says (may be wrong): {item['ai_note']!a}")
            print(f"    content: {item['content'][:500]!a}")
        if not items:
            print("Nothing is waiting.")
        return 0
    if not queue.answer(args.id, args.what == "approve"):
        print("agentguard: no such request; it may have expired", file=sys.stderr)
        return 1
    print("Approved." if args.what == "approve" else "Denied.")
    return 0


def _tools(args: argparse.Namespace) -> int:
    pins = PinStore(state_dir(args.state_dir), args.server)
    if args.what == "approve":
        if not pins.approve(args.tool):
            print("agentguard: that tool is not on hold", file=sys.stderr)
            return 1
        print("Approved this exact version. The client sees it the next time it lists tools.")
        return 0
    for name, pin in sorted(pins.data["tools"].items()):
        print(f"ok    {name!a}  {pin['sha256'][:12]}  ({pin['by']})")
    for name, held in sorted(pins.data["held"].items()):
        print(f"HELD  {name!a}  {held['sha256'][:12]}  {held['reason']}")
        print(f"      {json.dumps(held['definition'])[:1500]}")
    return 0


def _logs(args: argparse.Namespace) -> int:
    if args.what == "verify":
        problems = audit.verify(args.file)
        print("\n".join(problems) if problems else "OK: every hash matches.")
        return 1 if problems else 0
    for record in audit.read(args.file):
        guard = record["agentguard"]
        if args.all or guard["outcome"] != "allow" or guard["findings"]:
            print(
                f"{record['@timestamp'][11:19]}  {guard['outcome']:7} {guard['severity']:6} "
                f"{record['event']['action']:17} {guard.get('tool') or '-'!s:14.40}  {record['event']['reason']}"
            )
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="agentguard", description="A local firewall between an AI agent and its MCP tools."
    )
    parser.add_argument("--version", action="version", version=__version__)
    commands = parser.add_subparsers(dest="subcommand", required=True)

    shared = argparse.ArgumentParser(add_help=False)
    shared.add_argument("--state-dir", help="where approvals, tool pins and logs are kept (default: ~/.agentguard)")
    proxy = argparse.ArgumentParser(add_help=False, parents=[shared])
    proxy.add_argument("--policy", type=Path, help="policy file (default: the built-in policy)")
    proxy.add_argument("--name", default="default", help="name for this server; each server needs its own")
    proxy.add_argument("--log", type=Path, help="log file (default: <state-dir>/logs/<name>.jsonl)")

    run = commands.add_parser("run", parents=[proxy], help="protect a server started as a command")
    run.add_argument("command", nargs=argparse.REMAINDER, metavar="-- command ...")
    run.set_defaults(handler=_run)

    web = commands.add_parser("http", parents=[proxy], help="protect a Streamable HTTP server")
    web.add_argument("--upstream", required=True, help="server URL, for example http://127.0.0.1:9000/mcp")
    web.add_argument("--port", type=int, default=8787, help="local port; always bound to 127.0.0.1")
    web.set_defaults(handler=_http)

    rules = commands.add_parser("policy", help="create or check a policy file").add_subparsers(
        dest="what", required=True
    )
    for what, handler in (("check", _policy_check), ("init", _policy_init)):
        item = rules.add_parser(what)
        item.add_argument("file", type=Path)
        item.set_defaults(handler=handler)

    scan = commands.add_parser("scan", help="check a file or stdin without a proxy")
    scan.add_argument("file", type=Path, nargs="?")
    scan.add_argument("--surface", choices=SURFACES, default="result")
    scan.add_argument("--policy", type=Path)
    scan.add_argument("--ai", metavar="MODEL", help="also ask a local Ollama model, for example qwen3.5:2b")
    scan.set_defaults(handler=_scan)

    asks = commands.add_parser("approvals", help="answer waiting requests").add_subparsers(dest="what", required=True)
    asks.add_parser("list", parents=[shared]).set_defaults(handler=_approvals)
    for what in ("approve", "deny"):
        item = asks.add_parser(what, parents=[shared])
        item.add_argument("id")
        item.set_defaults(handler=_approvals)

    tools = commands.add_parser("tools", help="review tool definitions").add_subparsers(dest="what", required=True)
    for what in ("list", "approve"):
        item = tools.add_parser(what, parents=[shared])
        item.add_argument("server")
        if what == "approve":
            item.add_argument("tool")
        item.set_defaults(handler=_tools)

    logs = commands.add_parser("logs", help="read or verify a log file").add_subparsers(dest="what", required=True)
    show = logs.add_parser("show")
    show.add_argument("--all", action="store_true", help="include calls that were simply allowed")
    for item in (show, logs.add_parser("verify")):
        item.add_argument("file", type=Path)
        item.set_defaults(handler=_logs)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return args.handler(args)
    except (policy.PolicyError, ValueError, OSError, audit.AuditError) as error:
        print(f"agentguard: {error}", file=sys.stderr)
        return 2
