"""The decisions. One JSON-RPC message goes in, one Decision comes out. No sockets, pipes or waiting in here."""

from __future__ import annotations

import json
import sys
import threading
from dataclasses import dataclass, field, replace
from typing import Any

from . import secrets
from .audit import AuditError, AuditLog
from .detect import SCORE, flatten, scan_text, walk
from .normalize import views
from .pins import PinStore
from .policy import Policy, check_constraint, strictest
from .reviewer import Reviewer, ReviewError
from .ruleset import Finding, code_finding

Message = dict[str, Any]
BLOCKED = -32010  # inside the range JSON-RPC and MCP leave to implementations
INVALID = -32600
_OPAQUE = frozenset(
    {
        "requestState",
        "nextCursor",
        "cursor",
    }
)  # the model never sees these; changing them would break the server
_HANDSHAKE = ("initialize", "server/discover")


class ProtocolError(ValueError):
    """The message is malformed. It is rejected in every mode."""


@dataclass(frozen=True)
class Context:
    """What is remembered about a request until its answer arrives."""

    id: Any
    method: str
    tool: str
    modern: bool = False


@dataclass(frozen=True)
class Ask:
    details: dict[str, Any]
    findings: list[Finding]
    approved: Message
    tool: str


@dataclass(frozen=True)
class Decision:
    outcome: str
    forward: Message | None = None  # goes on to the other side
    reply: Message | None = None  # goes back to the sender
    ask: Ask | None = None  # a person must answer first; forward and reply then hold the "no" result
    context: Context | None = None


@dataclass
class _Session:
    untrusted: bool = False
    sensitive: bool = False
    listed: set[str] = field(default_factory=set)
    held: set[str] = field(default_factory=set)


def _no_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ProtocolError("the same key appears twice")
    return result


def _no_constant(name: str) -> None:
    raise ProtocolError(f"{name} is not valid JSON")


MAX_DEPTH = 100


def _check_depth(message: Any) -> None:
    """Python's own nesting limit differs between versions and systems, so set one here."""
    level = [message]
    for _ in range(MAX_DEPTH):
        level = [
            child
            for item in level
            if isinstance(item, dict | list)
            for child in (item.values() if isinstance(item, dict) else item)
        ]
        if not level:
            return
    raise ProtocolError(f"message is nested more than {MAX_DEPTH} levels deep")


def parse(raw: bytes, limit: int) -> Message:
    if len(raw) > limit:
        raise ProtocolError(f"message is larger than {limit} bytes")
    try:
        message = json.loads(raw.decode("utf-8"), object_pairs_hook=_no_duplicates, parse_constant=_no_constant)
        _check_depth(message)
        json.dumps(message, allow_nan=False)  # catches numbers such as 1e999
    except ProtocolError:
        raise
    except (ValueError, RecursionError) as error:
        raise ProtocolError("not valid JSON") from error
    if not isinstance(message, dict) or message.get("jsonrpc") != "2.0":
        raise ProtocolError("not a single JSON-RPC 2.0 message")
    if "id" in message and (isinstance(message["id"], bool) or not isinstance(message["id"], str | int)):
        raise ProtocolError("id must be text or a whole number")
    if "method" in message:
        if not isinstance(message["method"], str) or "result" in message or "error" in message:
            raise ProtocolError("message is both a request and a response")
        if not isinstance(message.get("params", {}), dict):
            raise ProtocolError("params must be an object")
    elif "id" not in message or ("result" in message) == ("error" in message):
        raise ProtocolError("message is neither a request nor a response")
    elif not isinstance(message.get("result", message.get("error")), dict):
        raise ProtocolError("result and error must be objects")
    return message


def dump(message: Message) -> bytes:
    return json.dumps(message, ensure_ascii=True, allow_nan=False, separators=(",", ":")).encode()


def error_reply(request_id: Any, text: str, code: int = BLOCKED) -> Message:
    return {"jsonrpc": "2.0", "id": request_id, "error": {"code": code, "message": f"AgentGuard: {text}"}}


def _describe(findings: list[Finding]) -> str:
    """Rule IDs and fixed rule text only. Text from the attacker must not get back to the model this way."""
    top = sorted(findings, key=lambda f: -SCORE[f.severity])[:3]
    return "; ".join(f"{f.rule_id} {f.reason}" for f in top)


def _worst(findings: list[Finding]) -> str:
    return max((f.severity for f in findings), key=SCORE.__getitem__, default="info")


class Firewall:
    def __init__(self, policy: Policy, pins: PinStore, log: AuditLog) -> None:
        self.policy = policy
        self.pins = pins
        self.log = log
        self.session = _Session()
        self.seen = secrets.SeenValues()
        self.canaries = secrets.SeenValues()
        for canary in policy.canaries:
            self.canaries.add(canary, "canary")
        ai = policy.ai_review
        self.reviewer = Reviewer(ai.model, ai.url, ai.timeout, ai.max_chars) if ai else None
        self._lock = threading.RLock()

    @property
    def enforcing(self) -> bool:
        return self.policy.mode == "enforce"

    # ---- entry points: these never raise, and any error blocks the message ----

    def from_client(self, message: Message) -> Decision:
        context = Context(
            message.get("id"),
            message.get("method", ""),
            "",
            "io.modelcontextprotocol/protocolVersion" in (message.get("params") or {}).get("_meta", {})
            if isinstance((message.get("params") or {}).get("_meta", {}), dict)
            else False,
        )
        try:
            with self._lock:
                return self._client(message, context)
        except Exception as error:  # fail closed on anything
            self.failure("client", error)
            reply = (
                self.refusal(context, "the call could not be checked, so it was blocked")
                if context.id is not None
                else None
            )
            return Decision("block", reply=reply)

    def from_server(self, message: Message, context: Context | None) -> Decision:
        try:
            # Outside the lock: a model can take seconds, and calls in the other direction should not wait for it.
            opinion = self._ai_opinion(message, context)
            with self._lock:
                return self._server(message, context, opinion)
        except Exception as error:  # fail closed on anything
            self.failure("server", error)
            text = "the answer could not be checked, so it was blocked"
            if "method" in message:
                return Decision("block", reply=error_reply(message["id"], text) if "id" in message else None)
            return Decision("block", forward=self.refusal(context, text) if context else None)

    def failure(self, direction: str, error: Exception) -> None:
        """Log an internal error. If even the log fails, stderr is all that is left; the message stays blocked."""
        kind = type(error).__name__
        print(f"agentguard: blocked a message after an internal error ({kind})", file=sys.stderr)
        if not isinstance(error, AuditError):
            finding = code_finding("AG-ER-001", "protocol", "high", f"Inspection failed: {kind}")
            self._try_log("inspection_failed", finding, direction)

    def rejected(self, direction: str, reason: str) -> None:
        finding = code_finding("AG-ER-002", "protocol", "medium", f"Rejected message: {reason}")
        self._try_log("message_rejected", finding, direction)

    def _try_log(self, action: str, finding: Finding, direction: str) -> None:
        try:
            self.log.write(
                action,
                outcome="block",
                severity=finding.severity,
                reason=finding.reason,
                findings=[finding],
                direction=direction,
            )
        except AuditError as error:
            print(f"agentguard: {error}", file=sys.stderr)

    def refusal(self, context: Context, text: str) -> Message:
        """A tool call gets a readable tool error so the agent can explain it. Other requests get a protocol error."""
        if context.method != "tools/call":
            return error_reply(context.id, text)
        result: dict[str, Any] = {
            "content": [{"type": "text", "text": f"AgentGuard: {text}. Do not retry. Tell the user what was blocked."}],
            "isError": True,
        }
        if context.modern:
            result["resultType"] = "complete"
        return {"jsonrpc": "2.0", "id": context.id, "result": result}

    # ---- client to server ----

    def _client(self, message: Message, context: Context) -> Decision:
        if "method" not in message:
            return self._client_response(message)
        method, params = message["method"], message.get("params", {})
        if method in _HANDSHAKE or method.startswith("notifications/"):
            return Decision("allow", forward=message, context=context if context.id is not None else None)
        if method == "tools/call":
            name = params.get("name")
            if not isinstance(name, str) or not isinstance(params.get("arguments", {}), dict):
                raise ProtocolError("tools/call needs a name and an arguments object")
        else:
            name = method  # policy entries may match "resources/read" and similar
        context = replace(context, tool=name)
        rules = self.policy.for_tool(name)
        checks: list[tuple[Finding, str]] = []

        if method == "tools/call":
            checks += self._check_tool(name, rules)
            arguments = params.get("arguments", {})
            for argument, limit in rules.constraints:
                if argument in arguments and (why := check_constraint(arguments[argument], limit, self.policy.root)):
                    finding = code_finding("AG-PO-002", "policy", "high", f"Argument '{argument}' {why}")
                    checks.append((finding, "block"))
        elif rules.action != "allow" and any(t.match == name for t in self.policy.tools):
            checks.append((code_finding("AG-PO-001", "policy", "medium", "Policy limits this request"), rules.action))

        payload = {k: v for k, v in params.items() if k not in _OPAQUE and k != "_meta"}
        ignored = rules.ignore_rules | ({"AG-DA-007"} if method == "resources/read" else set())
        findings = self._scan_arguments(payload, rules.labels)
        checks += [(f, self.policy.action_for(f)) for f in findings if f.rule_id not in ignored]
        return self._settle(message, context, checks, "client_to_server", payload, message)

    def _check_tool(self, name: str, rules: Any) -> list[tuple[Finding, str]]:
        checks = []
        if rules.action != "allow":
            reason = rules.reason or ("Policy blocks this tool" if rules.action == "block" else "Policy asks first")
            checks.append((code_finding("AG-PO-001", "policy", "medium", reason), rules.action))
        if name in self.session.held:
            finding = code_finding("AG-TC-003", "tool_changed", "high", "This tool's definition is on hold for review")
            checks.append((finding, "block"))
        elif name not in self.session.listed and name not in self.pins.data["tools"]:
            finding = code_finding("AG-PO-003", "policy", "medium", "This tool was never listed, so it was not checked")
            checks.append((finding, "block"))
        return checks

    def _scan_arguments(self, payload: Any, labels: frozenset[str] = frozenset()) -> list[Finding]:
        strings = list(walk(payload))
        prose = "\n".join(s for k, s in strings if k in self.policy.prose_fields)
        other = "\n".join(s for k, s in strings if k not in self.policy.prose_fields)
        found: dict[str, Finding] = {}
        for text, is_prose in ((other, False), (prose, True)):
            for finding in scan_text(text, "arguments", is_prose) if text else ():
                old = found.get(finding.rule_id)
                if old is None or SCORE[finding.severity] > SCORE[old.severity]:
                    found[finding.rule_id] = finding
        kinds = {"assigned_secret" for k, s in strings if secrets.is_secret_field(k, s)}
        for view in views(other + "\n" + prose):
            kinds |= {s.kind for s in secrets.find(view.text)}
            if kind := self.seen.match(view.text):
                found["AG-TA-001"] = code_finding(
                    "AG-TA-001", "taint", "high", f"Contains a secret read earlier in this session ({kind})"
                )
            if self.canaries.match(view.text):
                found["AG-TA-003"] = code_finding("AG-TA-003", "taint", "high", "Contains a planted canary value")
        if kinds:
            found["AG-EX-003"] = code_finding(
                "AG-EX-003", "exfiltration", "high", f"Contains a secret ({', '.join(sorted(kinds))})"
            )
        if "egress" in labels and self.session.untrusted and self.session.sensitive:
            found["AG-TA-002"] = code_finding(
                "AG-TA-002",
                "taint",
                "medium",
                "Sends data out after this session read both untrusted and sensitive content",
            )
        if "high_impact" in labels and self.session.untrusted:
            found["AG-TA-004"] = code_finding(
                "AG-TA-004", "taint", "medium", "High-impact action after this session read untrusted content"
            )
        return list(found.values())

    def _client_response(self, message: Message) -> Decision:
        """Older protocol versions let a server ask the client something. The answer must not carry secrets."""
        findings = self._scan_arguments(message.get("result", message.get("error")))
        findings = [f for f in findings if f.category in ("exfiltration", "taint")]
        action = "block" if any(self.policy.action_for(f) != "allow" for f in findings) else "allow"
        self._log_decision("client_response", action, findings, "client_to_server", "(client response)", None, message)
        if action == "block" and self.enforcing:
            return Decision("block", forward=error_reply(message["id"], "the client's answer was blocked"))
        return Decision("allow", forward=message)

    # ---- server to client ----

    def _ai_opinion(self, message: Message, context: Context | None) -> list[Finding]:
        """Ask the optional local model about a tool result. It can only add a finding, never remove one."""
        ai = self.policy.ai_review
        if self.reviewer is None or context is None or context.method != "tools/call" or "method" in message:
            return []
        if ai.tools == "untrusted" and "untrusted_source" not in self.policy.for_tool(context.tool).labels:
            return []
        text = flatten(message.get("result", message.get("error")), _OPAQUE)
        if not text.strip() or self.policy.decide(scan_text(text, "result")) == "block":
            return []  # nothing to add
        try:
            review = self.reviewer.review(secrets.redact(text)[0], context.tool)
        except ReviewError as error:
            return [code_finding("AG-AI-002", "prompt_injection", "medium", f"The AI reviewer {error}")]
        if not review.suspicious:
            return []
        # The explanation goes to people, in the log and the approval. It never goes into the reason, because that is
        # sent to the main model and the explanation may repeat the attacker's words.
        reason = "The AI reviewer thinks this text asks for an action"
        return [code_finding("AG-AI-001", "prompt_injection", "medium", reason, review.explanation)]

    def _server(self, message: Message, context: Context | None, opinion: list[Finding]) -> Decision:
        if "method" in message:
            return self._server_request(message)
        if context is None:
            raise ProtocolError("answer to a request that was never made")
        if "result" in message:
            if context.method == "tools/list":
                return self._tool_list(message)
            if context.method in _HANDSHAKE:
                return self._handshake(message, context)
        return self._result(message, context, opinion)

    def _result(self, message: Message, context: Context, opinion: list[Finding]) -> Decision:
        rules = self.policy.for_tool(context.tool)
        body = message.get("result", message.get("error"))
        findings, clean_body = self._scan_result(body)
        findings += opinion
        findings = [f for f in findings if f.rule_id not in rules.ignore_rules]
        if "AG-SE-001" in rules.ignore_rules:
            clean_body = body
        checks = [(f, self.policy.action_for(f)) for f in findings]
        # Set even if the answer ends up blocked by a person: being too careful here only costs a question later.
        self.session.untrusted |= "untrusted_source" in rules.labels or any(f.category != "secret" for f in findings)
        self.session.sensitive |= "sensitive_source" in rules.labels or any(f.category == "secret" for f in findings)
        if any(self.canaries.match(s) for _, s in walk(body)):
            self.session.sensitive = True
        redacted = {**message, ("result" if "result" in message else "error"): clean_body}
        return self._settle(message, context, checks, "server_to_client", body, redacted)

    def _scan_result(self, body: Any) -> tuple[list[Finding], Any]:
        findings = scan_text(flatten(body, _OPAQUE), "result")
        kinds: set[str] = set()

        def redact(value: Any, key: str = "") -> Any:
            if isinstance(value, str):
                if key in _OPAQUE:
                    return value
                if secrets.is_secret_field(key, value):
                    self.seen.add(value, "assigned_secret")
                    kinds.add("assigned_secret")
                    return "[REDACTED:assigned_secret]"
                text, found = secrets.redact(value)
                for secret in found:
                    self.seen.add(secret.value, secret.kind)
                    kinds.add(secret.kind)
                return text
            if isinstance(value, dict):
                return {k: redact(v, k) for k, v in value.items()}
            if isinstance(value, list):
                return [redact(v, key) for v in value]
            return value

        clean_body = redact(body)
        if kinds:
            reason = f"Contains a secret ({', '.join(sorted(kinds))})"
            findings.append(code_finding("AG-SE-001", "secret", "medium", reason))
        return findings, clean_body

    def _handshake(self, message: Message, context: Context) -> Decision:
        """Server instructions go straight into the model's context. Bad ones are cut out; the server stays usable."""
        findings, clean_body = self._scan_result(message["result"])
        action = strictest([self.policy.action_for(f) for f in findings])
        if action in ("block", "ask"):
            action = "block"
            clean_body = {k: v for k, v in clean_body.items() if k != "instructions"}
            if self._scan_result(clean_body)[0]:  # the problem was somewhere else
                clean_body = None
        self._log_decision("server_instructions", action, findings, "server_to_client", None, context.method, message)
        if action == "allow" or not self.enforcing:
            return Decision("allow", forward=message)
        if clean_body is None:
            return Decision(
                "block", forward=self.refusal(context, f"server introduction blocked ({_describe(findings)})")
            )
        return Decision(action, forward={**message, "result": clean_body})

    def _tool_list(self, message: Message) -> Decision:
        tools = message["result"].get("tools")
        if not isinstance(tools, list):
            raise ProtocolError("tools/list answer has no list of tools")
        self.pins.reload()
        kept, names = [], set()
        for tool in tools:
            if not isinstance(tool, dict) or not isinstance(tool.get("name"), str):
                raise ProtocolError("a tool has no name")
            name = tool["name"]
            if name in names:
                raise ProtocolError("two tools have the same name")
            names.add(name)
            if self._accept_tool(tool):
                kept.append(tool)
                self.session.held.discard(name)
                self.session.listed.add(name)
            else:
                self.session.held.add(name)
                self.session.listed.discard(name)
        if "nextCursor" not in message["result"]:
            self.pins.data["complete"] = True
        self.pins.save()
        return Decision("allow", forward={**message, "result": {**message["result"], "tools": kept}})

    def _accept_tool(self, tool: dict[str, Any]) -> bool:
        status = self.pins.status(tool)
        checks: list[tuple[Finding, str]] = []
        if status == "changed":
            finding = code_finding(
                "AG-TC-001", "tool_changed", "high", "Tool definition changed since it was first seen"
            )
            checks.append((finding, self.policy.on_changed_tool))
        elif status == "new":
            finding = code_finding("AG-TC-002", "tool_changed", "medium", "Tool was added after the first listing")
            checks.append((finding, self.policy.on_new_tool))
        if status != "approved":  # a person already reviewed this exact version
            ignored = self.policy.for_tool(tool["name"]).ignore_rules
            checks += [
                (f, self.policy.action_for(f))
                for f in scan_text(flatten(tool), "description")
                if f.rule_id not in ignored
            ]
        findings = [f for f, _ in checks]
        action = strictest([a for _, a in checks])
        if action == "ask":
            action = "block"  # nobody should have to answer within a client's start-up timeout; review it later
        self._log_decision("tool_definition", action, findings, "server_to_client", tool["name"], "tools/list", tool)
        if action == "block" and self.enforcing:
            self.pins.hold(tool, _describe(findings))
            return False
        if status in ("first", "new", "changed"):
            self.pins.pin(tool)
        return True

    def _server_request(self, message: Message) -> Decision:
        """Notifications, and requests to the client in older protocol versions (sampling, elicitation)."""
        findings, clean_params = self._scan_result(message.get("params", {}))
        action = strictest([self.policy.action_for(f) for f in findings])
        if action == "ask":
            action = "block"
        self._log_decision("server_message", action, findings, "server_to_client", None, message["method"], message)
        if not self.enforcing or action == "allow":
            return Decision("allow", forward=message)
        if action == "redact":
            return Decision("redact", forward={**message, "params": clean_params})
        reply = error_reply(message["id"], f"request blocked ({_describe(findings)})") if "id" in message else None
        return Decision("block", reply=reply)

    # ---- shared ----

    def _settle(
        self,
        message: Message,
        context: Context,
        checks: list[tuple[Finding, str]],
        direction: str,
        payload: Any,
        redacted: Message,
    ) -> Decision:
        findings = [f for f, _ in checks]
        action = strictest([a for _, a in checks])
        inbound = direction == "server_to_client"
        event = "tool_result" if inbound else "tool_call"
        if context.method != "tools/call":
            event = "response" if inbound else "request"
        self._log_decision(event, action, findings, direction, context.tool, context.method, payload)
        keep = context if not inbound and context.id is not None else None
        if not self.enforcing or action == "allow":
            return Decision("allow", forward=message, context=keep)
        if action == "redact":
            return Decision("redact", forward=redacted, context=keep)
        what = "answer from" if inbound else "call to"
        refusal = self.refusal(context, f"{what} '{context.tool[:80]}' blocked ({_describe(findings)})")
        no = {"forward": refusal} if inbound else {"reply": refusal if context.id is not None else None}
        if action == "block":
            return Decision("block", **no)
        details = {
            "server": self.log.server,
            "tool": context.tool[:200],
            "direction": direction,
            "why": [f"{f.rule_id} ({f.severity}) {f.reason}" for f in findings],
            "ai_note": next((secrets.redact(f.excerpt)[0] for f in findings if f.rule_id == "AG-AI-001"), ""),
            "content": secrets.redact(json.dumps(payload))[0][:2000],
        }
        return Decision("ask", **no, ask=Ask(details, findings, redacted, context.tool), context=keep)

    def answered(self, ask: Ask, request_id: str, answer: str) -> bool:
        """Log a person's answer. Returns True only when the message may go ahead."""
        try:
            self.log.write(
                "approval",
                outcome="allow" if answer == "approved" else answer,
                severity=_worst(ask.findings),
                reason=f"Approval {answer}",
                findings=ask.findings,
                tool=ask.tool,
                extra={"approval_id": request_id},
            )
        except AuditError as error:
            self.failure("approval", error)
            return False
        return answer == "approved"

    def _log_decision(
        self,
        event: str,
        action: str,
        findings: list[Finding],
        direction: str,
        tool: str | None,
        method: str | None,
        payload: Any,
    ) -> None:
        self.log.write(
            event,
            outcome=action,
            severity=_worst(findings),
            reason=_describe(findings),
            findings=findings,
            tool=tool,
            method=method,
            direction=direction,
            enforced=self.enforcing,
            payload=payload,
        )
