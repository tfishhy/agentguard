"""Run an MCP server as a child process and filter its stdin and stdout. No network port is opened."""

from __future__ import annotations

import shutil
import subprocess
import sys
import threading
from collections.abc import Iterator
from typing import Any, BinaryIO

from .approvals import ApprovalQueue
from .firewall import INVALID, Ask, Context, Decision, Firewall, Message, ProtocolError, dump, error_reply, parse

OVERSIZED = object()
EXIT_WAIT = 5.0


def read_lines(stream: BinaryIO, limit: int) -> Iterator[Any]:
    """Yield each line, or OVERSIZED for one that is too long, without ever holding more than the limit in memory."""
    while line := stream.readline(limit + 2):
        if len(line) <= limit + 1 or line.endswith(b"\n"):
            yield line
            continue
        while (rest := stream.readline(65536)) and not rest.endswith(b"\n"):
            pass
        yield OVERSIZED


def _key(request_id: Any) -> tuple[str, Any]:
    return type(request_id).__name__, request_id  # 1 and "1" are different ids


class StdioProxy:
    def __init__(
        self,
        firewall: Firewall,
        approvals: ApprovalQueue,
        command: list[str],
        client_in: BinaryIO,
        client_out: BinaryIO,
    ) -> None:
        self.firewall = firewall
        self.approvals = approvals
        self.client_in = client_in
        self.client_out = client_out
        self.limit = firewall.policy.max_message_bytes
        self._waiting: dict[tuple[str, Any], Context] = {}
        self._cancelled: set[tuple[str, Any]] = set()
        self._lock = threading.Lock()
        self._client_lock = threading.Lock()
        self._server_lock = threading.Lock()
        program = shutil.which(command[0])  # finds npx.cmd and similar on Windows
        if program is None:
            raise FileNotFoundError(f"command not found: {command[0]}")
        self.child = subprocess.Popen(  # noqa: S603 - running the user's own server command is the purpose
            [program, *command[1:]], stdin=subprocess.PIPE, stdout=subprocess.PIPE
        )

    def run(self) -> int:
        """Pass messages until either side closes. Returns the server's exit code."""
        threading.Thread(target=self._client_loop, daemon=True).start()
        try:
            self._server_loop()
        finally:
            self._fail_waiting("the tool server stopped")
            try:
                code = self.child.wait(EXIT_WAIT)
            except subprocess.TimeoutExpired:
                self.child.kill()
                code = self.child.wait()
        return code

    # ---- writing ----

    def _to_client(self, message: Message | None) -> None:
        self._write(self.client_out, self._client_lock, message)

    def _to_server(self, message: Message | None) -> None:
        self._write(self.child.stdin, self._server_lock, message)

    def _write(self, stream: BinaryIO, lock: threading.Lock, message: Message | None) -> None:
        if message is None:
            return
        try:
            with lock:
                stream.write(dump(message) + b"\n")
                stream.flush()
        except (OSError, ValueError):
            pass  # the other side has gone; the read loops notice and shut down

    # ---- client to server ----

    def _client_loop(self) -> None:
        for line in read_lines(self.client_in, self.limit):
            if line is OVERSIZED or line.strip():
                self._client_line(line)
        try:
            with self._server_lock:
                self.child.stdin.close()  # the normal way to ask an MCP server to stop
        except OSError:
            pass
        try:
            self.child.wait(EXIT_WAIT)
        except subprocess.TimeoutExpired:
            self.child.kill()

    def _client_line(self, line: Any) -> None:
        try:
            if line is OVERSIZED:
                raise ProtocolError(f"message is larger than {self.limit} bytes")
            message = parse(line, self.limit)
            key = _key(message["id"]) if "id" in message and "method" in message else None
            if key:
                with self._lock:
                    if key in self._waiting:
                        raise ProtocolError("id is already in use")
        except ProtocolError as error:
            self.firewall.rejected("client_to_server", str(error))
            self._to_client(error_reply(None, str(error), INVALID))
            return
        if message.get("method") == "notifications/cancelled":
            cancelled = message.get("params", {}).get("requestId")
            if isinstance(cancelled, str | int):
                with self._lock:
                    if _key(cancelled) in self._waiting:
                        self._cancelled.add(_key(cancelled))
        decision = self.firewall.from_client(message)
        if key and decision.context:
            with self._lock:
                self._waiting[key] = decision.context
        if decision.ask:
            self._later(self._ask_client_side, decision, key)
            return
        self._to_server(decision.forward)
        self._to_client(decision.reply)

    def _ask_client_side(self, decision: Decision, key: tuple[str, Any] | None) -> None:
        approved = self._wait_for_answer(decision.ask)
        with self._lock:
            cancelled = key in self._cancelled
            if not approved or cancelled:
                self._waiting.pop(key, None)
                self._cancelled.discard(key)
        if cancelled:
            return  # the client gave up, so a late yes must not run the tool
        if approved:
            self._to_server(decision.ask.approved)
        else:
            self._to_client(decision.reply)

    # ---- server to client ----

    def _server_loop(self) -> None:
        for line in read_lines(self.child.stdout, self.limit):
            if line is not OVERSIZED and not line.strip():
                continue
            try:
                if line is OVERSIZED:
                    # The id is unknown, so every waiting call has to be failed rather than left hanging.
                    self._fail_waiting("the tool server sent a message that was too large")
                    raise ProtocolError(f"message is larger than {self.limit} bytes")
                message = parse(line, self.limit)
            except ProtocolError as error:
                self.firewall.rejected("server_to_client", str(error))
                continue
            context = None
            if "method" not in message:
                with self._lock:
                    context = self._waiting.pop(_key(message["id"]), None)
                    self._cancelled.discard(_key(message["id"]))
            decision = self.firewall.from_server(message, context)
            if decision.ask:
                self._later(self._ask_server_side, decision)
                continue
            self._to_client(decision.forward)
            self._to_server(decision.reply)

    def _ask_server_side(self, decision: Decision) -> None:
        self._to_client(decision.ask.approved if self._wait_for_answer(decision.ask) else decision.forward)

    # ---- shared ----

    def _later(self, work: Any, *args: Any) -> None:
        """Wait for a person on another thread, so other calls keep moving."""
        threading.Thread(target=work, args=args, daemon=True).start()

    def _wait_for_answer(self, ask: Ask) -> bool:
        return wait_for_answer(self.firewall, self.approvals, ask)

    def _fail_waiting(self, reason: str) -> None:
        with self._lock:
            waiting = list(self._waiting.values())
            self._waiting.clear()
        for context in waiting:
            self._to_client(self.firewall.refusal(context, reason))


def wait_for_answer(firewall: Firewall, approvals: ApprovalQueue, ask: Ask) -> bool:
    try:
        print(f"agentguard: '{ask.tool[:80]}' needs approval. Run: agentguard approvals list", file=sys.stderr)
        request_id, answer = approvals.ask(ask.details, firewall.policy.approval_timeout)
        return firewall.answered(ask, request_id, answer)
    except Exception as error:  # fail closed: no answer means no
        firewall.failure("approval", error)
        return False
