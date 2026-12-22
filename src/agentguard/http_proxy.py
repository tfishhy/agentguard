"""Filter a Streamable HTTP MCP server. Listens on 127.0.0.1 only, on purpose: there is no setting to change that."""

from __future__ import annotations

import base64
import binascii
import http.client
import json
import urllib.parse
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

from .approvals import ApprovalQueue
from .detect import walk
from .firewall import INVALID, Context, Decision, Firewall, Message, ProtocolError, dump, error_reply, parse
from .stdio_proxy import wait_for_answer

HEADER_MISMATCH = -32020  # defined by the MCP specification
UPSTREAM_TIMEOUT = 300
_TO_SERVER = ("authorization", "accept-language", "mcp-session-id", "mcp-protocol-version", "mcp-method", "mcp-name")
_TO_CLIENT = ("mcp-session-id", "www-authenticate", "retry-after")


def _decode_header(value: str) -> str:
    if value.startswith("=?base64?") and value.endswith("?="):
        try:
            return base64.b64decode(value[9:-2], validate=True).decode("utf-8")
        except (binascii.Error, UnicodeDecodeError):
            raise ProtocolError("header is not valid base64") from None
    return value


def check_headers(headers: Any, message: Message) -> None:
    """Headers repeat parts of the body. If they disagree, the server might act on something that was not inspected."""
    params = message.get("params", {})
    expected = {"mcp-method": message.get("method"), "mcp-name": params.get("name", params.get("uri"))}
    for name, value in expected.items():
        for given in headers.get_all(name, []):
            if _decode_header(given) != value:
                raise ProtocolError(f"{name} header does not match the message")
    if message.get("method") == "tools/call":
        values = {text for _, text in walk(params.get("arguments", {}))}
        values |= {json.dumps(v) for v in _scalars(params.get("arguments", {}))}
    else:
        values = set()
    for name in headers:
        if name.lower().startswith("mcp-param-") and _decode_header(headers[name]) not in values:
            raise ProtocolError(f"{name} header does not match the message")


def _scalars(value: Any) -> Iterator[Any]:
    if isinstance(value, dict | list):
        for item in value.values() if isinstance(value, dict) else value:
            yield from _scalars(item)
    elif not isinstance(value, str):
        yield value


def sse_messages(response: http.client.HTTPResponse, limit: int) -> Iterator[bytes]:
    """Yield the data of each server-sent event."""
    data: list[bytes] = []
    size = 0
    while line := response.readline(limit + 2):
        size += len(line)
        if size > limit:
            raise ProtocolError(f"message is larger than {limit} bytes")
        line = line.rstrip(b"\r\n")
        if line.startswith(b"data:"):
            data.append(line[5:].removeprefix(b" "))
        elif not line:
            if any(data):
                yield b"\n".join(data)
            data, size = [], 0


class HttpProxy(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = False  # on Windows, reuse would let another program take over the port

    def __init__(self, firewall: Firewall, approvals: ApprovalQueue, upstream: str, port: int) -> None:
        url = urllib.parse.urlsplit(upstream)
        if url.scheme not in ("http", "https") or not url.hostname or url.username:
            raise ValueError("upstream must be a plain http or https URL")
        self.firewall = firewall
        self.approvals = approvals
        self.upstream = url
        super().__init__(("127.0.0.1", port), _Handler)
        port = self.server_address[1]
        self.hosts = {f"127.0.0.1:{port}", f"localhost:{port}"}
        self.origins = {f"http://{h}" for h in self.hosts}

    def handle_error(self, request: Any, client_address: Any) -> None:
        """Stay quiet about dropped connections; the default prints a traceback for each."""


class _Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server: HttpProxy
    timeout = 60

    def log_message(self, *args: Any) -> None:
        """Requests are recorded in the security log instead."""

    def version_string(self) -> str:
        return "AgentGuard"

    def _refuse(self, status: int, reason: str, code: int = INVALID) -> None:
        self.server.firewall.rejected("client_to_server", reason)
        self.close_connection = True
        self._send_json(status, error_reply(None, reason, code))

    def _send_json(self, status: int, message: Message | None, headers: dict[str, str] | None = None) -> None:
        body = dump(message) if message is not None else b""
        self.send_response(status)
        for name, value in (headers or {}).items():
            self.send_header(name, value)
        if body:
            self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _caller_is_local(self) -> bool:
        """Stop web pages from using the proxy through DNS rebinding."""
        hosts = self.headers.get_all("Host", [])
        origins = self.headers.get_all("Origin", [])
        return (
            len(hosts) == 1 and hosts[0].lower() in self.server.hosts and all(o in self.server.origins for o in origins)
        )

    def do_GET(self) -> None:
        if not self._caller_is_local():
            return self._refuse(403, "Host or Origin is not allowed")
        self.send_response(405)
        self.send_header("Allow", "POST")
        self.send_header("Content-Length", "0")
        self.end_headers()

    do_DELETE = do_GET

    def do_POST(self) -> None:
        firewall = self.server.firewall
        limit = firewall.policy.max_message_bytes
        if not self._caller_is_local():
            return self._refuse(403, "Host or Origin is not allowed")
        if self.headers.get_content_type() != "application/json":
            return self._refuse(415, "Content-Type must be application/json")
        length = self.headers.get("Content-Length", "")
        if not length.isascii() or not length.isdigit() or "Transfer-Encoding" in self.headers:
            return self._refuse(411, "Content-Length is required")
        if int(length) > limit:
            return self._refuse(413, f"message is larger than {limit} bytes")
        try:
            message = parse(self.rfile.read(int(length)), limit)
        except ProtocolError as error:
            return self._refuse(400, str(error))
        try:
            check_headers(self.headers, message)
        except ProtocolError as error:
            return self._refuse(400, str(error), HEADER_MISMATCH)

        decision = firewall.from_client(message)
        forward = decision.forward
        if decision.ask and wait_for_answer(firewall, self.server.approvals, decision.ask):
            forward = decision.ask.approved
        if forward is None:
            return self._send_json(200 if decision.reply else 202, decision.reply)
        self._relay(forward, decision.context)

    def _relay(self, message: Message, context: Context | None) -> None:
        """Send one message to the server and filter what comes back."""
        firewall = self.server.firewall
        url = self.server.upstream
        kind = http.client.HTTPSConnection if url.scheme == "https" else http.client.HTTPConnection
        connection = kind(url.hostname, url.port, timeout=UPSTREAM_TIMEOUT)
        headers = {n: self.headers[n] for n in _TO_SERVER if n in self.headers}
        headers |= {n: v for n, v in self.headers.items() if n.lower().startswith("mcp-param-")}
        headers |= {"Content-Type": "application/json", "Accept": "application/json, text/event-stream"}
        started = False
        try:
            connection.request(
                "POST", (url.path or "/") + (f"?{url.query}" if url.query else ""), dump(message), headers
            )
            response = connection.getresponse()  # redirects are not followed
            back = {n: response.headers[n] for n in _TO_CLIENT if n in response.headers}
            if response.headers.get_content_type() == "text/event-stream" and response.status == 200:
                started = True
                self._stream(response, context, back)
                return
            body = response.read(firewall.policy.max_message_bytes + 1)
            if not body.strip():
                return self._send_json(response.status, None, back)
            decision = firewall.from_server(parse(body, firewall.policy.max_message_bytes), context)
            self._send_json(response.status, self._result(decision), back)
        except (OSError, http.client.HTTPException, ProtocolError) as error:
            if isinstance(error, ProtocolError):
                firewall.rejected("server_to_client", str(error))
            self.close_connection = True
            if not started:
                refusal = firewall.refusal(context, "the tool server's answer could not be used") if context else None
                self._send_json(200 if refusal else 502, refusal)
        finally:
            connection.close()

    def _result(self, decision: Decision) -> Message | None:
        if decision.ask and wait_for_answer(self.server.firewall, self.server.approvals, decision.ask):
            return decision.ask.approved
        return decision.forward

    def _stream(self, response: http.client.HTTPResponse, context: Context | None, headers: dict[str, str]) -> None:
        firewall = self.server.firewall
        self.close_connection = True
        self.send_response(200)
        for name, value in headers.items():
            self.send_header(name, value)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Connection", "close")
        self.end_headers()

        def emit(message: Message | None) -> None:
            if message is not None:
                self.wfile.write(b"data: " + dump(message) + b"\n\n")
                self.wfile.flush()

        answered = False
        try:
            for raw in sse_messages(response, firewall.policy.max_message_bytes):
                message = parse(raw, firewall.policy.max_message_bytes)
                is_answer = "method" not in message
                if is_answer and (context is None or answered or message["id"] != context.id):
                    raise ProtocolError("answer to a request that was never made")
                emit(self._result(firewall.from_server(message, context)))
                answered |= is_answer
        except (ProtocolError, OSError, http.client.HTTPException) as error:
            firewall.rejected("server_to_client", str(error) if isinstance(error, ProtocolError) else "stream broke")
        if context and not answered:
            emit(firewall.refusal(context, "the tool server's answer could not be used"))
