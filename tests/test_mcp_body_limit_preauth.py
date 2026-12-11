#
# Zabbix MCP Server
# Copyright (C) 2026 initMAX s.r.o.
# Licensed under the GNU Affero General Public License v3.
# See LICENSE for details.
#

"""The body limit of the MCP port does not collect a body the app does not want.

A request without a valid token is answered 401 without its body being read.
The limit layer of v1.46 read the whole body (up to 4 MiB) first: a client
that declared 4 MiB and withheld the last byte got no answer and had the
server keep what it had sent, one such buffer per connection, no token needed.
"""

from __future__ import annotations

import asyncio
import os
import socket
import sys
import unittest

sys.path.insert(0, os.path.dirname(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from zabbix_mcp import server  # noqa: E402

from fake_zabbix import FakeZabbix  # noqa: E402
from test_reload_e2e import TOKEN_ALL, _Server, _token_section, _zabbix_section  # noqa: E402
from test_user_token_e2e import _session, _tool  # noqa: E402

MIB = 1024 * 1024


def _drive(app, chunks, path="/mcp", content_length=None, never_ends=False):
    """Run *app* behind the layer; (what was sent, how many messages the layer took from the client)."""
    sent: list[dict] = []
    taken = 0
    queue = [{"type": "http.request", "body": c, "more_body": never_ends or i < len(chunks) - 1}
             for i, c in enumerate(chunks)]

    async def receive():
        nonlocal taken
        if not queue:
            await asyncio.sleep(3600)          # the client withholds the rest
        taken += 1
        return queue.pop(0)

    async def send(message):
        sent.append(message)

    headers = [] if content_length is None else [(b"content-length", str(content_length).encode())]
    scope = {"type": "http", "method": "POST", "path": path, "headers": headers}

    async def run():
        await asyncio.wait_for(server._McpBodyLimit(app, "/oauth/login")(scope, receive, send), timeout=2)

    asyncio.run(run())
    return sent, taken


async def _refuses_unread(scope, receive, send):
    await send({"type": "http.response.start", "status": 401, "headers": []})
    await send({"type": "http.response.body", "body": b"no token"})


async def _reads_all(scope, receive, send):
    body = b""
    while True:
        message = await receive()
        if message["type"] != "http.request":
            raise RuntimeError("client disconnected")       # what Starlette's request.body() does
        body += message.get("body", b"")
        if not message.get("more_body"):
            break
    await send({"type": "http.response.start", "status": 200, "headers": []})
    await send({"type": "http.response.body", "body": str(len(body)).encode()})


class TestLayer(unittest.TestCase):
    def test_an_app_that_refuses_without_reading_answers_at_once(self):
        # 1 MiB arrived, the rest never comes: v1.46 waited for it here
        sent, taken = _drive(_refuses_unread, [b"x" * MIB], content_length=4 * MIB, never_ends=True)
        self.assertEqual(sent[0]["status"], 401)
        self.assertEqual(taken, 0, "nothing of the body is taken from the client")

    def test_a_body_within_the_limit_reaches_the_app_unchanged(self):
        sent, _ = _drive(_reads_all, [b"a" * MIB, b"b" * MIB])
        self.assertEqual((sent[0]["status"], sent[1]["body"]), (200, str(2 * MIB).encode()))

    def test_a_body_that_grows_past_the_limit_is_a_413(self):
        sent, _ = _drive(_reads_all, [b"x" * MIB] * 5)                       # no Content-Length
        self.assertEqual([m["status"] for m in sent if "status" in m], [413])

    def test_a_declared_length_over_the_limit_is_refused_unread(self):
        sent, taken = _drive(_reads_all, [b"x"], content_length=4 * MIB + 1)
        self.assertEqual((sent[0]["status"], taken), (413, 0))

    def test_exactly_the_limit_passes(self):
        sent, _ = _drive(_reads_all, [b"x" * MIB] * 4)
        self.assertEqual(sent[0]["status"], 200)

    def test_the_sign_in_form_is_still_read_first(self):
        sent, _ = _drive(_reads_all, [b"x" * 40000, b"x" * 40000], path="/oauth/login")
        self.assertEqual([m["status"] for m in sent if "status" in m], [413])


class TestOnARunningServer(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.zabbix = FakeZabbix()
        cls.server = _Server(_zabbix_section("main", cls.zabbix.url) + _token_section("all", TOKEN_ALL))

    @classmethod
    def tearDownClass(cls):
        cls.server.stop()
        cls.zabbix.stop()

    def _open(self, authorization: str = "") -> bytes:
        """POST /mcp declaring 4 MiB, send all but the last byte, wait 3 s for an answer."""
        sock = socket.create_connection(("127.0.0.1", self.server.port), timeout=5)
        try:
            sock.sendall((f"POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:{self.server.port}\r\n"
                          f"Content-Type: application/json\r\n{authorization}"
                          f"Content-Length: {4 * MIB}\r\n\r\n").encode())
            try:
                sock.sendall(b" " * (4 * MIB - 1))
            except OSError:
                pass                                   # answered and closed before all of it was sent
            sock.settimeout(3)
            try:
                return sock.recv(64)
            except (socket.timeout, OSError):
                return b""
        finally:
            sock.close()

    def test_no_token_is_answered_without_the_whole_body(self):
        self.assertIn(b"401", self._open())

    def test_a_wrong_token_is_answered_without_the_whole_body(self):
        self.assertIn(b"401", self._open("Authorization: Bearer not-a-token\r\n"))

    def test_a_large_call_with_a_token_still_goes_through(self):
        session = _session(self.server)
        # 3 MiB of arguments: _tool asserts the HTTP status 200
        error, text = _tool(self.server, session, "host_get", {"server": "main", "search": {"name": "x" * (3 * MIB)}})
        self.assertNotIn("too large", text)

    def test_a_chunked_body_over_the_limit_with_a_token_is_a_413(self):
        sock = socket.create_connection(("127.0.0.1", self.server.port), timeout=10)
        try:
            sock.sendall((f"POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:{self.server.port}\r\n"
                          f"Content-Type: application/json\r\nAccept: application/json, text/event-stream\r\n"
                          f"Authorization: Bearer {TOKEN_ALL}\r\nTransfer-Encoding: chunked\r\n\r\n").encode())
            chunk = b"%x\r\n" % MIB + b" " * MIB + b"\r\n"
            answer = b""
            try:
                for _ in range(5):
                    sock.sendall(chunk)
                sock.sendall(b"0\r\n\r\n")
            except OSError:
                pass  # the server may close while the body is still being sent: that is the point
            try:
                answer = sock.recv(64)
            except OSError:
                pass  # no answer to read: the assertion below says so
            self.assertIn(b"413", answer)
        finally:
            sock.close()


if __name__ == "__main__":
    unittest.main()
