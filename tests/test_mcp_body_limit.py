"""The MCP port refuses a request body larger than its route can use (v1.46)."""

from __future__ import annotations

import asyncio
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from zabbix_mcp import server  # noqa: E402

from fake_zabbix import FakeZabbix  # noqa: E402
from test_reload_e2e import TOKEN_ALL, _Server, _token_section, _zabbix_section  # noqa: E402


def _run(layer, path, chunks, method="POST", content_length=None):
    """Send *chunks* through *layer*; (status or None, what the app received)."""
    got: list[bytes] = []
    sent: list[dict] = []

    async def app(scope, receive, send):
        while True:
            message = await receive()
            got.append(message.get("body", b""))
            if not message.get("more_body"):
                break
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"ok"})

    queue = [{"type": "http.request", "body": c, "more_body": i < len(chunks) - 1} for i, c in enumerate(chunks)]

    async def receive():
        return queue.pop(0) if queue else {"type": "http.disconnect"}

    async def send(message):
        sent.append(message)

    headers = [] if content_length is None else [(b"content-length", str(content_length).encode())]
    scope = {"type": "http", "method": method, "path": path, "headers": headers}
    asyncio.run(layer(app, "/oauth/login")(scope, receive, send))
    return sent[0]["status"], b"".join(got)


class TestLayer(unittest.TestCase):
    L = server._McpBodyLimit

    def test_a_body_within_the_limit_reaches_the_app_unchanged(self):
        self.assertEqual(_run(self.L, "/mcp", [b"a" * 1000, b"b" * 1000]), (200, b"a" * 1000 + b"b" * 1000))

    def test_the_sign_in_form_is_capped_at_64_kb(self):
        self.assertEqual(_run(self.L, "/oauth/login", [b"x" * (64 * 1024)])[0], 200)
        self.assertEqual(_run(self.L, "/oauth/login", [b"x" * (64 * 1024 + 1)]), (413, b""))

    def test_a_declared_length_over_the_limit_is_refused_before_anything_is_read(self):
        self.assertEqual(_run(self.L, "/oauth/login", [b"x"], content_length=10 ** 9), (413, b""))

    def test_without_a_length_the_body_is_counted_as_it_arrives(self):
        chunks = [b"x" * (1024 * 1024)] * 5
        status, got = _run(self.L, "/mcp", chunks)
        self.assertEqual(status, 413)
        # counted while the app reads: the app has seen no more than the limit
        self.assertLessEqual(len(got), 4 * 1024 * 1024)

    def test_every_other_path_takes_what_the_sdk_takes(self):
        self.assertEqual(_run(self.L, "/mcp", [b"x" * (4 * 1024 * 1024)])[0], 200)
        self.assertEqual(_run(self.L, "/token", [b"x" * (4 * 1024 * 1024 + 1)])[0], 413)
        self.assertEqual(_run(self.L, "/register", [b"x" * (4 * 1024 * 1024 + 1)])[0], 413)

    def test_a_request_without_a_body_is_passed_on(self):
        self.assertEqual(_run(self.L, "/mcp", [b""], method="GET")[0], 200)

    def test_a_configured_login_path_gets_the_small_limit_too(self):
        got: list = []

        async def go():
            layer = self.L(lambda *a: None, "/sso/enter")
            got.append((layer._limit("/sso/enter"), layer._limit("/oauth/login"), layer._limit("/mcp")))
        asyncio.run(go())
        self.assertEqual(got[0], (64 * 1024, 64 * 1024, 4 * 1024 * 1024))

    def test_it_is_the_innermost_access_layer(self):
        cfg = type("C", (), {"allowed_hosts": [], "cors_origins": None, "trusted_proxies": []})()
        layers = server._AccessLayers(lambda *a: None, cfg)
        self.assertIs(layers.origin._app if hasattr(layers.origin, "_app") else layers.origin.app, layers.body_limit)


class TestOnARunningServer(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.zabbix = FakeZabbix()
        cls.server = _Server(_zabbix_section("alive", cls.zabbix.url) + _token_section("all", TOKEN_ALL))

    @classmethod
    def tearDownClass(cls):
        cls.server.stop()
        cls.zabbix.stop()

    def _post(self, path: str, declared: int, ctype: str = "application/json") -> int:
        """Announce a body of *declared* bytes and read the answer; the body itself is
        not sent: the server answers on the length alone and closes the connection."""
        import socket
        with socket.create_connection(("127.0.0.1", self.server.port), timeout=20) as sock:
            sock.sendall((
                f"POST {path} HTTP/1.1\r\nHost: 127.0.0.1:{self.server.port}\r\n"
                f"Content-Type: {ctype}\r\nAccept: application/json, text/event-stream\r\n"
                f"Authorization: Bearer {TOKEN_ALL}\r\nContent-Length: {declared}\r\n\r\n").encode())
            answer = sock.recv(4096).decode("latin-1")
        return int(answer.split(" ", 2)[1])

    def test_an_ordinary_call_still_works(self):
        status, _headers, _body = self.server.mcp()
        self.assertEqual(status, 200)

    def test_five_megabytes_to_mcp_are_refused(self):
        self.assertEqual(self._post("/mcp", 5 * 1024 * 1024), 413)

    def test_an_oversized_sign_in_form_is_refused(self):
        self.assertEqual(self._post("/oauth/login", 70 * 1024, "application/x-www-form-urlencoded"), 413)


if __name__ == "__main__":
    unittest.main()
