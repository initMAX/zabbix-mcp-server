#
# Zabbix MCP Server
# Copyright (C) 2026 initMAX s.r.o.
#
# This program is free software: you can redistribute it and/or modify it under
# the terms of the GNU Affero General Public License as published by the Free
# Software Foundation, version 3.
#

"""Admin portal fixes of the v1.44 review.

The portal took values the server does not start with and then offered
"Restart now"; an unauthenticated POST could make the process hold hundreds
of megabytes; "Never expires" on a token did nothing.
"""

import asyncio
import os
import tempfile
import unittest
from pathlib import Path

from zabbix_mcp.admin.app import _BodyLimitMiddleware
from zabbix_mcp.admin.config_writer import config_problem

_BASE = '''[server]
transport = "http"
host = "127.0.0.1"
port = 8080
{server}
[admin]
enabled = true
port = {admin_port}
[zabbix.a]
url = "https://zabbix.example.com"
api_token = "t"
'''


def _cfg(server: str = "", admin_port="9090") -> str:
    return _BASE.format(server=server, admin_port=admin_port)


class TestConfigProblem(unittest.TestCase):

    def test_a_good_config_has_none(self):
        self.assertIsNone(config_problem(_cfg()))

    def test_what_the_loader_refuses(self):
        self.assertIn("port", config_problem(_cfg().replace("port = 8080", 'port = "8e3"')).lower())
        self.assertIsNotNone(config_problem(_cfg('response_max_chars = 2000')))
        self.assertIsNotNone(config_problem(_cfg('public_url = "https://mcp.example.com/mcp"')))
        self.assertIsNotNone(config_problem("not toml ["))

    def test_values_of_the_wrong_type(self):
        self.assertIn("rate_limit", config_problem(_cfg('rate_limit = "1e3"')))
        self.assertIn("host", config_problem(_cfg().replace('host = "127.0.0.1"', "host = 0")))
        self.assertIn("log_file", config_problem(_cfg("log_file = 2026")))

    def test_a_listen_address_that_is_not_one(self):
        for bad in ("0", "not a host", "", "10.0.0", "-x"):
            text = _cfg().replace('host = "127.0.0.1"', f'host = "{bad}"')
            self.assertIn("[server].host", config_problem(text) or "", bad)
        for good in ("0.0.0.0", "::", "::1", "localhost", "mcp-1.example.com", "10.1.2.3"):
            text = _cfg().replace('host = "127.0.0.1"', f'host = "{good}"')
            self.assertIsNone(config_problem(text), good)

    def test_tls_files_that_do_not_exist(self):
        problem = config_problem(_cfg('tls_cert_file = "/nonexistent/c.pem"\ntls_key_file = "/nonexistent/k.pem"'))
        self.assertIn("does not exist", problem)

    def test_tls_files_that_are_not_a_certificate(self):
        with tempfile.TemporaryDirectory() as tmp:
            cert, key = Path(tmp) / "c.pem", Path(tmp) / "k.pem"
            cert.write_text("junk")
            key.write_text("junk")
            problem = config_problem(_cfg(f'tls_cert_file = "{cert}"\ntls_key_file = "{key}"'))
        self.assertIn("cannot be used together", problem)

    def test_the_portal_port_equal_to_the_mcp_port(self):
        self.assertIn("port of its own", config_problem(_cfg(admin_port="8080")))

    def test_a_portal_port_that_is_not_a_number(self):
        self.assertIn("[admin].port", config_problem(_cfg(admin_port='"9e3"')))

    def test_an_unset_environment_variable(self):
        os.environ.pop("ZMCP_TEST_UNSET_VAR", None)
        text = _cfg().replace('api_token = "t"', 'api_token = "${ZMCP_TEST_UNSET_VAR}"')
        self.assertIsNotNone(config_problem(text))
        os.environ["ZMCP_TEST_UNSET_VAR"] = "x"
        try:
            self.assertIsNone(config_problem(text))
        finally:
            del os.environ["ZMCP_TEST_UNSET_VAR"]

    def test_no_copy_of_the_config_is_left_behind(self):
        before = set(Path(tempfile.gettempdir()).glob("zmcp-check-*"))
        config_problem(_cfg())
        config_problem("not toml [")
        self.assertEqual(set(Path(tempfile.gettempdir()).glob("zmcp-check-*")), before)


class TestThePortalIsBuilt(unittest.TestCase):
    """The whole middleware chain, as the server builds it."""

    def test_the_app_is_built_and_answers(self):
        from types import SimpleNamespace
        from starlette.testclient import TestClient
        from zabbix_mcp.admin.app import AdminApp
        from zabbix_mcp.config import load_config
        from zabbix_mcp.token_store import TokenStore
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "config.toml"
            path.write_text(_cfg())
            config = load_config(str(path))
            manager = SimpleNamespace(server_names=[], skipped_servers={}, _versions={})
            admin = AdminApp(config=config, config_path=str(path), client_manager=manager,
                             token_store=TokenStore(), oauth_provider=None)
            client = TestClient(admin.app)
            self.assertEqual(client.get("/login").status_code, 200)
            big = client.post("/login", content=b"username=" + b"a" * (200 * 1024),
                              headers={"Content-Type": "application/x-www-form-urlencoded"})
            self.assertEqual(big.status_code, 413)


class TestBodyLimit(unittest.TestCase):

    def _post(self, path, body: bytes, *, declare=True, chunk=65536, method="POST"):
        seen = {}

        async def app(scope, receive, send):
            data = b""
            while True:
                message = await receive()
                data += message.get("body", b"")
                if not message.get("more_body", False):
                    break
            seen["body"] = data
            await send({"type": "http.response.start", "status": 200, "headers": []})
            await send({"type": "http.response.body", "body": b"ok"})

        parts = [body[i:i + chunk] for i in range(0, len(body), chunk)] or [b""]
        queue = [{"type": "http.request", "body": p, "more_body": i < len(parts) - 1}
                 for i, p in enumerate(parts)]
        handed_out = []

        async def receive():
            handed_out.append(1)
            return queue.pop(0)

        sent = []

        async def send(message):
            sent.append(message)

        headers = [(b"content-length", str(len(body)).encode())] if declare else []
        scope = {"type": "http", "method": method, "path": path, "headers": headers}
        app.state = object()
        asyncio.run(_BodyLimitMiddleware(app)(scope, receive, send))
        return sent[0]["status"], seen.get("body"), len(handed_out)

    def test_an_ordinary_login_passes_unchanged(self):
        body = b"username=admin&password=secret&csrf_token=abc"
        status, got, _ = self._post("/login", body)
        self.assertEqual((status, got), (200, body))

    def test_a_large_login_is_refused_before_it_is_read(self):
        status, got, read = self._post("/login", b"x" * (5 * 1024 * 1024))
        self.assertEqual(status, 413)
        self.assertIsNone(got)
        self.assertEqual(read, 0)

    def test_without_a_content_length_reading_stops_at_the_limit(self):
        status, got, read = self._post("/login", b"x" * (5 * 1024 * 1024), declare=False)
        self.assertEqual(status, 413)
        self.assertIsNone(got)
        self.assertLessEqual(read, 3)   # 64 KB limit, 64 KB chunks: not the whole 5 MB

    def test_a_form_of_a_megabyte_is_the_limit_elsewhere(self):
        self.assertEqual(self._post("/settings/server", b"x" * (900 * 1024))[0], 200)
        self.assertEqual(self._post("/settings/server", b"x" * (1024 * 1024 + 1))[0], 413)
        self.assertEqual(self._post("/tokens/create", b"x" * (2 * 1024 * 1024), declare=False)[0], 413)

    def test_uploads_and_templates_take_more(self):
        five_mb = b"x" * (5 * 1024 * 1024 + 4096)      # a 5 MB logo plus the multipart framing
        self.assertEqual(self._post("/settings/upload/logo", five_mb)[0], 200)
        self.assertEqual(self._post("/templates/create", b"x" * (2 * 1024 * 1024))[0], 200)
        self.assertEqual(self._post("/settings/upload/logo", b"x" * (9 * 1024 * 1024))[0], 413)

    def test_a_chunked_body_arrives_whole(self):
        body = os.urandom(300 * 1024)
        status, got, _ = self._post("/settings/server", body, declare=False, chunk=7000)
        self.assertEqual((status, got), (200, body))

    def test_a_get_is_not_touched(self):
        self.assertEqual(self._post("/login", b"", method="GET")[0], 200)

    def test_the_largest_built_in_report_template_fits(self):
        import zabbix_mcp
        root = Path(zabbix_mcp.__file__).parent
        sizes = [p.stat().st_size for p in root.rglob("*.html") if "report" in str(p).lower()]
        self.assertTrue(sizes)
        # a form field is url-encoded: up to three bytes per byte
        self.assertLess(max(sizes) * 3, _BodyLimitMiddleware.UPLOAD)


class TestSettingsNumbers(unittest.TestCase):
    """What the settings form turns into a number."""

    def test_the_bounds_match_the_loader(self):
        from zabbix_mcp.admin.views.settings import INT_BOUNDS
        self.assertEqual(INT_BOUNDS["response_max_chars"][0], 5000)
        self.assertIsNone(config_problem(_cfg("response_max_chars = 5000")))
        self.assertIsNotNone(config_problem(_cfg("response_max_chars = 4999")))

    def test_text_settings_are_listed(self):
        from zabbix_mcp.admin.views.settings import INT_BOUNDS, TEXT_KEYS
        self.assertLessEqual({"host", "log_file", "smtp_password", "api_key"}, TEXT_KEYS)
        self.assertFalse(TEXT_KEYS & set(INT_BOUNDS))


class TestTokenExpiryAgainstUtc(unittest.TestCase):

    def test_the_source_compares_with_utc(self):
        # the handlers are form-driven; what must not come back is the local clock
        import inspect
        from zabbix_mcp.admin.views import tokens
        source = inspect.getsource(tokens)
        self.assertNotIn("parsed_dt < _dt.now()", source)
        self.assertNotIn("parsed_dt < datetime.now()", source)
        self.assertEqual(source.count("_parse_expiry(expires_at) <= "), 2)

    def test_a_date_is_midnight_utc(self):
        from datetime import datetime, timezone
        from zabbix_mcp.token_store import parse_expiry
        self.assertEqual(parse_expiry("2030-01-01"), datetime(2030, 1, 1, tzinfo=timezone.utc))


if __name__ == "__main__":
    unittest.main()
