#
# Zabbix MCP Server
# Copyright (C) 2026 initMAX s.r.o.
# Licensed under the GNU Affero General Public License v3.
# See LICENSE for details.
#

"""A caller's Zabbix token is not sent on to where a redirect points.

"A token is never shown to a Zabbix that did not issue it": when the address
in [zabbix.<name>].url answers a call with a redirect (the login page of an
SSO or a WAF in front of Zabbix), urllib followed it and sent the request's
headers along, the caller's ``Authorization: Bearer`` included, to whatever
host the redirect named.
"""

from __future__ import annotations

import json
import os
import sys
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from zabbix_mcp.client import ClientManager  # noqa: E402
from zabbix_mcp.config import AppConfig, ServerConfig, ZabbixServerConfig  # noqa: E402
from zabbix_mcp.token_store import current_zabbix_tokens, parse_zabbix_token_header  # noqa: E402

ALICE = "a" * 64


class _Site:
    """A tiny HTTP server that records what it is sent."""

    def __init__(self, redirect_to: str | None = None, code: int = 302) -> None:
        self.requests: list[dict] = []
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def _any(self):
                length = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(length).decode() if length else ""
                outer.requests.append({"method": self.command, "path": self.path, "body": body,
                                       "authorization": self.headers.get("Authorization", "")})
                if redirect_to:
                    self.send_response(code)
                    self.send_header("Location", redirect_to)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                if self.command == "POST":
                    answer = json.dumps({"jsonrpc": "2.0", "result": [{"hostid": "1"}], "id": 1}).encode()
                    ctype = "application/json"
                else:
                    answer, ctype = b"<html>Sign in</html>", "text/html"
                self.send_response(200)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(answer)))
                self.end_headers()
                self.wfile.write(answer)

            do_GET = do_POST = _any

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.httpd.server_address[1]}"
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()

    def stop(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()

    def saw(self, secret: str) -> bool:
        return any(secret in r["authorization"] or secret in r["body"] or secret in r["path"] for r in self.requests)


def _manager(url: str, version: str | None) -> ClientManager:
    server = ServerConfig()
    object.__setattr__(server, "allow_user_token", True)
    mgr = ClientManager(AppConfig(server=server, zabbix_servers={
        "main": ZabbixServerConfig(name="main", url=url, api_token="shared-token", user_token="required")}))
    if version:
        mgr._versions["main"] = version
    return mgr


class TestRedirect(unittest.TestCase):

    def _redirected(self, version: str | None, code: int = 302):
        other = _Site()
        zabbix = _Site(redirect_to=other.url + "/login?next=api", code=code)
        self.addCleanup(other.stop)
        self.addCleanup(zabbix.stop)
        mgr = _manager(zabbix.url, version)
        token = current_zabbix_tokens.set(parse_zabbix_token_header(ALICE))
        self.addCleanup(current_zabbix_tokens.reset, token)
        with self.assertRaises(Exception) as raised:
            mgr.call("main", "host.get", {"output": ["hostid"]})
        return zabbix, other, raised.exception

    def test_the_token_stays_with_the_zabbix_it_was_sent_to(self):
        for version in ("7.0.30", "6.4.21", None, "6.0.49"):          # header and body placement
            for code in (301, 302, 303, 307, 308):
                with self.subTest(version=version, code=code):
                    zabbix, other, _error = self._redirected(version, code)
                    self.assertTrue(zabbix.saw(ALICE), "the configured Zabbix is sent the token")
                    self.assertFalse(other.saw(ALICE), other.requests)

    def test_the_error_names_the_redirect_and_not_the_token(self):
        _zabbix, other, error = self._redirected("7.0.30")
        self.assertIn("redirect", str(error))
        self.assertIn(other.url, str(error))
        self.assertNotIn(ALICE, str(error))
        self.assertNotIn("login?next", str(error), "host only, no path or query")

    def test_a_caller_session_is_not_sent_on_either(self):
        other = _Site()
        zabbix = _Site(redirect_to=other.url + "/")
        self.addCleanup(other.stop)
        self.addCleanup(zabbix.stop)
        with self.assertRaises(Exception):
            _manager(zabbix.url, "7.0.30").call_with_session("main", "user.logout", {}, "SESSION-ID-0123456789")
        self.assertFalse(other.saw("SESSION-ID-0123456789"), other.requests)

    def test_without_a_redirect_nothing_changes(self):
        zabbix = _Site()
        self.addCleanup(zabbix.stop)
        token = current_zabbix_tokens.set(parse_zabbix_token_header(ALICE))
        self.addCleanup(current_zabbix_tokens.reset, token)
        self.assertEqual(_manager(zabbix.url, "7.0.30").call("main", "host.get", {}), [{"hostid": "1"}])
        self.assertEqual(zabbix.requests[-1]["authorization"], f"Bearer {ALICE}")
        self.assertEqual(_manager(zabbix.url, "6.0.49").call("main", "host.get", {}), [{"hostid": "1"}])
        self.assertEqual(json.loads(zabbix.requests[-1]["body"])["auth"], ALICE)
        self.assertEqual(zabbix.requests[-1]["authorization"], "")


if __name__ == "__main__":
    unittest.main()
