#
# Zabbix MCP Server
# Copyright (C) 2026 initMAX s.r.o.
# Licensed under the GNU Affero General Public License v3.
# See LICENSE for details.
#

"""A caller's token reaches a Zabbix before 6.4 in the request body also when
the server has not learned the version yet.

Zabbix 5.4-6.2 does not read ``Authorization: Bearer``. The version is cached
by the first generic tool call; after a start while Zabbix was down, a resource
or an extension tool called first sent the caller's token in the header and a
valid token was answered "Not authorized" (seen on Zabbix 6.2.9).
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


class _Zabbix:
    """Answers like a Zabbix of *version*: before 6.4 only ``auth`` in the body counts."""

    def __init__(self, version: str, version_fails: bool = False) -> None:
        self.calls: list[tuple[str, str]] = []          # (method, where the token was)
        old = tuple(int(x) for x in version.split(".")[:2]) < (6, 4)
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_POST(self):
                body = json.loads(self.rfile.read(int(self.headers.get("Content-Length") or 0)))
                bearer = self.headers.get("Authorization", "")
                where = "body" if body.get("auth") else "header" if bearer else "none"
                outer.calls.append((body["method"], where))
                if body["method"] == "apiinfo.version":
                    if version_fails:
                        self.send_response(503)
                        self.send_header("Content-Length", "0")
                        self.end_headers()
                        return
                    answer = {"result": version} if where == "none" else {"error": {"code": -32602, "message": "Invalid params.", "data": "must be called without authorization"}}
                elif (old and body.get("auth") == ALICE) or (not old and bearer == f"Bearer {ALICE}" and "auth" not in body):
                    answer = {"result": [{"username": "alice"}]}
                else:
                    answer = {"error": {"code": -32602, "message": "Invalid params.", "data": "Not authorized."}}
                data = json.dumps({"jsonrpc": "2.0", "id": 1, **answer}).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.httpd.server_address[1]}"
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()

    def stop(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()


class TestColdVersion(unittest.TestCase):

    def _manager(self, zabbix: _Zabbix) -> ClientManager:
        self.addCleanup(zabbix.stop)
        server = ServerConfig()
        object.__setattr__(server, "allow_user_token", True)
        token = current_zabbix_tokens.set(parse_zabbix_token_header(ALICE))
        self.addCleanup(current_zabbix_tokens.reset, token)
        return ClientManager(AppConfig(server=server, zabbix_servers={
            "main": ZabbixServerConfig(name="main", url=zabbix.url, api_token="shared-token", user_token="required")}))

    def test_before_6_4_the_first_call_is_answered(self):
        for version in ("5.4.12", "6.0.49", "6.2.9"):
            with self.subTest(version=version):
                zabbix = _Zabbix(version)
                mgr = self._manager(zabbix)
                self.assertEqual(mgr.call("main", "user.get", {}), [{"username": "alice"}])
                self.assertEqual(zabbix.calls, [("apiinfo.version", "none"), ("user.get", "body")])
                self.assertEqual(mgr.call("main", "user.get", {}), [{"username": "alice"}])
                self.assertEqual(len(zabbix.calls), 3, "the version is asked once")

    def test_from_6_4_on_the_header_as_before(self):
        for version in ("6.4.21", "7.0.30", "8.0.0"):
            with self.subTest(version=version):
                zabbix = _Zabbix(version)
                self.assertEqual(self._manager(zabbix).call("main", "user.get", {}), [{"username": "alice"}])
                self.assertEqual(zabbix.calls[-1], ("user.get", "header"))

    def test_a_known_version_is_not_asked_again(self):
        zabbix = _Zabbix("6.0.49")
        mgr = self._manager(zabbix)
        mgr._versions["main"] = "6.0.49"
        mgr.call("main", "user.get", {})
        self.assertEqual(zabbix.calls, [("user.get", "body")])

    def test_a_version_that_cannot_be_asked_changes_nothing(self):
        zabbix = _Zabbix("7.0.30", version_fails=True)
        mgr = self._manager(zabbix)
        self.assertEqual(mgr.call("main", "user.get", {}), [{"username": "alice"}])
        self.assertNotIn("main", mgr._versions)


if __name__ == "__main__":
    unittest.main()
