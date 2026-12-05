#
# Zabbix MCP Server
# Copyright (C) 2026 initMAX s.r.o.
#
# This program is free software: you can redistribute it and/or modify it under
# the terms of the GNU Affero General Public License as published by the Free
# Software Foundation, version 3.
#

"""Request statistics per token on a real server (issue #116), and the
findings of the review of v1.45 that only a real process shows.
"""

from __future__ import annotations

import csv
import hashlib
import io
import json
import os
import shutil
import signal
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))

from fake_zabbix import FakeZabbix  # noqa: E402
from test_reload_e2e import (  # noqa: E402
    SRC, TOKEN_ALL, TOKEN_ONE, _Portal, _Server, _free_port, _token_section, _zabbix_section,
)


def _call(server: _Server, token: str | None, tool: str, arguments: dict) -> tuple[int, dict]:
    """One tools/call in a session of its own; (HTTP status, the JSON-RPC answer)."""
    status, headers, _body = server.mcp(token=token)
    if status != 200:
        return status, {}
    session = headers["mcp-session-id"]
    server.mcp({"jsonrpc": "2.0", "method": "notifications/initialized"}, token=token, session=session)
    status, _headers, body = server.mcp(
        {"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": tool, "arguments": arguments}},
        token=token, session=session)
    text = body.decode()
    for line in text.splitlines():
        if line.startswith("data: "):
            text = line[6:]
    return status, json.loads(text)


class TestUsage(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.zabbix = FakeZabbix()
        cls.server = _Server(
            _zabbix_section("alive", cls.zabbix.url) + _token_section("all", TOKEN_ALL)
            + _token_section("one", TOKEN_ONE, '["alive"]'),
            server='log_file = "LOGDIR/server.log"', admin=True)
        cls.portal = None

    @classmethod
    def tearDownClass(cls):
        cls.server.stop()
        cls.zabbix.stop()

    def test_1_calls_are_counted_per_token_and_tool_and_shown_in_the_portal(self):
        for _ in range(3):
            status, answer = _call(self.server, TOKEN_ALL, "host_get", {"limit": 1})
            self.assertEqual(status, 200)
            self.assertFalse(answer["result"].get("isError"), answer)
        _call(self.server, TOKEN_ONE, "apiinfo_version", {})
        # a call that fails: an argument the tool does not have
        _status, answer = _call(self.server, TOKEN_ONE, "host_get", {"no_such_argument": 1})
        self.assertTrue(answer["result"]["isError"])
        # a tool that does not exist is not a row of its own
        _call(self.server, TOKEN_ONE, "made_up_tool_name", {})

        portal = _Portal(self.server)
        type(self).portal = portal
        data = json.loads(portal.get("/api/usage?period=1h"))
        self.assertTrue(data["available"] and data["enabled"])
        self.assertEqual(data["total"]["calls"], 6)
        self.assertEqual(data["total"]["errors"], 2)
        tokens = {t["id"]: t for t in data["tokens"]}
        self.assertEqual(set(tokens), {"all", "one"}, "the config key of each token, no token value")
        self.assertEqual((tokens["all"]["calls"], tokens["all"]["errors"]), (3, 0))
        self.assertEqual((tokens["one"]["calls"], tokens["one"]["errors"]), (3, 2))
        tools = {t["tool"]: t for t in data["tools"]}
        self.assertEqual(tools["host_get"]["calls"], 4)
        self.assertEqual(tools["(unknown tool)"]["calls"], 1)
        self.assertNotIn("made_up_tool_name", tools)
        self.assertGreaterEqual(tokens["all"]["max_ms"], tokens["all"]["avg_ms"])

        page = portal.get("/usage?period=1h")
        self.assertIn('id="usage-total">6<', page)
        self.assertIn("host_get", page)
        self.assertIn("Latest requests", page)
        for secret in (TOKEN_ALL, TOKEN_ONE, "good-token", "sha256:"):
            self.assertNotIn(secret, page)
        filtered = json.loads(portal.get("/api/usage?period=1h&token=one&tool=host_get"))
        self.assertEqual((filtered["total"]["calls"], filtered["total"]["errors"]), (1, 1))
        detail = portal.get("/tokens/all")
        self.assertIn("Last 30 days", detail)
        import html as _html
        self.assertIn("/usage?period=30d&token=all", _html.unescape(detail))   # "&amp;" in the page

    def test_2_the_export_is_one_row_per_hour_token_and_tool(self):
        text = self.portal.get("/usage/export?period=1h")
        rows = list(csv.reader(io.StringIO(text)))
        self.assertEqual(rows[0], ["Hour", "Token", "Token ID", "Tool", "Requests", "Successful", "Failed",
                                   "Average ms", "Maximum ms"])
        body = {(r[2], r[3]): r for r in rows[1:]}
        self.assertEqual(body[("all", "host_get")][4:7], ["3", "3", "0"])
        self.assertEqual(body[("one", "host_get")][4:7], ["1", "0", "1"])
        self.assertTrue(all(len(r) == 9 for r in rows))

    def test_3_the_counts_are_on_disk_and_survive_a_restart(self):
        self.server.restart()
        portal = _Portal(self.server)
        data = json.loads(portal.get("/api/usage?period=1h"))
        self.assertEqual(data["total"]["calls"], 6, "written at shutdown, read at start")
        files = sorted(p.name for p in (self.server.dir / "usage").iterdir())
        self.assertIn("usage-callers.json", files)
        text = "".join(p.read_text() for p in (self.server.dir / "usage").iterdir())
        for secret in (TOKEN_ALL, TOKEN_ONE, "good-token", "no_such_argument", "sha256"):
            self.assertNotIn(secret, text)
        _call(self.server, TOKEN_ALL, "host_get", {"limit": 1})
        self.assertEqual(json.loads(portal.get("/api/usage?period=1h"))["total"]["calls"], 7)

    def test_4_it_can_be_switched_off_and_on_without_a_restart(self):
        self.server.edit('log_level = "info"', 'log_level = "info"\nusage_stats = false')
        self.assertIn("Usage statistics (on -> off)", self.server.reload())
        portal = _Portal(self.server)
        before = json.loads(portal.get("/api/usage?period=1h"))["total"]["calls"]
        _call(self.server, TOKEN_ALL, "host_get", {"limit": 1})
        after = json.loads(portal.get("/api/usage?period=1h"))
        self.assertEqual(after["total"]["calls"], before)
        self.assertFalse(after["enabled"])
        self.assertIn("switched off", portal.get("/usage"))
        self.server.edit("\nusage_stats = false", "")
        self.server.reload()
        _call(self.server, TOKEN_ALL, "host_get", {"limit": 1})
        self.assertEqual(json.loads(portal.get("/api/usage?period=1h"))["total"]["calls"], before + 1)

    def test_45_dates_no_clock_can_express_are_not_an_error(self):
        portal = _Portal(self.server)
        for query in ("from=0001-01-01", "to=0001-01-01", "from=9999-12-31&to=9999-12-31", "from=garbage",
                      "period=bogus", "token=%3Cscript%3E&tool=%22%3E%3Cimg"):
            page = portal.get("/usage?" + query)
            self.assertIn("Requests over time", page, query)
            self.assertNotIn("<script>&", page)
            self.assertNotIn('"><img', page)

    def test_5_the_page_needs_a_login(self):
        import urllib.error
        import urllib.request
        for path in ("/api/usage", "/usage/export"):
            request = urllib.request.Request(f"http://127.0.0.1:{self.server.admin_port}{path}")

            class _NoRedirect(urllib.request.HTTPRedirectHandler):
                def redirect_request(self, *a, **k):
                    return None
            try:
                urllib.request.build_opener(_NoRedirect).open(request, timeout=10).read()
                self.fail(f"{path} answered without a session")
            except urllib.error.HTTPError as e:
                self.assertIn(e.code, (401, 303), path)


class TestReviewFindings(unittest.TestCase):
    """What the review of v1.45 found and a real process shows."""

    def setUp(self):
        self.zabbix = FakeZabbix()
        self.addCleanup(self.zabbix.stop)

    def _server(self, server: str = "", **kw) -> _Server:
        s = _Server(_zabbix_section("alive", self.zabbix.url) + _token_section("all", TOKEN_ALL), server=server, **kw)
        self.addCleanup(s.stop)
        return s

    def test_health_from_loopback_outside_the_allowlist_is_bare_whatever_token_comes(self):
        # the local probe is let through the IP allowlist for "ok" only: not for the
        # detail a token gets, and not for learning whether a token is valid
        s = self._server('allowed_hosts = ["10.9.0.0/16"]')
        self.assertEqual(s.mcp()[0], 403)
        self.assertEqual(s.get("/health")[:2], (200, b'{"status":"ok"}'))
        self.assertEqual(s.get("/health", TOKEN_ALL)[:2], (200, b'{"status":"ok"}'))
        self.assertEqual(s.get("/health", "not-a-token")[:2], (200, b'{"status":"ok"}'))
        self.assertEqual(s.get("/health/ready", TOKEN_ALL)[0], 403)

    def test_a_negative_rate_limit_still_starts_as_it_did(self):
        s = self._server("rate_limit = -1")
        self.assertEqual(s.mcp()[0], 200)
        self.assertIn("rate_limit = -1 is read as 0", s.log())

    def test_a_reload_signal_during_the_start_does_not_end_the_server(self):
        port = _free_port()
        directory = Path(tempfile.mkdtemp(prefix="zmcp-early-hup-"))
        self.addCleanup(shutil.rmtree, directory, True)
        cfg = directory / "config.toml"
        cfg.write_text(f'[server]\ntransport = "http"\nhost = "127.0.0.1"\nport = {port}\n'
                       '[admin]\nenabled = false\n' + _zabbix_section("alive", self.zabbix.url))
        log = open(directory / "out.log", "w")
        self.addCleanup(log.close)
        proc = subprocess.Popen([sys.executable, "-m", "zabbix_mcp", "--config", str(cfg)], cwd=str(directory),
                                stdout=log, stderr=subprocess.STDOUT,
                                env=dict(os.environ, PYTHONPATH=SRC, PYTHONUNBUFFERED="1"))
        self.addCleanup(lambda: (proc.terminate(), proc.wait(15)))
        time.sleep(0.35)                # the interpreter is up, the server is still importing
        proc.send_signal(signal.SIGHUP)
        deadline = time.time() + 30
        text = ""
        while time.time() < deadline:
            self.assertIsNone(proc.poll(), "the signal ended the process")
            text = (directory / "out.log").read_text()
            if "Configuration reload (SIGHUP)" in text:
                break
            time.sleep(0.2)
        self.assertIn("Configuration reload (SIGHUP)", text, "the reload asked for during the start is done once up")
        self.assertIn("started successfully", text)

    def test_many_callers_at_once_share_one_check_when_the_background_check_is_off(self):
        s = _Server(_zabbix_section("alive", self.zabbix.url) + _token_section("all", TOKEN_ALL),
                    server="")
        self.addCleanup(s.stop)
        s.edit("health_check_interval = 10", "health_check_interval = 0")
        s.reload()
        time.sleep(0.5)
        self.zabbix.calls.clear()
        self.zabbix.mode, self.zabbix.delay = "slow", 0.4
        results = []
        threads = [threading.Thread(target=lambda: results.append(s.get("/health/ready", TOKEN_ALL)[0]))
                   for _ in range(20)]
        # the answers are 30 s old at most; make the one we have stale
        time.sleep(0.1)
        s.edit("health_check_timeout = 2", "health_check_timeout = 3")
        s.reload()                      # "refresh": what is known is checked anew when asked
        for t in threads:
            t.start()
        for t in threads:
            t.join(30)
        self.zabbix.mode = "ok"
        self.assertEqual(set(results), {200})
        self.assertLessEqual(self.zabbix.calls.count("apiinfo.version"), 2,
                             f"twenty requests, {self.zabbix.calls.count('apiinfo.version')} checks")

    def test_one_503_from_a_waf_is_not_an_outage(self):
        s = self._server()
        s.wait_health(lambda b: b["zabbix_servers"]["alive"]["status"] == "ok")
        self.zabbix.fail_next = 1
        s.edit("health_check_timeout = 2", "health_check_timeout = 4")
        s.reload()                      # checks at once
        time.sleep(2.5)
        body = s.health()[1]
        self.assertEqual(body["zabbix_servers"]["alive"]["status"], "ok")
        self.assertNotIn("does not answer as it should", s.log())


@unittest.skipUnless(shutil.which("openssl"), "needs the openssl command to make certificates")
class TestRenewedCertificateWithABrokenConfig(unittest.TestCase):

    def test_the_certificate_is_loaded_although_the_file_does_not_load(self):
        zabbix = FakeZabbix()
        self.addCleanup(zabbix.stop)
        certs = Path(tempfile.mkdtemp(prefix="zmcp-tls-broken-"))
        self.addCleanup(shutil.rmtree, certs, True)

        def make(name):
            subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-subj",
                            f"/CN={name}.example.com", "-keyout", str(certs / f"{name}.key"),
                            "-out", str(certs / f"{name}.crt")], check=True, capture_output=True)
        make("first")
        make("second")
        shutil.copy(certs / "first.crt", certs / "live.crt")
        shutil.copy(certs / "first.key", certs / "live.key")
        server = _Server(_zabbix_section("alive", zabbix.url) + _token_section("all", TOKEN_ALL),
                         server=f'tls_cert_file = "{certs}/live.crt"\ntls_key_file = "{certs}/live.key"',
                         scheme="https")
        self.addCleanup(server.stop)

        def served() -> str:
            pem = ssl.get_server_certificate(("127.0.0.1", server.port))
            return hashlib.sha256(ssl.PEM_cert_to_DER_cert(pem)).hexdigest()

        def fingerprint(name) -> str:
            return hashlib.sha256(ssl.PEM_cert_to_DER_cert((certs / f"{name}.crt").read_text())).hexdigest()

        self.assertEqual(served(), fingerprint("first"))
        # certbot renewed the pair, and somebody left a typo elsewhere in the file
        shutil.copy(certs / "second.crt", certs / "live.crt")
        shutil.copy(certs / "second.key", certs / "live.key")
        server.append("\nthis is [not toml\n")
        line = server.reload()
        self.assertIn("failed", line)
        self.assertEqual(served(), fingerprint("second"),
                         "the renewed certificate must not wait for the typo to be found")
        self.assertEqual(server.mcp()[0], 200)


if __name__ == "__main__":
    unittest.main()
