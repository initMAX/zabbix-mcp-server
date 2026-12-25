#
# Zabbix MCP Server
# Copyright (C) 2026 initMAX s.r.o.
#
# This program is free software: you can redistribute it and/or modify it under
# the terms of the GNU Affero General Public License as published by the Free
# Software Foundation, version 3.
#

"""A running server takes a changed config.toml over, and says how its
Zabbix servers are (issues #115 and #117).

Real server subprocesses and a small Zabbix API on a real socket: what is
checked here is the wiring between the reloader, the SDK's app, the
middlewares, the token store and the portal, and no unit has that.
"""

from __future__ import annotations

import hashlib
import http.client
import http.cookiejar
import json
import os
import re
import shutil
import signal
import socket
import ssl
import subprocess
import sys
import tempfile
import time
import unittest
import urllib.parse
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))

from fake_zabbix import FakeZabbix  # noqa: E402

SRC = str(Path(__file__).resolve().parents[1] / "src")
TOKEN_ALL = "e2e-reload-token-all-0123456789abcdef"
TOKEN_ONE = "e2e-reload-token-one-0123456789abcdef"
TOKEN_DEAD = "e2e-reload-token-dead-0123456789abcdef"
ADMIN_PASSWORD = "E2e-reload-pass-145!"

_INIT = {
    "jsonrpc": "2.0", "id": 1, "method": "initialize",
    "params": {"protocolVersion": "2025-06-18", "capabilities": {},
               "clientInfo": {"name": "reload-e2e", "version": "0"}},
}


def _free_port() -> int:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def _token_section(name: str, value: str, servers: str = '["*"]') -> str:
    digest = hashlib.sha256(value.encode()).hexdigest()
    return (f'\n[tokens.{name}]\nname = "{name}"\ntoken_hash = "sha256:{digest}"\n'
            f'scopes = ["*"]\nread_only = true\nallowed_servers = {servers}\n')


def _password_hash(password: str) -> str:
    salt = os.urandom(16)
    digest = hashlib.scrypt(password.encode(), salt=salt, n=16384, r=8, p=1, dklen=32)
    return f"scrypt:16384:8:1${salt.hex()}${digest.hex()}"


class _Server:
    """One server subprocess whose config.toml the test rewrites."""

    def __init__(self, body: str, *, server: str = "", admin: bool = False, scheme: str = "http") -> None:
        self.port = _free_port()
        self.admin_port = _free_port() if admin else None
        self.dir = Path(tempfile.mkdtemp(prefix="zmcp-reload-e2e-"))
        self.cfg = self.dir / "config.toml"
        self.logpath = self.dir / "server.log"
        admin_section = "[admin]\nenabled = false\n"
        if admin:
            admin_section = (f"[admin]\nenabled = true\nport = {self.admin_port}\nupdate_check_enabled = false\n"
                             f'\n[admin.users.admin]\npassword_hash = "{_password_hash(ADMIN_PASSWORD)}"\n'
                             'role = "admin"\n')
        server = server.replace("LOGDIR", str(self.dir))
        self.reads_log_file = "log_file" in server       # then the server writes its log itself
        self.cfg.write_text(
            f'[server]\ntransport = "http"\nhost = "127.0.0.1"\nport = {self.port}\n'
            f'log_level = "info"\nhealth_check_interval = 10\nhealth_check_timeout = 2\n{server}\n'
            f"{admin_section}\n{body}")
        self.scheme = scheme
        self._log = open(self.dir / "stdout.log", "w") if self.reads_log_file else open(self.logpath, "w")
        self._start()

    def _start(self) -> None:
        self.proc = subprocess.Popen(
            [sys.executable, "-c", "from zabbix_mcp.cli import main; main()", "--config", str(self.cfg)],
            cwd=str(self.dir), stdout=self._log, stderr=subprocess.STDOUT,
            env=dict(os.environ, PYTHONPATH=SRC, PYTHONUNBUFFERED="1"),
        )
        deadline = time.time() + 40
        while True:
            try:
                if self.get("/health")[0] == 200:
                    break
            except Exception:
                pass  # not listening yet: poll again until the deadline below
            if self.proc.poll() is not None or time.time() > deadline:
                text = self.log()
                self.stop()
                raise RuntimeError(f"server did not start:\n{text[-3000:]}")
            time.sleep(0.2)

    def restart(self) -> None:
        """Stop the process as systemd does and start it again on the same files."""
        self.proc.terminate()
        self.proc.wait(timeout=20)
        self._start()

    # -- the file ----------------------------------------------------------

    def edit(self, old: str, new: str) -> None:
        text = self.cfg.read_text()
        assert old in text, old
        self.cfg.write_text(text.replace(old, new))

    def append(self, text: str) -> None:
        self.cfg.write_text(self.cfg.read_text() + text)

    def log(self) -> str:
        self._log.flush()
        return self.logpath.read_text()

    def reload(self) -> str:
        """SIGHUP, and the line the reload logged."""
        seen = len(re.findall(r"Configuration reload \(SIGHUP", self.log()))
        self.proc.send_signal(signal.SIGHUP)
        deadline = time.time() + 15
        while time.time() < deadline:
            lines = [l for l in self.log().splitlines() if "Configuration reload (SIGHUP" in l]
            if len(lines) > seen:
                time.sleep(0.2)        # the hooks finish right after the line
                return lines[-1]
            time.sleep(0.1)
        raise AssertionError("the reload did not log anything:\n" + self.log()[-2000:])

    def stop(self) -> None:
        if self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=15)
            except subprocess.TimeoutExpired:
                self.proc.kill()
        self._log.close()
        shutil.rmtree(self.dir, ignore_errors=True)

    # -- requests ----------------------------------------------------------

    def _conn(self, port: int | None = None) -> http.client.HTTPConnection:
        if self.scheme == "https":
            return http.client.HTTPSConnection("127.0.0.1", port or self.port, timeout=15,
                                               context=ssl._create_unverified_context())
        return http.client.HTTPConnection("127.0.0.1", port or self.port, timeout=15)

    def get(self, path: str, token: str | None = None, headers: dict | None = None) -> tuple[int, bytes, dict]:
        h = dict(headers or {})
        if token:
            h["Authorization"] = f"Bearer {token}"
        conn = self._conn()
        try:
            conn.request("GET", path, headers=h)
            r = conn.getresponse()
            return r.status, r.read(), {k.lower(): v for k, v in r.getheaders()}
        finally:
            conn.close()

    def health(self, path: str = "/health", token: str | None = TOKEN_ALL) -> tuple[int, dict]:
        status, body, _ = self.get(path, token)
        return status, json.loads(body)

    def mcp(self, payload: dict = _INIT, *, token: str | None = TOKEN_ALL, host: str | None = None,
            origin: str | None = None, session: str | None = None, method: str = "POST") -> tuple[int, dict, bytes]:
        headers = {"Content-Type": "application/json", "Accept": "application/json, text/event-stream",
                   "Host": host or f"127.0.0.1:{self.port}"}
        if token:
            headers["Authorization"] = f"Bearer {token}"
        if origin:
            headers["Origin"] = origin
        if session:
            headers["Mcp-Session-Id"] = session
            headers["Mcp-Protocol-Version"] = "2025-06-18"
        conn = self._conn()
        try:
            conn.request(method, "/mcp", body=json.dumps(payload) if method == "POST" else None, headers=headers)
            r = conn.getresponse()
            return r.status, {k.lower(): v for k, v in r.getheaders()}, r.read()
        finally:
            conn.close()

    def wait_health(self, predicate, token: str = TOKEN_ALL, timeout: float = 15) -> dict:
        deadline = time.time() + timeout
        body: dict = {}
        while time.time() < deadline:
            _status, body = self.health("/health", token)
            if predicate(body):
                return body
            time.sleep(0.2)
        raise AssertionError(f"health never got there: {body}")


def _zabbix_section(name: str, url: str, token: str = "good-token") -> str:
    return f'\n[zabbix.{name}]\nurl = "{url}"\napi_token = "{token}"\n'


class TestHealthEndpoints(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.zabbix = FakeZabbix()
        dead = _free_port()
        cls.server = _Server(
            _zabbix_section("alive", cls.zabbix.url) + _zabbix_section("dead", f"http://127.0.0.1:{dead}")
            + _token_section("all", TOKEN_ALL) + _token_section("one", TOKEN_ONE, '["alive"]')
            + _token_section("deadonly", TOKEN_DEAD, '["dead"]'))
        cls.server.wait_health(lambda b: all(s["status"] != "unknown" for s in b["zabbix_servers"].values()))

    @classmethod
    def tearDownClass(cls):
        cls.server.stop()
        cls.zabbix.stop()

    def test_without_a_token_the_answer_is_what_it_always_was(self):
        status, body, _headers = self.server.get("/health")
        self.assertEqual((status, body), (200, b'{"status":"ok"}'))

    def test_a_token_adds_the_health_of_the_zabbix_servers(self):
        status, body = self.server.health()
        self.assertEqual(status, 200)
        self.assertEqual(body["status"], "ok", "liveness is not about Zabbix")
        self.assertEqual(body["health"], "degraded")
        self.assertEqual(set(body["zabbix_servers"]), {"alive", "dead"})
        alive, dead = body["zabbix_servers"]["alive"], body["zabbix_servers"]["dead"]
        self.assertEqual((alive["status"], alive["zabbix_version"]), ("ok", "7.0.5"))
        self.assertIsInstance(alive["response_ms"], int)
        self.assertTrue(alive["checked_at"] and alive["last_ok_at"])
        self.assertEqual(alive["api_token_expires_at"], "never")
        self.assertEqual((dead["status"], dead["reason"]), ("unreachable", "refused"))
        self.assertEqual(dead["reason_text"], "the connection was refused")
        self.assertTrue(dead["failing_since"])
        self.assertNotIn("error", dead, "the message itself stays with the operator: portal and log")
        self.assertIsNone(dead["last_ok_at"])
        self.assertIn("version", body)
        self.assertGreaterEqual(body["uptime_seconds"], 0)
        self.assertEqual(body["check_interval"], 10)

    def test_no_secret_in_the_answer(self):
        _status, raw, _h = self.server.get("/health", TOKEN_ALL)
        for secret in (b"good-token", TOKEN_ALL.encode(), b"token_hash", b"sha256:"):
            self.assertNotIn(secret, raw)

    def test_a_token_limited_to_some_servers_sees_only_those(self):
        _status, body = self.server.health(token=TOKEN_ONE)
        self.assertEqual(set(body["zabbix_servers"]), {"alive"})
        self.assertEqual(body["health"], "healthy")

    def test_a_token_that_is_not_valid_is_told_so(self):
        status, body, headers = self.server.get("/health", "not-a-token")
        self.assertEqual(status, 401)
        self.assertEqual(json.loads(body), {"error": "invalid_token"})
        self.assertIn("Bearer", headers["www-authenticate"])

    def test_readiness_needs_a_token(self):
        status, body, headers = self.server.get("/health/ready")
        self.assertEqual(status, 401)
        self.assertEqual(json.loads(body), {"error": "token_required"})
        self.assertEqual(headers["www-authenticate"], "Bearer")
        self.assertEqual(self.server.get("/health/ready", "nope")[0], 401)

    def test_ready_while_a_zabbix_server_works(self):
        status, body = self.server.health("/health/ready")
        self.assertEqual((status, body["status"], body["health"]), (200, "ready", "degraded"))

    def test_not_ready_when_none_of_the_callers_servers_works(self):
        status, body = self.server.health("/health/ready", TOKEN_DEAD)
        self.assertEqual((status, body["status"], body["health"]), (503, "not ready", "unhealthy"))
        # ... and the liveness probe of the same server still says ok
        self.assertEqual(self.server.get("/health")[0], 200)
        self.assertEqual(self.server.health("/health", TOKEN_DEAD)[0], 200)

    def test_the_answers_are_not_cached(self):
        self.assertEqual(self.server.get("/health", TOKEN_ALL)[2]["cache-control"], "no-store")

    def test_an_outage_is_logged_once_and_the_server_stays_up(self):
        log = self.server.log()
        self.assertEqual(log.count("Health: Zabbix server 'dead' is unreachable"), 1)
        self.assertIsNone(self.server.proc.poll())


class TestHealthWithoutAuthentication(unittest.TestCase):
    """No token configured: tools are open, so is readiness; /health stays bare."""

    @classmethod
    def setUpClass(cls):
        cls.zabbix = FakeZabbix()
        cls.server = _Server(_zabbix_section("alive", cls.zabbix.url))

    @classmethod
    def tearDownClass(cls):
        cls.server.stop()
        cls.zabbix.stop()

    def test_health_is_bare_and_ready_has_the_detail(self):
        self.assertEqual(self.server.get("/health")[1], b'{"status":"ok"}')
        deadline = time.time() + 10
        while time.time() < deadline:
            status, body, _h = self.server.get("/health/ready")
            if status == 200:
                break
            time.sleep(0.2)
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(body)["zabbix_servers"]["alive"]["status"], "ok")


    def test_the_first_token_of_an_open_server_is_said_to_wait_for_a_restart(self):
        # authentication is built into the endpoint at start; saying nothing would
        # leave the operator believing the new token already protects the server
        self.assertEqual(self.server.mcp(token=None)[0], 200)
        self.server.append(_token_section("first", TOKEN_ALL))
        try:
            line = self.server.reload()
            self.assertIn("Waiting for a restart: Authentication of the MCP endpoint (off -> on)", line)
            self.assertEqual(self.server.mcp(token=None)[0], 200, "still open, as the line says")
        finally:
            text = self.server.cfg.read_text()
            self.server.cfg.write_text(text[:text.index("\n[tokens.first]")])
            self.assertNotIn("Authentication", self.server.reload())


class TestReload(unittest.TestCase):
    """SIGHUP on a running server, one change after the other."""

    @classmethod
    def setUpClass(cls):
        cls.zabbix = FakeZabbix()
        cls.second = FakeZabbix(version="6.0.30")
        cls.server = _Server(
            _zabbix_section("alive", cls.zabbix.url) + _token_section("all", TOKEN_ALL),
            server="rate_limit = 300\n# access settings go here")

    @classmethod
    def tearDownClass(cls):
        cls.server.stop()
        cls.zabbix.stop()
        cls.second.stop()

    def set_access(self, text: str) -> str:
        """Replace the access lines of [server] and reload."""
        current = self.server.cfg.read_text()
        start = current.index("# access settings go here")
        end = current.index("\n[admin]")
        self.server.cfg.write_text(current[:start] + "# access settings go here\n" + text + "\n" + current[end:])
        return self.server.reload()

    def tearDown(self):
        self.set_access("")

    def test_nothing_changed(self):
        self.assertIn("nothing changed", self.server.reload())

    def test_the_ip_allowlist_is_switched_on_and_off(self):
        self.assertEqual(self.server.mcp()[0], 200)
        line = self.set_access('allowed_hosts = ["10.9.0.0/16"]')
        self.assertIn("IP allowlist ((not set) -> 10.9.0.0/16)", line)
        self.assertEqual(self.server.mcp()[0], 403, "127.0.0.1 is outside the new list")
        self.assertEqual(self.server.get("/health")[0], 200, "the local health probe is exempt, as at start")
        self.set_access('allowed_hosts = ["10.9.0.0/16", "127.0.0.1"]')
        self.assertEqual(self.server.mcp()[0], 200)
        self.set_access("")
        self.assertEqual(self.server.mcp()[0], 200, "no list: every client address again")

    def test_the_public_address_and_the_additional_ones_are_checked_at_once(self):
        other = f"mcp.example.com:{self.server.port}"
        self.assertEqual(self.server.mcp(host=other)[0], 421, "a local listener takes localhost only")
        self.set_access('public_url = "https://mcp.example.com"')
        self.assertEqual(self.server.mcp(host="mcp.example.com")[0], 200)
        self.assertEqual(self.server.mcp(host="other.example.com")[0], 421)
        self.set_access('public_url = "https://mcp.example.com"\nadditional_hosts = ["other.example.com"]')
        self.assertEqual(self.server.mcp(host="other.example.com")[0], 200)
        self.set_access("")
        self.assertEqual(self.server.mcp(host="mcp.example.com")[0], 421, "and back")

    def test_the_public_address_waits_only_for_what_was_built_at_start(self):
        line = self.set_access('public_url = "https://mcp.example.com"')
        self.assertIn("Waiting for a restart: Public URL", line)
        self.assertEqual(self.server.mcp(host="mcp.example.com")[0], 200, "the check uses it already")

    def test_the_origin_list_and_cors(self):
        origin = "https://app.example.com"
        preflight = {"Origin": origin, "Access-Control-Request-Method": "POST",
                     "Access-Control-Request-Headers": "authorization,content-type"}

        def allow_origin() -> str | None:
            conn = self.server._conn()
            try:
                conn.request("OPTIONS", "/mcp", headers=preflight)
                r = conn.getresponse()
                r.read()
                return r.getheader("access-control-allow-origin")
            finally:
                conn.close()

        public = "mcp.example.com"
        self.assertIsNone(allow_origin())
        self.assertEqual(self.server.mcp(origin=origin)[0], 403)
        self.set_access(f'cors_origins = ["{origin}"]')
        self.assertEqual(allow_origin(), origin, "the preflight is answered at once")
        # with a public address the origins of cors_origins are allowed origins (as at start)
        self.set_access(f'cors_origins = ["{origin}"]\npublic_url = "https://{public}"')
        self.assertEqual(self.server.mcp(origin=origin, host=public)[0], 200)
        self.assertEqual(self.server.mcp(origin="https://evil.example.com", host=public)[0], 403)
        self.set_access(f'public_url = "https://{public}"\nallowed_origins = ["https://second.example.com"]')
        self.assertIsNone(allow_origin())
        self.assertEqual(self.server.mcp(origin=origin, host=public)[0], 403)
        self.assertEqual(self.server.mcp(origin="https://second.example.com", host=public)[0], 200)
        self.set_access("")
        self.assertEqual(self.server.mcp(origin=origin)[0], 403)

    def test_a_token_works_as_soon_as_it_is_in_the_file_and_stops_when_removed(self):
        fresh = "e2e-reload-token-fresh-0123456789abcdef"
        self.assertEqual(self.server.mcp(token=fresh)[0], 401)
        self.server.append(_token_section("fresh", fresh))
        self.assertIn("MCP tokens", self.server.reload())
        self.assertEqual(self.server.mcp(token=fresh)[0], 200)
        text = self.server.cfg.read_text()
        self.server.cfg.write_text(text[:text.index("\n[tokens.fresh]")])
        self.server.reload()
        self.assertEqual(self.server.mcp(token=fresh)[0], 401)
        self.assertEqual(self.server.mcp()[0], 200, "the other token is untouched")

    def test_a_zabbix_server_is_added_changed_and_removed(self):
        self.server.append(_zabbix_section("second", self.second.url))
        self.assertIn("Zabbix server 'second' added", self.server.reload())
        body = self.server.wait_health(lambda b: b["zabbix_servers"].get("second", {}).get("status") == "ok")
        self.assertEqual(body["zabbix_servers"]["second"]["zabbix_version"], "6.0.30")
        # the token is rotated to one Zabbix refuses
        self.server.edit(f'url = "{self.second.url}"\napi_token = "good-token"',
                         f'url = "{self.second.url}"\napi_token = "revoked"')
        self.assertIn("Zabbix server 'second' changed", self.server.reload())
        body = self.server.wait_health(lambda b: b["zabbix_servers"]["second"]["status"] == "auth_failed")
        self.assertEqual(body["health"], "degraded")
        text = self.server.cfg.read_text()
        self.server.cfg.write_text(text[:text.index("\n[zabbix.second]")])
        self.assertIn("Zabbix server 'second' removed", self.server.reload())
        body = self.server.wait_health(lambda b: "second" not in b["zabbix_servers"])
        self.assertEqual(body["health"], "healthy")

    def test_a_port_change_waits_and_the_server_keeps_serving(self):
        self.server.edit(f"port = {self.server.port}", "port = 1")
        try:
            line = self.server.reload()
            self.assertIn(f"Waiting for a restart: Port ({self.server.port} -> 1)", line)
            self.assertEqual(self.server.mcp()[0], 200)
        finally:
            self.server.edit("port = 1\n", f"port = {self.server.port}\n")
        self.assertIn("nothing changed", self.server.reload())

    def test_a_file_that_does_not_load_changes_nothing(self):
        self.set_access('allowed_hosts = ["127.0.0.1"]')
        text = self.server.cfg.read_text()
        self.server.cfg.write_text(text.replace('allowed_hosts = ["127.0.0.1"]',
                                                'allowed_hosts = ["10.0.0.0/8"]\nrate_limit = "many"'))
        line = self.server.reload()
        self.assertIn("failed", line)
        self.assertIn("The running configuration is unchanged", line)
        self.assertEqual(self.server.mcp()[0], 200, "the list that would shut us out was not applied")
        self.assertIsNone(self.server.proc.poll())
        self.server.cfg.write_text(text)
        self.server.reload()

    def test_a_zabbix_section_that_became_invalid_keeps_running(self):
        self.server.append(_zabbix_section("second", self.second.url))
        self.server.reload()
        self.server.edit(f'url = "{self.zabbix.url}"', 'url = "no url at all"')
        try:
            line = self.server.reload()
            self.assertIn("Kept as running", line)
            self.assertIn("[zabbix.alive]", line)
            body = self.server.wait_health(lambda b: "second" in b["zabbix_servers"])
            self.assertEqual(body["zabbix_servers"]["alive"]["status"], "ok")
        finally:
            self.server.edit('url = "no url at all"', f'url = "{self.zabbix.url}"')
            text = self.server.cfg.read_text()
            self.server.cfg.write_text(text[:text.index("\n[zabbix.second]")])
            self.server.reload()

    def test_the_only_zabbix_section_becoming_invalid_fails_the_whole_reload(self):
        self.server.edit(f'url = "{self.zabbix.url}"', 'url = "no url at all"')
        try:
            line = self.server.reload()
            self.assertIn("The running configuration is unchanged", line)
            self.assertEqual(self.server.health()[1]["zabbix_servers"]["alive"]["status"], "ok")
        finally:
            self.server.edit('url = "no url at all"', f'url = "{self.zabbix.url}"')
            self.server.reload()

    def test_a_session_that_was_open_before_the_reload_goes_on(self):
        status, headers, _body = self.server.mcp()
        self.assertEqual(status, 200)
        session = headers["mcp-session-id"]
        self.server.mcp({"jsonrpc": "2.0", "method": "notifications/initialized"}, session=session)
        self.set_access('allowed_hosts = ["127.0.0.0/8"]\ntrusted_proxies = ["10.0.0.1"]')
        status, _headers, body = self.server.mcp(
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list"}, session=session)
        self.assertEqual(status, 200, body[:300])
        self.assertIn(b"host_get", body)

    def test_the_log_level_and_the_log_file(self):
        target = self.server.dir / "moved.log"
        original = self.server.cfg.read_text()

        def hup_until(path: Path, needle: str) -> str:
            self.server.proc.send_signal(signal.SIGHUP)
            deadline = time.time() + 10
            while time.time() < deadline:
                if path.exists() and needle in path.read_text():
                    return path.read_text()
                time.sleep(0.1)
            raise AssertionError(f"{needle!r} never reached {path.name}")

        self.server.cfg.write_text(original.replace(
            'log_level = "info"', f'log_level = "debug"\nlog_file = "{target}"'))
        try:
            text = hup_until(target, "Configuration reload (SIGHUP)")
            self.assertIn("Log level (info -> debug)", text, "the reload itself is written to the new file")
            self.assertIn("Log file ((not set) ->", text)
            self.server.mcp()
            self.assertIn("[DEBUG]", target.read_text(), "debug lines are written now")
        finally:
            self.server.cfg.write_text(original)
            # back to stderr, which the other tests read
            self.server._log.flush()
            hup_until(self.server.logpath, "-> (not set))")

    def test_the_health_check_interval_can_be_switched_off(self):
        self.server.cfg.write_text(self.server.cfg.read_text().replace(
            "health_check_interval = 10", "health_check_interval = 0"))
        try:
            self.assertIn("Health check interval (10 -> 0)", self.server.reload())
            status, body = self.server.health()
            self.assertEqual((status, body["check_interval"]), (200, 0))
            self.assertEqual(body["zabbix_servers"]["alive"]["status"], "ok", "checked when asked")
        finally:
            self.server.cfg.write_text(self.server.cfg.read_text().replace(
                "health_check_interval = 0", "health_check_interval = 10"))
            self.server.reload()


@unittest.skipUnless(shutil.which("openssl"), "needs the openssl command to make certificates")
class TestTlsCertificateReload(unittest.TestCase):

    @staticmethod
    def _make(directory: Path, name: str) -> tuple[Path, Path]:
        cert, key = directory / f"{name}.crt", directory / f"{name}.key"
        subprocess.run(
            ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2",
             "-subj", f"/CN={name}.example.com", "-keyout", str(key), "-out", str(cert)],
            check=True, capture_output=True)
        return cert, key

    def _served(self) -> str:
        pem = ssl.get_server_certificate(("127.0.0.1", self.server.port))
        return hashlib.sha256(ssl.PEM_cert_to_DER_cert(pem)).hexdigest()

    @staticmethod
    def _fingerprint(cert: Path) -> str:
        return hashlib.sha256(ssl.PEM_cert_to_DER_cert(cert.read_text())).hexdigest()

    def setUp(self):
        self.zabbix = FakeZabbix()
        self.certs = Path(tempfile.mkdtemp(prefix="zmcp-tls-e2e-"))
        self.first = self._make(self.certs, "first")
        self.second = self._make(self.certs, "second")
        self.live_cert, self.live_key = self.certs / "live.crt", self.certs / "live.key"
        shutil.copy(self.first[0], self.live_cert)
        shutil.copy(self.first[1], self.live_key)
        self.server = _Server(
            _zabbix_section("alive", self.zabbix.url) + _token_section("all", TOKEN_ALL),
            server=f'tls_cert_file = "{self.live_cert}"\ntls_key_file = "{self.live_key}"',
            scheme="https")

    def tearDown(self):
        self.server.stop()
        self.zabbix.stop()
        shutil.rmtree(self.certs, ignore_errors=True)

    def test_a_renewed_certificate_under_the_same_path_is_served_after_a_reload(self):
        self.assertEqual(self._served(), self._fingerprint(self.first[0]))
        shutil.copy(self.second[0], self.live_cert)
        shutil.copy(self.second[1], self.live_key)
        self.assertEqual(self._served(), self._fingerprint(self.first[0]), "not before the reload")
        line = self.server.reload()
        self.assertIn("TLS certificate reloaded", line)
        self.assertNotIn("Waiting for a restart", line)
        self.assertEqual(self._served(), self._fingerprint(self.second[0]))
        self.assertEqual(self.server.mcp()[0], 200)

    def test_another_path_is_taken_over_as_well(self):
        self.server.edit(str(self.live_cert), str(self.second[0]))
        self.server.edit(str(self.live_key), str(self.second[1]))
        line = self.server.reload()
        self.assertIn("Applied: TLS certificate", line)
        self.assertNotIn("Waiting for a restart", line)
        self.assertEqual(self._served(), self._fingerprint(self.second[0]))

    def test_a_pair_that_does_not_match_leaves_the_certificate_in_place(self):
        shutil.copy(self.second[0], self.live_cert)        # the key is still the first one
        line = self.server.reload()
        self.assertIn("failed", line)
        self.assertIn("certificate and key cannot be used together", line)
        self.assertEqual(self._served(), self._fingerprint(self.first[0]))
        self.assertEqual(self.server.mcp()[0], 200)

    def test_switching_tls_off_waits_for_a_restart(self):
        self.server.edit(f'tls_cert_file = "{self.live_cert}"\ntls_key_file = "{self.live_key}"', "")
        line = self.server.reload()
        self.assertIn("Waiting for a restart: TLS certificate", line)
        self.assertEqual(self._served(), self._fingerprint(self.first[0]), "still TLS, still the certificate")


class _Portal:
    """A logged-in admin session on the portal of a _Server."""

    def __init__(self, server: _Server) -> None:
        self.base = f"http://127.0.0.1:{server.admin_port}"
        self.jar = http.cookiejar.CookieJar()

        class _NoRedirect(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, *args, **kwargs):
                return None

        self.opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(self.jar), _NoRedirect)
        self.post("/login", {"username": "admin", "password": ADMIN_PASSWORD}, csrf=False)

    def get(self, path: str) -> str:
        try:
            with self.opener.open(self.base + path, timeout=20) as r:
                return r.read().decode()
        except urllib.error.HTTPError as e:
            if e.code in (301, 302, 303):
                return self.get(urllib.parse.urlsplit(e.headers["Location"]).path)
            raise

    def csrf(self) -> str:
        return re.search(r'name="csrf-token" content="([^"]*)"', self.get("/tokens")).group(1)

    def post(self, path: str, fields: dict, csrf: bool = True) -> str:
        """POST a form; returns the flash message of the redirect."""
        data = dict(fields)
        if csrf:
            data["csrf_token"] = self.csrf()
        request = urllib.request.Request(self.base + path, urllib.parse.urlencode(data).encode())
        try:
            with self.opener.open(request, timeout=30) as r:
                r.read()
        except urllib.error.HTTPError as e:
            if e.code not in (301, 302, 303):
                raise AssertionError(f"{path}: HTTP {e.code} {e.read()[:300]!r}") from e
        flash = ""
        for cookie in self.jar:
            if cookie.name == "_flash":
                flash = urllib.parse.unquote(cookie.value.strip('"')).replace("\\054", ",")
        return flash


class TestPortal(unittest.TestCase):
    """What an operator does in the portal reaches the MCP endpoint at once."""

    @classmethod
    def setUpClass(cls):
        cls.zabbix = FakeZabbix()
        cls.second = FakeZabbix(version="7.4.2")
        cls.server = _Server(
            _zabbix_section("alive", cls.zabbix.url) + _token_section("all", TOKEN_ALL),
            server="rate_limit = 300", admin=True)
        deadline = time.time() + 30
        while True:
            try:
                urllib.request.urlopen(f"http://127.0.0.1:{cls.server.admin_port}/health", timeout=2).read()
                break
            except Exception:
                if time.time() > deadline:
                    raise
                time.sleep(0.2)
        cls.portal = _Portal(cls.server)

    @classmethod
    def tearDownClass(cls):
        cls.server.stop()
        cls.zabbix.stop()
        cls.second.stop()

    def test_1_a_saved_access_list_is_enforced_without_a_restart(self):
        self.assertEqual(self.server.mcp()[0], 200)
        flash = self.portal.post("/settings/tls_access", {"allowed_hosts": "10.9.0.0/16", "rate_limit": "300"})
        self.assertIn("In effect now, no restart needed", flash)
        self.assertEqual(self.server.mcp()[0], 403)
        flash = self.portal.post("/settings/tls_access", {"allowed_hosts": "", "rate_limit": "300"})
        self.assertIn("In effect now", flash)
        self.assertEqual(self.server.mcp()[0], 200)
        self.assertNotIn("Restart Needed", self.portal.get("/"))

    def test_2_a_port_change_is_saved_and_shown_as_waiting(self):
        fields = {"host": "127.0.0.1", "port": "1", "transport": "http", "log_level": "info",
                  "compact_output": "on", "usage_stats": "on", "response_max_chars": "50000", "health_check_interval": "10", "health_check_timeout": "2",
                  # as the page sends it: the switch is on unless the file says otherwise
                  "tasks_over_restart": "true"}
        flash = self.portal.post("/settings/server", fields)
        self.assertIn("Waiting for a restart: Port.", flash)
        page = self.portal.get("/")
        self.assertIn("Restart Needed", page)
        self.assertIn("the listening socket is opened at start", page)
        self.assertEqual(self.server.mcp()[0], 200, "the server still listens where it did")
        flash = self.portal.post("/settings/server", dict(fields, port=str(self.server.port)))
        self.assertIn("In effect now", flash)
        self.assertNotIn("Restart Needed", self.portal.get("/"), "the old value back: nothing waits")

    def test_3_a_zabbix_server_added_in_the_portal_is_used_at_once(self):
        flash = self.portal.post("/servers/create", {
            "name": "portaladded", "url": self.second.url, "api_token": "good-token",
            "read_only": "on", "verify_ssl": "on"})
        self.assertIn("In effect now, no restart needed", flash)
        body = self.server.wait_health(lambda b: b["zabbix_servers"].get("portaladded", {}).get("status") == "ok")
        self.assertEqual(body["zabbix_servers"]["portaladded"]["zabbix_version"], "7.4.2")
        flash = self.portal.post("/servers/portaladded/delete", {})
        self.assertIn("deleted", flash)
        self.server.wait_health(lambda b: "portaladded" not in b["zabbix_servers"])

    def test_4_a_file_edited_by_hand_is_offered_and_applied_from_the_portal(self):
        self.server.edit("rate_limit = 300", 'rate_limit = 300\nallowed_hosts = ["10.9.0.0/16"]')
        page = self.portal.get("/")
        self.assertIn("changed outside the portal", page)
        self.assertEqual(self.server.mcp()[0], 200, "not applied by looking at it")
        flash = self.portal.post("/config/reload", {})
        self.assertIn("Configuration reloaded.", flash)
        self.assertIn("IP allowlist", flash)
        self.assertEqual(self.server.mcp()[0], 403)
        self.server.edit('\nallowed_hosts = ["10.9.0.0/16"]', "")
        self.portal.post("/config/reload", {})
        self.assertEqual(self.server.mcp()[0], 200)
        self.assertNotIn("changed outside the portal", self.portal.get("/"))

    def test_5_a_broken_file_is_named_and_nothing_of_it_is_applied(self):
        good = self.server.cfg.read_text()
        self.server.cfg.write_text(good.replace("rate_limit = 300", 'rate_limit = "many"'))
        try:
            flash = self.portal.post("/config/reload", {})
            self.assertIn("Not applied.", flash)
            page = self.portal.get("/")
            self.assertIn("config.toml on disk does not load", page)
            self.assertIn("rate_limit", page)
            self.assertEqual(self.server.mcp()[0], 200)
        finally:
            self.server.cfg.write_text(good)
        self.assertNotIn("config.toml on disk does not load", self.portal.get("/"))

    def test_6_the_dashboard_has_the_health_of_the_zabbix_servers(self):
        page = self.portal.get("/")
        self.assertIn("Zabbix Server Health", page)
        self.assertIn('id="health-overall">healthy', page)
        data = json.loads(self.portal.get("/api/health"))
        self.assertEqual(data["zabbix_servers"]["alive"]["status"], "ok")
        status = json.loads(self.portal.get("/api/server-status"))
        self.assertEqual(status["alive"], {"status": "online", "version": "7.0.5"})

    def test_7_the_settings_page_knows_which_fields_wait(self):
        page = self.portal.get("/settings")
        marks = json.loads(re.search(r"var RESTART_MARKS = (\{.*?\});", page).group(1))
        self.assertEqual(marks["server"]["port"]["mode"], "restart")
        self.assertNotIn("log_level", marks["server"])
        self.assertNotIn("require a <strong>server restart</strong>", page)

    def test_8_a_reload_by_signal_is_in_the_audit_log_of_the_portal_state(self):
        self.server.edit("rate_limit = 300", "rate_limit = 250")
        self.server.reload()
        page = self.portal.get("/")
        self.assertIn("Last reload", page)
        self.assertIn("SIGHUP", page)
        self.assertIn("Rate limit (300 -&gt; 250)", page)
        self.server.edit("rate_limit = 250", "rate_limit = 300")
        self.server.reload()


if __name__ == "__main__":
    unittest.main()
