#
# Zabbix MCP Server
# Copyright (C) 2026 initMAX s.r.o.
#
# This program is free software: you can redistribute it and/or modify it under
# the terms of the GNU Affero General Public License as published by the Free
# Software Foundation, version 3.
#

"""The health check of the Zabbix servers (issue #117).

Against a small Zabbix API on a real socket (tests/fake_zabbix.py): what a
check finds, how a failure is named, what a caller is shown, and that the
monitor follows the configuration as it changes.
"""

from __future__ import annotations

import socket
import sys
import time
import types
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))

from fake_zabbix import FakeZabbix  # noqa: E402

from zabbix_mcp import health  # noqa: E402
from zabbix_mcp.config import ServerConfig, ZabbixServerConfig  # noqa: E402


def _closed_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


class _Manager:
    """What HealthMonitor needs of a ClientManager."""

    def __init__(self, servers: dict[str, ZabbixServerConfig], interval: int = 0, timeout: int = 2) -> None:
        self.servers = servers
        self.config = types.SimpleNamespace(
            server=ServerConfig(health_check_interval=interval, health_check_timeout=timeout))

    @property
    def server_names(self) -> list[str]:
        return list(self.servers)

    def get_server_config(self, name: str) -> ZabbixServerConfig:
        return self.servers[name]


def _srv(name: str, url: str, token: str = "good-token") -> ZabbixServerConfig:
    return ZabbixServerConfig(name=name, url=url, api_token=token)


class TestOneCheck(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.zabbix = FakeZabbix()

    @classmethod
    def tearDownClass(cls):
        cls.zabbix.stop()

    def setUp(self):
        self.zabbix.mode = "ok"
        self.zabbix.tokens = {
            "good-token": {"tokenid": "1", "name": "mcp", "userid": "1", "expires_at": 0, "status": "0"},
        }
        self.zabbix.lastaccess.clear()

    def _check(self, server: ZabbixServerConfig, timeout: int = 2) -> health.ServerHealth:
        return health.HealthMonitor(_Manager({server.name: server}, timeout=timeout)).check(server.name)

    def test_a_server_that_answers_and_takes_the_token_is_ok(self):
        h = self._check(_srv("a", self.zabbix.url))
        self.assertEqual((h.status, h.reason, h.error), (health.OK, "", ""))
        self.assertEqual(h.version, "7.0.5")
        self.assertIsInstance(h.response_ms, int)
        self.assertEqual(h.checked_at, h.last_ok_at)
        self.assertEqual(h.token_expires_at, 0, "a token without an end is 'never', not 'unknown'")
        self.assertEqual(h.as_dict()["api_token_expires_at"], "never")

    def test_a_refused_token_is_an_authentication_failure_not_an_outage(self):
        h = self._check(_srv("a", self.zabbix.url, token="wrong"))
        self.assertEqual((h.status, h.reason), (health.AUTH_FAILED, "auth"))
        self.assertEqual(h.version, "7.0.5", "the API itself answered")
        self.assertIsNone(h.last_ok_at)

    def test_an_expired_token_is_named_as_such(self):
        self.zabbix.tokens["old"] = {"tokenid": "2", "name": "old", "userid": "1",
                                     "expires_at": int(time.time()) - 60, "status": "0"}
        h = self._check(_srv("a", self.zabbix.url, token="old"))
        self.assertEqual((h.status, h.reason), (health.AUTH_FAILED, "token_expired"))

    def test_nothing_listening_is_a_refused_connection(self):
        h = self._check(_srv("a", f"http://127.0.0.1:{_closed_port()}"))
        self.assertEqual((h.status, h.reason), (health.UNREACHABLE, "refused"))

    def test_a_name_that_does_not_resolve(self):
        h = self._check(_srv("a", "https://no-such-host.invalid"))
        self.assertEqual((h.status, h.reason), (health.UNREACHABLE, "dns"))

    def test_a_server_that_hangs_is_a_timeout_after_the_health_timeout(self):
        self.zabbix.mode, self.zabbix.delay = "slow", 3.0
        started = time.monotonic()
        h = self._check(_srv("a", self.zabbix.url), timeout=1)
        self.assertEqual((h.status, h.reason), (health.UNREACHABLE, "timeout"))
        self.assertLess(time.monotonic() - started, 2.5, "the check has a timeout of its own")

    def test_a_web_server_that_is_not_zabbix(self):
        self.zabbix.mode = "html"
        h = self._check(_srv("a", self.zabbix.url))
        self.assertEqual((h.status, h.reason), (health.ERROR, "not_zabbix"))

    def test_an_http_error(self):
        self.zabbix.mode = "http500"
        h = self._check(_srv("a", self.zabbix.url))
        self.assertEqual((h.status, h.reason), (health.ERROR, "http"))
        self.assertIn("500", h.error)

    def test_a_tls_failure_is_told_apart(self):
        import ssl
        self.assertEqual(health.classify(ssl.SSLCertVerificationError("certificate verify failed")),
                         (health.UNREACHABLE, "tls"))
        import urllib.error
        self.assertEqual(health.classify(urllib.error.URLError(ssl.SSLError("handshake failure"))),
                         (health.UNREACHABLE, "tls"))

    def test_the_url_is_taken_with_or_without_the_api_path(self):
        self.assertEqual(health.api_url("https://z.example/"), "https://z.example/api_jsonrpc.php")
        self.assertEqual(health.api_url("https://z.example/zabbix/api_jsonrpc.php"),
                         "https://z.example/zabbix/api_jsonrpc.php")

    def test_an_older_release_gets_the_token_in_the_body(self):
        old = FakeZabbix(version="6.0.30")
        try:
            h = self._check(_srv("a", old.url))
            self.assertEqual(h.status, health.OK)
        finally:
            old.stop()


class TestTokenExpiry(unittest.TestCase):

    def setUp(self):
        self.zabbix = FakeZabbix()
        self.addCleanup(self.zabbix.stop)
        self.soon = int(time.time()) + 5 * 86400
        self.zabbix.tokens = {
            "good-token": {"tokenid": "1", "name": "mcp", "userid": "7", "expires_at": self.soon, "status": "0"},
            "other-user": {"tokenid": "2", "name": "grafana", "userid": "9", "expires_at": 0, "status": "0"},
        }

    def _monitor(self, token="good-token"):
        return health.HealthMonitor(_Manager({"a": _srv("a", self.zabbix.url, token)}))

    def test_the_expiry_of_the_configured_token_is_found_and_pointed_out(self):
        h = self._monitor().check("a")
        self.assertEqual(h.status, health.OK)
        self.assertEqual(h.token_expires_at, self.soon)
        self.assertEqual(h.token_name, "mcp")
        self.assertEqual(h.token_days_left(), 4)
        self.assertEqual(h.warnings(), ["the API token expires in 4 day(s)"])
        d = h.as_dict()
        self.assertEqual(d["api_token_days_left"], 4)
        self.assertIn("warnings", d)

    def test_another_users_token_is_never_taken_for_ours(self):
        # an administrator's token.get returns everybody's tokens
        self.zabbix.lastaccess["2"] = int(time.time()) + 100      # used "later" than ours
        h = self._monitor().check("a")
        self.assertEqual(h.token_name, "mcp")

    def test_two_tokens_of_one_user_used_in_the_same_second_leave_it_unknown(self):
        self.zabbix.tokens["twin"] = {"tokenid": "3", "name": "twin", "userid": "7", "expires_at": 0, "status": "0"}
        self.zabbix.lastaccess["3"] = int(time.time()) + 0
        monitor = self._monitor()
        # make the tie certain whatever second the check lands in
        orig = health._own_token
        self.addCleanup(setattr, health, "_own_token", orig)
        health._own_token = lambda rows: orig([dict(r, lastaccess="5") for r in rows])
        h = monitor.check("a")
        self.assertEqual(h.status, health.OK, "not knowing the expiry never fails the check")
        self.assertIsNone(h.token_expires_at)
        self.assertNotIn("api_token_expires_at", h.as_dict())

    def test_once_found_it_is_asked_for_by_its_id(self):
        monitor = self._monitor()
        monitor.check("a")
        self.zabbix.calls.clear()
        self.zabbix.tokens["later"] = {"tokenid": "4", "name": "later", "userid": "7", "expires_at": 0, "status": "0"}
        self.zabbix.lastaccess["4"] = int(time.time()) + 100
        h = monitor.check("a")
        self.assertEqual(h.token_name, "mcp")
        self.assertNotIn("user.checkAuthentication", self.zabbix.calls)

    def test_a_far_expiry_is_not_a_warning(self):
        self.zabbix.tokens["good-token"]["expires_at"] = int(time.time()) + 200 * 86400
        self.assertEqual(self._monitor().check("a").warnings(), [])


class TestWhatIsShown(unittest.TestCase):

    def test_overall(self):
        def s(status):
            return health.ServerHealth(name="x", status=status)
        self.assertEqual(health.overall([]), health.HEALTHY)
        self.assertEqual(health.overall([s(health.OK), s(health.OK)]), health.HEALTHY)
        self.assertEqual(health.overall([s(health.OK), s(health.UNREACHABLE)]), health.DEGRADED)
        self.assertEqual(health.overall([s(health.AUTH_FAILED), s(health.UNREACHABLE)]), health.UNHEALTHY)
        self.assertEqual(health.overall([s(health.UNKNOWN)]), health.UNKNOWN)
        self.assertEqual(health.overall([s(health.UNKNOWN), s(health.OK)]), health.HEALTHY)

    def test_without_detail_the_message_is_left_out_and_the_kind_stays(self):
        h = health.ServerHealth(name="x", status=health.UNREACHABLE, reason="refused",
                                error="[Errno 111] Connection refused", checked_at=time.time(), since=time.time())
        self.assertEqual(h.as_dict(detail=True)["error"], "[Errno 111] Connection refused")
        brief = h.as_dict(detail=False)
        self.assertNotIn("error", brief)
        self.assertEqual(brief["reason"], "refused")
        self.assertEqual(brief["reason_text"], "the connection was refused")

    def test_no_secret_in_what_is_shown(self):
        zabbix = FakeZabbix()
        self.addCleanup(zabbix.stop)
        monitor = health.HealthMonitor(_Manager({
            "good": _srv("good", zabbix.url, "good-token"),
            "bad": _srv("bad", zabbix.url, "SECRET-TOKEN-VALUE"),
        }))
        monitor.check_all()
        text = repr(monitor.report())
        self.assertNotIn("good-token", text)
        self.assertNotIn("SECRET-TOKEN-VALUE", text)

    def test_the_message_is_one_line_and_bounded(self):
        self.assertLessEqual(len(health._message(OSError("x\n" * 500))), 300)
        self.assertNotIn("\n", health._message(OSError("a\nb")))


class TestMonitor(unittest.TestCase):

    def setUp(self):
        self.zabbix = FakeZabbix()
        self.addCleanup(self.zabbix.stop)

    def test_a_report_names_each_server_and_the_overall_state(self):
        manager = _Manager({"a": _srv("a", self.zabbix.url),
                            "b": _srv("b", f"http://127.0.0.1:{_closed_port()}")})
        monitor = health.HealthMonitor(manager)
        report = monitor.report()
        self.assertEqual(report["health"], health.DEGRADED)
        self.assertEqual(set(report["zabbix_servers"]), {"a", "b"})
        self.assertEqual(report["zabbix_servers"]["a"]["status"], "ok")
        self.assertEqual(report["zabbix_servers"]["b"]["reason"], "refused")
        self.assertIsNotNone(report["checked_at"])

    def test_a_caller_is_shown_only_the_servers_asked_for(self):
        manager = _Manager({"a": _srv("a", self.zabbix.url), "b": _srv("b", self.zabbix.url)})
        report = health.HealthMonitor(manager).report(["b", "not-configured"])
        self.assertEqual(set(report["zabbix_servers"]), {"b"})

    def test_last_ok_survives_an_outage_and_the_failure_has_a_start(self):
        manager = _Manager({"a": _srv("a", self.zabbix.url)})
        monitor = health.HealthMonitor(manager)
        ok = monitor.check("a")
        self.zabbix.mode = "http500"
        first = monitor.check("a")
        second = monitor.check("a")
        self.assertEqual(second.last_ok_at, ok.last_ok_at)
        self.assertEqual(second.since, first.since, "the outage began at the first failed check")
        self.assertEqual(second.failures, 2)
        self.zabbix.mode = "ok"
        back = monitor.check("a")
        self.assertEqual((back.status, back.failures), (health.OK, 0))

    def test_a_transition_is_logged_once_not_at_every_check(self):
        manager = _Manager({"a": _srv("a", f"http://127.0.0.1:{_closed_port()}")})
        monitor = health.HealthMonitor(manager)
        with self.assertLogs("zabbix_mcp.health", level="WARNING") as logs:
            monitor.check("a")
        self.assertEqual(len(logs.output), 1)
        self.assertIn("'a' is unreachable - the connection was refused", logs.output[0])
        with self.assertNoLogs("zabbix_mcp.health", level="WARNING"):
            monitor.check("a")

    def test_the_background_thread_checks_and_follows_the_configuration(self):
        manager = _Manager({"a": _srv("a", self.zabbix.url)}, interval=10)
        monitor = health.HealthMonitor(manager)
        monitor.start()
        self.addCleanup(monitor.stop)
        deadline = time.time() + 5
        while time.time() < deadline and monitor.known()[0].status == health.UNKNOWN:
            time.sleep(0.05)
        self.assertEqual(monitor.known()[0].status, health.OK)
        # a server is added and one is removed while it runs (a configuration reload)
        manager.servers = {"b": _srv("b", self.zabbix.url)}
        monitor.refresh(forget=["a"])
        deadline = time.time() + 5
        while time.time() < deadline and (len(monitor.known()) != 1 or monitor.known()[0].status != health.OK):
            time.sleep(0.05)
        self.assertEqual([(h.name, h.status) for h in monitor.known()], [("b", health.OK)])

    def test_with_the_background_check_off_a_server_is_checked_when_asked(self):
        manager = _Manager({"a": _srv("a", self.zabbix.url)}, interval=0)
        monitor = health.HealthMonitor(manager)
        self.assertEqual(monitor.known()[0].status, health.UNKNOWN, "a page render never checks")
        self.assertEqual(monitor.servers()[0].status, health.OK)
        self.zabbix.calls.clear()
        monitor.servers()
        self.assertEqual(self.zabbix.calls, [], "a fresh answer is not asked for again")

    def test_a_hanging_server_does_not_delay_the_others(self):
        slow = FakeZabbix()
        self.addCleanup(slow.stop)
        slow.mode, slow.delay = "slow", 3.0
        manager = _Manager({"slow": _srv("slow", slow.url), "a": _srv("a", self.zabbix.url)}, timeout=1)
        monitor = health.HealthMonitor(manager)
        started = time.monotonic()
        monitor.check_all()
        self.assertLess(time.monotonic() - started, 2.5)
        states = {h.name: h.status for h in monitor.known()}
        self.assertEqual(states, {"slow": health.UNREACHABLE, "a": health.OK})


class TestWafHiccup(unittest.TestCase):
    """One HTTP 403 / 429 / 5xx from whatever stands in front of Zabbix is asked again."""

    def setUp(self):
        self.zabbix = FakeZabbix()
        self.addCleanup(self.zabbix.stop)
        self.monitor = health.HealthMonitor(_Manager({"a": _srv("a", self.zabbix.url)}))
        self.monitor.RETRY_PAUSE = 0.01

    def test_on_the_first_request(self):
        self.zabbix.fail_once = {"apiinfo.version"}
        self.assertEqual(self.monitor.check("a").status, health.OK)

    def test_on_the_request_that_checks_the_credentials(self):
        self.zabbix.fail_once = {"host.get"}
        self.assertEqual(self.monitor.check("a").status, health.OK)

    def test_on_the_token_lookup(self):
        self.zabbix.fail_once = {"token.get"}
        h = self.monitor.check("a")
        self.assertEqual(h.status, health.OK)
        self.assertEqual(h.token_expires_at, 0)

    def test_twice_in_a_row_is_a_failure(self):
        self.zabbix.fail_next = 2
        h = self.monitor.check("a")
        self.assertEqual((h.status, h.reason), (health.ERROR, "http"))


class TestPasswordLogin(unittest.TestCase):
    """legacy_auth (Zabbix 5.0 / 5.2): the check must not log in at every run."""

    class _Api:
        def __init__(self, outer):
            self.outer = outer
            self.host = self

        def get(self, **kwargs):
            self.outer.asked += 1
            if self.outer.session_error:
                raise RuntimeError(self.outer.session_error)
            return []

    def setUp(self):
        self.zabbix = FakeZabbix(version="5.0.40")
        self.addCleanup(self.zabbix.stop)
        self.logins = 0
        self.asked = 0
        self.login_error = ""
        self.session_error = ""
        server = ZabbixServerConfig(name="old", url=self.zabbix.url, api_token="", legacy_auth=True,
                                    username="Admin", password="x")
        self.manager = _Manager({"old": server})
        self.manager._clients = {}

        def connect(name):
            self.logins += 1
            if self.login_error:
                raise RuntimeError(self.login_error)
            return self._Api(self)

        def get_client(name):
            if name not in self.manager._clients:
                self.manager._clients[name] = connect(name)
            return self.manager._clients[name]

        def reconnect(name):
            self.manager._clients.pop(name, None)
            return get_client(name)

        self.manager._get_client = get_client
        self.manager._reconnect = reconnect
        self.monitor = health.HealthMonitor(self.manager)

    def test_one_login_then_the_session_is_used(self):
        for _ in range(5):
            self.assertEqual(self.monitor.check("old").status, health.OK)
        self.assertEqual(self.logins, 1)
        self.assertEqual(self.asked, 5)

    def test_a_refused_password_is_not_tried_again_at_the_next_check(self):
        self.login_error = "Login name or password is incorrect."
        first = self.monitor.check("old")
        self.assertEqual((first.status, first.reason), (health.AUTH_FAILED, "auth"))
        for _ in range(10):
            again = self.monitor.check("old")
            self.assertEqual(again.status, health.AUTH_FAILED)
        self.assertEqual(self.logins, 1, "ten more checks, no more logins: the user is not blocked in Zabbix")
        self.assertIn("the next one is tried in", again.error)

    def test_the_login_is_tried_again_after_the_pause_and_after_a_configuration_change(self):
        self.login_error = "Login name or password is incorrect."
        self.monitor.check("old")
        self.monitor._login_retry_at["old"] = time.time() - 1          # the pause is over
        self.monitor.check("old")
        self.assertEqual(self.logins, 2)
        self.monitor.refresh(forget=["old"])                           # the password was corrected
        self.login_error = ""
        self.assertEqual(self.monitor.check("old").status, health.OK)
        self.assertEqual(self.logins, 3)

    def test_an_ended_session_is_opened_again_once(self):
        self.monitor.check("old")
        self.session_error = "Session terminated, re-login, please."
        failed = self.monitor.check("old")
        self.assertEqual(failed.status, health.AUTH_FAILED)
        self.assertEqual(self.logins, 2, "one new login for the ended session")
        self.session_error = ""
        self.assertEqual(self.monitor.check("old").status, health.OK)

    def test_another_error_does_not_cause_a_login(self):
        self.monitor.check("old")
        self.session_error = "Internal error"
        failed = self.monitor.check("old")
        self.assertEqual((failed.status, failed.reason), (health.ERROR, "api"))
        self.assertEqual(self.logins, 1)


class TestSettings(unittest.TestCase):

    def _load(self, extra: str):
        import tempfile
        from zabbix_mcp.config import load_config
        with tempfile.NamedTemporaryFile("w", suffix=".toml", delete=False) as f:
            f.write(f'[server]\n{extra}\n[zabbix.a]\nurl = "https://z.example"\napi_token = "t"\n')
        self.addCleanup(Path(f.name).unlink)
        return load_config(f.name)

    def test_defaults(self):
        cfg = self._load("")
        self.assertEqual((cfg.server.health_check_interval, cfg.server.health_check_timeout), (60, 10))

    def test_zero_switches_the_background_check_off(self):
        self.assertEqual(self._load("health_check_interval = 0").server.health_check_interval, 0)

    def test_values_that_would_hammer_zabbix_or_make_no_sense_are_refused(self):
        from zabbix_mcp.config import ConfigError
        for line in ("health_check_interval = 5", "health_check_interval = -1", 'health_check_interval = "60"',
                     "health_check_interval = true", "health_check_timeout = 0", "health_check_timeout = 500"):
            with self.subTest(line=line), self.assertRaises(ConfigError):
                self._load(line)


if __name__ == "__main__":
    unittest.main()
