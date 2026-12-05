"""Portal fixes of v1.46 on a running server: the test of a server that is
down, a refused restart, and the caller's Zabbix token option."""

from __future__ import annotations

import json
import os
import sys
import unittest
import urllib.error
import urllib.parse
import urllib.request

sys.path.insert(0, os.path.dirname(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from fake_zabbix import FakeZabbix  # noqa: E402
from test_reload_e2e import TOKEN_ALL, _Portal, _Server, _token_section, _zabbix_section  # noqa: E402


def _raw_post(portal: _Portal, path: str, fields: dict | None = None, headers: dict | None = None):
    """POST with the CSRF header; (status, body) whatever the status."""
    request = urllib.request.Request(
        portal.base + path, urllib.parse.urlencode(fields or {}).encode(),
        headers={"X-CSRF-Token": portal.csrf(), **(headers or {})})
    try:
        with portal.opener.open(request, timeout=40) as r:
            return r.status, r.read().decode()
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode()


class TestPortal(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.zabbix = FakeZabbix()
        cls.server = _Server(
            _zabbix_section("alive", cls.zabbix.url) + _zabbix_section("down", "http://127.0.0.1:9")
            + _token_section("all", TOKEN_ALL), admin=True, server="allow_user_token = true")
        cls.portal = _Portal(cls.server)

    @classmethod
    def tearDownClass(cls):
        cls.server.stop()
        cls.zabbix.stop()

    # -- Test Connection ---------------------------------------------------

    def test_the_test_of_a_server_that_is_down_answers_with_the_reason_not_http_500(self):
        status, body = _raw_post(self.portal, "/servers/down/test")
        self.assertEqual(status, 200, body)
        self.assertIn("status-dot-red", body)
        self.assertIn("Connection refused", body)

    def test_the_test_of_a_server_that_is_up_is_unchanged(self):
        status, body = _raw_post(self.portal, "/servers/alive/test")
        self.assertEqual(status, 200, body)
        self.assertIn("Connected", body)

    # -- the edit form shows what the server runs with ----------------------

    def test_a_section_without_read_only_and_verify_ssl_shows_both_as_on(self):
        self.assertNotIn("read_only", self.server.cfg.read_text().split("[tokens.")[0].split("[zabbix.down]")[1])
        page = self.portal.get("/servers/down/edit")
        self.assertRegex(page, r'name="read_only" id="srv-ro" checked')
        self.assertRegex(page, r'name="verify_ssl" id="srv-ssl" checked')

    def test_an_explicit_false_still_shows_as_off(self):
        self.server.append('\n[zabbix.loose]\nurl = "http://127.0.0.1:9"\napi_token = "t"\nread_only = false\nverify_ssl = "false"\n')
        try:
            page = self.portal.get("/servers/loose/edit")
            self.assertRegex(page, r'name="read_only" id="srv-ro" >')
            self.assertRegex(page, r'name="verify_ssl" id="srv-ssl" >')
        finally:
            self.server.cfg.write_text(self.server.cfg.read_text().split("\n[zabbix.loose]")[0])

    # -- restart -----------------------------------------------------------

    def test_a_restart_the_config_would_not_survive_is_refused_with_the_reason_as_json(self):
        original = self.server.cfg.read_text()
        csrf = self.portal.csrf()
        # a value the loader refuses: the process could not start from this file
        self.server.cfg.write_text(original.replace('log_level = "info"', 'log_level = "info"\nrate_limit = "many"'))
        try:
            request = urllib.request.Request(
                self.portal.base + "/servers/restart", b"",
                headers={"X-CSRF-Token": csrf, "Accept": "application/json"})
            try:
                with self.portal.opener.open(request, timeout=40) as r:
                    status, body = r.status, r.read().decode()
            except urllib.error.HTTPError as e:
                status, body = e.code, e.read().decode()
        finally:
            self.server.cfg.write_text(original)
        self.assertEqual(status, 409, body)
        self.assertIn("Not restarted", json.loads(body)["error"])
        self.assertEqual(self.server.get("/health")[0], 200)          # and it is still running

    def test_a_config_that_cannot_be_read_does_not_end_the_session(self):
        original = self.server.cfg.read_text()
        self.assertIn("Zabbix Servers", self.portal.get("/servers"))
        self.server.cfg.write_text(original + "\n[server]\nport = 1\n")        # a table defined twice: not TOML
        try:
            self.assertIn('action="/login"', self.portal.get("/servers"))        # nobody is let in meanwhile
        finally:
            self.server.cfg.write_text(original)
        self.assertIn("Zabbix Servers", self.portal.get("/servers"), "the same session works again")
        self.assertNotIn('action="/login"', self.portal.get("/servers"))

    def test_without_a_session_the_dialog_is_told_to_sign_in(self):
        request = urllib.request.Request(
            self.portal.base + "/servers/restart", b"", headers={"Accept": "application/json"})
        opener = urllib.request.build_opener()
        try:
            with opener.open(request, timeout=20) as r:
                status, body = r.status, r.read().decode()
        except urllib.error.HTTPError as e:
            status, body = e.code, e.read().decode()
        self.assertIn(status, (401, 403), body)
        self.assertEqual(self.server.get("/health")[0], 200)

    # -- the caller's Zabbix token -----------------------------------------

    def test_the_option_is_saved_applied_without_a_restart_and_shown(self):
        page = self.portal.get("/servers/alive/edit")
        self.assertIn('name="user_token"', page)
        self.assertRegex(page, r'<option value="off"\s+selected')
        flash = self.portal.post("/servers/alive/edit", {
            "name": "alive", "url": self.zabbix.url, "api_token": "", "read_only": "on", "verify_ssl": "on",
            "request_timeout": "300", "timezone": "", "user_token": "required"})
        self.assertNotIn("not ", flash.lower(), flash)
        self.assertIn('user_token = "required"', self.server.cfg.read_text())
        self.assertRegex(self.portal.get("/servers/alive/edit"), r'<option value="required"\s+selected')
        self.assertIn("Caller's token required", self.portal.get("/servers"))
        # live: the same running process now refuses a call without the caller's token
        from test_user_token_e2e import _session, _tool
        session = _session(self.server)
        error, text = _tool(self.server, session, "host_get", {"server": "alive"})
        self.assertTrue(error, text)
        self.assertIn("X-Zabbix-Token", text)
        # and back to off: the key leaves the file
        self.portal.post("/servers/alive/edit", {
            "name": "alive", "url": self.zabbix.url, "api_token": "", "read_only": "on", "verify_ssl": "on",
            "request_timeout": "300", "timezone": "", "user_token": "off"})
        self.assertNotIn("user_token", self.server.cfg.read_text().replace("allow_user_token", ""))
        error, text = _tool(self.server, _session(self.server), "host_get", {"server": "alive"})
        self.assertFalse(error, text)

    _TLS = {"rate_limit": "300", "require_auth": "true"}        # the section the switch is saved with

    def test_switched_off_in_settings_it_cannot_be_switched_on_for_a_server(self):
        form = {"name": "alive", "url": self.zabbix.url, "api_token": "", "read_only": "on", "verify_ssl": "on",
                "request_timeout": "300", "timezone": ""}
        self.assertIn('name="allow_user_token"', self.portal.get("/settings"))
        self.portal.post("/settings/tls_access", self._TLS)               # the checkbox left out = off
        try:
            self.assertIn("allow_user_token = false", self.server.cfg.read_text())
            self.assertIn("Switched off for this MCP server", self.portal.get("/servers/alive/edit"))
            flash = self.portal.post("/servers/alive/edit", {**form, "user_token": "allowed"})
            self.assertIn("switched off", flash)
            self.assertIn("Settings", flash)
            self.assertNotIn("user_token", self.server.cfg.read_text().replace("allow_user_token", ""))
            # everything else on the form can still be saved
            flash = self.portal.post("/servers/alive/edit", {**form, "user_token": "off"})
            self.assertNotIn("switched off", flash)
        finally:
            self.portal.post("/settings/tls_access", {**self._TLS, "allow_user_token": "true"})
        self.assertIn("allow_user_token = true", self.server.cfg.read_text())
        self.assertNotIn("Switched off for this MCP server", self.portal.get("/servers/alive/edit"))
        # applied to the running server, no restart: a server can be switched over again
        flash = self.portal.post("/servers/alive/edit", {**form, "user_token": "allowed"})
        self.assertNotIn("switched off", flash)
        self.portal.post("/servers/alive/edit", {**form, "user_token": "off"})

    def test_a_value_that_is_not_a_mode_is_refused(self):
        before = self.server.cfg.read_text()
        self.portal.post("/servers/alive/edit", {
            "name": "alive", "url": self.zabbix.url, "api_token": "", "read_only": "on", "verify_ssl": "on",
            "request_timeout": "300", "timezone": "", "user_token": "everyone"})
        self.assertEqual(self.server.cfg.read_text(), before)


class TestConfig(unittest.TestCase):

    def _load(self, extra: str):
        import tempfile
        from zabbix_mcp.config import load_config
        with tempfile.NamedTemporaryFile("w", suffix=".toml", delete=False) as f:
            f.write('[server]\ntransport = "stdio"\n[zabbix.a]\nurl = "http://z"\napi_token = "t"\n' + extra)
        try:
            return load_config(f.name)
        finally:
            os.unlink(f.name)

    def test_the_default_is_off(self):
        self.assertEqual(self._load("").zabbix_servers["a"].user_token, "off")

    def test_the_switch_for_the_installation_is_off_unless_set(self):
        self.assertIs(self._load("").server.allow_user_token, False)
        from zabbix_mcp.config import load_config
        import tempfile
        with tempfile.NamedTemporaryFile("w", suffix=".toml", delete=False) as f:
            f.write('[server]\ntransport = "stdio"\nallow_user_token = true\n[zabbix.a]\nurl = "http://z"\napi_token = "t"\n')
        try:
            self.assertIs(load_config(f.name).server.allow_user_token, True)
        finally:
            os.unlink(f.name)

    def test_the_three_modes_and_the_boolean_spellings(self):
        for written, mode in (('"off"', "off"), ('"allowed"', "allowed"), ('"Required"', "required"),
                              ("true", "allowed"), ("false", "off")):
            self.assertEqual(self._load(f"user_token = {written}\n").zabbix_servers["a"].user_token, mode)

    def test_anything_else_is_a_config_error_that_names_the_option(self):
        # a section that does not validate is skipped with its reason, the others load
        cfg = self._load('user_token = "sometimes"\n[zabbix.b]\nurl = "http://y"\napi_token = "t"\n')
        self.assertEqual(list(cfg.zabbix_servers), ["b"])
        self.assertIn("user_token", cfg.skipped_zabbix_servers["a"])

    def test_it_cannot_be_combined_with_legacy_auth(self):
        cfg = self._load('[zabbix.old]\nurl = "http://o"\nlegacy_auth = true\n'
                         'username = "u"\npassword = "p"\nuser_token = "required"\n')
        self.assertEqual(list(cfg.zabbix_servers), ["a"])
        self.assertIn("legacy_auth", cfg.skipped_zabbix_servers["old"])


class TestHeader(unittest.TestCase):

    def _parse(self, value):
        from zabbix_mcp.token_store import parse_zabbix_token_header
        return parse_zabbix_token_header(value)

    def test_a_bare_token(self):
        self.assertEqual(self._parse("a" * 64), {"*": "a" * 64})

    def test_named_tokens(self):
        self.assertEqual(self._parse(f"prod={'a' * 64}, test = {'b' * 64}"), {"prod": "a" * 64, "test": "b" * 64})

    def test_nothing_usable(self):
        for value in (None, "", " , ", "short", "prod=", "=abc", "bad name=" + "a" * 64,
                      "a" * 20 + "\r\nX-Evil: 1", "a" * 600):
            self.assertEqual(self._parse(value), {}, value)


if __name__ == "__main__":
    unittest.main()
