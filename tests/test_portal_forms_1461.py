"""Portal follow-ups for v1.46.1.

1. A refused save does not throw away what was typed: the token page, the
   Zabbix server page, Settings, the user page and the two forms of an OAuth
   client come back (HTTP 200) with the error and with every field as it was
   submitted. A typed secret is never written back into the page. The hidden
   _cfg_mtime stays the one the form was opened with.
2. The audit log, the dashboard and the usage page name the zone their
   timestamps are in, and it is the zone those timestamps are written in.

In process, through the whole middleware chain.
"""

from __future__ import annotations

import html
import os
import re
import sys
import tempfile
import time
import unittest
from datetime import datetime, timedelta
from html.parser import HTMLParser
from pathlib import Path
from types import SimpleNamespace
from unittest import mock
from urllib.parse import unquote

sys.path.insert(0, os.path.dirname(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from test_reload_e2e import _password_hash  # noqa: E402

_CFG = '''[server]
transport = "http"
host = "127.0.0.1"
port = 8080
[admin]
enabled = true
port = 9090
[admin.users.boss]
password_hash = "{h}"
role = "admin"
[admin.users.oper]
password_hash = "{h}"
role = "operator"
[zabbix.a]
url = "https://zabbix.example.com"
api_token = "stored-zabbix-token"
[zabbix.b]
url = "https://zabbix-b.example.com"
api_token = "stored-zabbix-token-b"
[tokens.ci]
name = "CI"
token_hash = "{t}"
scopes = ["monitoring"]
read_only = true
allowed_servers = ["a"]
[oauth_clients.c1]
client_name = "One"
redirect_uris = ["https://one.example.com/cb"]
scope = "monitoring"
'''


class _Form(HTMLParser):
    """The fields of a page: inputs by name (and by id), textareas, the selected options."""

    def __init__(self, text: str) -> None:
        super().__init__(convert_charrefs=True)
        self.inputs: dict[str, list[dict]] = {}
        self.by_id: dict[str, dict] = {}
        self.textareas: dict[str, str] = {}
        self.selected: dict[str, list[str]] = {}
        self.alerts: list[str] = []
        self._textarea = None
        self._select = None
        self._alert = None
        self.feed(text)

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if a.get("role") == "alert" and self._alert is None:
            self._alert = [tag, 0, ""]
        elif self._alert is not None and tag == self._alert[0]:
            self._alert[1] += 1
        if tag == "input":
            a["checked"] = "checked" in a
            self.inputs.setdefault(a.get("name", ""), []).append(a)
            if a.get("id"):
                self.by_id[a["id"]] = a
        elif tag == "textarea":
            self._textarea = a.get("name", "")
            self.textareas[self._textarea] = ""
        elif tag == "select":
            self._select = a.get("name", "")
            self.selected.setdefault(self._select, [])
        elif tag == "option" and self._select is not None and "selected" in a:
            self.selected[self._select].append(a.get("value", ""))

    def handle_endtag(self, tag):
        if tag == "textarea":
            self._textarea = None
        elif tag == "select":
            self._select = None
        if self._alert is not None and tag == self._alert[0]:
            if self._alert[1] == 0:
                self.alerts.append(" ".join(self._alert[2].split()))
                self._alert = None
            else:
                self._alert[1] -= 1

    def handle_data(self, data):
        if self._textarea is not None:
            self.textareas[self._textarea] += data
        if self._alert is not None:
            self._alert[2] += data

    def value(self, name: str, form_index: int = 0) -> str:
        return self.inputs[name][form_index].get("value", "")

    def checked(self, name: str, form_index: int = 0) -> bool:
        return self.inputs[name][form_index]["checked"]


class _Case(unittest.TestCase):

    def setUp(self):
        from starlette.testclient import TestClient
        from zabbix_mcp.admin import audit_writer
        from zabbix_mcp.admin.app import AdminApp
        from zabbix_mcp.admin.config_writer import load_config_document
        from zabbix_mcp.config import load_config
        from zabbix_mcp.token_store import TokenStore
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        self.path = self.dir / "config.toml"
        _raw, token_hash = TokenStore.generate_token()
        self.path.write_text(_CFG.format(h=_password_hash("Portal-forms-147!"), t=token_hash))
        self.audit = self.dir / "audit.log"
        self._patches = [mock.patch.object(audit_writer, "AUDIT_LOG_PATH", self.audit)]
        for patch in self._patches:
            patch.start()
        config = load_config(str(self.path))
        manager = SimpleNamespace(server_names=["a", "b"], skipped_servers={}, _versions={},
                                  get_server_config=lambda name: config.zabbix_servers[name],
                                  get_version=lambda name: "7.0.0")
        store = TokenStore()
        store.load_from_config({k: dict(v) for k, v in load_config_document(str(self.path)).get("tokens", {}).items()})
        self.admin = AdminApp(config=config, config_path=str(self.path), client_manager=manager,
                              token_store=store, oauth_provider=None)
        self.TestClient = TestClient

    def tearDown(self):
        for patch in self._patches:
            patch.stop()
        self.tmp.cleanup()

    def client(self, user: str = "boss", role: str = "admin"):
        token = self.admin.sessions.create_session(user, role, "testclient")
        client = self.TestClient(self.admin.app, follow_redirects=False)
        client.cookies.set("admin_session", token)
        client.headers["X-CSRF-Token"] = self.admin.sessions.validate_session(token).csrf_token
        return client

    @staticmethod
    def flash(response) -> str:
        return unquote(response.cookies.get("_flash", "").strip('"')).replace("\\054", ",")

    def mtime(self) -> str:
        from zabbix_mcp.admin.config_writer import config_mtime
        return config_mtime(self.path)

    def doc(self) -> dict:
        from zabbix_mcp.admin.config_writer import load_config_document
        return load_config_document(str(self.path))

    def refused(self, response, error: str) -> _Form:
        """A refusal that is the page itself: 200, the error as an alert, no redirect."""
        self.assertEqual(response.status_code, 200, self.flash(response))
        page = _Form(response.text)
        self.assertTrue(any(error in alert for alert in page.alerts), (error, page.alerts))
        return page


# 1a --------------------------------------------------------------------------

class TestARefusedTokenSaveKeepsTheForm(_Case):

    def _typed(self, **over) -> dict:
        data = {"_cfg_mtime": self.mtime(), "name": "CI renamed", "scopes": "monitoring,alerts",
                "allowed_servers": "a,b", "allow_raw_json": "1", "_report_fields": "1",
                "allow_report_email": "1", "timezone": "Europe/Prague",
                "ip_allowlist": "10.0.0.1\nnot-an-ip", "no_expiry": "1"}
        data.update(over)
        return data

    def test_the_page_comes_back_with_what_was_typed(self):
        before, opened = self.path.read_text(), self.mtime()
        r = self.client().post("/tokens/ci", data=self._typed())
        page = self.refused(r, "IP allowlist entry 'not-an-ip' is not a valid")
        self.assertEqual(page.value("name"), "CI renamed")
        self.assertEqual(page.value("scopes"), "monitoring,alerts")
        self.assertEqual(page.value("allowed_servers"), "a,b")
        self.assertEqual(page.value("timezone"), "Europe/Prague")
        self.assertEqual(page.textareas["ip_allowlist"].strip(), "10.0.0.1\nnot-an-ip")
        # the toggles as submitted: read-only and reports switched off, the other two on
        self.assertFalse(page.checked("read_only"))
        self.assertFalse(page.checked("allow_report"))
        self.assertTrue(page.checked("allow_report_email"))
        self.assertTrue(page.checked("allow_raw_json"))
        self.assertTrue(page.checked("no_expiry"))
        self.assertEqual(page.value("_cfg_mtime"), opened)
        # the page is still the stored token's: its title and its address
        self.assertIn("<title>Token: CI", r.text)
        self.assertEqual(self.path.read_text(), before)

    def test_an_empty_server_selection_comes_back_empty_not_as_all(self):
        r = self.client().post("/tokens/ci", data=self._typed(allowed_servers="", ip_allowlist=""))
        page = self.refused(r, "Pick at least one Zabbix server")
        self.assertEqual(page.value("allowed_servers"), "")
        self.assertIn("document.getElementById('allowed-servers-input').value || '').split(',')", r.text,
                      "the chips start from nothing, not from every server")
        self.assertIn("document.getElementById('allowed-servers-input').value || '*').split(',')",
                      self.client().get("/tokens/ci").text)
        self.assertEqual(page.value("name"), "CI renamed")

    def test_a_typed_expiry_comes_back(self):
        data = self._typed(ip_allowlist="", expires_at="2001-01-01")
        del data["no_expiry"]
        page = self.refused(self.client().post("/tokens/ci", data=data), "is in the past")
        self.assertEqual(page.value("expires_at"), "2001-01-01")
        self.assertFalse(page.checked("no_expiry"))

    def test_the_corrected_form_saves(self):
        client = self.client()
        page = self.refused(client.post("/tokens/ci", data=self._typed()), "not-an-ip")
        r = client.post("/tokens/ci", data=self._typed(_cfg_mtime=page.value("_cfg_mtime"), ip_allowlist="10.0.0.1"))
        self.assertEqual(r.status_code, 303)
        self.assertIn("Token updated", self.flash(r))
        stored = self.doc()["tokens"]["ci"]
        self.assertEqual(stored["name"], "CI renamed")
        self.assertEqual(list(stored["scopes"]), ["monitoring", "alerts"])
        self.assertEqual(list(stored["allowed_servers"]), ["a", "b"])
        self.assertIs(bool(stored["read_only"]), False)
        self.assertEqual(stored["timezone"], "Europe/Prague")

    def test_a_refusal_that_is_not_about_the_input_stays_a_redirect(self):
        r = self.client().post("/tokens/ci", data=self._typed(_cfg_mtime="1"))
        self.assertEqual(r.status_code, 303)
        self.assertIn("Another admin saved", self.flash(r))
        r = self.client("oper", "viewer").post("/tokens/ci", data=self._typed())
        self.assertEqual(r.status_code, 303)


# 1b --------------------------------------------------------------------------

class TestARefusedServerSaveKeepsTheForm(_Case):

    def _typed(self, **over) -> dict:
        data = {"_cfg_mtime": self.mtime(), "name": "a", "url": "https://new.example.com",
                "api_token": "TYPED-api-token-1", "verify_ssl": "on", "request_timeout": "120",
                "user_token": "off", "timezone": "Not/AZone", "frontend_username": "grapher",
                "frontend_password": "TYPED-frontend-pw-1"}
        data.update(over)
        return data

    def test_the_page_comes_back_with_what_was_typed_and_without_the_secrets(self):
        before, opened = self.path.read_text(), self.mtime()
        r = self.client().post("/servers/a/edit", data=self._typed())
        page = self.refused(r, "Time zone is invalid")
        self.assertEqual(page.value("name"), "a")
        self.assertEqual(page.value("url"), "https://new.example.com")
        self.assertEqual(page.value("request_timeout"), "120")
        self.assertEqual(page.value("timezone"), "Not/AZone")
        self.assertEqual(page.value("frontend_username"), "grapher")
        self.assertEqual(page.selected["user_token"], ["off"])
        self.assertFalse(page.checked("read_only"), "it was unticked in the form")
        self.assertTrue(page.checked("verify_ssl"))
        self.assertFalse(page.checked("legacy_auth"))
        self.assertEqual(page.value("_cfg_mtime"), opened)
        # the secrets: empty fields, the usual placeholder, and a word about it
        self.assertNotIn("TYPED-api-token-1", r.text)
        self.assertNotIn("TYPED-frontend-pw-1", r.text)
        self.assertEqual(page.value("api_token"), "")
        self.assertEqual(page.inputs["api_token"][0]["placeholder"], "Leave empty to keep current")
        self.assertEqual(page.value("frontend_password"), "")
        self.assertTrue(any("API token and the frontend password you typed were not kept" in a for a in page.alerts),
                        page.alerts)
        # the connection test still compares with what is saved, not with what was typed
        self.assertIn('url: "https://zabbix.example.com"', r.text)
        self.assertEqual(self.path.read_text(), before)

    def test_a_typed_name_and_legacy_fields_come_back(self):
        r = self.client().post("/servers/a/edit", data=self._typed(
            name="b", timezone="", api_token="", frontend_password="", legacy_auth="on", username="zbx",
            password="TYPED-legacy-pw-1"))
        page = self.refused(r, "A server named 'b' already exists.")
        self.assertEqual(page.value("name"), "b")
        self.assertTrue(page.checked("legacy_auth"))
        self.assertEqual(page.value("username"), "zbx")
        self.assertEqual(page.value("password"), "")
        self.assertNotIn("TYPED-legacy-pw-1", r.text)
        self.assertTrue(any("The password you typed was not kept" in a for a in page.alerts), page.alerts)
        # the page is still the one of server "a"
        self.assertIn('action="/servers/a/edit"', r.text)

    def test_the_corrected_form_saves(self):
        client = self.client()
        page = self.refused(client.post("/servers/a/edit", data=self._typed()), "Time zone is invalid")
        r = client.post("/servers/a/edit", data=self._typed(_cfg_mtime=page.value("_cfg_mtime"), timezone="Europe/Prague"))
        self.assertEqual(r.status_code, 303)
        self.assertIn("Server 'a' updated", self.flash(r))
        stored = self.doc()["zabbix"]["a"]
        self.assertEqual(stored["url"], "https://new.example.com")
        self.assertEqual(stored["api_token"], "TYPED-api-token-1")
        self.assertIs(bool(stored["read_only"]), False)
        self.assertEqual(stored["request_timeout"], 120)
        self.assertEqual(stored["timezone"], "Europe/Prague")

    def test_the_global_switch_and_a_concurrent_edit_stay_redirects(self):
        r = self.client().post("/servers/a/edit", data=self._typed(timezone="", user_token="allowed"))
        self.assertEqual(r.status_code, 303)
        self.assertIn("switched off for this MCP server as a whole", self.flash(r))
        r = self.client().post("/servers/a/edit", data=self._typed(_cfg_mtime="1"))
        self.assertEqual(r.status_code, 303)
        self.assertIn("Another admin saved", self.flash(r))


# 1c --------------------------------------------------------------------------

class TestARefusedSettingsSaveKeepsTheSection(_Case):

    def _server(self, **over) -> dict:
        # compact_output and usage_stats are left out: both toggles switched off
        data = {"_cfg_mtime": self.mtime(), "host": "127.0.0.1", "port": "8081", "transport": "sse",
                "log_level": "debug", "log_file": "", "response_max_chars": "60000",
                "health_check_interval": "120", "health_check_timeout": "10", "usage_retention_days": "30",
                "audit_tool_calls": "writes", "timezone": "Nope/Zone", "public_url": ""}
        data.update(over)
        return data

    def test_the_submitted_section_holds_what_was_typed_the_others_what_is_stored(self):
        before, opened = self.path.read_text(), self.mtime()
        r = self.client().post("/settings/server", data=self._server())
        page = self.refused(r, "Time zone is invalid")
        self.assertEqual(page.by_id["set-server-port"]["value"], "8081")
        self.assertEqual(page.by_id["set-server-response-max-chars"]["value"], "60000")
        self.assertEqual(page.by_id["set-server-health-check-interval"]["value"], "120")
        self.assertEqual(page.by_id["set-server-timezone"]["value"], "Nope/Zone")
        self.assertEqual(page.selected["transport"], ["sse"])
        self.assertEqual(page.selected["log_level"], ["debug"])
        self.assertFalse(page.by_id["set-server-compact-output"]["checked"])
        self.assertFalse(page.by_id["set-server-usage-stats"]["checked"])
        # another section: as stored (the portal's own port, a toggle that is on by default)
        self.assertEqual(page.by_id["set-admin-port"]["value"], "9090")
        self.assertTrue(page.by_id["set-tools-register-write-tools"]["checked"])
        self.assertEqual(page.by_id["set-report-email-smtp-host"]["value"], "")
        # the hint of the TLS section names the port that is stored, not the typed one
        self.assertIn("Applies to both MCP (:8080)", r.text)
        self.assertEqual({field["value"] for field in page.inputs["_cfg_mtime"]}, {opened})
        self.assertEqual(self.path.read_text(), before)

    def test_the_corrected_section_saves(self):
        client = self.client()
        self.refused(client.post("/settings/server", data=self._server()), "Time zone is invalid")
        r = client.post("/settings/server", data=self._server(timezone="Europe/Prague"))
        self.assertEqual(r.status_code, 303)
        self.assertIn("Settings saved", self.flash(r))
        stored = self.doc()["server"]
        self.assertEqual(stored["port"], 8081)
        self.assertEqual(stored["log_level"], "debug")
        self.assertIs(bool(stored["compact_output"]), False)
        self.assertEqual(stored["timezone"], "Europe/Prague")

    def test_a_typed_smtp_password_is_not_written_back(self):
        before = self.path.read_text()
        r = self.client().post("/settings/report_email", data={
            "_cfg_mtime": self.mtime(), "enabled": "on", "smtp_host": "smtp.typed.example", "smtp_port": "2525",
            "smtp_user": "mailer", "smtp_password": "TYPED-smtp-pw-1", "from_address": "not an address",
            "use_ssl": "on", "timeout": "45", "allowed_recipients": "ops@example.com, *@typed.example"})
        page = self.refused(r, "From address 'not an address' is not an e-mail address")
        self.assertNotIn("TYPED-smtp-pw-1", r.text)
        self.assertEqual(page.by_id["set-report-email-smtp-password"].get("value", ""), "")
        self.assertEqual(page.by_id["set-report-email-smtp-password"]["placeholder"], "(none)")
        self.assertTrue(any("The SMTP password you typed was not kept" in a for a in page.alerts), page.alerts)
        self.assertEqual(page.by_id["set-report-email-smtp-host"]["value"], "smtp.typed.example")
        self.assertEqual(page.by_id["set-report-email-smtp-port"]["value"], "2525")
        self.assertEqual(page.by_id["set-report-email-smtp-user"]["value"], "mailer")
        self.assertEqual(page.by_id["set-report-email-from-address"]["value"], "not an address")
        self.assertEqual(page.by_id["set-report-email-timeout"]["value"], "45")
        self.assertEqual(page.by_id["set-report-email-allowed-recipients"]["value"], "ops@example.com, *@typed.example")
        self.assertTrue(page.by_id["set-report-email-enabled"]["checked"])
        self.assertTrue(page.by_id["set-report-email-use-ssl"]["checked"])
        self.assertFalse(page.by_id["set-report-email-use-starttls"]["checked"])
        self.assertFalse(page.by_id["set-report-email-verify-tls"]["checked"])
        # the [server] section is the stored one
        self.assertEqual(page.by_id["set-server-port"]["value"], "8080")
        self.assertEqual(self.path.read_text(), before)

    def test_a_typed_ai_key_is_not_written_back(self):
        r = self.client().post("/settings/admin_ai", data={
            "enabled": "on", "provider": "ollama", "model": "llama3", "api_base": "http://localhost:11434",
            "api_key": "TYPED-ai-key-1", "timeout": "1", "max_tokens": "8000"})
        page = self.refused(r, "Value for 'timeout' is out of range")
        self.assertNotIn("TYPED-ai-key-1", r.text)
        self.assertTrue(any("The API key you typed was not kept" in a for a in page.alerts), page.alerts)
        self.assertEqual(page.selected["provider"], ["ollama"])
        self.assertEqual(page.by_id["set-admin-ai-model"]["value"], "llama3")
        self.assertEqual(page.by_id["set-admin-ai-timeout"]["value"], "1")
        # the mail section has a "timeout" too: it shows its own stored value
        self.assertEqual(page.by_id["set-report-email-timeout"]["value"], "30")
        self.assertNotIn("ai", self.doc().get("admin", {}))

    def test_the_lists_and_the_tool_bubbles_come_back(self):
        r = self.client().post("/settings/tls_access", data={
            "_cfg_mtime": self.mtime(), "tls_cert_file": "", "tls_key_file": "",
            "cors_origins": "https://ok.example.com, nonsense", "allowed_hosts": "10.0.0.0/8",
            "allowed_origins": "", "additional_hosts": "", "allowed_import_dirs": "", "rate_limit": "150"})
        page = self.refused(r, "CORS origin 'nonsense' must start with")
        self.assertEqual(page.textareas["cors_origins"], "https://ok.example.com, nonsense")
        self.assertEqual(page.textareas["allowed_hosts"], "10.0.0.0/8")
        self.assertEqual(page.by_id["set-tls-access-rate-limit"]["value"], "150")
        self.assertNotIn("TLS Enabled", r.text)
        r = self.client().post("/settings/tools", data={
            "_cfg_mtime": self.mtime(), "disabled_tools": "alerts,no_such_tool", "tools": "",
            "register_write_tools": "true"})
        page = self.refused(r, "'no_such_tool' is not a known tool or tool group.")
        self.assertEqual(page.by_id["disabled-tools-input"]["value"], "alerts,no_such_tool")
        self.assertTrue(page.by_id["set-tools-register-write-tools"]["checked"])
        self.assertFalse(page.by_id["set-tools-strip-write-params"]["checked"])

    def test_the_baseline_of_the_form_is_kept_so_a_later_change_is_still_noticed(self):
        client = self.client()
        opened = self.mtime()
        page = self.refused(client.post("/settings/server", data=self._server()), "Time zone is invalid")
        # somebody else saves in the meantime
        os.utime(self.path, ns=(int(opened) + 5_000_000_000, int(opened) + 5_000_000_000))
        self.assertNotEqual(self.mtime(), opened)
        r = client.post("/settings/server", data=self._server(
            _cfg_mtime=page.inputs["_cfg_mtime"][0]["value"], timezone="Europe/Prague"))
        self.assertEqual(r.status_code, 303)
        self.assertIn("Another admin saved settings", self.flash(r))

    def test_an_operator_gets_the_page_back_for_the_section_of_the_role(self):
        r = self.client("oper", "operator").post("/settings/server", data=self._server())
        self.assertEqual(r.status_code, 303, "not the operator's section: a refusal by role, as before")


# 1d --------------------------------------------------------------------------

class TestARefusedUserSaveKeepsTheForm(_Case):

    def test_the_role_and_the_baseline_come_back_the_password_does_not(self):
        before, opened = self.path.read_text(), self.mtime()
        r = self.client().post("/users/oper", data={
            "_cfg_mtime": opened, "username": "oper", "role": "viewer", "timezone": "Nope/Zone",
            "password": "Typed-Password-147", "confirm_password": "Typed-Password-147"})
        page = self.refused(r, "Time zone is invalid")
        self.assertEqual(page.selected["role"], ["viewer"])
        self.assertEqual(page.value("timezone"), "Nope/Zone")
        self.assertEqual(page.value("_cfg_mtime"), opened)
        self.assertNotIn("Typed-Password-147", r.text)
        self.assertTrue(any("The password you typed was not kept" in a for a in page.alerts), page.alerts)
        self.assertEqual(self.path.read_text(), before)
        r = self.client().post("/users/oper", data={
            "_cfg_mtime": page.value("_cfg_mtime"), "username": "oper", "role": "viewer", "timezone": "Europe/Prague"})
        self.assertEqual(r.status_code, 303)
        self.assertIn("User updated", self.flash(r))
        self.assertEqual(self.doc()["admin"]["users"]["oper"]["role"], "viewer")


# 1e --------------------------------------------------------------------------

class TestARefusedOAuthClientSaveKeepsTheForm(_Case):

    def test_the_hardening_form(self):
        before = self.path.read_text()
        client = self.client()
        r = client.post("/oauth-clients/c1/settings", data={
            "allowed_ips": "203.0.113.10\n10.0.0.0/24", "access_token_ttl_seconds": "5",
            "refresh_token_ttl_seconds": "7200"})
        page = self.refused(r, "Access-token TTL must be an integer between 60 and 2592000")
        self.assertEqual(page.textareas["allowed_ips"], "203.0.113.10\n10.0.0.0/24")
        self.assertEqual(page.value("access_token_ttl_seconds"), "5")
        self.assertEqual(page.value("refresh_token_ttl_seconds"), "7200")
        # the other form of the page: the stored scope
        self.assertEqual([f["value"] for f in page.inputs["scope"] if f["checked"]], ["monitoring"])
        self.assertEqual(self.path.read_text(), before)
        r = client.post("/oauth-clients/c1/settings", data={
            "allowed_ips": "203.0.113.10\n10.0.0.0/24", "access_token_ttl_seconds": "600",
            "refresh_token_ttl_seconds": "7200"})
        self.assertEqual(r.status_code, 303)
        self.assertIn("Client settings updated", self.flash(r))
        self.assertEqual(self.doc()["oauth_clients"]["c1"]["access_token_ttl_seconds"], 600)

    def test_the_scope_form(self):
        before = self.path.read_text()
        r = self.client("oper", "operator").post("/oauth-clients/c1/scope", data={"scope": ["alerts", "users"]})
        page = self.refused(r, "cannot hand out users")
        self.assertEqual([f["value"] for f in page.inputs["scope"] if f["checked"]], ["alerts", "users"])
        self.assertEqual(self.path.read_text(), before)
        r = self.client().post("/oauth-clients/c1/scope", data={})
        page = self.refused(r, "Pick at least one scope")
        self.assertEqual([f["value"] for f in page.inputs["scope"] if f["checked"]], [])
        r = self.client("oper", "operator").post("/oauth-clients/c1/scope", data={"scope": ["alerts"]})
        self.assertEqual(r.status_code, 303)
        self.assertEqual(self.doc()["oauth_clients"]["c1"]["scope"], "alerts")


# 1f --------------------------------------------------------------------------

class TestSomebodyElseSavedAfterTheRefusal(_Case):
    """The page that came back carries the _cfg_mtime the form was opened
    with: a save by somebody else in the meantime is still noticed."""

    def _other_save(self, opened: str) -> None:
        os.utime(self.path, ns=(int(opened) + 5_000_000_000, int(opened) + 5_000_000_000))
        self.assertNotEqual(self.mtime(), opened)

    def _case(self, url: str, refused_with: dict, error: str, corrected: dict) -> None:
        client, opened, before = self.client(), self.mtime(), self.path.read_text()
        page = self.refused(client.post(url, data={"_cfg_mtime": opened, **refused_with}), error)
        self.assertEqual(page.value("_cfg_mtime"), opened)
        self._other_save(opened)
        r = client.post(url, data={**refused_with, **corrected, "_cfg_mtime": page.value("_cfg_mtime")})
        self.assertEqual(r.status_code, 303)
        self.assertIn("Another admin saved", self.flash(r))
        self.assertEqual(self.path.read_text(), before)

    def test_the_token_page(self):
        self._case("/tokens/ci", {"name": "CI", "scopes": "monitoring", "allowed_servers": "a",
                                  "read_only": "1", "timezone": "Nope/Zone", "no_expiry": "1"},
                   "Time zone is invalid", {"timezone": "Europe/Prague"})

    def test_the_server_page(self):
        self._case("/servers/a/edit", {"name": "a", "url": "https://zabbix.example.com", "read_only": "on",
                                       "verify_ssl": "on", "request_timeout": "300", "user_token": "off",
                                       "timezone": "Nope/Zone"},
                   "Time zone is invalid", {"timezone": "Europe/Prague"})

    def test_the_user_page(self):
        self._case("/users/oper", {"username": "oper", "role": "operator", "timezone": "Nope/Zone"},
                   "Time zone is invalid", {"timezone": "Europe/Prague"})


# 1g --------------------------------------------------------------------------

class TestWhatWasTypedIsWrittenBackEscaped(_Case):
    """Every text field that comes back holds the value as text: markup,
    quotes, a closing </textarea> and a script-string breaker stay data."""

    HOSTILE = '"><script>alert(1)</script></textarea>\';alert(1);// ";alert(1);//'

    def _clean(self, response, expect: dict[str, str] | None = None, textareas=()) -> _Form:
        self.assertEqual(response.status_code, 200, self.flash(response))
        text = response.text
        self.assertNotIn(self.HOSTILE, text)
        self.assertNotIn("<script>alert(1)", text)
        self.assertNotIn("</textarea>';alert(1)", text)
        self.assertNotIn('";alert(1);//', text)
        self.assertNotIn("';alert(1);//", text)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;&lt;/textarea&gt;&#39;;alert(1);// &#34;;alert(1);//", text)
        page = _Form(text)
        for name, field_id in (expect or {}).items():
            got = page.by_id[field_id].get("value") if field_id else page.value(name)
            self.assertEqual(got, self.HOSTILE, name)
        for name in textareas:
            self.assertEqual(page.textareas[name], self.HOSTILE, name)
        return page

    def test_the_token_page(self):
        h = self.HOSTILE
        for bad in ({"timezone": h}, {"ip_allowlist": h}, {"expires_at": h}, {"allowed_servers": h}):
            data = {"name": h, "scopes": h, "allowed_servers": "a", "timezone": h, "ip_allowlist": "",
                    "expires_at": "", **bad}
            page = self._clean(self.client().post("/tokens/ci", data=data))
            self.assertEqual(page.value("name"), h)
            self.assertEqual(page.value("scopes"), h)
            self.assertEqual(page.value("timezone"), h)
            for name, value in bad.items():
                self.assertEqual(page.textareas[name] if name == "ip_allowlist" else page.value(name),
                                 value if name != "allowed_servers" else h)

    def test_the_server_page(self):
        h = self.HOSTILE
        fields = {"name": h, "url": h, "username": h, "request_timeout": h, "timezone": h, "frontend_username": h,
                  "user_token": h, "api_token": "", "legacy_auth": "on", "password": ""}
        self._clean(self.client().post("/servers/a/edit", data=fields),
                    {"name": "", "url": "", "username": "", "request_timeout": "", "timezone": "",
                     "frontend_username": ""})
        # a valid name, so that the refusal is a later one
        self._clean(self.client().post("/servers/a/edit", data={**fields, "name": "a"}), {"url": "", "timezone": ""})

    def test_every_settings_section(self):
        from zabbix_mcp.admin.views import settings as views_settings
        h = self.HOSTILE
        for section, cfg in views_settings.SECTION_CONFIG.items():
            if section == "reporting":
                continue        # two free texts, nothing to refuse
            text_keys = [k for k in cfg["allowed_keys"]
                         if k not in views_settings.BOOL_KEYS and k not in views_settings.SECRET_KEEP_EMPTY]
            with self.subTest(section=section):
                r = self.client().post(f"/settings/{section}", data={key: h for key in text_keys})
                page = self._clean(r)
                names = views_settings._TEMPLATE_KEYS.get(section, {})
                form = [f for f in re.findall(r'<form method="post" action="/settings/([a-z_]+)">(.*?)</form>', r.text, re.S)
                        if f[0] == section][0][1]
                fields = _Form(form)
                for key in text_keys:
                    if key in fields.textareas:
                        self.assertEqual(fields.textareas[key], h, key)
                    elif key in fields.inputs:
                        self.assertEqual(fields.value(key), h, key)
                    else:
                        self.assertIn(key, fields.selected, key)      # a select: nothing typed is shown

    def test_the_user_page(self):
        r = self.client().post("/users/oper", data={"username": "oper", "role": self.HOSTILE, "timezone": self.HOSTILE})
        page = self._clean(r, {"timezone": ""})
        self.assertEqual(page.selected["role"], ["operator"], "a role that does not exist: the stored one")

    def test_the_oauth_client_page(self):
        h = self.HOSTILE
        r = self.client().post("/oauth-clients/c1/settings", data={
            "allowed_ips": h, "access_token_ttl_seconds": h, "refresh_token_ttl_seconds": h})
        self._clean(r, {"access_token_ttl_seconds": "", "refresh_token_ttl_seconds": ""}, textareas=["allowed_ips"])
        r = self.client("oper", "operator").post("/oauth-clients/c1/scope", data={"scope": [h]})
        self._clean(r)


# 1h --------------------------------------------------------------------------

class TestARefusedFormIsUnsavedFromTheStart(_Case):
    """The leave guard compares a form with what it held when the page was
    loaded; a page that came back from a refusal was loaded with what was
    typed. Its form says so (data-dirty), and the three guards read it."""

    def _marked(self, text: str, form_start: str) -> bool:
        tag = text[text.index(form_start):]
        return 'data-dirty="1"' in tag[:tag.index(">")]

    def test_the_form_is_marked_after_a_refusal_and_not_before(self):
        client = self.client()
        cases = (
            ("/tokens/ci", "/tokens/ci", {"name": "CI", "allowed_servers": "a", "timezone": "Nope/Zone"},
             '<form method="post" action="/tokens/ci"'),
            ("/servers/a/edit", "/servers/a/edit", {"name": "a", "url": "https://x.example.com", "timezone": "Nope/Zone"},
             '<form method="post" action="/servers/a/edit"'),
            ("/users/oper", "/users/oper", {"username": "oper", "role": "viewer", "timezone": "Nope/Zone"},
             '<form method="post" action="/users/oper"'),
            ("/oauth-clients/c1", "/oauth-clients/c1/settings", {"access_token_ttl_seconds": "5"},
             '<form method="post" action="/oauth-clients/c1/settings"'),
        )
        for get, post, data, form_start in cases:
            with self.subTest(page=get):
                self.assertFalse(self._marked(client.get(get).text, form_start))
                r = client.post(post, data=data)
                self.assertEqual(r.status_code, 200)
                self.assertTrue(self._marked(r.text, form_start))
        # the other form of the OAuth client page was not submitted: not marked
        r = client.post("/oauth-clients/c1/settings", data={"access_token_ttl_seconds": "5"})
        self.assertFalse(self._marked(r.text, '<form method="post" action="/oauth-clients/c1/scope"'))

    def test_settings_marks_the_submitted_section_from_script(self):
        client = self.client()
        self.assertNotIn("setAttribute('data-dirty'", client.get("/settings").text)
        r = client.post("/settings/admin", data={"port": "99999"})
        self.assertEqual(r.status_code, 200)
        self.assertIn("form[action=\"/settings/' + \"admin\" + '\"]", r.text)
        self.assertIn("form.setAttribute('data-dirty', '1')", r.text)

    def test_the_guards_read_the_mark(self):
        client = self.client()
        self.assertIn('form.hasAttribute("data-dirty") || state(form) !== initial[i]', client.get("/").text)
        self.assertIn("form.hasAttribute('data-dirty') || state(form) !== initial[i]", client.get("/settings").text)
        self.assertIn("state() === initial && !form.hasAttribute('data-dirty')", client.get("/tokens/ci").text)


# 2 ---------------------------------------------------------------------------

@unittest.skipUnless(hasattr(time, "tzset"), "the zone of the process cannot be set here")
class TestThePagesNameTheZoneOfTheirTimes(_Case):
    """Every time on the three pages is the local time of the process, and the
    label next to them is that zone. Run in a zone that is neither UTC nor a
    whole hour, so a UTC time under a local label could not pass."""

    ZONE, LABEL, OFFSET = "Asia/Kolkata", "server time, UTC+05:30 (IST)", timedelta(hours=5, minutes=30)

    def setUp(self):
        super().setUp()
        self._tz = os.environ.get("TZ")
        os.environ["TZ"] = self.ZONE
        time.tzset()

    def tearDown(self):
        if self._tz is None:
            os.environ.pop("TZ", None)
        else:
            os.environ["TZ"] = self._tz
        time.tzset()
        super().tearDown()

    def shown(self, epoch: float, fmt: str = "%Y-%m-%d %H:%M:%S") -> str:
        """*epoch* in the zone the label names, worked out from UTC."""
        return (datetime(1970, 1, 1) + timedelta(seconds=int(epoch)) + self.OFFSET).strftime(fmt)

    def _zone(self, name: str) -> None:
        os.environ["TZ"] = name
        time.tzset()

    def test_the_label_is_built_from_the_zone_of_the_process(self):
        from zabbix_mcp.admin.views.audit import server_tz_label
        self.assertEqual(server_tz_label(), self.LABEL)          # half an hour, no summer time
        self._zone("UTC")
        self.assertEqual(server_tz_label(), "server time, UTC")

    def test_a_zone_with_summer_time_says_that_the_offset_is_the_current_one(self):
        from zabbix_mcp.admin.views import audit
        winter, summer = 1767268800, 1782907200                  # 2026-01-01, 2026-07-01
        self._zone("Europe/Prague")
        with mock.patch("time.time", return_value=winter):
            self.assertEqual(audit.server_tz_label(), "server time, currently UTC+01:00 (CET)")
        with mock.patch("time.time", return_value=summer):
            self.assertEqual(audit.server_tz_label(), "server time, currently UTC+02:00 (CEST)")
        self._zone("America/St_Johns")
        self.assertEqual(audit.server_tz_label(winter), "server time, currently UTC-03:30 (NST)")
        self.assertEqual(audit.server_tz_label(summer), "server time, currently UTC-02:30 (NDT)")
        # GMT in winter is not "UTC": the rows of the summer are an hour off
        self._zone("Europe/London")
        self.assertEqual(audit.server_tz_label(winter), "server time, currently UTC+00:00 (GMT)")

    def test_a_zone_without_an_abbreviation_is_its_offset_only(self):
        from zabbix_mcp.admin.views.audit import server_tz_label
        self._zone("Asia/Dubai")
        if not time.strftime("%Z")[:1] in "+-":
            self.skipTest("this system has a name for the zone")
        self.assertEqual(server_tz_label(), "server time, UTC+04:00")
        self._zone("America/Sao_Paulo")                          # no summer time since 2019
        self.assertEqual(server_tz_label(1782907200), "server time, UTC-03:00")

    def test_the_audit_log(self):
        from zabbix_mcp.admin.audit_writer import write_audit
        before = time.time()
        write_audit("token_create", user="boss", target_type="token", target_id="zone-test", ip="127.0.0.1")
        after = time.time()
        r = self.client().get("/audit")
        self.assertEqual(r.status_code, 200)
        self.assertIn("Times are <strong id=\"audit-server-tz\">" + self.LABEL + "</strong>.", r.text)
        self.assertEqual(r.text.count(self.LABEL), 1, "once for the table, not on every row")
        stamps = re.findall(r'<td class="text-sm text-muted" style="white-space:nowrap;">([^<]+)</td>', r.text)
        self.assertEqual(len(stamps), 1)
        self.assertIn(stamps[0], {self.shown(before), self.shown(after), self.shown((before + after) / 2)})

    def test_the_dashboard(self):
        from zabbix_mcp import health
        from zabbix_mcp.admin.audit_writer import write_audit
        checked, last_ok = 1780000000, 1779990000
        self.admin.health_monitor = SimpleNamespace(
            interval=60, timeout=10, last_run_at=checked,
            known=lambda: [health.ServerHealth(name="a", status=health.OK, checked_at=checked, last_ok_at=last_ok)])
        before = time.time()
        write_audit("token_create", user="boss", target_type="token", target_id="zone-test", ip="127.0.0.1")
        r = self.client().get("/")
        self.assertEqual(r.status_code, 200)
        text = html.unescape(r.text)
        # the health card: the times are local, and it says which zone that is
        self.assertIn("last run " + self.shown(checked), text)
        self.assertIn(self.shown(last_ok), text)
        self.assertRegex(text, r"last run [\d: -]+\. Times are <strong>" + re.escape(self.LABEL))
        # Recent Activity
        self.assertIn("Latest activity, <strong>" + self.LABEL, text)
        self.assertTrue(self.shown(before) in text or self.shown(before + 1) in text)

    def test_the_usage_page(self):
        from zabbix_mcp.usage import UsageStats
        stats = UsageStats(None)
        called = time.time() - 120
        stats.record("ci", "CI", "token", "host_get", True, 0.05, now=called)
        object.__setattr__(self.admin.config, "_usage", stats)
        r = self.client().get("/usage")
        self.assertEqual(r.status_code, 200)
        text = html.unescape(r.text)
        self.assertIn("Times are <strong>" + self.LABEL, text)
        self.assertEqual(text.count(self.LABEL), 1)
        # "Latest requests" and the "last used" of the token: the local time of the call
        self.assertGreaterEqual(text.count(self.shown(called)), 2)


if __name__ == "__main__":
    unittest.main()


class TestAScopeIsAScopeName(unittest.TestCase):

    def test_only_names_pass(self):
        from zabbix_mcp.admin.views.tokens import _not_scope_names
        self.assertEqual(_not_scope_names(["*", "monitoring", "host", "data_collection"]), [])
        self.assertEqual(_not_scope_names(["monitoring", "<script>alert(1)</script>"]), ["<script>alert(1)</script>"])
        self.assertTrue(_not_scope_names(["Host"]))
        self.assertTrue(_not_scope_names(["a b"]))
        self.assertTrue(_not_scope_names([""]))
