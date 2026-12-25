"""The portal says what happened (v1.46): a refusal has a reason, a failed
save is not shown as saved, a page that does not exist is named, an export
follows the filters. In process, through the whole middleware chain."""

from __future__ import annotations

import json
import os
import sys
import tempfile
import unittest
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
[admin.users.guest]
password_hash = "{h}"
role = "viewer"
[zabbix.a]
url = "https://zabbix.example.com"
api_token = "t"
'''


class _Case(unittest.TestCase):

    def setUp(self):
        from starlette.testclient import TestClient
        from zabbix_mcp.admin import audit_writer
        from zabbix_mcp.admin.app import AdminApp
        from zabbix_mcp.admin.views import templates as views_templates
        from zabbix_mcp.config import load_config
        from zabbix_mcp.reporting import engine
        from zabbix_mcp.token_store import TokenStore
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        self.path = self.dir / "config.toml"
        self.path.write_text(_CFG.format(h=_password_hash("Portal-feedback-146!")))
        self.custom = self.dir / "templates"
        self.custom.mkdir()
        self._patches = [
            mock.patch.object(views_templates, "CUSTOM_TEMPLATE_DIR", self.custom),
            mock.patch.object(engine, "CUSTOM_TEMPLATE_DIR", self.custom),
            mock.patch.object(audit_writer, "AUDIT_LOG_PATH", self.dir / "audit.log"),
        ]
        for patch in self._patches:
            patch.start()
        config = load_config(str(self.path))
        manager = SimpleNamespace(server_names=["a"], skipped_servers={}, _versions={},
                                  get_server_config=lambda name: config.zabbix_servers[name],
                                  get_version=lambda name: "7.0.0")
        self.admin = AdminApp(config=config, config_path=str(self.path), client_manager=manager,
                              token_store=TokenStore(), oauth_provider=None)
        self.TestClient = TestClient

    def tearDown(self):
        for patch in self._patches:
            patch.stop()
        self.tmp.cleanup()

    def client(self, user: str, role: str):
        token = self.admin.sessions.create_session(user, role, "testclient")
        client = self.TestClient(self.admin.app, follow_redirects=False)
        client.cookies.set("admin_session", token)
        client.headers["X-CSRF-Token"] = self.admin.sessions.validate_session(token).csrf_token
        return client

    @staticmethod
    def flash(response) -> str:
        return unquote(response.cookies.get("_flash", "").strip('"')).replace("\\054", ",")


class TestARefusalHasAReason(_Case):

    def test_an_operator_who_adds_a_server_is_told_why_not(self):
        before = self.path.read_text()
        r = self.client("oper", "operator").post("/servers/create", data={"name": "x", "url": "https://z", "api_token": "t"})
        self.assertEqual((r.status_code, r.headers["location"]), (303, "/servers"))
        text = self.flash(r)
        self.assertIn("needs an admin account", text)
        self.assertIn("'oper'", text)
        self.assertIn("operator", text)
        self.assertEqual(r.cookies.get("_flash_type"), "danger")
        self.assertEqual(self.path.read_text(), before)

    def test_the_same_for_every_kind_of_page(self):
        operator, viewer = self.client("oper", "operator"), self.client("guest", "viewer")
        for client, path, need in (
            (operator, "/servers/a/edit", "an admin"),
            (operator, "/servers/a/delete", "an admin"),
            (operator, "/users/create", "an admin"),
            (operator, "/settings/server", "an admin"),
            (viewer, "/settings/reporting", "an operator"),
            (viewer, "/templates/create", "an operator"),
            (viewer, "/tokens/create", "an operator"),
        ):
            r = client.post(path, data={"x": "1"})
            self.assertEqual(r.status_code, 303, path)
            self.assertIn(f"needs {need} account", self.flash(r), path)

    def test_without_a_session_it_is_the_sign_in_page(self):
        client = self.TestClient(self.admin.app, follow_redirects=False)
        r = client.get("/templates/create")
        self.assertEqual((r.status_code, r.headers["location"]), (303, "/login"))


class TestAPageThatDoesNotExist(_Case):

    def test_is_named_on_the_dashboard(self):
        r = self.client("boss", "admin").get("/setings", headers={"Accept": "text/html"})   # a navigation
        self.assertEqual((r.status_code, r.headers["location"]), (303, "/"))
        self.assertIn("no page at /setings", self.flash(r))

    def test_a_long_message_is_cut_not_dropped(self):
        r = self.admin.flash_redirect("/", "x" * 900, "danger")
        cookie = [h for h in r.raw_headers if h[0] == b"set-cookie" and h[1].startswith(b"_flash=")][0][1]
        self.assertLessEqual(len(cookie.split(b";")[0]), 520)
        self.assertIn(b"...", cookie)


class TestSavingAReportTemplate(_Case):

    def _create(self, client, name="mine", html="<h1>{{ company }}</h1>"):
        return client.post("/templates/create", data={"name": name, "display_name": "Mine", "description": "d",
                                                      "html_content": html})

    def test_created_and_saved_are_said(self):
        client = self.client("boss", "admin")
        r = self._create(client)
        self.assertEqual((r.status_code, r.headers["location"]), (303, "/templates"))
        self.assertIn("created", self.flash(r))
        self.assertTrue((self.custom / "mine.html").exists())
        r = client.post("/templates/mine", data={"display_name": "Mine 2", "description": "d", "html_content": "<p>ok</p>"})
        self.assertEqual(r.status_code, 303)
        self.assertEqual(self.flash(r), "Template saved.")
        self.assertEqual((self.custom / "mine.html").read_text(), "<p>ok</p>")

    def test_a_refused_save_comes_back_as_the_same_template_with_what_was_typed(self):
        client = self.client("boss", "admin")
        self._create(client)
        r = client.post("/templates/mine", data={"display_name": "Renamed", "description": "d",
                                                 "html_content": "<p>{% if %}</p>"})
        self.assertEqual(r.status_code, 200)
        page = r.text
        self.assertIn("Edit: Renamed", page)                      # not "New Template"
        self.assertNotIn('action="/templates/create"', page)
        self.assertIn("{% if %}", page.replace("&#37;", "%").replace("&#123;", "{").replace("&#125;", "}")
                      .replace("&lt;", "<").replace("&gt;", ">"))
        self.assertEqual((self.custom / "mine.html").read_text(), "<h1>{{ company }}</h1>", "the file is untouched")

    def test_a_file_that_cannot_be_written_is_not_shown_as_saved(self):
        client = self.client("boss", "admin")
        self._create(client)
        target = self.custom / "mine.html"
        os.chmod(target, 0o400)
        os.chmod(self.custom, 0o500)
        try:
            if os.access(target, os.W_OK):
                self.skipTest("running as a user no file is read-only for")
            r = client.post("/templates/mine", data={"display_name": "Mine", "description": "d", "html_content": "<p>new</p>"})
            self.assertEqual(r.status_code, 200)
            self.assertIn("Not saved", r.text)
            self.assertIn("new", r.text)
        finally:
            os.chmod(self.custom, 0o700)
            os.chmod(target, 0o600)


class TestTheAuditExportFollowsTheFilters(_Case):

    def test_the_export_holds_the_rows_the_page_shows(self):
        rows = [("2026-12-01 10:00:00", "login_success", "boss"), ("2026-12-02 10:00:00", "tool_call", "writer"),
                ("2026-12-03 10:00:00", "tool_call", "other")]
        (self.dir / "audit.log").write_text("".join(
            json.dumps({"timestamp": t, "action": a, "user": u, "target_type": "", "target_id": "", "details": {}, "ip": ""}) + "\n"
            for t, a, u in rows))
        client = self.client("boss", "admin")
        everything = client.get("/audit/export").text.strip().splitlines()
        self.assertEqual(len(everything), 4)
        only = client.get("/audit/export?action=tool_call&sort=user&order=asc").text.strip().splitlines()
        self.assertEqual(len(only), 3)
        self.assertIn('"other"', only[1])
        self.assertIn('"writer"', only[2])
        self.assertEqual(len(client.get("/audit/export?search=boss").text.strip().splitlines()), 2)
        self.assertEqual(len(client.get("/audit/export?date_from=2026-12-03").text.strip().splitlines()), 2)


if __name__ == "__main__":
    unittest.main()


class TestAFlashMessageInAnyAlphabet(_Case):

    def test_characters_outside_latin_1_do_not_break_the_redirect(self):
        text = "Soubor „příliš žluťoučký.pem“ nelze nahrát …"
        r = self.admin.flash_redirect("/settings", text, "danger")          # raised UnicodeEncodeError
        client = self.client("boss", "admin")
        cookie = [h[1] for h in r.raw_headers if h[0] == b"set-cookie" and h[1].startswith(b"_flash=")][0]
        client.cookies.set("_flash", cookie.split(b";")[0].split(b"=", 1)[1].decode())
        client.cookies.set("_flash_type", "danger")
        client.cookies.set("_flash_sig", [h[1] for h in r.raw_headers if h[1].startswith(b"_flash_sig=")][0]
                           .split(b";")[0].split(b"=", 1)[1].decode())
        page = client.get("/settings")
        self.assertEqual(page.status_code, 200)
        self.assertIn("žluťoučký.pem", page.text)

    def test_an_address_with_such_characters_that_does_not_exist(self):
        r = self.client("boss", "admin").get("/nastavení", headers={"Accept": "text/html"})
        self.assertEqual(r.status_code, 303)
        self.assertIn("no page at", self.flash(r))


class TestWhatAnOperatorMayHandOut(_Case):

    def test_the_scope_cap_of_the_role_reaches_the_token_pages(self):
        from zabbix_mcp.admin.views.tokens import _role_scope_cap
        self.assertEqual(_role_scope_cap("admin"), ["*"])
        cap = _role_scope_cap("operator")
        self.assertIn("monitoring", cap)
        self.assertNotIn("*", cap)
        self.assertNotIn("administration", cap)
        self.assertNotIn("users", cap)

    def test_a_token_above_the_role_is_not_manageable(self):
        from zabbix_mcp.admin.views.tokens import _beyond_role
        self.assertEqual(_beyond_role("admin", ["*"]), [])
        self.assertTrue(_beyond_role("operator", ["*"]))
        self.assertTrue(_beyond_role("operator", ["users"]))
        self.assertEqual(_beyond_role("operator", ["monitoring"]), [])


class TestTheWizardAddresses(unittest.TestCase):

    def test_oauth_addresses_are_built_from_the_root_not_from_the_mcp_path(self):
        from zabbix_mcp.admin.views.wizard import _render_snippet
        from zabbix_mcp.admin.wizard_clients import CLIENTS
        seen = 0
        for client_id, meta in CLIENTS.items():
            if not meta.get("oauth_template"):
                continue
            text = _render_snippet(meta, server_key="zabbix", transport="http",
                                   url="https://mcp.example.com/mcp", token="", auth_mode="oauth")
            self.assertNotIn("/mcp/.well-known", text, client_id)
            self.assertNotIn("/mcp/authorize", text, client_id)
            self.assertNotIn("/mcp/token", text, client_id)
            if ".well-known" in text:
                self.assertIn("https://mcp.example.com/.well-known/oauth-authorization-server", text, client_id)
                seen += 1
        self.assertGreaterEqual(seen, 1)

    def test_the_bearer_snippet_still_names_the_mcp_address(self):
        from zabbix_mcp.admin.views.wizard import _render_snippet
        from zabbix_mcp.admin.wizard_clients import CLIENTS
        meta = next(iter(CLIENTS.values()))
        text = _render_snippet(meta, server_key="zabbix", transport="http",
                               url="https://mcp.example.com/mcp", token="T", auth_mode="bearer")
        self.assertIn("https://mcp.example.com/mcp", text)


class TestTheTokenListOffersOnlyWhatWorks(_Case):

    def setUp(self):
        super().setUp()
        import hashlib
        text = self.path.read_text()
        for name, scopes in (("wide", '["*"]'), ("narrow", '["monitoring"]')):
            digest = hashlib.sha256(name.encode()).hexdigest()
            text += (f'\n[tokens.{name}]\nname = "{name}"\ntoken_hash = "sha256:{digest}"\n'
                     f'scopes = {scopes}\nread_only = true\nallowed_servers = ["*"]\n')
        self.path.write_text(text)
        from zabbix_mcp.config import tomllib
        with open(self.path, "rb") as f:
            self.admin.token_store.load_from_config(tomllib.load(f).get("tokens", {}))

    def test_an_operator_gets_the_actions_on_the_token_within_the_role_only(self):
        tokens = self.admin.token_store.list_tokens()
        if {t.id for t in tokens} != {"wide", "narrow"}:
            self.skipTest("this token store is not loaded from a config in the unit run")
        page = self.client("oper", "operator").get("/tokens").text
        self.assertIn('action="/tokens/narrow/revoke"', page)
        self.assertNotIn('action="/tokens/wide/revoke"', page)
        admin_page = self.client("boss", "admin").get("/tokens").text
        self.assertIn('action="/tokens/wide/revoke"', admin_page)
