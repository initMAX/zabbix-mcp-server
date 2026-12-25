"""Portal fixes found by the browser pass and the review before v1.46.

A save that crashed on a split [admin] table, an OAuth public URL that left
config.toml unloadable, a token for "no server" stored as every server,
uploads judged by their extension, empty and same-named report templates,
a javascript: redirect URI, a revoke that counted nothing, settings that took
nonsense, a CSRF refusal shown as JSON, a flash set by a favicon request, a
flash cookie too large for a browser, a date range ignored without a word.
In process, through the whole middleware chain.
"""

from __future__ import annotations

import asyncio
import difflib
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

# [admin.users.*] is NOT directly after [admin]: tomlkit then hands out an
# OutOfOrderTableProxy for [admin]. The comments must survive every save.
_CFG = '''# the portal test configuration
[server]
transport = "http"
host = "127.0.0.1"
port = 8080  # the MCP port
[admin]
enabled = true
port = 9090
[zabbix.a]
url = "https://zabbix.example.com"
api_token = "t"  # a comment that must stay
[admin.users.boss]
password_hash = "{h}"
role = "admin"
[admin.users.oper]
password_hash = "{h}"
role = "operator"
'''

_HTML = {"Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"}


class _Case(unittest.TestCase):

    def setUp(self):
        from starlette.testclient import TestClient
        from zabbix_mcp.admin import audit_writer
        from zabbix_mcp.admin.app import AdminApp
        from zabbix_mcp.admin.views import templates as views_templates
        from zabbix_mcp.admin.views import uploads as views_uploads
        from zabbix_mcp.config import load_config
        from zabbix_mcp.reporting import engine
        from zabbix_mcp.token_store import TokenStore
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        self.path = self.dir / "config.toml"
        self.path.write_text(_CFG.format(h=_password_hash("Portal-fixes-146b!")))
        self.custom = self.dir / "templates"
        self.custom.mkdir()
        self.assets = self.dir / "assets"
        self.tls = self.dir / "tls"
        self.audit = self.dir / "audit.log"
        self._patches = [
            mock.patch.object(views_templates, "CUSTOM_TEMPLATE_DIR", self.custom),
            mock.patch.object(engine, "CUSTOM_TEMPLATE_DIR", self.custom),
            mock.patch.object(views_uploads, "ASSETS_DIR", self.assets),
            mock.patch.object(views_uploads, "TLS_DIR", self.tls),
            mock.patch.object(audit_writer, "AUDIT_LOG_PATH", self.audit),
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

    def client(self, user: str = "boss", role: str = "admin"):
        token = self.admin.sessions.create_session(user, role, "testclient")
        client = self.TestClient(self.admin.app, follow_redirects=False)
        client.cookies.set("admin_session", token)
        client.headers["X-CSRF-Token"] = self.admin.sessions.validate_session(token).csrf_token
        return client

    @staticmethod
    def flash(response) -> str:
        return unquote(response.cookies.get("_flash", "").strip('"')).replace("\\054", ",")

    def audit_rows(self) -> list[dict]:
        if not self.audit.exists():
            return []
        return [json.loads(line) for line in self.audit.read_text().splitlines() if line.strip()]

    def loads(self) -> None:
        """The file on disk is one the server starts from."""
        from zabbix_mcp.admin.config_writer import config_problem
        self.assertIsNone(config_problem(self.path.read_text()))


# 1 ---------------------------------------------------------------------------

class TestSavingTheAiSectionWhenAdminIsSplit(_Case):

    def test_the_section_is_created_and_nothing_else_changes(self):
        import tomlkit
        self.assertNotIn("Table", type(tomlkit.parse(self.path.read_text())["admin"]).__name__.replace(
            "OutOfOrderTableProxy", ""), "the fixture must give the out-of-order proxy")
        before = self.path.read_text()
        r = self.client().post("/settings/admin_ai", data={
            "enabled": "on", "provider": "ollama", "model": "llama3", "api_base": "http://localhost:11434",
            "api_key": "", "timeout": "180", "max_tokens": "8000"})
        self.assertEqual(r.status_code, 303)
        self.assertNotIn("Failed to save", self.flash(r))
        self.assertIn("Settings saved", self.flash(r))
        after = self.path.read_text()
        diff = [line for line in difflib.unified_diff(before.splitlines(), after.splitlines(), lineterm="", n=0)
                if line[:1] in "+-" and not line.startswith(("+++", "---"))]
        self.assertEqual([line for line in diff if line.startswith("-")], [], "no line of the file is lost")
        added = sorted(line[1:].strip() for line in diff if line[1:].strip())
        self.assertEqual(added, sorted([
            "[admin.ai]", "enabled = true", 'provider = "ollama"', 'model = "llama3"',
            'api_base = "http://localhost:11434"', "timeout = 180", "max_tokens = 8000"]))
        self.assertIn("# a comment that must stay", after)
        doc = tomlkit.parse(after)
        self.assertEqual(doc["admin"]["ai"]["provider"], "ollama")
        self.assertEqual(set(doc["admin"]["users"]), {"boss", "oper"})
        self.loads()

    def test_a_second_save_changes_only_its_key(self):
        client = self.client()
        data = {"enabled": "on", "provider": "ollama", "model": "llama3", "timeout": "180", "max_tokens": "8000"}
        client.post("/settings/admin_ai", data=data)
        first = self.path.read_text()
        r = client.post("/settings/admin_ai", data={**data, "model": "mistral"})
        self.assertIn("Settings saved", self.flash(r))
        self.assertEqual(self.path.read_text(), first.replace('model = "llama3"', 'model = "mistral"'))

    def test_a_section_directly_under_the_document_still_works(self):
        r = self.client().post("/settings/report_delivery", data={"link_ttl": "600", "link_max_reports": "5",
                                                                  "download_urls": "on"})
        self.assertIn("Settings saved", self.flash(r))
        self.assertIn("[reporting]", self.path.read_text())
        self.loads()


# 2 ---------------------------------------------------------------------------

class TestOAuthEnableTakesOnlyABareUrl(_Case):

    def test_what_is_wrong_is_said_and_nothing_is_written(self):
        client = self.client()
        before = self.path.read_text()
        for url, word in (
            ("https://mcp.example.com/path?x=1", "path"),
            ("https://mcp.example.com/path", "path"),
            ("https://mcp.example.com?x=1", "query"),
            ("https://mcp.example.com/?x=1", "query"),
            ("https://mcp.example.com#top", "fragment"),
            ("https://user:pw@mcp.example.com", "user name"),
            ("ftp://mcp.example.com", "https://"),
            ("mcp.example.com", "https://"),
            ("https://mcp.example.com:port", "valid URL"),
        ):
            r = client.post("/oauth-clients/enable", data={"public_url": url})
            self.assertEqual((r.status_code, r.headers["location"]), (303, "/oauth-clients"), url)
            self.assertIn(word, self.flash(r), url)
            self.assertNotIn("switched on", self.flash(r), url)
            self.assertEqual(r.cookies.get("_flash_type"), "danger", url)
            self.assertEqual(self.path.read_text(), before, url)

    def test_a_bare_url_is_saved_and_the_file_loads(self):
        r = self.client().post("/oauth-clients/enable", data={"public_url": "https://mcp.example.com:8443/",
                                                              "dynamic_registration_enabled": "on"})
        self.assertIn("switched on", self.flash(r))
        import tomlkit
        doc = tomlkit.parse(self.path.read_text())
        self.assertEqual(doc["server"]["public_url"], "https://mcp.example.com:8443")
        self.assertIs(doc["oauth"]["enabled"], True)
        self.loads()

    def test_a_config_that_would_not_load_is_not_written(self):
        from zabbix_mcp.admin import config_writer
        before = self.path.read_text()
        with mock.patch.object(config_writer, "config_problem",
                               side_effect=lambda text: "it is broken" if "[oauth]" in text else None):
            r = self.client().post("/oauth-clients/enable", data={"public_url": "https://mcp.example.com"})
        self.assertIn("Not saved", self.flash(r))
        self.assertIn("it is broken", self.flash(r))
        self.assertEqual(self.path.read_text(), before)


# 3 ---------------------------------------------------------------------------

class TestATokenForNoServer(_Case):

    _FORM = {"name": "Fresh", "scopes": "monitoring", "ip_allowlist": "", "expires_at": "", "timezone": ""}

    def _stored(self, token_id: str = "fresh"):
        import tomlkit
        return tomlkit.parse(self.path.read_text()).get("tokens", {}).get(token_id)

    def test_create_without_a_server_is_refused(self):
        client = self.client()
        for form in ({**self._FORM, "allowed_servers": ""}, {**self._FORM, "allowed_servers": " , "}, self._FORM):
            r = client.post("/tokens/create", data=form)
            self.assertEqual(r.status_code, 200)
            self.assertIn("Pick at least one Zabbix server, or choose All servers", r.text)
            self.assertIsNone(self._stored())

    def test_create_stores_what_was_sent(self):
        client = self.client()
        r = client.post("/tokens/create", data={**self._FORM, "allowed_servers": "a"})
        self.assertNotIn("Pick at least one", r.text)
        self.assertEqual(list(self._stored()["allowed_servers"]), ["a"])
        r = client.post("/tokens/create", data={**self._FORM, "name": "Wide", "allowed_servers": "*"})
        self.assertNotIn("Pick at least one", r.text)
        self.assertEqual(list(self._stored("wide")["allowed_servers"]), ["*"])

    def _with_token(self, servers: str):
        import hashlib
        digest = hashlib.sha256(b"x").hexdigest()
        self.path.write_text(self.path.read_text() + (
            f'\n[tokens.fresh]\nname = "Fresh"\ntoken_hash = "sha256:{digest}"\n'
            f'scopes = ["monitoring"]\nread_only = true\nallowed_servers = {servers}\n'))
        from zabbix_mcp.config import tomllib
        with open(self.path, "rb") as f:
            self.admin.token_store.load_from_config(tomllib.load(f).get("tokens", {}))
        if self.admin.token_store.get_token("fresh") is None:
            self.skipTest("this token store is not loaded from a config in the unit run")

    def test_edit_without_a_server_is_refused_and_the_list_stays(self):
        self._with_token('["a"]')
        before = self.path.read_text()
        r = self.client().post("/tokens/fresh", data={"name": "Fresh", "scopes": "monitoring", "allowed_servers": ""})
        # since 1.46.1 the page itself comes back, with the error and what was typed
        self.assertEqual(r.status_code, 200)
        self.assertIn('class="toast toast-danger"', r.text)
        self.assertIn("Pick at least one Zabbix server, or choose All servers", r.text)
        self.assertEqual(self.path.read_text(), before)

    def test_edit_keeps_a_star_that_is_sent_and_narrows_when_asked(self):
        self._with_token('["*"]')
        client = self.client()
        r = client.post("/tokens/fresh", data={"name": "Fresh", "scopes": "monitoring", "allowed_servers": "*"})
        self.assertNotIn("Pick at least one", self.flash(r))
        self.assertEqual(list(self._stored()["allowed_servers"]), ["*"])
        r = client.post("/tokens/fresh", data={"name": "Fresh", "scopes": "monitoring", "allowed_servers": "a"})
        self.assertNotIn("Pick at least one", self.flash(r))
        self.assertEqual(list(self._stored()["allowed_servers"]), ["a"])


# 4 ---------------------------------------------------------------------------

_PNG = b"\x89PNG\r\n\x1a\n" + b"\x00" * 32
_JPEG = b"\xff\xd8\xff\xe0" + b"\x00" * 32
_SVG = b'<?xml version="1.0"?>\n<svg xmlns="http://www.w3.org/2000/svg" width="4" height="4"><rect width="4" height="4"/></svg>'
_CERT = b"-----BEGIN CERTIFICATE-----\nMIIBszCCAVmgAwIBAgIUOQ==\n-----END CERTIFICATE-----\n"
_KEY = b"-----BEGIN PRIVATE KEY-----\nMIGHAgEAMBMGByqGSM49AgEG\n-----END PRIVATE KEY-----\n"


class TestAnUploadIsWhatItsNameSays(_Case):

    def _upload(self, kind: str, name: str, content: bytes):
        return self.client().post(f"/settings/upload/{kind}", files={"file": (name, content, "application/octet-stream")})

    def _refused(self, kind: str, name: str, content: bytes, word: str):
        before = self.path.read_text()
        r = self._upload(kind, name, content)
        self.assertEqual(r.status_code, 303, name)
        self.assertEqual(r.cookies.get("_flash_type"), "danger", name)
        self.assertIn(word, self.flash(r), name)
        self.assertEqual(self.path.read_text(), before, name)
        row = self.audit_rows()[-1]
        self.assertEqual(row["action"], "upload_rejected", name)
        self.assertEqual(row["details"]["reason"], "invalid_content", name)

    def test_a_logo_that_is_not_the_image(self):
        self._refused("logo", "logo.png", b"just some text, renamed", "not a PNG")
        self._refused("logo", "logo.png", _JPEG, "not a PNG")
        self._refused("logo", "logo.jpg", _PNG, "not a JPEG")
        self._refused("logo", "logo.jpeg", b"GIF89a....", "not a JPEG")
        self.assertFalse(self.assets.exists() and any(self.assets.iterdir()))

    def test_an_svg_with_active_content(self):
        svg = b'<svg xmlns="http://www.w3.org/2000/svg">%s</svg>'
        for body, word in (
            (b"<script>alert(1)</script>", "<script>"),
            (b"<SCRIPT href='x'/>", "<script>"),
            (b"<foreignObject><p>x</p></foreignObject>", "<foreignObject>"),
            (b'<rect ONLOAD="alert(1)"/>', "event handler"),
            (b'<rect &#x6f;nclick="alert(1)"/>', "event handler"),
            (b'<a href="JavaScript:alert(1)"><rect/></a>', "javascript:"),
            (b'<a href="java&#115;cript:alert(1)"><rect/></a>', "javascript:"),
        ):
            self._refused("logo", "logo.svg", svg % body, word)
        self._refused("logo", "logo.svg", b'<!DOCTYPE svg [<!ENTITY x "y">]><svg xmlns="http://www.w3.org/2000/svg"/>',
                      "DOCTYPE")
        self._refused("logo", "logo.svg", b"<html><body/></html>", "root element")
        self._refused("logo", "logo.svg", b"<svg><rect></svg>", "not a valid SVG")
        self._refused("logo", "logo.svg", b"not xml at all", "not a valid SVG")
        self.assertFalse(self.assets.exists() and any(self.assets.iterdir()))

    def test_real_images_are_stored(self):
        for name, content in (("logo.png", _PNG), ("photo.JPG", _JPEG), ("mark.svg", _SVG)):
            r = self._upload("logo", name, content)
            self.assertIn("Logo uploaded", self.flash(r), name)
            self.assertTrue((self.assets / name).exists(), name)
        self.assertIn("mark.svg", self.path.read_text())

    def test_the_size_limit_stays(self):
        from zabbix_mcp.admin.views import uploads
        r = self._upload("logo", "logo.png", _PNG + b"\x00" * uploads.MAX_LOGO_SIZE)
        self.assertIn("too large", self.flash(r))
        self.assertEqual(self.audit_rows()[-1]["details"]["reason"], "file_too_large")

    def test_a_certificate_field_takes_a_certificate_only(self):
        self._refused("tls_cert", "cert.pem", b"garbage, not PEM", "not a PEM certificate")
        self._refused("tls_cert", "cert.pem", _KEY, "private key")
        self._refused("tls_cert", "cert.pem", _CERT + _KEY, "private key")
        self.assertFalse((self.tls / "cert.pem").exists())
        r = self._upload("tls_cert", "site.crt", _CERT + _CERT)
        # stored, and waiting for its key: a certificate alone is not a config the server loads
        self.assertIn("certificate is stored", self.flash(r))
        self.assertEqual((self.tls / "cert.pem").read_bytes(), _CERT + _CERT)
        self.assertNotIn("tls_cert_file", self.path.read_text())
        r = self._upload("tls_key", "site.key", _KEY)
        self.assertIn("TLS private key uploaded", self.flash(r))
        text = self.path.read_text()
        self.assertIn("tls_cert_file", text)
        self.assertIn("tls_key_file", text)

    def test_a_key_field_takes_a_usable_key_only(self):
        self._refused("tls_key", "key.pem", b"garbage, not PEM", "not a PEM private key")
        self._refused("tls_key", "key.pem", _CERT, "not a PEM private key")
        self._refused("tls_key", "key.pem", _KEY.replace(b"PRIVATE KEY", b"ENCRYPTED PRIVATE KEY"), "passphrase")
        self._refused("tls_key", "key.pem", b"-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\n"
                      b"DEK-Info: AES-256-CBC,00\n\nAAAA\n-----END RSA PRIVATE KEY-----\n", "passphrase")
        self.assertFalse((self.tls / "key.pem").exists())
        for kind in (b"PRIVATE KEY", b"RSA PRIVATE KEY", b"EC PRIVATE KEY"):
            r = self._upload("tls_key", "site.key", _KEY.replace(b"PRIVATE KEY", kind))
            # no certificate is configured in this test: the key is stored and waits for it
            self.assertIn("private key is stored", self.flash(r), kind)
            self.assertNotIn("tls_key_file", self.path.read_text(), "a key alone is not written to config.toml")
        self.assertEqual(os.stat(self.tls / "key.pem").st_mode & 0o777, 0o600)


# 5 ---------------------------------------------------------------------------

class TestAReportTemplateHasContentAndItsOwnName(_Case):

    def _create(self, client, name="mine", display="Mine", html="<h1>{{ company }}</h1>"):
        return client.post("/templates/create", data={"name": name, "display_name": display, "description": "d",
                                                      "html_content": html})

    def test_an_empty_template_is_not_created(self):
        client = self.client()
        for html in ("", "   \n\t  "):
            r = self._create(client, html=html)
            self.assertEqual(r.status_code, 200)
            self.assertIn("The template is empty", r.text)
            self.assertFalse((self.custom / "mine.html").exists())
            self.assertNotIn("report_templates", self.path.read_text())

    def test_an_empty_template_is_not_saved_over_a_good_one(self):
        client = self.client()
        self.assertEqual(self._create(client).status_code, 303)
        r = client.post("/templates/mine", data={"display_name": "Mine", "description": "d", "html_content": "  \n "})
        self.assertEqual(r.status_code, 200)
        self.assertIn("The template is empty", r.text)
        self.assertIn("Edit: Mine", r.text)
        self.assertEqual((self.custom / "mine.html").read_text(), "<h1>{{ company }}</h1>")

    def test_a_name_that_is_taken_is_refused_on_create(self):
        client = self.client()
        self.assertEqual(self._create(client).status_code, 303)
        for display in ("Mine", "  mINE "):
            r = self._create(client, name="second", display=display)
            self.assertEqual(r.status_code, 200, display)
            self.assertIn("already used by another template", r.text, display)
        for display in ("Availability", "capacity host"):
            r = self._create(client, name="second", display=display)
            self.assertEqual(r.status_code, 200, display)
            self.assertIn("already used by the built-in template", r.text, display)
        self.assertFalse((self.custom / "second.html").exists())
        self.assertNotIn("report_templates.second", self.path.read_text())
        self.assertEqual(self._create(client, name="second", display="Second").status_code, 303)

    def test_a_rename_to_a_taken_name_is_refused(self):
        client = self.client()
        self._create(client)
        self._create(client, name="second", display="Second")
        before = self.path.read_text()
        for display, kind in (("mine", "another template"), ("BACKUP", "the built-in template")):
            r = client.post("/templates/second", data={"display_name": display, "description": "d",
                                                       "html_content": "<p>new</p>"})
            self.assertEqual(r.status_code, 200, display)
            self.assertIn(f"already used by {kind}", r.text, display)
            self.assertEqual((self.custom / "second.html").read_text(), "<h1>{{ company }}</h1>")
            self.assertEqual(self.path.read_text(), before)

    def test_a_save_under_its_own_name_and_a_free_rename_work(self):
        client = self.client()
        self._create(client)
        r = client.post("/templates/mine", data={"display_name": "Mine", "description": "d", "html_content": "<p>1</p>"})
        self.assertEqual((r.status_code, self.flash(r)), (303, "Template saved."))
        r = client.post("/templates/mine", data={"display_name": "Mine too", "description": "d",
                                                 "html_content": "<p>2</p>"})
        self.assertEqual((r.status_code, self.flash(r)), (303, "Template saved."))
        self.assertIn('display_name = "Mine too"', self.path.read_text())


# 6 ---------------------------------------------------------------------------

class TestRedirectUrisAtRegistration(unittest.TestCase):

    def _provider(self):
        from zabbix_mcp.oauth_provider import ZmcpOAuthProvider
        return ZmcpOAuthProvider(public_url="https://mcp.example.com", token_store=None)

    @staticmethod
    def _client(*uris: str):
        from mcp.shared.auth import OAuthClientInformationFull
        import uuid
        return OAuthClientInformationFull(client_id=str(uuid.uuid4()), redirect_uris=list(uris), client_name="t",
                                          token_endpoint_auth_method="none")

    def test_schemes_a_browser_runs_are_refused(self):
        from mcp.server.auth.provider import RegistrationError
        for uri in ("javascript:alert(1)", "JavaScript:alert(1)", "data:text/html,<script>1</script>",
                    "vbscript:msgbox(1)", "file:///etc/passwd", "blob:https://a.example/1", "about:blank"):
            provider = self._provider()
            client = self._client("https://ok.example.com/cb", uri)
            with mock.patch("zabbix_mcp.admin.audit_writer.write_audit"):
                with self.assertRaises(RegistrationError, msg=uri) as caught:
                    asyncio.run(provider.register_client(client))
            self.assertEqual(caught.exception.error, "invalid_redirect_uri", uri)
            self.assertEqual(provider._clients, {}, uri)

    def test_the_javascript_scheme_reaches_our_check(self):
        # the case from the report: the SDK's model takes it, so it is ours to refuse
        from mcp.server.auth.provider import RegistrationError
        provider = self._provider()
        with mock.patch("zabbix_mcp.admin.audit_writer.write_audit"):
            with self.assertRaises(RegistrationError) as caught:
                asyncio.run(provider.register_client(self._client("javascript:alert(1)")))
        self.assertEqual(caught.exception.error, "invalid_redirect_uri")
        self.assertIn("javascript", caught.exception.error_description)

    def test_native_apps_and_loopback_keep_working(self):
        uris = ("cursor://anysphere.cursor-mcp/oauth/callback", "vscode://vendor.ext/cb", "claude://oauth/cb",
                "com.example.app:/cb", "http://localhost:33418/callback", "http://127.0.0.1:6274/oauth/callback",
                "http://[::1]:8000/cb", "https://chatgpt.com/connector_platform_oauth_redirect")
        provider = self._provider()
        with mock.patch("zabbix_mcp.admin.audit_writer.write_audit"):
            for uri in uris:
                asyncio.run(provider.register_client(self._client(uri)))
        self.assertEqual(len(provider._clients), len(uris))

    def test_the_check_itself(self):
        from zabbix_mcp.oauth_provider import _redirect_uri_problem
        for uri in ("http:///cb", "https:/cb", "/relative/cb", "no-scheme"):
            self.assertIsNotNone(_redirect_uri_problem(uri), uri)
        for uri in ("https://a.example/cb?x=1", "http://localhost/cb", "com.example.app:/cb"):
            self.assertIsNone(_redirect_uri_problem(uri), uri)


# 7 ---------------------------------------------------------------------------

class TestRevokeSaysHowManyTokensWent(_Case):

    def setUp(self):
        super().setUp()
        from mcp.server.auth.provider import AccessToken, RefreshToken
        from mcp.shared.auth import OAuthClientInformationFull
        from zabbix_mcp.admin import config_writer
        from zabbix_mcp.config import tomllib
        from zabbix_mcp.oauth_provider import ZmcpOAuthProvider
        self.path.write_text(self.path.read_text() + (
            '\n[oauth_clients.c1]\nclient_name = "One"\nredirect_uris = ["https://one.example.com/cb"]\n'
            '\n[oauth_clients.c2]\nclient_name = "Two"\nredirect_uris = ["https://two.example.com/cb"]\n'))

        def _load():
            with open(self.path, "rb") as f:
                section = tomllib.load(f).get("oauth_clients", {})
            return {cid: OAuthClientInformationFull(client_id=cid, redirect_uris=body["redirect_uris"],
                                                    client_name=body.get("client_name"))
                    for cid, body in section.items()}

        self.provider = ZmcpOAuthProvider(public_url="https://mcp.example.com", token_store=None,
                                          registered_clients_loader=_load)
        for cid, n in (("c1", 2), ("c2", 1)):
            for i in range(n):
                self.provider._access_tokens[f"at-{cid}-{i}"] = AccessToken(token=f"at-{cid}-{i}", client_id=cid, scopes=["*"])
                self.provider._access_to_refresh[f"at-{cid}-{i}"] = f"rt-{cid}-{i}"
            self.provider._refresh_tokens[f"rt-{cid}-0"] = RefreshToken(token=f"rt-{cid}-0", client_id=cid, scopes=["*"])
        self.admin.oauth_provider = self.provider
        # as the running server does: every save of config.toml reloads the clients
        config_writer.on_config_written(self.path, lambda: self.provider.reload_clients())
        self.addCleanup(config_writer.on_config_written, self.path, None)

    def test_the_real_numbers_are_in_the_message_and_in_the_audit_row(self):
        r = self.client().post("/oauth-clients/c1/revoke")
        self.assertEqual((r.status_code, r.headers["location"]), (303, "/oauth-clients"))
        self.assertIn("2 access token(s) and 1 refresh token(s) invalidated", self.flash(r))
        row = [row for row in self.audit_rows() if row["action"] == "oauth_client.revoke"][-1]
        self.assertEqual(row["details"], {"access_tokens": 2, "refresh_tokens": 1})
        self.assertEqual(sorted(self.provider._access_tokens), ["at-c2-0"])
        self.assertEqual(sorted(self.provider._refresh_tokens), ["rt-c2-0"])
        self.assertEqual(sorted(self.provider._clients), ["c2"])
        self.assertNotIn("oauth_clients.c1", self.path.read_text())

    def test_without_a_reload_after_the_save_too(self):
        from zabbix_mcp.admin import config_writer
        config_writer.on_config_written(self.path, None)
        r = self.client().post("/oauth-clients/c2/revoke")
        self.assertIn("1 access token(s) and 1 refresh token(s) invalidated", self.flash(r))
        self.assertEqual(sorted(self.provider._refresh_tokens), ["rt-c1-0"])


# 8 ---------------------------------------------------------------------------

class TestSettingsRefuseNonsense(_Case):

    _MAIL = {"smtp_host": "smtp.example.com", "smtp_port": "587", "from_address": "zabbix-mcp@example.com",
             "use_starttls": "on", "verify_tls": "on", "timeout": "30",
             "allowed_recipients": "ops@example.com, *@example.com"}

    def _refused(self, section: str, data: dict, *words: str):
        before = self.path.read_text()
        r = self.client().post(f"/settings/{section}", data=data)
        # since 1.46.1 the page itself comes back, with the error and what was typed
        self.assertEqual(r.status_code, 200, self.flash(r))
        import html as _html
        toast = _html.unescape(r.text.split('class="toast toast-danger"', 1)[1].split("</div>", 1)[0])
        for word in words:
            self.assertIn(word, toast)
        self.assertEqual(self.path.read_text(), before)

    def test_a_log_file_in_a_directory_that_is_not_there(self):
        base = {"host": "127.0.0.1", "port": "8080", "transport": "http"}
        self._refused("server", {**base, "log_file": str(self.dir / "nope" / "server.log")}, "Log file", "nope")
        (self.dir / "plain").write_text("a file")
        self._refused("server", {**base, "log_file": str(self.dir / "plain" / "server.log")}, "Log file")
        r = self.client().post("/settings/server", data={**base, "log_file": str(self.dir / "server.log")})
        self.assertIn("Settings saved", self.flash(r))
        self.assertIn("server.log", self.path.read_text())

    def test_a_sender_that_is_not_an_address(self):
        for bad in ("nope", "@example.com", "a@@example.com", "a@b@example.com"):   # "a@b" is a relay by a single label
            self._refused("report_email", {**self._MAIL, "from_address": bad}, "From address", bad)
        self._refused("report_email", {**self._MAIL, "from_address": ""}, "From address")

    def test_a_recipient_that_is_not_an_address(self):
        self._refused("report_email", {**self._MAIL, "allowed_recipients": "ops@example.com, not-an-address"},
                      "Allowed recipients", "not-an-address")
        self._refused("report_email", {**self._MAIL, "allowed_recipients": "@example.com"}, "Allowed recipients")

    def test_starttls_and_ssl_together_are_saved_ssl_is_what_is_used(self):
        # the form ticks STARTTLS by default: refusing the pair made a file with
        # use_ssl = true impossible to save untouched
        r = self.client("boss", "admin").post("/settings/report_email", data={**self._MAIL, "use_ssl": "on"})
        self.assertNotIn("not both", self.flash(r))

    def test_a_relay_named_by_a_single_label_is_an_address(self):
        from zabbix_mcp.admin.views.settings import _looks_like_address
        for good in ("zabbix@mailhost", "ops@example.com", "*@example.com", "a@localhost"):
            self.assertTrue(_looks_like_address(good), good)
        for bad in ("nope", "@example.com", "a@", "a@b@c", "a@ex ample.com"):
            self.assertFalse(_looks_like_address(bad), bad)

    def test_what_is_fine_is_saved(self):
        r = self.client().post("/settings/report_email", data={**self._MAIL, "enabled": "on"})
        self.assertIn("Settings saved", self.flash(r))
        import tomlkit
        mail = tomlkit.parse(self.path.read_text())["reporting"]["email"]
        self.assertEqual(mail["from_address"], "zabbix-mcp@example.com")
        self.assertEqual(list(mail["allowed_recipients"]), ["ops@example.com", "*@example.com"])
        self.loads()

    def test_an_empty_sender_without_a_host_and_localhost_are_fine(self):
        client = self.client()
        r = client.post("/settings/report_email", data={"smtp_port": "587", "timeout": "30", "verify_tls": "on"})
        self.assertNotEqual(r.cookies.get("_flash_type"), "danger", self.flash(r))
        ssl_only = {k: v for k, v in self._MAIL.items() if k != "use_starttls"}
        r = client.post("/settings/report_email", data={**ssl_only, "from_address": "root@localhost",
                                                        "use_ssl": "on"})
        self.assertIn("Settings saved", self.flash(r))


# 9 ---------------------------------------------------------------------------

class TestAStaleCsrfToken(_Case):

    def _stale(self):
        client = self.client()
        client.headers["X-CSRF-Token"] = "stale"
        return client

    def test_a_browser_form_gets_a_page(self):
        before = self.path.read_text()
        r = self._stale().post("/settings/server", data={"port": "8081"},
                               headers={**_HTML, "Referer": "http://testserver/settings?tab=server"})
        self.assertEqual(r.status_code, 403)
        self.assertTrue(r.headers["content-type"].startswith("text/html"))
        page = r.text
        self.assertIn('<html lang="en">', page)
        self.assertIn("<title>This form expired", page)
        self.assertIn("<h1>This form expired</h1>", page)
        self.assertIn("Nothing was changed", page)
        self.assertIn('<a href="/settings">Go back and reload the page</a>', page)
        for external in ("<script", "<link", "src=", "http://", "https://"):
            self.assertNotIn(external, page)
        self.assertEqual(self.path.read_text(), before)

    def test_a_missing_token_in_a_form_body_too(self):
        client = self.client()
        del client.headers["X-CSRF-Token"]
        r = client.post("/settings/server", data={"port": "8081", "csrf_token": ""}, headers=_HTML)
        self.assertEqual(r.status_code, 403)
        self.assertIn("This form expired", r.text)
        self.assertIn('<a href="/">Go back', r.text)

    def test_the_link_goes_to_a_path_of_this_portal_only(self):
        for referer, href in (
            ("https://evil.example.com/tokens", "/"),
            ("http://testserver//evil.example.com/x", "/"),
            ("javascript:alert(1)", "/"),
            ("", "/"),
            ("http://testserver/tokens/a\"><script>x</script>", "/tokens/a&quot;&gt;&lt;script&gt;x&lt;/script&gt;"),
            ("http://testserver/tokens/create", "/tokens/create"),
        ):
            headers = {**_HTML, "Referer": referer} if referer else dict(_HTML)
            r = self._stale().post("/tokens/create", data={"name": "x"}, headers=headers)
            self.assertEqual(r.status_code, 403, referer)
            self.assertIn(f'<a href="{href}">Go back', r.text, referer)
            self.assertNotIn("<script", r.text, referer)

    def test_a_script_keeps_the_json(self):
        for headers in ({}, {"Accept": "application/json"}, {"Accept": "text/html, application/json"},
                        {**_HTML, "HX-Request": "true"}, {**_HTML, "X-Requested-With": "XMLHttpRequest"}):
            r = self._stale().post("/settings/server", data={"port": "8081"}, headers=headers)
            self.assertEqual(r.status_code, 403, headers)
            self.assertEqual(r.json()["error"], "csrf_token_invalid", headers)

    def test_the_right_token_still_passes(self):
        r = self.client().post("/settings/admin", data={"port": "9090", "update_check_enabled": "on"}, headers=_HTML)
        self.assertEqual(r.status_code, 303)
        self.assertIn("Settings saved", self.flash(r))


# 10 --------------------------------------------------------------------------

class TestOnlyANavigationSetsTheNoPageFlash(_Case):

    def test_a_subresource_is_a_plain_404(self):
        client = self.client()
        for path, headers in (
            ("/apple-touch-icon.png", {"Accept": "image/avif,image/webp,image/*,*/*;q=0.8"}),
            ("/style.css.map", {"Accept": "*/*"}),
            ("/nope", {}),
            ("/nope", {**_HTML, "HX-Request": "true"}),
        ):
            r = client.get(path, headers=headers)
            self.assertEqual(r.status_code, 404, path)
            self.assertTrue(r.headers["content-type"].startswith("text/plain"), path)
            self.assertEqual(r.text, "Not Found")
            self.assertNotIn("set-cookie", r.headers, path)
            self.assertNotIn("location", r.headers, path)

    def test_a_navigation_is_still_told(self):
        r = self.client().get("/setings", headers=_HTML)
        self.assertEqual((r.status_code, r.headers["location"]), (303, "/"))
        self.assertIn("no page at /setings", self.flash(r))
        r = self.TestClient(self.admin.app, follow_redirects=False).get("/setings", headers=_HTML)
        self.assertEqual((r.status_code, r.headers["location"]), (303, "/login"))

    def test_the_favicon_is_answered(self):
        for client in (self.client(), self.TestClient(self.admin.app, follow_redirects=False)):
            r = client.get("/favicon.ico", headers={"Accept": "image/avif,image/webp,image/*,*/*;q=0.8"})
            self.assertIn(r.status_code, (200, 204))
            self.assertNotIn("set-cookie", r.headers)
            self.assertNotIn("location", r.headers)
            if r.status_code == 200:
                self.assertEqual(r.headers["content-type"], "image/svg+xml")
                self.assertIn(b"<svg", r.content)


# 11 --------------------------------------------------------------------------

class TestAFlashCookieABrowserKeeps(_Case):

    @staticmethod
    def _cookie(response) -> str:
        raw = [h for h in response.raw_headers if h[0] == b"set-cookie" and h[1].startswith(b"_flash=")][0][1]
        return raw.split(b";")[0].split(b"=", 1)[1].decode()

    def test_non_latin_text_is_cut_by_its_encoded_size(self):
        for text in ("Ж" * 500, "žluťoučký kůň " * 40, "日本語" * 160, "\U0001f600" * 480):
            r = self.admin.flash_redirect("/", text, "danger")
            cookie = self._cookie(r)
            self.assertLess(len(cookie), 3000, text[:4])
            shown = unquote(cookie.strip('"'))
            self.assertTrue(shown.endswith("..."), text[:4])
            self.assertTrue(text.startswith(shown[:-3]), "cut on a character boundary")
            self.assertGreater(len(shown), 100, "and not cut more than needed")
            self.assertNotIn("�", shown)

    def test_short_and_latin_messages_are_as_before(self):
        self.assertEqual(unquote(self._cookie(self.admin.flash_redirect("/", "Saved: žluťoučký.pem")).strip('"')),
                         "Saved: žluťoučký.pem")
        shown = unquote(self._cookie(self.admin.flash_redirect("/", "x" * 900)).strip('"'))
        self.assertEqual(shown, "x" * 497 + "...")
        shown = unquote(self._cookie(self.admin.flash_redirect("/", "Ж" * 300)).strip('"'))
        self.assertEqual(shown, "Ж" * 300, "300 two-byte characters fit")

    def test_what_is_written_is_what_the_next_page_shows(self):
        client = self.client()
        written = self.admin.flash_redirect("/", "Ж" * 500, "danger")
        client.cookies.set("_flash", self._cookie(written))
        client.cookies.set("_flash_type", "danger")
        client.cookies.set("_flash_sig", [h[1] for h in written.raw_headers if h[1].startswith(b"_flash_sig=")][0]
                           .split(b";")[0].split(b"=", 1)[1].decode())
        page = client.get("/tokens")
        self.assertEqual(page.status_code, 200)
        self.assertIn("Ж" * 100, page.text)

    def test_a_cookie_larger_than_any_we_write_is_not_shown(self):
        from urllib.parse import quote
        client = self.client()
        client.cookies.set("_flash", quote("\u65e5" * 400, safe=" "))     # 400 characters, 3600 bytes
        page = client.get("/tokens")
        self.assertEqual(page.status_code, 200)
        self.assertNotIn("\u65e5\u65e5\u65e5", page.text)


# 12 --------------------------------------------------------------------------

class TestADateRangeThatIsNotUsed(_Case):

    def _context(self, **query: str) -> dict:
        from zabbix_mcp.admin.views import usage
        return usage._context(self.admin, SimpleNamespace(query_params=query))

    def test_a_reversed_range_is_said_and_the_default_period_is_shown(self):
        ctx = self._context(**{"from": "2026-03-10", "to": "2026-03-01"})
        self.assertIn("after", ctx["range_error"])
        self.assertEqual(ctx["filters"]["period"], "24h")
        self.assertEqual((ctx["filters"]["from"], ctx["filters"]["to"]), ("", ""))

    def test_a_date_that_is_not_one(self):
        for query, word in (({"from": "garbage"}, "'From'"), ({"to": "31.12.2026"}, "'To'"),
                            ({"from": "2026-03-01", "to": "2026-02-30"}, "'To'")):
            ctx = self._context(**query)
            self.assertIn(word, ctx["range_error"], query)
            self.assertIn("not a date", ctx["range_error"], query)
            self.assertEqual(ctx["filters"]["period"], "24h", query)

    def test_a_good_range_and_no_range_have_no_error(self):
        self.assertEqual(self._context()["range_error"], "")
        self.assertEqual(self._context(period="7d")["range_error"], "")
        ctx = self._context(**{"from": "2026-03-01", "to": "2026-03-10"})
        self.assertEqual(ctx["range_error"], "")
        self.assertEqual(ctx["filters"]["period"], "custom")
        ctx = self._context(**{"from": "2026-03-01", "to": "2026-03-01"})
        self.assertEqual((ctx["range_error"], ctx["filters"]["period"]), ("", "custom"))

    def test_the_page_and_the_export_still_answer(self):
        client = self.client()
        for query in ("from=2026-03-10&to=2026-03-01", "from=garbage", "to=x"):
            self.assertEqual(client.get("/usage?" + query).status_code, 200, query)
            self.assertEqual(client.get("/usage/export?" + query).status_code, 200, query)


if __name__ == "__main__":
    unittest.main()


class TestAnSvgWithEntitiesIsStoredIntact(unittest.TestCase):

    def test_the_check_accepts_it_and_nothing_in_it_would_be_rewritten(self):
        from zabbix_mcp.admin.views import uploads
        svg = '<svg xmlns="http://www.w3.org/2000/svg" width="10" height="10"><title>A &amp; B &lt; C</title></svg>'
        self.assertIsNone(uploads._svg_problem(svg.encode()))
        import inspect
        self.assertNotIn("unescape(svg_text)", inspect.getsource(uploads))


class TestSvgChecksDoNotRefuseOrdinaryFiles(unittest.TestCase):

    def test_a_plain_doctype_and_text_that_looks_like_an_attribute_pass(self):
        from zabbix_mcp.admin.views.uploads import _svg_problem
        ok = (b'<?xml version="1.0"?>\n<!DOCTYPE svg PUBLIC "-//W3C//DTD SVG 1.1//EN" '
              b'"http://www.w3.org/Graphics/SVG/1.1/DTD/svg11.dtd">\n'
              b'<svg xmlns="http://www.w3.org/2000/svg"><text>a once = b, onload = c</text></svg>')
        self.assertIsNone(_svg_problem(ok))

    def test_entities_and_real_handlers_are_still_refused(self):
        from zabbix_mcp.admin.views.uploads import _svg_problem
        self.assertIsNotNone(_svg_problem(b'<!DOCTYPE svg [<!ENTITY x "y">]><svg xmlns="http://www.w3.org/2000/svg"/>'))
        self.assertIsNotNone(_svg_problem(b'<svg xmlns="http://www.w3.org/2000/svg" onload="x()"/>'))
        self.assertIsNotNone(_svg_problem(b'<svg xmlns="http://www.w3.org/2000/svg"><g ONCLICK = "x()"/></svg>'))
