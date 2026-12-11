"""The client wizard: snippets and captions that did not match what the server does.

a. LibreChat with two or more Zabbix servers that take a caller's token: the
   snippet sent the token without a server name, which the server refuses
b. the generic client with OAuth: the page said the snippet carries
   X-Zabbix-Token, the snippet had no such line
c. the curl quick test promised HTTP 405; the server answers 400 (Streamable
   HTTP, no session yet) or 200 with an open stream (SSE)
d. "Use OAuth" in step 2, then a client without OAuth or the Bearer badge: a
   snippet and a curl test without the Authorization header
e. config.example.toml: the size of the catalog without the write tools
"""

from __future__ import annotations

import html
import os
import re
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from zabbix_mcp.admin.wizard_clients import CLIENTS  # noqa: E402
from zabbix_mcp.token_store import (  # noqa: E402
    TokenStore, current_zabbix_tokens, parse_zabbix_token_header,
)

_CFG = """[server]
transport = "http"
host = "127.0.0.1"
port = 8080
{server}
[admin]
enabled = true
port = 9090
[admin.users.boss]
password_hash = "scrypt:16384:8:1$00000000000000000000000000000000$0000000000000000000000000000000000000000000000000000000000000000"
role = "admin"
{zabbix}
{tokens}
{oauth}
"""
_TOKEN = """[tokens.ci]
name = "CI"
token_hash = "{h}"
scopes = ["*"]
"""
_OAUTH = "[oauth]\nenabled = true\n"


class _Wizard(unittest.TestCase):
    """The wizard page of a portal built from a config.toml written for the test."""

    def portal(self, *, zabbix: dict[str, str], server: str = "", oauth: str = "", tokens: bool = True):
        from starlette.testclient import TestClient
        from zabbix_mcp.admin import audit_writer
        from zabbix_mcp.admin.app import AdminApp
        from zabbix_mcp.admin.config_writer import load_config_document
        from zabbix_mcp.config import load_config
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        path = Path(tmp.name) / "config.toml"
        _raw, token_hash = TokenStore.generate_token()
        path.write_text(_CFG.format(
            server=server, oauth=oauth, tokens=_TOKEN.format(h=token_hash) if tokens else "",
            zabbix="".join(f'[zabbix.{name}]\nurl = "https://zabbix.example.com"\napi_token = "tok"\n{extra}\n'
                           for name, extra in zabbix.items())), encoding="utf-8")
        patch = mock.patch.object(audit_writer, "AUDIT_LOG_PATH", Path(tmp.name) / "audit.log")
        patch.start()
        self.addCleanup(patch.stop)
        config = load_config(str(path))
        manager = SimpleNamespace(server_names=list(zabbix), skipped_servers={}, _versions={},
                                  get_server_config=lambda name: config.zabbix_servers[name],
                                  get_version=lambda name: "7.0.0")
        store = TokenStore()
        store.load_from_config({k: dict(v) for k, v in load_config_document(str(path)).get("tokens", {}).items()})
        self.admin = AdminApp(config=config, config_path=str(path), client_manager=manager,
                              token_store=store, oauth_provider=None)
        self.http = TestClient(self.admin.app, follow_redirects=False)
        self.http.cookies.set("admin_session", self.admin.sessions.create_session("boss", "admin", "testclient"))

    def page(self, **query) -> str:
        response = self.http.get("/wizard", params=query)
        self.assertEqual(response.status_code, 200)
        return response.text

    @staticmethod
    def box(page: str, box_id: str) -> str:
        return html.unescape(re.search(r'id="%s"[^>]*>(.*?)</div>' % box_id, page, re.S).group(1))

    @staticmethod
    def caption(page: str) -> str:
        found = re.search(r'class="wiz-code-caption">(.*?)</div>', page, re.S).group(1)
        return " ".join(html.unescape(re.sub(r"<[^>]+>|\{#.*?#\}", "", found)).split())

    @staticmethod
    def header_note(page: str) -> str:
        found = re.search(r"<p>The snippet above.*?</p>", page, re.S).group(0)
        return " ".join(html.unescape(re.sub(r"<[^>]+>", "", found)).split())


class TestLibreChatSeveralZabbixServers(_Wizard):
    """(a) one variable per Zabbix server, the header as name=token pairs."""

    TWO = {"a": 'user_token = "required"', "b": 'user_token = "allowed"'}

    def snippet(self, zabbix, server="a") -> str:
        self.portal(zabbix=zabbix, server="allow_user_token = true")
        self._page = self.page(server=server, token="ci", client="librechat", zt="1")
        return self.box(self._page, "wiz-snippet-box")

    @staticmethod
    def header(snippet: str) -> str:
        return re.search(r'^      X-Zabbix-Token: "(.*)"$', snippet, re.M).group(1)

    @staticmethod
    def user_vars(snippet: str) -> list[str]:
        """The keys under customUserVars (six spaces in, the block is the last one)."""
        block = snippet.split("\n    customUserVars:\n", 1)[1]
        return re.findall(r"^      ([^ :]+):$", block, re.M)

    def test_the_server_takes_what_the_snippet_sends(self):
        from zabbix_mcp.client import ClientManager
        snippet = self.snippet(self.TWO)
        header = self.header(snippet)
        names = self.user_vars(snippet)
        self.assertEqual(len(names), 2, snippet)
        # what LibreChat sends once a user has filled in both fields
        for index, name in enumerate(names):
            self.assertIn("{{%s}}" % name, header)
            header = header.replace("{{%s}}" % name, "%x" % (index + 10) * 64)
        self.assertNotIn("{{", header)
        manager = ClientManager(self.admin.config)
        reset = current_zabbix_tokens.set(parse_zabbix_token_header(header))
        self.addCleanup(current_zabbix_tokens.reset, reset)
        self.assertEqual(manager.caller_token("a"), "a" * 64)
        self.assertEqual(manager.caller_token("b"), "b" * 64)

    def test_variable_names_are_what_librechat_takes(self):
        snippet = self.snippet({"prod-eu": 'user_token = "required"', "prod_eu": 'user_token = "allowed"',
                                "Lab2": 'user_token = "allowed"'}, server="prod-eu")
        names = self.user_vars(snippet)
        self.assertEqual(len(names), 3, snippet)
        self.assertEqual(len(set(names)), 3, names)
        for name in names:
            self.assertRegex(name, r"^[A-Z][A-Z0-9_]*$")
        header = self.header(snippet)
        self.assertEqual([pair.split("=")[0] for pair in header.split(", ")], ["prod-eu", "prod_eu", "Lab2"])
        self.assertEqual([pair.split("=")[1] for pair in header.split(", ")], ["{{%s}}" % n for n in names])
        # a title and a description for every variable, in the shape of the single one
        for name in names:
            self.assertRegex(snippet, r'\n      %s:\n        title: "[^"\n]+"\n        description: "[^"\n]+"(\n|$)' % name)
        for line in snippet.splitlines():
            self.assertEqual((len(line) - len(line.lstrip(" "))) % 2, 0, line)
            self.assertNotIn("\t", line)

    def test_one_server_is_as_it_was(self):
        snippet = self.snippet({"a": 'user_token = "required"', "b": ""})
        self.assertEqual(snippet, """mcpServers:
  a:
    type: streamable-http
    url: http://127.0.0.1:8080/mcp
    timeout: 300000
    headers:
      Authorization: "Bearer YOUR_TOKEN_HERE"
      X-Zabbix-Token: "{{ZABBIX_API_TOKEN}}"
    customUserVars:
      ZABBIX_API_TOKEN:
        title: "Zabbix API token"
        description: "Your own Zabbix API token (Zabbix: User settings, API tokens)\"""")

    def test_the_page_does_not_point_at_a_placeholder_the_snippet_lacks(self):
        snippet = self.snippet(self.TWO)
        self.assertNotIn("YOUR_ZABBIX_API_TOKEN", snippet)
        note = self.header_note(self._page)
        self.assertNotRegex(note, r"carry the header\. Replace YOUR_ZABBIX_API_TOKEN")
        # the curl test still has it, and the page still says what to do with it
        self.assertIn("YOUR_ZABBIX_API_TOKEN", self.box(self._page, "wiz-curl-box"))
        self.assertIn("curl test replace YOUR_ZABBIX_API_TOKEN", note)

    def test_other_clients_are_told_to_replace_it_as_before(self):
        self.portal(zabbix=self.TWO, server="allow_user_token = true")
        page = self.page(server="a", token="ci", client="goose", zt="1")
        self.assertIn("YOUR_ZABBIX_API_TOKEN", self.box(page, "wiz-snippet-box"))
        self.assertIn("carry the header. Replace YOUR_ZABBIX_API_TOKEN", self.header_note(page))


class TestGenericOAuthCarriesTheHeader(_Wizard):
    """(b) what the page says about the snippet is in the snippet."""

    def setUp(self):
        self.portal(zabbix={"a": 'user_token = "required"'}, oauth=_OAUTH,
                    server='public_url = "https://mcp.example.com"\nallow_user_token = true')

    def test_header_line_with_oauth(self):
        for transport in ("http", "sse"):
            page = self.page(server="a", token="none", client="generic", auth_mode="oauth", transport=transport)
            self.assertIn("The snippet above and the curl test below carry the header", page)
            lines = self.box(page, "wiz-snippet-box").splitlines()
            self.assertIn("Header:             X-Zabbix-Token: YOUR_ZABBIX_API_TOKEN", lines)

    def test_no_header_line_when_switched_off(self):
        snippet = self.box(self.page(server="a", token="none", client="generic", auth_mode="oauth", zt="0"),
                           "wiz-snippet-box")
        self.assertNotIn("X-Zabbix-Token", snippet)
        self.assertTrue(snippet.endswith("(RFC 7591 dynamic registration)"), snippet)


class TestCurlCaption(_Wizard):
    """(c) the answer the caption promises is the one the server gives."""

    def test_streamable_http_with_a_token(self):
        self.portal(zabbix={"a": ""})
        caption = self.caption(self.page(server="a", token="ci", client="cursor", transport="http"))
        self.assertNotIn("405", caption)
        self.assertIn("HTTP/1.1 400", caption)
        self.assertIn("Missing session ID", caption)
        self.assertIn("HTTP/1.1 401 without it", caption)
        self.assertIn("404", caption)

    def test_sse_with_a_token(self):
        self.portal(zabbix={"a": ""})
        caption = self.caption(self.page(server="a", token="ci", client="cursor", transport="sse"))
        self.assertNotIn("405", caption)
        self.assertNotIn("HTTP/1.1 400", caption)
        self.assertIn("HTTP/1.1 200", caption)
        self.assertIn("HTTP/1.1 401 without it", caption)

    def test_server_without_authentication(self):
        self.portal(zabbix={"a": ""}, tokens=False)
        for transport, status in (("http", "HTTP/1.1 400"), ("sse", "HTTP/1.1 200")):
            page = self.page(server="a", token="none", client="cursor", transport=transport)
            caption = self.caption(page)
            self.assertNotIn("405", caption)
            self.assertIn(status, caption)
            self.assertNotIn("401", caption)
            self.assertNotIn("Authorization", self.box(page, "wiz-curl-box"))

    def test_oauth_without_a_token_is_still_a_401(self):
        self.portal(zabbix={"a": ""}, oauth=_OAUTH)
        page = self.page(server="a", token="none", client="cursor", auth_mode="oauth")
        self.assertIn("HTTP/1.1 401 with a WWW-Authenticate header", self.caption(page))
        self.assertNotIn("Authorization", self.box(page, "wiz-curl-box"))

    def test_streamable_http_get_without_a_session_is_a_400(self):
        """The number in the caption, asked of the MCP SDK itself."""
        from mcp.server.mcpserver import MCPServer
        from starlette.testclient import TestClient
        with TestClient(MCPServer(name="t").streamable_http_app(), base_url="http://127.0.0.1:8000") as client:
            response = client.get("/mcp", headers={"Accept": "*/*"})
        self.assertEqual(response.status_code, 400)
        self.assertIn("Missing session ID", response.text)


class TestBearerAfterUseOAuth(_Wizard):
    """(d) token=none from "Use OAuth" is not "no token" when the mode is Bearer."""

    def setUp(self):
        self.portal(zabbix={"a": ""}, oauth=_OAUTH, server='public_url = "https://mcp.example.com"')

    def check_bearer(self, page):
        self.assertIn("Bearer YOUR_TOKEN_HERE", self.box(page, "wiz-snippet-box"))
        self.assertIn('id="wiz-token-field"', page)
        self.assertEqual(self.box(page, "wiz-curl-box"),
                         'curl -i -H "Authorization: Bearer YOUR_TOKEN_HERE" https://mcp.example.com/mcp')
        caption = self.caption(page)
        self.assertIn("Expected with the token: HTTP/1.1 400", caption)
        self.assertIn("HTTP/1.1 401 without it", caption)
        self.assertNotIn("Anything other than", caption)

    def test_client_without_oauth(self):
        without = [cid for cid, meta in CLIENTS.items() if "oauth" not in (meta.get("auth_modes") or ["bearer"])]
        self.assertIn("cline", without)
        for cid in without:
            with self.subTest(client=cid):
                page = self.page(server="a", token="none", client=cid, auth_mode="oauth", transport="http")
                self.assertIn("YOUR_TOKEN_HERE", self.box(page, "wiz-snippet-box"))
                self.assertIn("Authorization: Bearer YOUR_TOKEN_HERE", self.box(page, "wiz-curl-box"))
        self.check_bearer(self.page(server="a", token="none", client="cline", auth_mode="oauth"))

    def test_bearer_badge_of_an_oauth_client(self):
        self.check_bearer(self.page(server="a", token="none", client="cursor", auth_mode="bearer"))

    def test_oauth_itself_stays_without_a_token(self):
        page = self.page(server="a", token="none", client="cursor", auth_mode="oauth")
        self.assertNotIn("YOUR_TOKEN_HERE", self.box(page, "wiz-snippet-box") + self.box(page, "wiz-curl-box"))
        self.assertNotIn('id="wiz-token-field"', page)

    def test_server_without_authentication_stays_without_a_token(self):
        self.portal(zabbix={"a": ""}, tokens=False)
        page = self.page(server="a", token="none", client="cline")
        self.assertNotIn("YOUR_TOKEN_HERE", self.box(page, "wiz-snippet-box") + self.box(page, "wiz-curl-box"))
        self.assertNotIn("Authorization", self.box(page, "wiz-snippet-box"))


class TestExampleConfigCatalogSize(unittest.TestCase):
    """(e) "256 tools to N": the two differ by the write tools that are left out."""

    def test_numbers_in_the_register_write_tools_comment(self):
        from mcp.server.mcpserver import MCPServer
        from zabbix_mcp import server as server_mod
        from zabbix_mcp.client import ClientManager
        from zabbix_mcp.config import load_config
        example = Path(__file__).resolve().parent.parent / "config.example.toml"
        found = re.search(r"\((\d+) tools to\n# (\d+) today\)", example.read_text(encoding="utf-8"))
        self.assertIsNotNone(found)
        full, without_writes = int(found.group(1)), int(found.group(2))

        def catalog(extra: str) -> set[str]:
            with tempfile.TemporaryDirectory() as tmp:
                path = Path(tmp) / "config.toml"
                path.write_text(f'[server]\n{extra}\n[zabbix.t]\nurl = "http://localhost"\napi_token = "x"\n')
                config = load_config(str(path))
            mcp = MCPServer(name="t")
            server_mod._register_tools(mcp, ClientManager(config), config.server.tools, config.server.disabled_tools,
                                       register_write_tools=config.server.register_write_tools)
            return {tool.name for tool in mcp._tool_manager.list_tools()}

        everything, read_only = catalog(""), catalog("register_write_tools = false")
        self.assertTrue(read_only < everything)
        # report_generate (not a write tool) is registered only where WeasyPrint
        # is installed, so the difference is compared, not the totals
        self.assertEqual(full - without_writes, len(everything - read_only))


if __name__ == "__main__":
    unittest.main()
