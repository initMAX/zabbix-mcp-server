"""The client wizard and the settings that were in config.toml only (v1.47).

1. The wizard's client catalog: every snippet renders and is valid in its
   format, in every combination of transport, token and the caller's own
   Zabbix token; the formats that changed since the catalog was written.
2. The wizard page: the X-Zabbix-Token header goes into the snippet (by
   default when the picked Zabbix server refuses calls without it), a client
   that cannot send it is told so, stdio is explained as what it is.
3. Settings that had no field in the portal: trusted proxies, the tool list
   cache, the OAuth lifetimes and client registration, and the version check
   of a Zabbix server.
"""

from __future__ import annotations

import json
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from test_portal_forms_1461 import _Case as _PortalCase  # noqa: E402

from zabbix_mcp import config as config_mod  # noqa: E402
from zabbix_mcp.admin import wizard_clients  # noqa: E402
from zabbix_mcp.admin.views import wizard as wizard_view  # noqa: E402
from zabbix_mcp.admin.wizard_clients import CLIENTS, header_modes  # noqa: E402

try:
    import tomllib
except ImportError:  # Python 3.10
    import tomli as tomllib


def _yaml_shape(text: str) -> list[tuple[int, str]]:
    """(indentation, line) of a YAML snippet, after the checks a parser would
    fail on that a template can get wrong: a tab, an odd indentation, a key
    without a colon. (No YAML library among the project's dependencies.)"""
    rows = []
    for line in text.splitlines():
        assert line.strip(), "a blank line inside the snippet"
        assert "\t" not in line, line
        indent = len(line) - len(line.lstrip(" "))
        assert indent % 2 == 0, line
        assert ":" in line, line
        rows.append((indent, line.strip()))
    for (before, _), (after, line) in zip(rows, rows[1:]):
        assert after <= before + 2, f"indented too far: {line}"
    return rows


def _render(client: str, *, transport: str = "http", token: str = "T0KEN", zabbix: str = "",
            url: str = "https://mcp.example.com/mcp", mode: str = "bearer") -> str:
    return wizard_view._render_snippet(CLIENTS[client], "prod", transport, url,
                                       token if mode == "bearer" else "", mode, zabbix)


# 1 ---------------------------------------------------------------------------

class TestEverySnippet(unittest.TestCase):

    def combos(self):
        for cid, meta in CLIENTS.items():
            for transport in meta["transports"]:
                for mode in meta.get("auth_modes") or ["bearer"]:
                    for token in ("T0KEN", ""):
                        for zabbix in ("ZBX", ""):
                            yield cid, meta, transport, mode, token, zabbix

    def test_it_renders_and_is_valid_in_its_format(self):
        seen = 0
        for cid, meta, transport, mode, token, zabbix in self.combos():
            with self.subTest(client=cid, transport=transport, mode=mode, token=bool(token), zabbix=bool(zabbix)):
                out = _render(cid, transport=transport, token=token, zabbix=zabbix, mode=mode)
                self.assertNotIn("Error rendering", out)
                self.assertNotIn("{%", out)
                self.assertNotRegex(out, r"\n[ \t]*\n[ \t]*[}\]]", "no blank line before a closing bracket")
                custom = "oauth_template" in meta and mode == "oauth"
                if meta["format"] == "json" and not custom:
                    json.loads(out)
                elif meta["format"] == "toml" and not custom:
                    tomllib.loads(out)
                elif meta["format"] == "yaml" and not custom:
                    self.assertEqual(_yaml_shape(out)[0][0], 0)
                seen += 1
        self.assertGreater(seen, 150)

    def test_the_token_is_in_the_bearer_snippet_and_never_in_the_oauth_one(self):
        for cid, meta in CLIENTS.items():
            with self.subTest(client=cid):
                http = "http" if "http" in meta["transports"] else meta["transports"][0]
                self.assertIn("T0KEN", _render(cid, transport=http))
                if "oauth" in (meta.get("auth_modes") or []):
                    out = _render(cid, transport=http, mode="oauth")
                    self.assertNotIn("T0KEN", out)
                    self.assertNotIn("Bearer", out)

    def test_the_zabbix_token_goes_where_the_client_takes_a_header(self):
        for cid, meta in CLIENTS.items():
            if "bearer" not in header_modes(meta):
                continue
            with self.subTest(client=cid):
                http = "http" if "http" in meta["transports"] else meta["transports"][0]
                with_it, without = _render(cid, transport=http, zabbix="ZBX"), _render(cid, transport=http)
                self.assertNotIn("X-Zabbix-Token", without)
                self.assertNotIn("ZABBIX_TOKEN", without)
                self.assertIn("X-Zabbix-Token", with_it)
                if cid != "librechat":       # LibreChat asks every user for their own
                    self.assertIn("ZBX", with_it)

    def test_a_client_that_cannot_send_a_header_says_so_in_its_definition(self):
        self.assertEqual(header_modes(CLIENTS["chatgpt"]), [])
        self.assertEqual(header_modes(CLIENTS["open-webui"]), [])
        self.assertEqual(header_modes(CLIENTS["claude-desktop"]), ["bearer"])
        self.assertEqual(header_modes(CLIENTS["claude-code"]), ["bearer", "oauth"])
        self.assertEqual(header_modes(CLIENTS["cline"]), ["bearer"])
        for cid in ("chatgpt", "open-webui"):
            self.assertNotIn("X-Zabbix-Token", _render(cid, zabbix="ZBX"))

    def test_every_entry_is_complete(self):
        for cid, meta in CLIENTS.items():
            with self.subTest(client=cid):
                for key in ("name", "format", "transports", "config_paths", "template", "instructions", "checked"):
                    self.assertIn(key, meta)
                self.assertIn(meta["format"], ("json", "toml", "yaml", "cli", "text"))
                self.assertLessEqual(set(meta["transports"]), {"http", "sse", "stdio"})
                self.assertLessEqual(set(meta.get("auth_modes") or ["bearer"]), {"bearer", "oauth"})
                if "oauth" in (meta.get("auth_modes") or []):
                    self.assertTrue(meta.get("oauth_instructions"), "an OAuth client says how to sign in")
                self.assertRegex(meta["checked"], r"^(\d{4}-\d{2})?$")
                text = json.dumps(meta)
                self.assertNotIn(chr(0x2014), text)
                self.assertNotRegex(text, r"\b25[0-9] tools\b", "no tool count that goes stale")
        self.assertEqual(wizard_clients.clients_supporting_oauth(),
                         [c for c, m in CLIENTS.items() if "oauth" in (m.get("auth_modes") or [])])


class TestWhatChangedInTheClients(unittest.TestCase):

    def test_claude_desktop_keeps_spaces_out_of_the_arguments(self):
        entry = json.loads(_render("claude-desktop", zabbix="ZBX"))["mcpServers"]["prod"]
        for arg in entry["args"]:
            self.assertNotIn(" ", arg, "Claude Desktop on Windows does not escape a space in args")
        self.assertIn("Authorization:${AUTH_HEADER}", entry["args"])
        self.assertEqual(entry["env"], {"AUTH_HEADER": "Bearer T0KEN", "ZABBIX_TOKEN": "ZBX"})
        self.assertNotIn("--allow-http", entry["args"])

    def test_mcp_remote_is_told_that_plain_http_is_meant(self):
        lan = json.loads(_render("claude-desktop", url="http://10.0.0.5:8080/mcp"))["mcpServers"]["prod"]
        self.assertIn("--allow-http", lan["args"])
        for local in ("http://127.0.0.1:8080/mcp", "http://localhost:8080/mcp", "https://10.0.0.5/mcp"):
            entry = json.loads(_render("claude-desktop", url=local))["mcpServers"]["prod"]
            self.assertNotIn("--allow-http", entry["args"], local)

    def test_a_claude_connector_is_an_address_not_a_file(self):
        out = _render("claude-desktop", mode="oauth")
        self.assertIn("https://mcp.example.com/mcp", out)
        self.assertNotIn("mcpServers", out)
        steps = " ".join(CLIENTS["claude-desktop"]["oauth_instructions"])
        self.assertIn("Add custom connector", steps)
        self.assertIn("443", CLIENTS["claude-desktop"]["notes"])

    def test_cline_and_roo_name_streamable_http_their_own_way(self):
        self.assertEqual(json.loads(_render("cline"))["mcpServers"]["prod"]["type"], "streamableHttp")
        self.assertEqual(json.loads(_render("cline", transport="sse"))["mcpServers"]["prod"]["type"], "sse")
        self.assertEqual(json.loads(_render("roo-code"))["mcpServers"]["prod"]["type"], "streamable-http")

    def test_codex_has_no_sse_and_names_the_keys_that_read_the_environment(self):
        self.assertEqual(CLIENTS["codex"]["transports"], ["http"])
        table = tomllib.loads(_render("codex", zabbix="ZBX"))["mcp_servers"]["prod"]
        self.assertEqual(table, {"url": "https://mcp.example.com/mcp",
                                 "http_headers": {"Authorization": "Bearer T0KEN", "X-Zabbix-Token": "ZBX"}})
        steps = " ".join(CLIENTS["codex"]["instructions"])
        self.assertIn("bearer_token_env_var", steps)
        self.assertIn("env_http_headers", steps)
        self.assertNotIn("${ZABBIX_MCP_TOKEN}", steps, "http_headers takes static values only")
        self.assertEqual(tomllib.loads(_render("codex", mode="oauth"))["mcp_servers"]["prod"],
                         {"url": "https://mcp.example.com/mcp"})

    def test_vs_code_gets_the_copilot_file(self):
        entry = json.loads(_render("vscode-copilot"))
        self.assertIn("mcpServers", entry)
        self.assertNotIn("servers", entry)
        self.assertEqual(entry["mcpServers"]["prod"]["type"], "http")
        self.assertIn("~/.copilot/mcp-config.json", CLIENTS["vscode-copilot"]["config_paths"]["user"])

    def test_gemini_tells_the_transport_by_the_key(self):
        self.assertIn("httpUrl", json.loads(_render("gemini-cli"))["mcpServers"]["prod"])
        sse = json.loads(_render("gemini-cli", transport="sse", url="https://mcp.example.com/sse"))["mcpServers"]["prod"]
        self.assertIn("url", sse)
        self.assertNotIn("httpUrl", sse)

    def test_chatgpt_is_added_as_a_custom_mcp_server(self):
        steps = " ".join(CLIENTS["chatgpt"]["oauth_instructions"])
        self.assertIn("Add custom MCP server", steps)
        self.assertNotIn("Developer mode", steps)
        self.assertIn("/.well-known/oauth-authorization-server", _render("chatgpt", mode="oauth"))

    def test_librechat_asks_each_user_for_their_own_zabbix_token(self):
        rows = _yaml_shape(_render("librechat", zabbix="ZBX"))
        self.assertIn((4, "type: streamable-http"), rows)
        self.assertIn((6, 'X-Zabbix-Token: "{{ZABBIX_API_TOKEN}}"'), rows)
        self.assertIn((4, "customUserVars:"), rows)
        self.assertIn((6, "ZABBIX_API_TOKEN:"), rows)
        self.assertNotIn("customUserVars", _render("librechat"))

    def test_stdio_is_a_command_not_an_address(self):
        for cid in ("claude-code", "generic"):
            out = _render(cid, transport="stdio", zabbix="ZBX")
            self.assertIn("zabbix-mcp-server", out)
            self.assertNotIn("https://", out)
            self.assertNotIn("X-Zabbix-Token", out)
            self.assertNotIn("T0KEN", out)

    def test_goose_on_windows(self):
        self.assertEqual(CLIENTS["goose"]["config_paths"]["windows"], "%APPDATA%\\Block\\goose\\config\\config.yaml")


# 2 ---------------------------------------------------------------------------

class _Wizard(_PortalCase):

    def caller_tokens(self, a: str = "off", b: str = "off"):
        object.__setattr__(self.admin.config.server, "allow_user_token", True)
        for name, mode in (("a", a), ("b", b)):
            object.__setattr__(self.admin.config.zabbix_servers[name], "user_token", mode)

    def page(self, client: str = "claude-code", **params) -> str:
        query = {"server": "a", "token": "ci", "client": client}
        query.update(params)
        response = self.client().get("/wizard", params=query)
        self.assertEqual(response.status_code, 200)
        return response.text

    @staticmethod
    def snippet(page: str) -> str:
        import html
        import re
        return html.unescape(re.search(r'id="wiz-snippet-box"[^>]*>(.*?)</div>', page, re.S).group(1))


class TestTheZabbixTokenInTheWizard(_Wizard):

    def test_nothing_about_it_while_no_server_takes_one(self):
        page = self.page()
        self.assertNotIn("X-Zabbix-Token", self.snippet(page))
        self.assertNotIn('id="wiz-caller-token"', page)
        self.assertNotIn("YOUR_ZABBIX_API_TOKEN", page)

    def test_a_server_that_requires_it_gets_it_in_the_snippet_without_asking(self):
        self.caller_tokens(a="required")
        page = self.page()
        self.assertIn('--header "X-Zabbix-Token: YOUR_ZABBIX_API_TOKEN"', self.snippet(page))
        self.assertIn("Replace <code>YOUR_ZABBIX_API_TOKEN</code>", page)
        self.assertIn('-H "X-Zabbix-Token: YOUR_ZABBIX_API_TOKEN"', page, "the curl test carries it too")

    def test_a_server_that_allows_it_leaves_it_out_until_asked(self):
        self.caller_tokens(a="allowed")
        page = self.page()
        self.assertNotIn("X-Zabbix-Token", self.snippet(page))
        self.assertIn("zt=1", page)
        self.assertIn("X-Zabbix-Token: YOUR_ZABBIX_API_TOKEN", self.snippet(self.page(zt="1")))

    def test_it_can_be_taken_out_again(self):
        self.caller_tokens(a="required")
        self.assertNotIn("X-Zabbix-Token", self.snippet(self.page(zt="0")))

    def test_several_servers_name_the_server_in_the_header(self):
        self.caller_tokens(a="required", b="allowed")
        snippet = self.snippet(self.page())
        self.assertIn("X-Zabbix-Token: a=YOUR_ZABBIX_API_TOKEN, b=YOUR_ZABBIX_API_TOKEN", snippet)

    def test_a_client_that_cannot_send_it_is_told_and_gets_no_header(self):
        self.caller_tokens(a="required")
        page = self.page("chatgpt")
        self.assertNotIn("X-Zabbix-Token", self.snippet(page))
        self.assertIn("cannot send this header", page)
        self.assertIn("will be refused", page)
        self.assertNotIn("zt=1", page)

    def test_not_for_stdio(self):
        self.caller_tokens(a="required")
        page = self.page(transport="stdio")
        self.assertNotIn("X-Zabbix-Token", self.snippet(page))
        self.assertNotIn('id="wiz-caller-token"', page)


class TestTheWizardPage(_Wizard):

    def test_stdio_is_explained_and_nobody_is_told_to_switch_the_server(self):
        page = self.page(transport="stdio")
        self.assertIn("stdio is a separate, local server", page)
        self.assertIn("nothing has to change", page)
        self.assertNotIn('change <code>transport = "stdio"</code>', page)

    def test_another_http_transport_says_what_a_switch_would_mean(self):
        page = self.page(transport="sse")
        self.assertIn("Example only", page)
        self.assertIn("for every client of this server", page)

    def test_every_client_is_offered_and_renders_its_page(self):
        listing = self.client().get("/wizard", params={"server": "a", "token": "ci"}).text
        for cid, meta in CLIENTS.items():
            with self.subTest(client=cid):
                self.assertIn(f"client={cid}", listing)
                page = self.page(cid)
                self.assertNotIn("Error rendering", page)
                self.assertTrue(self.snippet(page).strip())

    def test_the_page_says_when_a_client_was_last_checked(self):
        self.assertIn("Compared with this client's own documentation in 2026-12", self.page())
        self.assertIn("Not compared with this client's documentation recently", self.page("5ire"))

    def test_plain_http_to_another_machine_is_pointed_out(self):
        object.__setattr__(self.admin.config.server, "public_url", "http://10.0.0.5:8080")
        page = self.page("claude-desktop")
        self.assertIn("Plain HTTP.", page)
        self.assertIn("--allow-http", self.snippet(page))

    def test_oauth_clients_are_marked_once_oauth_is_on(self):
        object.__setattr__(self.admin.config.oauth, "enabled", True)
        object.__setattr__(self.admin.config.server, "public_url", "https://mcp.example.com")
        page = self.page("codex", token="none", auth_mode="oauth")
        self.assertIn("codex mcp login", page)
        self.assertNotIn("Bearer", self.snippet(page))


# 3 ---------------------------------------------------------------------------

class TestSettingsThatWereInTheFileOnly(_PortalCase):

    def post(self, section: str, client=None, **fields):
        data = {"_cfg_mtime": self.mtime()}
        data.update(fields)
        return (client or self.client()).post(f"/settings/{section}", data=data)

    def test_trusted_proxies(self):
        page = self.client().get("/settings").text
        self.assertIn('name="trusted_proxies"', page)
        response = self.post("tls_access", trusted_proxies="127.0.0.1, 10.0.0.0/24, localhost", rate_limit="300")
        self.assertEqual(response.status_code, 303, self.flash(response))
        self.assertEqual(list(self.doc()["server"]["trusted_proxies"]), ["127.0.0.1", "10.0.0.0/24", "localhost"])
        self.assertEqual(config_mod.load_config(str(self.path)).server.trusted_proxies,
                         ["127.0.0.1", "10.0.0.0/24", "localhost"])
        self.assertIn("127.0.0.1, 10.0.0.0/24, localhost", self.client().get("/settings").text)
        self.post("tls_access", trusted_proxies="", rate_limit="300")
        self.assertNotIn("trusted_proxies", self.doc()["server"])

    def test_a_trusted_proxy_that_is_no_address_is_refused(self):
        self.refused(self.post("tls_access", trusted_proxies="proxy.example.com", rate_limit="300"), "Trusted proxy")
        self.assertNotIn("trusted_proxies", self.doc()["server"])

    def test_the_tool_list_cache(self):
        self.assertIn('name="tools_list_cache_ttl"', self.client().get("/settings").text)
        response = self.post("tools", tools_list_cache_ttl="0", register_write_tools="on", strip_write_params="on",
                             validate_get_params="on", schema_constraints="on", reject_unknown_arguments="on")
        self.assertEqual(response.status_code, 303, self.flash(response))
        self.assertEqual(self.doc()["server"]["tools_list_cache_ttl"], 0)
        self.assertEqual(config_mod.load_config(str(self.path)).server.tools_list_cache_ttl, 0)
        self.refused(self.post("tools", tools_list_cache_ttl="999999", register_write_tools="on"), "out of range")

    def test_the_oauth_section_saves_and_loads(self):
        page = self.client().get("/settings").text
        self.assertIn('action="/settings/oauth"', page)
        self.assertRegex(page, r'id="set-oauth-dcr"[^>]*checked', "self-registration is on unless the file says otherwise")
        self.assertRegex(page, r'id="set-oauth-persist"[^>]*checked', "sign-ins are kept over a restart unless the file says otherwise")
        response = self.post("oauth", default_scopes="monitoring, extensions", access_token_ttl_seconds="900",
                             refresh_token_ttl_seconds="86400", auth_code_ttl_seconds="120")
        self.assertEqual(response.status_code, 303, self.flash(response))
        self.assertEqual(dict(self.doc()["oauth"]), {
            "dynamic_registration_enabled": False, "default_scopes": ["monitoring", "extensions"],
            "access_token_ttl_seconds": 900, "refresh_token_ttl_seconds": 86400, "auth_code_ttl_seconds": 120,
            # a switch that was not sent is off, as for self-registration
            "persist_refresh_tokens": False})
        loaded = config_mod.load_config(str(self.path)).oauth
        self.assertFalse(loaded.persist_refresh_tokens)
        self.assertEqual((loaded.enabled, loaded.dynamic_registration_enabled, loaded.default_scopes),
                         (False, False, ["monitoring", "extensions"]))
        self.assertEqual((loaded.access_token_ttl_seconds, loaded.refresh_token_ttl_seconds, loaded.auth_code_ttl_seconds),
                         (900, 86400, 120))
        page = self.client().get("/settings").text
        self.assertNotRegex(page, r'id="set-oauth-dcr"[^>]*checked')
        self.assertNotRegex(page, r'id="set-oauth-persist"[^>]*checked')
        self.assertIn('value="monitoring, extensions"', page)
        response = self.post("oauth", default_scopes="*", access_token_ttl_seconds="900", refresh_token_ttl_seconds="86400",
                             auth_code_ttl_seconds="120", persist_refresh_tokens="on")
        self.assertEqual(response.status_code, 303, self.flash(response))
        self.assertTrue(config_mod.load_config(str(self.path)).oauth.persist_refresh_tokens)
        self.assertIn('name="access_token_ttl_seconds" class="form-input" value="900"', page)

    def test_the_oauth_scopes_the_loader_takes_can_be_saved(self):
        # one tool prefix, one tool, any letter case: a file written by hand
        # with these in it loads, so the form must not refuse to save it
        response = self.post("oauth", dynamic_registration_enabled="on",
                             default_scopes="problem, graph_render, Monitoring",
                             access_token_ttl_seconds="3600", refresh_token_ttl_seconds="2592000",
                             auth_code_ttl_seconds="600")
        self.assertEqual(response.status_code, 303, self.flash(response))
        self.assertEqual(list(self.doc()["oauth"]["default_scopes"]), ["problem", "graph_render", "Monitoring"])
        self.assertEqual(config_mod.load_config(str(self.path)).oauth.default_scopes,
                         ["problem", "graph_render", "Monitoring"])

    def test_saving_the_oauth_section_does_not_switch_oauth_on(self):
        self.post("oauth", dynamic_registration_enabled="on", default_scopes="*", access_token_ttl_seconds="3600",
                  refresh_token_ttl_seconds="2592000", auth_code_ttl_seconds="600")
        self.assertNotIn("enabled", self.doc()["oauth"])
        self.assertFalse(config_mod.load_config(str(self.path)).oauth.enabled)

    def test_what_the_oauth_section_refuses(self):
        base = {"dynamic_registration_enabled": "on", "default_scopes": "*", "access_token_ttl_seconds": "3600",
                "refresh_token_ttl_seconds": "2592000", "auth_code_ttl_seconds": "600"}
        for change, error in (({"default_scopes": "everything"}, "is not a scope"),
                              ({"access_token_ttl_seconds": "5"}, "out of range"),
                              ({"refresh_token_ttl_seconds": "soon"}, "whole number"),
                              ({"auth_code_ttl_seconds": "99999"}, "out of range")):
            with self.subTest(change=change):
                self.refused(self.post("oauth", **{**base, **change}), error)
                self.assertNotIn("oauth", self.doc())

    def test_an_operator_cannot_change_the_new_fields(self):
        operator = self.client("oper", "operator")
        self.assertEqual(self.post("oauth", operator, default_scopes="*").status_code, 303)
        self.assertEqual(self.post("tls_access", operator, trusted_proxies="10.0.0.1").status_code, 303)
        self.assertNotIn("oauth", self.doc())
        self.assertNotIn("trusted_proxies", self.doc()["server"])

    def edit_server(self, **fields):
        data = {"_cfg_mtime": self.mtime(), "name": "a", "url": "https://zabbix.example.com", "read_only": "on",
                "verify_ssl": "on", "request_timeout": "300", "user_token": "off", "problem_min_severity": ""}
        data.update(fields)
        return self.client().post("/servers/a/edit", data=data)

    def test_the_version_check_of_a_zabbix_server(self):
        self.assertNotRegex(self.client().get("/servers/a/edit").text, r'name="skip_version_check"[^>]*checked')
        response = self.edit_server(skip_version_check="on")
        self.assertEqual(response.status_code, 303, self.flash(response))
        self.assertIs(self.doc()["zabbix"]["a"]["skip_version_check"], True)
        self.assertTrue(config_mod.load_config(str(self.path)).zabbix_servers["a"].skip_version_check)
        self.assertRegex(self.client().get("/servers/a/edit").text, r'name="skip_version_check"[^>]*checked')
        self.edit_server()
        self.assertNotIn("skip_version_check", self.doc()["zabbix"]["a"])

    def edit_user(self, name: str, client=None, **fields):
        data = {"_cfg_mtime": self.mtime(), "role": str(self.doc()["admin"]["users"][name]["role"]), "timezone": ""}
        data.update(fields)
        return (client or self.client()).post(f"/users/{name}", data=data)

    def test_a_user_can_be_disabled_and_enabled_again(self):
        from zabbix_mcp.admin.auth import user_still_valid
        oper = self.client("oper", "operator")
        self.assertEqual(oper.get("/tokens").status_code, 200)
        self.assertNotRegex(self.client().get("/users/oper").text, r'name="disabled"[^>]*checked')
        response = self.edit_user("oper", disabled="on")
        self.assertEqual(response.status_code, 303, self.flash(response))
        self.assertIs(self.doc()["admin"]["users"]["oper"]["disabled"], True)
        self.assertEqual(str(self.doc()["admin"]["users"]["oper"]["role"]), "operator", "the account is kept")
        self.assertFalse(user_still_valid(str(self.path), "oper", "operator"), "what OAuth tokens are checked with")
        self.assertEqual(oper.get("/tokens").status_code, 303, "signed out")
        self.assertRegex(self.client().get("/users/oper").text, r'name="disabled"[^>]*checked')
        self.assertIn(">disabled</span>", self.client().get("/users").text)
        rows = [json.loads(line) for line in self.audit.read_text().splitlines()]
        self.assertEqual([r["details"] for r in rows if r["action"] == "user_edit"][-1], {"disabled": True})
        self.edit_user("oper")
        self.assertNotIn("disabled", self.doc()["admin"]["users"]["oper"])
        self.assertTrue(user_still_valid(str(self.path), "oper", "operator"))

    def test_a_disabled_user_is_refused_at_the_login_form(self):
        self.edit_user("oper", disabled="on")
        anonymous = self.TestClient(self.admin.app, follow_redirects=False)
        page = anonymous.get("/login")
        import re
        csrf = re.search(r'name="csrf_token" value="([^"]+)"', page.text)
        data = {"username": "oper", "password": "Portal-forms-147!"}
        if csrf:
            data["csrf_token"] = csrf.group(1)
        response = anonymous.post("/login", data=data)
        self.assertEqual(response.status_code, 401, response.text[:300])
        self.assertIn("Invalid username or password.", response.text)
        self.assertNotIn("login_success", self.audit.read_text())

    def test_nobody_disables_oneself(self):
        self.refused(self.edit_user("boss", disabled="on"), "cannot disable your own account")
        self.assertNotIn("disabled", self.doc()["admin"]["users"]["boss"])
        self.assertRegex(self.client().get("/users/boss").text, r'name="disabled"[^>]*\sdisabled')

    def test_a_disabled_admin_does_not_count_as_an_admin_that_remains(self):
        self.path.write_text(self.path.read_text()
                             + '[admin.users.off]\npassword_hash = "x"\nrole = "admin"\ndisabled = true\n')
        # boss is the only admin that can sign in: not deleted, alone or in a batch
        response = self.client().post("/users/boss/delete", data={})
        self.assertIn("boss", self.doc()["admin"]["users"], self.flash(response))
        response = self.client().post("/users/bulk-delete", data={"ids": "boss"})
        self.assertIn("boss", self.doc()["admin"]["users"], self.flash(response))
        # the disabled one may go
        response = self.client().post("/users/off/delete", data={})
        self.assertEqual(response.status_code, 303)
        self.assertNotIn("off", self.doc()["admin"]["users"], self.flash(response))

    def test_a_token_page_says_when_the_portal_created_it(self):
        text = self.path.read_text().replace('[tokens.ci]', '[tokens.ci]\ncreated_at = "2026-12-01T10:00:00Z"')
        self.path.write_text(text)
        self.admin.token_store.load_from_config({k: dict(v) for k, v in self.doc().get("tokens", {}).items()})
        self.assertIn('datetime="2026-12-01T10:00:00Z"', self.client().get("/tokens/ci").text)

    def test_tool_names_are_taken_in_any_letter_case_as_the_loader_does(self):
        response = self.post("tools", tools="Monitoring, problem", register_write_tools="on",
                             tools_list_cache_ttl="3600")
        self.assertEqual(response.status_code, 303, self.flash(response))
        self.assertEqual(list(self.doc()["server"]["tools"]), ["Monitoring", "problem"])
        self.assertTrue(config_mod.load_config(str(self.path)).server.tools)

    def test_a_quoted_false_switches_the_update_check_off(self):
        from zabbix_mcp import reload as reload_mod
        for written, expected in (('"false"', False), ("false", False), ("true", True), ('"yes"', True)):
            with self.subTest(written=written):
                raw = tomllib.loads(f"[admin]\nenabled = true\nupdate_check_enabled = {written}\n")
                self.assertIs(reload_mod._admin_values(raw)["admin.update_check_enabled"], expected)

    def oauth_on(self):
        self.path.write_text(self.path.read_text().replace(
            "[admin]\nenabled = true", '[oauth]\nenabled = true\n[admin]\nenabled = true'))
        object.__setattr__(self.admin.config.oauth, "enabled", True)
        object.__setattr__(self.admin.config.server, "public_url", "https://mcp.example.com")

    def test_oauth_can_be_switched_off_where_it_was_switched_on(self):
        self.assertNotIn("/oauth-clients/disable", self.client().get("/oauth-clients").text, "nothing to switch off yet")
        self.oauth_on()
        page = self.client().get("/oauth-clients").text
        self.assertIn('action="/oauth-clients/disable"', page)
        self.assertNotIn("takes effect when the server restarts", page)
        response = self.client().post("/oauth-clients/disable", data={})
        self.assertEqual(response.status_code, 303)
        self.assertIn("stop when the server restarts", self.flash(response))
        self.assertIs(self.doc()["oauth"]["enabled"], False)
        self.assertEqual(str(self.doc()["oauth_clients"]["c1"]["client_name"]), "One", "the clients are kept")
        self.assertFalse(config_mod.load_config(str(self.path)).oauth.enabled)
        self.assertIn('"oauth.disable"', self.audit.read_text())
        # until the restart the page says which way it is waiting, and offers no second switch
        object.__setattr__(self.admin.config.oauth, "enabled", True)
        page = self.client().get("/oauth-clients").text
        self.assertIn("takes effect when the server restarts", page)
        self.assertNotIn('action="/oauth-clients/disable"', page)
        self.assertIn("already switched off", self.flash(self.client().post("/oauth-clients/disable", data={})))
        # ... and the switch-off can be taken back before it
        self.assertIn('action="/oauth-clients/keep-on"', page)
        self.assertNotIn("/oauth-clients/keep-on", self.client("oper", "operator").get("/oauth-clients").text)
        self.assertIn("Only the admin role",
                      self.flash(self.client("oper", "operator").post("/oauth-clients/keep-on", data={})))
        self.assertIs(self.doc()["oauth"]["enabled"], False)
        response = self.client().post("/oauth-clients/keep-on", data={})
        self.assertIn("stays switched on", self.flash(response))
        self.assertIs(self.doc()["oauth"]["enabled"], True)
        self.assertIn('"oauth.keep_on"', self.audit.read_text())
        page = self.client().get("/oauth-clients").text
        self.assertNotIn("/oauth-clients/keep-on", page)
        self.assertIn('action="/oauth-clients/disable"', page)
        self.assertIn("already switched on", self.flash(self.client().post("/oauth-clients/keep-on", data={})))

    def test_oauth_is_not_switched_off_while_it_is_the_only_authentication(self):
        self.oauth_on()
        text = self.path.read_text()
        start = text.index("[tokens.ci]")
        end = text.index("\n[", start + 1)
        self.path.write_text(text[:start] + text[end + 1:])
        self.assertNotIn("tokens", self.doc())
        response = self.client().post("/oauth-clients/disable", data={})
        self.assertIn("only authentication", self.flash(response))
        self.assertIs(self.doc()["oauth"]["enabled"], True)
        self.assertNotIn('"oauth.disable"', self.audit.read_text() if self.audit.exists() else "")
        # a legacy [server].auth_token is authentication too
        self.path.write_text(self.path.read_text().replace("[server]", '[server]\nauth_token = "s3cret-s3cret-s3cret"', 1))
        response = self.client().post("/oauth-clients/disable", data={})
        self.assertIn("stop when the server restarts", self.flash(response))
        self.assertIs(self.doc()["oauth"]["enabled"], False)

    def test_a_quoted_false_does_not_disable_a_user(self):
        from zabbix_mcp.admin.views.users import _enabled_admins
        for written, disabled in (("false", False), ("no", False), ("0", False), (False, False), (None, False),
                                  ("true", True), (True, True), ("yes", True), ("maybe", True)):
            with self.subTest(written=written):
                user = {"role": "admin"} if written is None else {"role": "admin", "disabled": written}
                self.assertIs(config_mod.user_disabled(user), disabled)
                self.assertEqual(_enabled_admins({"a": user}), set() if disabled else {"a"})

    def test_only_an_admin_switches_oauth_off(self):
        self.oauth_on()
        operator = self.client("oper", "operator")
        self.assertNotIn("/oauth-clients/disable", operator.get("/oauth-clients").text)
        response = operator.post("/oauth-clients/disable", data={})
        self.assertIn("Only the admin role", self.flash(response))
        self.assertIs(self.doc()["oauth"]["enabled"], True)

    def test_the_scopes_of_a_new_client_cannot_be_emptied_into_everything(self):
        base = {"dynamic_registration_enabled": "on", "access_token_ttl_seconds": "3600",
                "refresh_token_ttl_seconds": "2592000", "auth_code_ttl_seconds": "600"}
        self.post("oauth", default_scopes="monitoring", **base)
        for empty in ("", "  ", " , "):
            with self.subTest(typed=empty):
                self.refused(self.post("oauth", default_scopes=empty, **base), "cannot be empty")
                self.assertEqual(list(self.doc()["oauth"]["default_scopes"]), ["monitoring"])
        self.assertRegex(self.client().get("/settings").text, r'name="default_scopes"[^>]*required')

    def test_a_request_timeout_the_portal_changes_says_so_and_why(self):
        response = self.edit_server(request_timeout="7200")
        self.assertEqual(response.status_code, 303)
        self.assertIn("lowered from 7200 to 3600 seconds", self.flash(response))
        self.assertIn("worker threads", self.flash(response))
        self.assertEqual(self.doc()["zabbix"]["a"]["request_timeout"], 3600)
        response = self.edit_server(request_timeout="1")
        self.assertIn("raised from 1 to 5 seconds", self.flash(response))
        self.assertNotIn("request timeout was", self.flash(self.edit_server(request_timeout="600")))

    def test_a_timeout_of_the_file_outside_the_portals_range_is_explained_before_the_save(self):
        self.assertNotIn("has <code>", self.client().get("/servers/a/edit").text)
        self.path.write_text(self.path.read_text().replace(
            'api_token = "stored-zabbix-token"\n', 'api_token = "stored-zabbix-token"\nrequest_timeout = 7200\n'))
        object.__setattr__(self.admin.config.zabbix_servers["a"], "request_timeout", 7200)
        page = self.client().get("/servers/a/edit").text
        self.assertIn("<code>config.toml</code> has <code>7200</code> seconds here", page)
        self.assertIn("worker threads", page)
        self.assertRegex(page, r'name="request_timeout"[^>]*value="3600"')

    def test_every_setting_has_a_field_or_a_reason_not_to(self):
        """A new option in config.toml gets a place in the portal, or is listed
        here with why it has none."""
        from zabbix_mcp.admin.views.settings import SECTION_CONFIG
        from zabbix_mcp.reload import SETTINGS
        in_the_portal = {f'{c["toml_section"]}.{key}' for c in SECTION_CONFIG.values() for key in c["allowed_keys"]}
        file_only = {
            "admin.enabled": "switching the portal off from the portal locks everybody out",
            "server.auth_token": "the legacy single token: [tokens.*] replaced it",
            "server.report_logo": "set by the logo upload, never typed",
            "server.stdio_allow_raw_json": "stdio has no portal",
            "oauth.enabled": "switched on and off on the OAuth Clients page, which checks the Public URL first",
            "oauth.login_path": "part of the address clients were given; changing it breaks every one of them",
        }
        self.assertEqual(sorted(set(SETTINGS) - in_the_portal - set(file_only)), [])
        self.assertEqual(sorted(set(file_only) & in_the_portal), [], "has a field now: take it off the list")


if __name__ == "__main__":
    unittest.main()
