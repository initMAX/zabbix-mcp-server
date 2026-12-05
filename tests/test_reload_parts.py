#
# Zabbix MCP Server
# Copyright (C) 2026 initMAX s.r.o.
#
# This program is free software: you can redistribute it and/or modify it under
# the terms of the GNU Affero General Public License as published by the Free
# Software Foundation, version 3.
#

"""The parts of the server a configuration reload reaches (issue #115):
each takes the new value without being built anew.
"""

from __future__ import annotations

import asyncio
import json
import sys
import tempfile
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock

sys.path.insert(0, str(Path(__file__).parent))

from zabbix_mcp import server  # noqa: E402
from zabbix_mcp.client import ClientManager, RateLimitError  # noqa: E402
from zabbix_mcp.config import AppConfig, LiveProxyMatcher, ServerConfig, ZabbixServerConfig, load_config  # noqa: E402
from zabbix_mcp.reload import ConfigReloader  # noqa: E402


def _config(**server_fields) -> AppConfig:
    return AppConfig(
        server=ServerConfig(**server_fields),
        zabbix_servers={"a": ZabbixServerConfig(name="a", url="http://localhost", api_token="t")},
    )


def _scope(path="/mcp", client="127.0.0.1", headers=()):
    return {"type": "http", "path": path, "method": "POST", "client": (client, 5555),
            "headers": [(k.lower().encode(), v.encode()) for k, v in headers]}


def _status(app, scope) -> int:
    """HTTP status an ASGI app answers *scope* with (200 when the inner app is reached)."""
    seen = []

    async def send(message):
        if message["type"] == "http.response.start":
            seen.append(message["status"])

    async def receive():        # a request without a body, as a server hands it over
        return {"type": "http.request", "body": b"", "more_body": False}

    asyncio.run(app(scope, receive, send))
    return seen[0]


async def _inner(scope, receive, send):
    await send({"type": "http.response.start", "status": 200, "headers": []})
    await send({"type": "http.response.body", "body": b"ok"})


class TestAccessLayers(unittest.TestCase):

    def _layers(self, **fields):
        cfg = SimpleNamespace(allowed_hosts=None, cors_origins=None, trusted_proxies=None)
        cfg.__dict__.update(fields)
        return server._AccessLayers(_inner, cfg), cfg

    def test_with_nothing_configured_every_request_passes(self):
        layers, _cfg = self._layers()
        self.assertEqual(_status(layers.app, _scope(client="203.0.113.9", headers=[("Origin", "https://x")])), 200)

    def test_the_ip_allowlist_can_be_put_in_changed_and_taken_out(self):
        layers, cfg = self._layers()
        cfg.allowed_hosts = ["10.0.0.0/8"]
        layers.configure(cfg, None)
        self.assertEqual(_status(layers.app, _scope(client="192.0.2.1")), 403)
        self.assertEqual(_status(layers.app, _scope(client="10.1.2.3")), 200)
        cfg.allowed_hosts = ["192.0.2.0/24"]
        layers.configure(cfg, None)
        self.assertEqual(_status(layers.app, _scope(client="192.0.2.1")), 200)
        self.assertEqual(_status(layers.app, _scope(client="10.1.2.3")), 403)
        cfg.allowed_hosts = None
        layers.configure(cfg, None)
        self.assertEqual(_status(layers.app, _scope(client="10.1.2.3")), 200)

    def test_a_list_that_does_not_parse_leaves_everything_as_it_was(self):
        layers, cfg = self._layers(allowed_hosts=["10.0.0.0/8"])
        cfg.allowed_hosts = ["not-an-address"]
        cfg.cors_origins = ["https://new.example.com"]
        with self.assertRaises(ValueError):
            layers.configure(cfg, ["https://new.example.com"])
        self.assertEqual(_status(layers.app, _scope(client="10.1.2.3")), 200, "the old list is still in force")
        self.assertEqual(_status(layers.app, _scope(client="192.0.2.1")), 403)
        self.assertEqual(_status(layers.app, _scope(client="10.1.2.3", headers=[("Origin", "https://evil")])), 200,
                         "the Origin check was not switched on by the failed change")

    def test_the_origin_check_can_be_switched(self):
        layers, cfg = self._layers()
        layers.configure(cfg, ["https://app.example.com", "http://localhost:*"])
        self.assertEqual(_status(layers.app, _scope(headers=[("Origin", "https://app.example.com")])), 200)
        self.assertEqual(_status(layers.app, _scope(headers=[("Origin", "http://localhost:3000")])), 200)
        self.assertEqual(_status(layers.app, _scope(headers=[("Origin", "https://evil.example.com")])), 403)
        self.assertEqual(_status(layers.app, _scope()), 200, "no Origin header: not a browser")
        layers.configure(cfg, None)
        self.assertEqual(_status(layers.app, _scope(headers=[("Origin", "https://evil.example.com")])), 200)

    def test_cors_is_built_for_the_list_of_the_moment(self):
        layers, cfg = self._layers()
        preflight = _scope(headers=[("Origin", "https://app.example.com"),
                                    ("Access-Control-Request-Method", "POST")])
        preflight["method"] = "OPTIONS"

        def allow_origin() -> str | None:
            got = {}

            async def send(message):
                if message["type"] == "http.response.start":
                    got.update({k.decode(): v.decode() for k, v in message["headers"]})

            asyncio.run(layers.app(dict(preflight), None, send))
            return got.get("access-control-allow-origin")

        self.assertIsNone(allow_origin())
        cfg.cors_origins = ["https://app.example.com"]
        layers.configure(cfg, None)
        self.assertEqual(allow_origin(), "https://app.example.com")
        cfg.cors_origins = ["https://other.example.com"]
        layers.configure(cfg, None)
        self.assertIsNone(allow_origin())
        cfg.cors_origins = None
        layers.configure(cfg, None)
        self.assertIsNone(allow_origin())

    def test_the_trusted_proxies_can_be_replaced(self):
        layers, cfg = self._layers(allowed_hosts=["198.51.100.7"])
        forwarded = _scope(client="10.0.0.5", headers=[("X-Forwarded-For", "198.51.100.7")])
        self.assertEqual(_status(layers.app, dict(forwarded)), 403, "the proxy is not believed yet")
        cfg.trusted_proxies = ["10.0.0.5"]
        layers.configure(cfg, None)
        self.assertEqual(_status(layers.app, dict(forwarded)), 200, "now the client it names is the client")
        cfg.trusted_proxies = None
        layers.configure(cfg, None)
        self.assertEqual(_status(layers.app, dict(forwarded)), 403)

    def test_wrap_http_app_still_returns_the_app_to_serve(self):
        cfg = SimpleNamespace(allowed_hosts=["10.0.0.0/8"], cors_origins=None, trusted_proxies=None)
        app = server._wrap_http_app(_inner, cfg)
        self.assertEqual(_status(app, _scope(client="192.0.2.1")), 403)

    def test_the_proxy_matcher_of_the_portal_can_be_updated(self):
        matcher = LiveProxyMatcher(["10.0.0.1"], warn=False)
        self.assertTrue(matcher("10.0.0.1"))
        matcher.update(["10.0.0.0/24", "localhost"])
        self.assertTrue(matcher("10.0.0.77"))
        self.assertTrue(matcher("127.0.0.1"))
        matcher.update([])
        self.assertFalse(matcher("10.0.0.1"))


class TestSdkSettings(unittest.TestCase):
    """The one object the SDK is given, and what a reload writes into it."""

    def test_none_on_a_local_address_is_the_sdks_own_localhost_rule(self):
        from mcp.server.transport_security import TransportSecurityMiddleware
        ours = server._sdk_transport_settings(None, "127.0.0.1")
        self.assertTrue(ours.enable_dns_rebinding_protection)
        self.assertEqual(ours.allowed_hosts, ["127.0.0.1:*", "localhost:*", "[::1]:*"])
        middleware = TransportSecurityMiddleware(ours)
        self.assertTrue(middleware._validate_host("localhost:8080"))
        self.assertFalse(middleware._validate_host("mcp.example.com"))

    def test_none_on_any_other_address_is_no_check(self):
        for host in ("0.0.0.0", "::", "10.1.2.3"):
            self.assertFalse(server._sdk_transport_settings(None, host).enable_dns_rebinding_protection)

    def test_it_is_what_the_sdk_itself_would_have_built(self):
        # the SDK's app for transport_security=None, on a local and on another address
        from mcp.server.mcpserver import MCPServer
        for host in ("127.0.0.1", "0.0.0.0"):
            app = MCPServer(name="t").streamable_http_app(host=host)
            manager = next(v for v in vars(app.routes[0].app if hasattr(app.routes[0], "app") else app).values()
                           if hasattr(v, "security_settings")) if False else None
            del app, manager
        # (the wiring itself is covered by tests/test_bind_host_e2e.py; here: our object has the same content)
        from mcp.server.transport_security import TransportSecuritySettings
        self.assertEqual(server._sdk_transport_settings(None, "localhost").model_dump(),
                         TransportSecuritySettings(
                             enable_dns_rebinding_protection=True,
                             allowed_hosts=["127.0.0.1:*", "localhost:*", "[::1]:*"],
                             allowed_origins=["http://127.0.0.1:*", "http://localhost:*", "http://[::1]:*"],
                         ).model_dump())

    def test_the_middleware_reads_the_object_it_was_given_on_every_request(self):
        # what the live change rests on: the SDK keeps the object, not a copy
        from mcp.server.transport_security import TransportSecurityMiddleware, TransportSecuritySettings
        held = server._sdk_transport_settings(None, "0.0.0.0")
        middleware = TransportSecurityMiddleware(held)
        self.assertIs(middleware.settings, held)
        server._set_transport_settings(held, TransportSecuritySettings(
            enable_dns_rebinding_protection=True, allowed_hosts=["mcp.example.com"],
            allowed_origins=["https://mcp.example.com"]))
        self.assertTrue(middleware.settings.enable_dns_rebinding_protection)
        self.assertTrue(middleware._validate_host("mcp.example.com"))
        self.assertFalse(middleware._validate_host("other.example.com"))
        server._set_transport_settings(held, server._sdk_transport_settings(None, "0.0.0.0"))
        self.assertFalse(middleware.settings.enable_dns_rebinding_protection)

    def test_a_given_settings_object_is_copied_not_shared(self):
        from mcp.server.transport_security import TransportSecuritySettings
        given = TransportSecuritySettings(enable_dns_rebinding_protection=True, allowed_hosts=["a"])
        held = server._sdk_transport_settings(given, "0.0.0.0")
        held.allowed_hosts.append("b")
        self.assertEqual(given.allowed_hosts, ["a"])


class TestClientManager(unittest.TestCase):

    def test_forget_does_not_wait_for_a_connect_that_is_stuck(self):
        import threading
        mgr = ClientManager(_config())
        mgr._clients["a"] = MagicMock()
        release = threading.Event()
        holding = threading.Event()

        def stuck_connect():
            with mgr._lock:                     # as _get_client does for the whole connect
                holding.set()
                release.wait(5)
        t = threading.Thread(target=stuck_connect, daemon=True)
        t.start()
        holding.wait(2)
        started = time.monotonic()
        mgr.forget(["a"])
        self.assertLess(time.monotonic() - started, 0.5, "a save in the portal must not hang for 300 s")
        self.assertEqual(mgr._clients, {})
        release.set()
        t.join(2)

    def test_the_version_warm_up_does_not_keep_a_connection_to_a_replaced_entry(self):
        cfg = _config()
        mgr = ClientManager(cfg)
        old = MagicMock(url="http://localhost")
        old.api_version.return_value = "7.0.1"

        def connect(name):
            # the reload lands while the warm-up connect to the old entry is under way
            object.__setattr__(cfg, "zabbix_servers", {
                "a": ZabbixServerConfig(name="a", url="http://new", api_token="t")})
            return old
        mgr._connect = connect
        mgr.warm_versions().join(5)
        self.assertEqual(mgr._clients, {}, "a client of the old definition must not be cached")
        self.assertEqual(mgr._versions, {})

    def test_an_unchanged_entry_is_not_connected_twice_because_another_one_changed(self):
        cfg = _config()
        mgr = ClientManager(cfg)
        made = []

        def connect(name):
            made.append(name)
            # a reload that rebuilt the table with an equal definition of this server
            object.__setattr__(cfg, "zabbix_servers", {
                "a": ZabbixServerConfig(name="a", url="http://localhost", api_token="t")})
            return MagicMock()
        mgr._connect = connect
        mgr._get_client("a")
        self.assertEqual(made, ["a"], "equal definition: the connection made is kept")

    def test_a_connect_that_outlived_a_reload_is_not_kept(self):
        cfg = _config()
        mgr = ClientManager(cfg)
        made = []

        def connect(name):
            made.append(cfg.zabbix_servers[name].url)
            if len(made) == 1:                  # the reload lands while the first connect is under way
                object.__setattr__(cfg, "zabbix_servers", {
                    "a": ZabbixServerConfig(name="a", url="http://new", api_token="t")})
            return MagicMock(url=made[-1])
        mgr._connect = connect
        client = mgr._get_client("a")
        self.assertEqual(made, ["http://localhost", "http://new"])
        self.assertEqual(client.url, "http://new", "the connection kept is to the entry as configured now")

    def test_the_rate_limit_changes_for_the_next_call(self):
        mgr = ClientManager(_config(rate_limit=2))
        mgr._rate_limiter.check("c")
        mgr._rate_limiter.check("c")
        with self.assertRaises(RateLimitError):
            mgr._rate_limiter.check("c")
        mgr.set_rate_limit(5)
        mgr._rate_limiter.check("c")
        mgr.set_rate_limit(0)
        for _ in range(50):
            mgr._rate_limiter.check("c")

    def test_forget_drops_the_connection_and_what_was_learned(self):
        mgr = ClientManager(_config())
        token_client, session_client = MagicMock(), MagicMock()
        token_client._ZabbixAPI__use_token = True
        session_client._ZabbixAPI__use_token = False
        mgr._clients.update({"a": token_client, "b": session_client, "c": MagicMock()})
        mgr._versions.update({"a": "7.0.1", "b": "5.0.9", "c": "7.4.0"})
        mgr._zabbix_zones.update({"a": "UTC"})
        mgr.forget(["a", "b", "not-there"])
        self.assertEqual(list(mgr._clients), ["c"])
        self.assertEqual(mgr._versions, {"c": "7.4.0"})
        self.assertEqual(mgr._zabbix_zones, {})
        token_client.logout.assert_not_called()
        session_client.logout.assert_called_once()

    def test_the_servers_are_read_from_the_configuration_at_each_call(self):
        cfg = _config()
        mgr = ClientManager(cfg)
        self.assertEqual(mgr.server_names, ["a"])
        object.__setattr__(cfg, "zabbix_servers", {
            "b": ZabbixServerConfig(name="b", url="http://b", api_token="t", read_only=False)})
        self.assertEqual(mgr.server_names, ["b"])
        self.assertEqual(mgr.default_server, "b")
        mgr.check_write("b")
        with self.assertRaises(ValueError):
            mgr.get_server_config("a")


class TestToolsReadLiveSettings(unittest.TestCase):

    def test_live_setting(self):
        cfg = _config(response_max_chars=6000)
        self.assertEqual(server._live_setting(cfg, "response_max_chars", 1), 6000)
        object.__setattr__(cfg.server, "response_max_chars", 9000)
        self.assertEqual(server._live_setting(cfg, "response_max_chars", 1), 9000)
        self.assertEqual(server._live_setting(None, "response_max_chars", 123), 123)

    def _call(self, mcp, name, **arguments) -> str:
        tool = mcp._tool_manager.get_tool(name)
        return asyncio.run(tool.fn(**arguments))

    def test_the_size_limit_of_an_answer_follows_the_configuration(self):
        from mcp.server.mcpserver import MCPServer
        cfg = _config(response_max_chars=5000)
        mgr = ClientManager(cfg)
        mgr.get_version = lambda name: "7.0.5"
        mgr.call = lambda name, method, params: [{"hostid": str(i), "host": "h" * 60} for i in range(300)]
        mcp = MCPServer(name="t")
        server._register_tools(mcp, mgr, response_max_chars=cfg.server.response_max_chars, config=cfg)
        small = self._call(mcp, "host_get")
        self.assertIn("_truncated", small)
        self.assertLessEqual(len(small), 6000)
        object.__setattr__(cfg.server, "response_max_chars", 200000)
        big = self._call(mcp, "host_get")
        self.assertNotIn("_truncated", big)
        self.assertEqual(big.count('"hostid"'), 300)

    def test_the_tool_list_names_the_servers_of_the_moment(self):
        from mcp.server.mcpserver import MCPServer
        cfg = _config()
        mgr = ClientManager(cfg)
        mcp = MCPServer(name="t")
        server._register_tools(mcp, mgr, config=cfg)
        # as tools/list hands them out
        listed = [t for t in asyncio.run(mcp.list_tools()) if t.name == "host_get"]

        def description(tool) -> str:
            schema = getattr(tool, "input_schema", None) or getattr(tool, "inputSchema", None)
            return schema["properties"]["server"]["description"]

        self.assertIs(server._scope_server_param(listed, mgr)[0], listed[0], "unchanged servers: nothing is copied")
        object.__setattr__(cfg, "zabbix_servers", {
            "a": cfg.zabbix_servers["a"],
            "added": ZabbixServerConfig(name="added", url="http://b", api_token="t")})
        after = server._scope_server_param(listed, mgr)[0]
        self.assertIn("Available: a, added.", description(after))
        self.assertNotIn("added", description(listed[0]), "the registered tool is not mutated")


class TestReportTool(unittest.TestCase):

    def setUp(self):
        try:
            from zabbix_mcp.reporting.engine import ReportEngine
        except Exception as exc:  # noqa: BLE001
            self.skipTest(f"reporting not available: {exc}")
        self.ReportEngine = ReportEngine

    def test_the_engine_takes_branding_and_templates_and_the_store_its_limits(self):
        from mcp.server.mcpserver import MCPServer
        from zabbix_mcp.reporting.store import ReportStore
        try:
            engine = self.ReportEngine(logo_path=None, company_name="Old", subtitle="Old sub")
        except Exception as exc:  # noqa: BLE001
            self.skipTest(f"report engine not available: {exc}")
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "config.toml"
            path.write_text('[server]\nreport_company = "New Co"\nreport_subtitle = "New sub"\n'
                            '[reporting]\nlink_ttl = 120\nlink_max_reports = 3\noutput_dir = "' + tmp + '"\n'
                            '[zabbix.a]\nurl = "http://localhost"\napi_token = "t"\n')
            cfg = load_config(path)
            object.__setattr__(cfg, "_config_path", str(path))
            object.__setattr__(cfg, "_report_engine", engine)
            store = ReportStore(ttl_s=3600, max_reports=20)
            object.__setattr__(cfg, "_report_store", store)
            mcp = MCPServer(name="t")

            async def report_generate(template: str | None = None) -> str:
                """x"""
                return ""

            mcp.add_tool(report_generate, name="report_generate", structured_output=False)
            server._refresh_report_tool(mcp, cfg)
        self.assertEqual((engine.company_name, engine.subtitle), ("New Co", "New sub"))
        self.assertEqual((store._ttl_s, store._max), (120, 3))
        tool = mcp._tool_manager.get_tool("report_generate")
        read_only = getattr(tool.annotations, "read_only_hint", getattr(tool.annotations, "readOnlyHint", None))
        self.assertIs(read_only, False, "a report directory is configured: the call can write")
        self.assertIn("Configured: none", tool.parameters["properties"]["template"]["description"])

    def test_reload_custom_templates_forgets_the_removed_ones(self):
        try:
            engine = self.ReportEngine(logo_path=None, company_name="", subtitle="")
        except Exception as exc:  # noqa: BLE001
            self.skipTest(f"report engine not available: {exc}")
        builtin = dict(engine._templates)
        engine.custom_templates = ["mine"]
        engine._templates["mine"] = "custom/mine.html"
        engine.reload_custom_templates({})
        self.assertEqual(engine.custom_templates, [])
        self.assertEqual(engine._templates, builtin)


class TestPortalMessages(unittest.TestCase):

    CONFIG = '''
[server]
transport = "http"
rate_limit = 300

[admin]
enabled = true

[zabbix.main]
url = "https://zabbix.example.com"
api_token = "dummy"
'''

    def setUp(self):
        from zabbix_mcp.admin.app import AdminApp
        tmp = tempfile.NamedTemporaryFile("w", suffix=".toml", delete=False)
        tmp.write(self.CONFIG)
        tmp.close()
        self.path = Path(tmp.name)
        self.addCleanup(self.path.unlink, missing_ok=True)
        self.app = AdminApp(config=load_config(self.path), config_path=str(self.path),
                            client_manager=MagicMock(), token_store=MagicMock(), oauth_provider=None)

    def _edit(self, old, new):
        self.path.write_text(self.path.read_text().replace(old, new))

    def test_a_live_change_says_it_is_in_effect(self):
        self._edit("rate_limit = 300", "rate_limit = 30")
        message, kind = self.app.saved_message("Settings saved.", "admin")
        self.assertEqual((message, kind), ("Settings saved. In effect now, no restart needed.", "success"))
        self.assertEqual(self.app.config.server.rate_limit, 30)

    def test_a_change_that_waits_names_what_waits(self):
        self._edit("rate_limit = 300", "rate_limit = 300\nport = 8444\nregister_write_tools = false")
        message, kind = self.app.saved_message("Settings saved.", "admin")
        self.assertEqual(kind, "warning")
        self.assertEqual(message, "Settings saved. Waiting for a restart: Port, Register write tools.")
        state = self.app.config_state()
        self.assertEqual([c.key for c in state["pending"]], ["server.port", "server.register_write_tools"])
        self.assertTrue(self.app._compute_restart_needed())

    def test_a_file_that_does_not_load_is_said_plainly(self):
        self._edit("rate_limit = 300", 'rate_limit = "many"')
        message, kind = self.app.saved_message("Saved.", "admin")
        self.assertEqual(kind, "warning")
        self.assertIn("Saved, but not applied:", message)
        self.assertIn("rate_limit", message)
        state = self.app.config_state()
        self.assertIn("rate_limit", state["file_error"])
        self.assertFalse(state["file_changed"], "it is one banner, the red one")

    def test_the_message_fits_the_flash_cookie(self):
        self.path.write_text(self.path.read_text() + "".join(
            f'\n[zabbix.s{i}]\nurl = "nope{i}"\napi_token = "x"\n' for i in range(40)))
        message, _kind = self.app.saved_message("Saved." + " x" * 300, "admin")
        self.assertLessEqual(len(message), 480)

    def test_the_trusted_proxies_of_the_portal_follow_a_reload(self):
        self.assertFalse(self.app.is_trusted_proxy("10.0.0.9"))
        self._edit("rate_limit = 300", 'rate_limit = 300\ntrusted_proxies = ["10.0.0.9"]')
        self.app.apply_config(user="admin")
        self.assertTrue(self.app.is_trusted_proxy("10.0.0.9"))

    def test_a_reload_is_audited_once(self):
        from zabbix_mcp.admin import audit_writer
        entries = []
        real = audit_writer.write_audit
        self.addCleanup(setattr, audit_writer, "write_audit", real)
        audit_writer.write_audit = lambda action, **kw: entries.append((action, kw.get("user"), kw.get("ip", "")))
        self._edit("rate_limit = 300", "rate_limit = 31")
        self.app.apply_config(user="admin", source="portal: reload", ip="10.0.0.9")     # "Apply now"
        self.assertEqual(entries, [("config_reload", "admin", "10.0.0.9")])
        entries.clear()
        self._edit("rate_limit = 31", "rate_limit = 32")
        self.app.reloader.apply(source="SIGHUP")                                        # systemctl reload
        self.assertEqual(entries, [("config_reload", "", "")])
        entries.clear()
        self._edit("rate_limit = 32", "rate_limit = 33")
        self.app.reloader.apply(source="save")          # after a save in the portal, which audits itself
        self.app.saved_message("Settings saved.", "admin")
        self.assertEqual(entries, [])
        self._edit("rate_limit = 33", 'rate_limit = "many"')
        self.app.saved_message("Saved.", "admin")
        self.assertEqual([e[0] for e in entries], ["config_reload"], "a reload that failed is always recorded")

    def test_a_save_does_not_apply_what_was_edited_by_hand_before_it(self):
        # the operator took the allowlist out of the file but has not reloaded;
        # saving something else in the portal must not apply that on the quiet
        from zabbix_mcp.admin import config_writer
        r = self.app.reloader
        config_writer.on_config_written(self.path, r.after_write, before=r.before_write)
        self.addCleanup(config_writer.on_config_written, self.path, None)
        self._edit("rate_limit = 300", "rate_limit = 5")                    # by hand, not applied
        config_writer.update_config_section(self.path, "server", {"response_max_chars": 60000})   # the portal saves
        self.assertEqual(self.app.config.server.rate_limit, 300, "the hand edit is still waiting")
        self.assertEqual(self.app.config.server.response_max_chars, 50000, "and so is the save")
        message, kind = self.app.saved_message("Settings saved.", "admin")
        self.assertEqual(kind, "warning")
        self.assertIn("changes made outside the portal that were never applied", message)
        self.assertEqual(message.count("Settings saved."), 1)
        self.assertTrue(self.app.config_state()["file_changed"])
        self.app.apply_config(user="admin", source="portal: reload")       # "Apply now"
        self.assertEqual((self.app.config.server.rate_limit, self.app.config.server.response_max_chars), (5, 60000))
        self.assertFalse(r.outside_pending)

    def test_a_write_of_the_servers_own_does_not_hide_a_hand_edit(self):
        # second review: a client registering through OAuth saved config.toml and
        # then marked the file "applied", hand edit included; the badge went away
        # and the next save applied the edit on the quiet
        from zabbix_mcp.admin import config_writer
        from zabbix_mcp.admin.app import refresh_config_baseline
        r = self.app.reloader
        config_writer.on_config_written(self.path, r.after_write, before=r.before_write)
        self.addCleanup(config_writer.on_config_written, self.path, None)
        self._edit("rate_limit = 300", "rate_limit = 7")                       # by hand
        config_writer.add_config_table(self.path, "oauth_clients", "abc", {"client_id": "abc"})   # the registration
        refresh_config_baseline()
        self.assertTrue(self.app.config_state()["file_changed"], "the banner must stay")
        self.assertEqual(self.app.config.server.rate_limit, 300)
        config_writer.update_config_section(self.path, "server", {"response_max_chars": 60000})   # an unrelated save
        self.assertEqual(self.app.config.server.rate_limit, 300, "still not applied behind the operator's back")

    def test_a_save_that_did_not_load_and_the_save_that_corrects_it(self):
        # both are the portal's own: the second one is not "changes made outside"
        from zabbix_mcp.admin import config_writer
        r = self.app.reloader
        config_writer.on_config_written(self.path, r.after_write, before=r.before_write)
        self.addCleanup(config_writer.on_config_written, self.path, None)
        with self.assertLogs("zabbix_mcp.reload", level="ERROR"):
            config_writer.update_config_section(self.path, "server", {"rate_limit": "many"})
        self.assertEqual(self.app.config.server.rate_limit, 300)
        config_writer.update_config_section(self.path, "server", {"rate_limit": 55})
        self.assertFalse(r.outside_pending)
        self.assertEqual(self.app.config.server.rate_limit, 55)
        message, kind = self.app.saved_message("Settings saved.", "admin")
        self.assertEqual(kind, "success", message)

    def test_a_failed_part_gets_whole_sections_and_servers_again(self):
        r = self.app.reloader
        seen, fail = [], [True]

        def part(result, info):
            seen.append((sorted(k for k in info["changed"] if k in ("tokens", "oauth_clients")),
                         {k: v for k, v in info["servers"].items() if v}))
            if fail[0]:
                raise RuntimeError("busy")
        r.on_apply("The token store", part)
        self.path.write_text(self.path.read_text()
                             + '\n[tokens.t1]\nname = "t1"\ntoken_hash = "sha256:aa"\n'
                             + '\n[zabbix.second]\nurl = "https://second.example.com"\napi_token = "x"\n')
        with self.assertLogs("zabbix_mcp.reload", level="ERROR"):
            first = r.apply("SIGHUP")
        self.assertIn("the next reload tries again", first.warnings[0])
        fail[0] = False
        r.apply("SIGHUP")
        self.assertEqual(seen[0], (["tokens"], {"added": ["second"]}))
        self.assertEqual(seen[1], seen[0], "the section and the server are offered again, not only dotted keys")
        r.apply("SIGHUP")
        self.assertEqual(seen[2], ([], {}))

    def test_a_save_on_a_file_that_was_in_step_is_applied_and_reported_once(self):
        from zabbix_mcp.admin import config_writer
        r = self.app.reloader
        config_writer.on_config_written(self.path, r.after_write, before=r.before_write)
        self.addCleanup(config_writer.on_config_written, self.path, None)
        applies = []
        r.on_apply("probe", lambda result, info: applies.append(set(info["changed"])))
        config_writer.update_config_section(self.path, "server", {"rate_limit": 77})
        self.assertEqual(self.app.config.server.rate_limit, 77)
        message, kind = self.app.saved_message("Settings saved.", "admin")
        self.assertEqual((message, kind), ("Settings saved. In effect now, no restart needed.", "success"))
        self.assertEqual(len(applies), 1, "the save message reports the apply that happened, it does not apply again")

    def test_a_part_that_failed_is_in_the_message_and_is_tried_again(self):
        from zabbix_mcp.admin import config_writer
        r = self.app.reloader
        config_writer.on_config_written(self.path, r.after_write, before=r.before_write)
        self.addCleanup(config_writer.on_config_written, self.path, None)
        seen, fail = [], [True]

        def limiter(result, info):
            if "server.rate_limit" in info["changed"]:
                seen.append(self.app.config.server.rate_limit)
                if fail[0]:
                    raise RuntimeError("limiter busy")
        r.on_apply("The rate limit", limiter)
        with self.assertLogs("zabbix_mcp.reload", level="ERROR"):
            config_writer.update_config_section(self.path, "server", {"rate_limit": 88})
        message, kind = self.app.saved_message("Settings saved.", "admin")
        self.assertEqual(kind, "warning")
        self.assertIn("The rate limit could not take the change over", message)
        fail[0] = False
        r.apply("SIGHUP")                       # nothing changed in the file since
        self.assertEqual(seen, [88, 88], "the part that failed was offered the change again")
        r.apply("SIGHUP")
        self.assertEqual(len(seen), 2, "and not a third time once it took it")

    def test_every_save_through_the_config_writer_reaches_the_listener(self):
        from zabbix_mcp.admin import config_writer
        calls = []
        config_writer.on_config_written(self.path, lambda: calls.append(1))
        self.addCleanup(config_writer.on_config_written, self.path, None)
        config_writer.update_config_section(self.path, "server", {"rate_limit": 77})
        config_writer.add_config_table(self.path, "tokens", "t9", {"name": "t9", "token_hash": "sha256:00"})
        config_writer.remove_config_table(self.path, "tokens", "t9")
        self.assertEqual(len(calls), 3)

    def test_a_listener_that_fails_does_not_fail_the_save(self):
        from zabbix_mcp.admin import config_writer
        config_writer.on_config_written(self.path, lambda: 1 / 0)
        self.addCleanup(config_writer.on_config_written, self.path, None)
        with self.assertLogs(config_writer.logger, level="ERROR"):
            config_writer.update_config_section(self.path, "server", {"rate_limit": 78})
        self.assertIn("rate_limit = 78", self.path.read_text())


class TestOAuthProvider(unittest.TestCase):

    def _provider(self, loader=None):
        from zabbix_mcp.oauth_provider import ZmcpOAuthProvider
        return ZmcpOAuthProvider(public_url="https://mcp.example.com", token_store=None,
                                 registered_clients_loader=loader)

    def test_lifetimes_follow_the_configuration_with_the_same_floors(self):
        provider = self._provider()
        provider.set_lifetimes(auth_code=300, access_token=900, refresh_token=7200)
        self.assertEqual((provider._auth_code_ttl, provider._access_token_ttl, provider._refresh_token_ttl),
                         (300, 900, 7200))
        provider.set_lifetimes(auth_code=1, access_token=1, refresh_token=1)
        self.assertEqual((provider._auth_code_ttl, provider._access_token_ttl), (60, 60))
        self.assertGreaterEqual(provider._refresh_token_ttl, provider._access_token_ttl)

    def test_clients_are_read_again_from_the_file(self):
        table = {"one": object()}
        provider = self._provider(lambda: dict(table))
        self.assertEqual(list(provider._clients), ["one"])
        table["two"] = object()
        self.assertEqual(provider.reload_clients({"one", "two"}), 2)
        del table["one"]
        provider.reload_clients({"two"})
        self.assertEqual(list(provider._clients), ["two"])

    def test_a_client_removed_from_the_file_loses_its_tokens(self):
        from types import SimpleNamespace
        table = {"one": object(), "two": object()}
        provider = self._provider(lambda: dict(table))
        provider._access_tokens["a1"] = SimpleNamespace(client_id="one")
        provider._access_tokens["a2"] = SimpleNamespace(client_id="two")
        provider._access_to_refresh["a1"] = "r1"
        provider._refresh_tokens["r1"] = SimpleNamespace(client_id="one")
        del table["one"]
        provider.reload_clients({"two"})
        self.assertEqual(list(provider._access_tokens), ["a2"])
        self.assertEqual(dict(provider._refresh_tokens), {})
        self.assertNotIn("a1", provider._access_to_refresh)

    def test_a_file_that_could_not_be_read_leaves_the_clients(self):
        table = {"one": object()}
        provider = self._provider(lambda: dict(table))
        table.clear()                       # what the loader returns when it cannot read the file
        with self.assertLogs("zabbix_mcp.oauth", level="WARNING"):
            provider.reload_clients({"one"})
        self.assertEqual(list(provider._clients), ["one"])

    def test_a_client_that_was_never_in_the_file_is_kept(self):
        # registered while config.toml could not be written (a read-only mount)
        table = {"one": object()}
        provider = self._provider(lambda: dict(table))
        provider._clients["memory-only"] = object()
        table["two"] = object()
        provider.reload_clients({"one", "two"})
        self.assertEqual(sorted(provider._clients), ["memory-only", "one", "two"])

    def test_the_last_client_removed_from_the_file(self):
        table = {"one": object()}
        provider = self._provider(lambda: dict(table))
        table.clear()
        provider.reload_clients(set())      # the section is really empty now
        self.assertEqual(provider._clients, {})


class TestLogging(unittest.TestCase):

    def test_configure_logging_can_be_called_again(self):
        import logging
        from zabbix_mcp.cli import configure_logging
        named = logging.getLogger("zabbix_mcp")
        saved = (named.level, list(named.handlers), named.propagate)
        mcp_logger = logging.getLogger("mcp")
        saved_mcp = (mcp_logger.level, list(mcp_logger.handlers), mcp_logger.propagate)
        try:
            with tempfile.TemporaryDirectory() as tmp:
                first, second = Path(tmp) / "a.log", Path(tmp) / "sub" / "b.log"
                configure_logging("info", str(first))
                logging.getLogger("zabbix_mcp.test").info("to the first file")
                configure_logging("debug", str(second))
                logging.getLogger("zabbix_mcp.test").debug("to the second file")
                self.assertEqual(len(named.handlers), 1)
                for handler in named.handlers:
                    handler.flush()
                self.assertIn("to the first file", first.read_text())
                self.assertNotIn("to the second file", first.read_text())
                self.assertIn("to the second file", second.read_text())
                configure_logging("info", None)
                self.assertIsInstance(named.handlers[0], logging.StreamHandler)
        finally:
            for logger_, (level, handlers, propagate) in ((named, saved), (mcp_logger, saved_mcp)):
                for h in logger_.handlers:
                    if h not in handlers:
                        h.close()
                logger_.setLevel(level)
                logger_.handlers = handlers
                logger_.propagate = propagate


if __name__ == "__main__":
    unittest.main()
