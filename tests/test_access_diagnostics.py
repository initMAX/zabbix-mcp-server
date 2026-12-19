#
# Zabbix MCP Server
# Copyright (C) 2026 initMAX s.r.o.
#
# This program is free software: you can redistribute it and/or modify it under
# the terms of the GNU Affero General Public License as published by the Free
# Software Foundation, version 3.
#

"""What the HTTP layer refused is kept for the admin portal.

A refused client sees "421 Invalid Host header" or "403 Forbidden" and the
operator saw nothing outside the log (#112). The record is fed from request
headers, so it has to stay small and harmless whatever is sent.
"""

import asyncio
import logging
import unittest
from pathlib import Path

from mcp.server.transport_security import TransportSecurityMiddleware, TransportSecuritySettings
from starlette.requests import Request

from zabbix_mcp import access_diagnostics as ad


def _sdk_request(settings, host, origin=None):
    headers = [(b"host", host.encode())] if host is not None else []
    if origin is not None:
        headers.append((b"origin", origin.encode()))
    request = Request({"type": "http", "method": "GET", "path": "/mcp",
                       "headers": headers, "query_string": b""})
    return asyncio.run(TransportSecurityMiddleware(settings).validate_request(request))


class TestRecord(unittest.TestCase):

    def setUp(self):
        self.d = ad.AccessDiagnostics()

    def test_counts_per_value(self):
        for _ in range(3):
            self.d.record(ad.HOST, "10.1.2.3:8080")
        self.d.record(ad.HOST, "other:1")
        snap = self.d.snapshot()
        self.assertEqual(snap["total"], 4)
        self.assertEqual(snap["totals"][ad.HOST], 4)
        by_value = {e["value"]: e["count"] for e in snap["refused"][ad.HOST]}
        self.assertEqual(by_value, {"10.1.2.3:8080": 3, "other:1": 1})

    def test_the_number_of_values_is_capped(self):
        # a scanner sending a new Host on every request must not grow memory
        for i in range(1000):
            self.d.record(ad.HOST, f"host-{i}.example")
        snap = self.d.snapshot()
        self.assertEqual(len(snap["refused"][ad.HOST]), ad._MAX_VALUES_PER_KIND)
        self.assertEqual(snap["totals"][ad.HOST], 1000)
        # the newest values are the ones kept
        self.assertEqual(snap["refused"][ad.HOST][0]["value"], "host-999.example")

    def test_a_long_value_is_cut(self):
        self.d.record(ad.ORIGIN, "x" * 5000)
        value = self.d.snapshot()["refused"][ad.ORIGIN][0]["value"]
        self.assertLessEqual(len(value), ad._MAX_VALUE_LEN + 3)

    def test_control_characters_are_replaced(self):
        self.d.record(ad.HOST, "a\r\nb\x00c\x1b[31m")
        value = self.d.snapshot()["refused"][ad.HOST][0]["value"]
        self.assertTrue(value.isprintable(), value)

    def test_an_unknown_kind_is_ignored(self):
        self.d.record("nonsense", "x")
        self.assertEqual(self.d.snapshot()["total"], 0)

    def test_the_snapshot_is_a_copy(self):
        self.d.record(ad.HOST, "h")
        snap = self.d.snapshot()
        snap["refused"][ad.HOST][0]["count"] = 99
        self.assertEqual(self.d.snapshot()["refused"][ad.HOST][0]["count"], 1)


class TestSdkRefusalsAreSeen(unittest.TestCase):
    """The SDK answers 421 / 403 itself; its logger is where we learn of it."""

    def setUp(self):
        self.d = ad.AccessDiagnostics()
        self.sdk_logger = logging.getLogger(ad._SDK_LOGGER)
        self._filters = list(self.sdk_logger.filters)
        self._level = self.sdk_logger.level
        self.sdk_logger.filters[:] = []
        ad.watch_sdk_refusals(self.d)
        self.settings = TransportSecuritySettings(
            enable_dns_rebinding_protection=True,
            allowed_hosts=["mcp.example.com"], allowed_origins=["https://mcp.example.com"],
        )

    def tearDown(self):
        self.sdk_logger.filters[:] = self._filters
        self.sdk_logger.setLevel(self._level)

    def test_a_refused_host(self):
        response = _sdk_request(self.settings, "10.1.2.3:8080")
        self.assertEqual(response.status_code, 421)
        self.assertEqual(self.d.snapshot()["refused"][ad.HOST][0]["value"], "10.1.2.3:8080")

    def test_a_refused_origin(self):
        response = _sdk_request(self.settings, "mcp.example.com", "a-bb.example.com")
        self.assertEqual(response.status_code, 403)
        self.assertEqual(self.d.snapshot()["refused"][ad.ORIGIN][0]["value"], "a-bb.example.com")

    def test_a_missing_host(self):
        response = _sdk_request(self.settings, None)
        self.assertEqual(response.status_code, 421)
        self.assertEqual(self.d.snapshot()["totals"][ad.HOST], 1)

    def test_an_accepted_request_leaves_nothing(self):
        self.assertIsNone(_sdk_request(self.settings, "mcp.example.com", "https://mcp.example.com"))
        self.assertEqual(self.d.snapshot()["total"], 0)

    def test_seen_when_the_log_level_hides_warnings_and_the_log_stays_quiet(self):
        # log_level = "error" in config.toml must not blind the portal,
        # and the portal must not make the log louder than asked
        self.sdk_logger.filters[:] = []
        self.sdk_logger.setLevel(logging.NOTSET)
        parent = logging.getLogger("mcp")
        parent_level = parent.level
        parent.setLevel(logging.ERROR)
        seen = []

        class _Collect(logging.Handler):
            def emit(self, record):
                seen.append(record.getMessage())

        collector = _Collect()
        parent.addHandler(collector)
        try:
            ad.watch_sdk_refusals(self.d)
            _sdk_request(self.settings, "10.1.2.3:8080")
        finally:
            parent.removeHandler(collector)
            parent.setLevel(parent_level)
        self.assertEqual(self.d.snapshot()["totals"][ad.HOST], 1)
        self.assertEqual(seen, [])

    def test_the_warning_still_reaches_the_log_at_the_default_level(self):
        seen = []

        class _Collect(logging.Handler):
            def emit(self, record):
                seen.append(record.getMessage())

        collector = _Collect()
        self.sdk_logger.addHandler(collector)
        try:
            _sdk_request(self.settings, "10.1.2.3:8080")
        finally:
            self.sdk_logger.removeHandler(collector)
        # MCP SDK 2.4 quotes the value, the older ones do not
        self.assertIn(seen, (["Invalid Host header: 10.1.2.3:8080"], ["Invalid Host header: '10.1.2.3:8080'"]))

    def test_a_value_the_sdk_quotes_is_recorded_as_it_was_sent(self):
        for logged, sent in (("'10.1.2.3:8080'", "10.1.2.3:8080"), ("10.1.2.3:8080", "10.1.2.3:8080"),
                             ('"it\'s"', "it's"), ("'", "'"), ("'a' + 'b'", "'a' + 'b'"), ("''", "")):
            self.assertEqual(ad._unquoted(logged), sent, logged)

    def test_the_filter_is_attached_once(self):
        ad.watch_sdk_refusals(self.d)
        ad.watch_sdk_refusals(self.d)
        mine = [f for f in self.sdk_logger.filters if isinstance(f, ad._SdkRefusalFilter)]
        self.assertEqual(len(mine), 1)


class TestStateAndAdvice(unittest.TestCase):

    def _configured(self, **kw):
        d = ad.AccessDiagnostics()
        base = dict(transport="http", bind_host="0.0.0.0", port=8080,
                    transport_security=None, ip_allowlist=None, public_url=None)
        base.update(kw)
        d.configure(**base)
        return d

    def test_no_settings_on_all_interfaces_is_off(self):
        self.assertEqual(self._configured().snapshot()["state"]["mode"], "off")

    def test_no_settings_on_a_local_bind_is_the_sdk_localhost_check(self):
        for host in ("127.0.0.1", "localhost", "::1"):
            state = self._configured(bind_host=host).snapshot()["state"]
            self.assertEqual(state["mode"], "localhost")
            self.assertIn("127.0.0.1:*", state["allowed_hosts"])

    def test_the_localhost_default_matches_the_sdk(self):
        # what the portal shows must be what the SDK enforces
        from mcp.server.mcpserver import MCPServer
        app = MCPServer("t").streamable_http_app(host="127.0.0.1")
        import inspect, mcp.server.lowlevel.server as low
        source = inspect.getsource(low)
        state = self._configured(bind_host="127.0.0.1").snapshot()["state"]
        for value in state["allowed_hosts"] + state["allowed_origins"]:
            self.assertIn(f'"{value}"', source)
        self.assertIsNotNone(app)

    def test_settings_are_shown_as_given(self):
        ts = TransportSecuritySettings(allowed_hosts=["mcp.example.com"], allowed_origins=["https://mcp.example.com"])
        state = self._configured(transport_security=ts, public_url="https://mcp.example.com").snapshot()["state"]
        self.assertEqual(state["mode"], "configured")
        self.assertEqual(state["allowed_hosts"], ["mcp.example.com"])

    def test_nothing_refused_nothing_said(self):
        self.assertEqual(ad.advice(self._configured().snapshot()), [])

    def test_a_refused_host_with_public_url_names_the_public_url(self):
        ts = TransportSecuritySettings(allowed_hosts=["mcp.example.com"], allowed_origins=[])
        d = self._configured(transport_security=ts, public_url="https://mcp.example.com")
        d.record(ad.HOST, "10.1.2.3:8080")
        (item,) = ad.advice(d.snapshot())
        self.assertEqual(item["level"], "warning")
        self.assertIn("10.1.2.3:8080", item["text"])
        self.assertIn("https://mcp.example.com", item["text"])
        self.assertIn("421", item["text"])

    def test_origin_only_mode_is_shown_as_such(self):
        ts = TransportSecuritySettings(enable_dns_rebinding_protection=False,
                                       allowed_hosts=[], allowed_origins=["https://app.example.com"])
        d = self._configured(transport_security=ts)
        state = d.snapshot()["state"]
        self.assertEqual(state["mode"], "origin_only")
        self.assertEqual(state["allowed_origins"], ["https://app.example.com"])
        self.assertEqual(ad.advice(d.snapshot()), [])

    def test_a_refused_host_names_additional_hosts(self):
        ts = TransportSecuritySettings(allowed_hosts=["mcp.example.com"], allowed_origins=[])
        d = self._configured(transport_security=ts, public_url="https://mcp.example.com")
        d.record(ad.HOST, "10.1.2.3:8080")
        self.assertIn("additional_hosts", ad.advice(d.snapshot())[0]["text"])

    def test_a_refused_client_address_points_at_the_ip_allowlist(self):
        d = self._configured(ip_allowlist=["10.0.0.0/24"])
        d.record(ad.CLIENT_IP, "192.168.1.7")
        (item,) = ad.advice(d.snapshot())
        self.assertIn("192.168.1.7", item["text"])
        self.assertIn("IP allowlist", item["text"])
        self.assertIn("trusted_proxies", item["text"])

    def test_before_configure_there_is_no_state(self):
        self.assertIsNone(ad.AccessDiagnostics().snapshot()["state"])
        self.assertEqual(ad.advice(ad.AccessDiagnostics().snapshot()), [])


class TestIpAllowlistRefusalsAreRecorded(unittest.TestCase):

    def setUp(self):
        ad.diagnostics.reset()

    def tearDown(self):
        ad.diagnostics.reset()

    def _call(self, client):
        from zabbix_mcp.server import _IPAllowlistMiddleware
        sent = []

        async def inner(scope, receive, send):
            await send({"type": "http.response.start", "status": 200, "headers": []})

        async def send(message):
            sent.append(message)

        app = _IPAllowlistMiddleware(inner, ["10.0.0.0/24"])
        asyncio.run(app({"type": "http", "client": client, "headers": []}, None, send))
        return sent[0]["status"]

    def test_a_refused_client_is_recorded(self):
        self.assertEqual(self._call(("192.168.1.7", 5555)), 403)
        snap = ad.diagnostics.snapshot()
        self.assertEqual(snap["refused"][ad.CLIENT_IP][0]["value"], "192.168.1.7")

    def test_an_allowed_client_is_not(self):
        self.assertEqual(self._call(("10.0.0.9", 5555)), 200)
        self.assertEqual(ad.diagnostics.snapshot()["total"], 0)


class TestDashboardPanelEscapes(unittest.TestCase):
    """The values come from request headers: the template must not trust them."""

    def test_no_safe_filter_in_the_panel(self):
        template = Path(ad.__file__).parent / "admin" / "templates" / "dashboard.html"
        text = template.read_text()
        panel = text[text.index("<!-- Client access"):text.index("<!-- Recent Audit Activity -->")]
        self.assertIn("{{ row.value }}", panel)
        self.assertNotIn("|safe", panel.replace(" ", ""))


if __name__ == "__main__":
    unittest.main()
