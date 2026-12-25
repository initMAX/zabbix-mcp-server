#
# Zabbix MCP Server
# Copyright (C) 2026 initMAX s.r.o.
#
# This program is free software: you can redistribute it and/or modify it under
# the terms of the GNU Affero General Public License as published by the Free
# Software Foundation, version 3.
#

"""GET /metrics (issue #127): the format, what is counted, who may read it,
and that nothing is there while no token may.
"""

from __future__ import annotations

import asyncio
import json
import re
import subprocess
import sys
import threading
import unittest
from pathlib import Path
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).parent))

from fake_zabbix import FakeZabbix  # noqa: E402
from test_portal_forms_1461 import _Case, _Form  # noqa: E402
from test_reload_e2e import (  # noqa: E402
    SRC, TOKEN_ALL, TOKEN_DEAD, TOKEN_ONE, _Server, _token_section, _zabbix_section,
)
from test_usage_e2e import _call  # noqa: E402

from zabbix_mcp import metrics as metrics_mod  # noqa: E402
from zabbix_mcp.client import ClientManager, RateLimitError  # noqa: E402
from zabbix_mcp.config import AppConfig, ServerConfig, TelemetryConfig, ZabbixServerConfig  # noqa: E402
from zabbix_mcp.metrics import BUCKETS, Metrics, caller_labels, render  # noqa: E402
from zabbix_mcp.server import ZabbixMCPServer, _Watch  # noqa: E402
from zabbix_mcp.token_store import TokenInfo, TokenStore, current_token_info, rejection_counted  # noqa: E402

_SAMPLE = re.compile(r'([a-z_]+)(?:\{((?:[a-z_]+="(?:[^"\\\n]|\\["\\n])*",?)*)\})? (\S+)')
_LABEL = re.compile(r'([a-z_]+)="((?:[^"\\\n]|\\["\\n])*)"')


def parse(text: str) -> tuple[dict[str, str], dict[tuple, float]]:
    """(type per family, value per series) of an exposition, checked line by line."""
    types: dict[str, str] = {}
    helped: set[str] = set()
    samples: dict[tuple, float] = {}
    assert text.endswith("\n")
    for line in text.splitlines():
        if line.startswith("# HELP "):
            helped.add(line.split(" ", 3)[2])
            continue
        if line.startswith("# TYPE "):
            _hash, _type, name, kind = line.split(" ")
            assert name not in types, f"{name} twice"
            assert name in helped, f"{name} without HELP"
            types[name] = kind
            continue
        match = _SAMPLE.fullmatch(line)
        assert match, f"not a sample: {line!r}"
        name, labels, value = match.groups()
        unescaped = tuple((k, re.sub(r'\\(.)', lambda m: "\n" if m[1] == "n" else m[1], v))
                          for k, v in _LABEL.findall(labels or ""))
        key = (name, *unescaped)
        assert key not in samples, f"series twice: {line}"
        family = name if name in types else re.sub(r"_(bucket|sum|count)$", "", name)
        assert family in types, f"{name} before its TYPE"
        samples[key] = float(value)
    return types, samples


def _run(coro):
    return asyncio.run(coro)


class TestFormat(unittest.TestCase):

    def test_every_series_of_the_proposal(self):
        token = SimpleNamespace(name="ci-pipeline", expires_at="2027-01-01", revoked=False)
        m = Metrics(version="9.9", servers=lambda: ["production"], tokens=lambda: [token], sessions=lambda: 2,
                    settings=lambda only_sent: [("server", "MCP server", "telemetry", True)],
                    delivery=lambda: [("traces", "grpc", False)])
        m.tool_call("Zabbix monitoring", "token", "host_get", True, 0.03)
        m.tool_call("claude.ai", "oauth", "problem_get", False, 0.2)
        m.auth_rejected("expired")
        m.rate_limited("claude.ai", "oauth")
        m.zabbix_request("production", True)
        types, s = parse(render(m.families()))
        self.assertEqual(types, {
            "zabbix_mcp_build_info": "gauge",
            "zabbix_mcp_tool_calls_total": "counter",
            "zabbix_mcp_tool_duration_seconds": "histogram",
            "zabbix_mcp_caller_last_call_timestamp_seconds": "gauge",
            "zabbix_mcp_auth_rejected_total": "counter",
            "zabbix_mcp_rate_limited_total": "counter",
            "zabbix_mcp_sessions": "gauge",
            "zabbix_mcp_token_expiry_timestamp_seconds": "gauge",
            "zabbix_mcp_zabbix_api_requests_total": "counter",
            "zabbix_mcp_setting_enabled": "gauge",
            "zabbix_mcp_setting_value": "gauge",
            "zabbix_mcp_setting_info": "gauge",
            "zabbix_mcp_telemetry_delivery_up": "gauge",
        })
        self.assertEqual(s[("zabbix_mcp_build_info", ("version", "9.9"))], 1)
        calls = "zabbix_mcp_tool_calls_total"
        self.assertEqual(s[(calls, ("caller", "Zabbix monitoring"), ("kind", "token"), ("tool", "host_get"),
                            ("result", "ok"))], 1)
        self.assertEqual(s[(calls, ("caller", "claude.ai"), ("kind", "oauth"), ("tool", "problem_get"),
                            ("result", "error"))], 1)
        self.assertEqual(s[(calls, ("caller", "claude.ai"), ("kind", "oauth"), ("tool", "problem_get"),
                            ("result", "ok"))], 0, "the other result exists from the start")
        self.assertEqual(s[("zabbix_mcp_auth_rejected_total", ("reason", "expired"))], 1)
        self.assertEqual(s[("zabbix_mcp_auth_rejected_total", ("reason", "ip_not_allowed"))], 0)
        self.assertEqual(s[("zabbix_mcp_rate_limited_total", ("caller", "claude.ai"), ("kind", "oauth"))], 1)
        self.assertEqual(s[("zabbix_mcp_rate_limited_total", ("caller", "Zabbix monitoring"), ("kind", "token"))], 0)
        self.assertEqual(s[("zabbix_mcp_sessions",)], 2)
        self.assertEqual(s[("zabbix_mcp_token_expiry_timestamp_seconds", ("token", "ci-pipeline"))], 1798761600)
        self.assertEqual(s[("zabbix_mcp_zabbix_api_requests_total", ("server", "production"), ("result", "ok"))], 1)
        self.assertGreater(s[("zabbix_mcp_caller_last_call_timestamp_seconds", ("caller", "claude.ai"),
                              ("kind", "oauth"))], 1.7e9)

    def test_the_buckets_are_cumulative_and_end_with_inf(self):
        m = Metrics(version="1")
        for seconds in (0.01, 0.025, 0.03, 2.0, 100.0):
            m.tool_call("a", "token", "host_get", True, seconds)
        text = render(m.families())
        _types, s = parse(text)
        rows = [(key[2][1], value) for key, value in s.items() if key[0].endswith("_bucket")]
        self.assertEqual([le for le, _v in rows], [f"{b:g}" for b in BUCKETS] + ["+Inf"])
        values = [v for _le, v in rows]
        self.assertEqual(values, sorted(values))
        by_le = dict(rows)
        self.assertEqual((by_le["0.025"], by_le["0.05"], by_le["1"], by_le["2.5"], by_le["60"], by_le["+Inf"]),
                         (2, 3, 3, 4, 4, 5), "a bound belongs to its own bucket (le)")
        self.assertEqual(s[("zabbix_mcp_tool_duration_seconds_count", ("tool", "host_get"))], 5)
        self.assertAlmostEqual(s[("zabbix_mcp_tool_duration_seconds_sum", ("tool", "host_get"))], 102.065)

    def test_label_values_are_escaped(self):
        m = Metrics(version='1"\\\n')
        m.tool_call('Kov\u00e1\u0159 "x" \\ y', "token", "host_get", True, 0)
        text = render(m.families())
        self.assertIn(r'zabbix_mcp_build_info{version="1\"\\\n"} 1', text)
        _types, s = parse(text)
        self.assertIn('Kov\u00e1\u0159 "x" \\ y', {v for key in s for k, v in key[1:] if k == "caller"})

    def test_a_line_break_in_a_token_name_cannot_make_a_line(self):
        info = TokenInfo(id="x", name='evil\nzabbix_mcp_sessions 99', token_hash="")
        self.assertNotIn("\n", caller_labels(info)[0])

    def test_an_empty_server_renders(self):
        _types, s = parse(render(Metrics(version="1").families()))
        self.assertNotIn(("zabbix_mcp_sessions",), s, "not known over SSE and stdio: left out, not 0")


class TestBounds(unittest.TestCase):

    def test_callers_beyond_the_limit_are_one_series(self):
        m = Metrics(version="1")
        limit = metrics_mod.MAX_CALLERS
        for n in range(limit + 50):
            m.tool_call(f"client-{n}", "oauth", "host_get", True, 0)
        m.rate_limited("yet another", "oauth")
        m.tool_call("client-1", "oauth", "host_get", True, 0)
        _types, s = parse(render(m.families()))
        callers = {dict(k[1:])["caller"] for k in s if k[0] == "zabbix_mcp_tool_calls_total"}
        self.assertEqual(len(callers), limit + 1)
        self.assertEqual(s[("zabbix_mcp_tool_calls_total", ("caller", "(other)"), ("kind", "other"),
                            ("tool", "host_get"), ("result", "ok"))], 50)
        self.assertEqual(s[("zabbix_mcp_rate_limited_total", ("caller", "(other)"), ("kind", "other"))], 1)
        self.assertEqual(s[("zabbix_mcp_tool_calls_total", ("caller", "client-1"), ("kind", "oauth"),
                            ("tool", "host_get"), ("result", "ok"))], 2, "a caller that is known stays itself")

    def test_the_names_are_those_of_the_usage_page(self):
        self.assertEqual(caller_labels(None), ("(no authentication)", "none"))
        self.assertEqual(caller_labels(TokenInfo(id="ci", name="CI", token_hash="sha256:ab")), ("CI", "token"))
        self.assertEqual(caller_labels(TokenInfo(id="oauth:claude.ai", name="oauth:claude.ai:boss", token_hash="")),
                         ("claude.ai", "oauth"))

    def test_expiry_takes_tokens_that_can_expire(self):
        def token(name, expires, revoked=False):
            return SimpleNamespace(name=name, expires_at=expires, revoked=revoked)
        m = Metrics(version="1", tokens=lambda: [
            token("never", None), token("odd", "soon"), token("gone", "2027-01-01", True),
            token("past", "2020-01-01T00:00:00Z"), token("twice", "2027-01-02"), token("twice", "2027-01-01")])
        _types, s = parse(render(m.families()))
        self.assertEqual({k[1][1]: v for k, v in s.items() if "expiry" in k[0]},
                         {"past": 1577836800, "twice": 1798761600})

    def test_an_unknown_reason_is_no_new_series(self):
        m = Metrics(version="1")
        m.auth_rejected("something else")
        _types, s = parse(render(m.families()))
        self.assertEqual(sum(v for k, v in s.items() if k[0] == "zabbix_mcp_auth_rejected_total"), 1)


def _token(value: str = "v", **fields) -> dict:
    import hashlib
    return {"name": "T", "token_hash": "sha256:" + hashlib.sha256(value.encode()).hexdigest(), **fields}


class _Parts:
    """The objects a server is made of, without a listener."""

    def __init__(self, tokens: dict | None = None, rate_limit: int = 300, **telemetry) -> None:
        self.config = AppConfig(
            server=ServerConfig(rate_limit=rate_limit), telemetry=TelemetryConfig(**telemetry),
            zabbix_servers={"a": ZabbixServerConfig("a", "http://127.0.0.1:9/zbx", "t")})
        self.clients = ClientManager(self.config)
        self.store = TokenStore()
        self.store.load_from_config(tokens or {})
        self.mcp = ZabbixMCPServer(name="t")

        @self.mcp.tool()
        async def host_get(server: str = "a", fail: bool = False) -> str:
            if fail:
                raise ValueError(f"no such thing on {server}")
            return "[]"
        self.watch = _Watch(self.config, self.mcp, self.clients, self.store, host="127.0.0.1", port=1)

    def hooks(self) -> list:
        return [self.mcp.observer, self.clients.observer, self.clients._rate_limiter.on_limited,
                self.store.on_rejected]


class TestOffMeansUntouched(unittest.TestCase):

    def test_nothing_is_put_in_the_way(self):
        parts = _Parts({"a": _token()})
        self.assertEqual(parts.watch.configure(), "")
        self.assertEqual(parts.hooks(), [None] * 4)
        self.assertIsNone(parts.watch.metrics)

    def test_no_module_is_imported_for_it(self):
        code = ("import sys\n"
                "from zabbix_mcp.config import AppConfig, ZabbixServerConfig\n"
                "from zabbix_mcp.client import ClientManager\n"
                "from zabbix_mcp.server import _Watch, ZabbixMCPServer\n"
                "from zabbix_mcp.token_store import TokenStore\n"
                "c = AppConfig(zabbix_servers={'a': ZabbixServerConfig('a', 'http://127.0.0.1:9', 't')})\n"
                "s = TokenStore(); w = _Watch(c, ZabbixMCPServer(name='t'), ClientManager(c), s, host='h', port=1)\n"
                "s.load_from_config({}); w.configure(); w.stop()\n"
                "print([m for m in sys.modules if m in ('zabbix_mcp.metrics', 'zabbix_mcp.telemetry', "
                "'zabbix_mcp.observability', 'grpc', 'requests') or m.startswith(('opentelemetry.sdk', "
                "'opentelemetry.exporter'))])\n")
        out = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, timeout=60,
                             env={"PYTHONPATH": SRC, "PATH": "/usr/bin:/bin"})
        self.assertEqual(out.stdout.strip(), "[]", out.stderr)

    def test_switched_on_and_off_while_running(self):
        parts = _Parts({"a": _token()})
        parts.watch.configure()
        parts.store.load_from_config({"a": _token(allow_metrics=True)})
        self.assertNotIn(None, parts.hooks())
        first = parts.watch.metrics
        _run(parts.mcp.call_tool("host_get", {}))
        parts.store.load_from_config({"a": _token(allow_metrics=True, name="renamed"), "b": _token("w")})
        self.assertIs(parts.watch.metrics, first, "another change of the tokens does not reset the counters")
        parts.store.load_from_config({"a": _token()})
        self.assertEqual(parts.hooks(), [None] * 4)
        self.assertIsNone(parts.watch.metrics)

    def test_a_revoked_token_does_not_switch_it_on(self):
        parts = _Parts()
        parts.store.load_from_config({"a": _token(allow_metrics=True, is_active=False)})
        self.assertEqual(parts.hooks(), [None] * 4)


class TestCounting(unittest.TestCase):

    def setUp(self):
        self.parts = _Parts({"a": _token(allow_metrics=True)}, rate_limit=1)
        self.parts.watch.configure()

    def series(self) -> dict:
        return parse(render(self.parts.watch.metrics.families()))[1]

    def test_calls_errors_and_unknown_tools(self):
        mcp = self.parts.mcp
        token = current_token_info.set(TokenInfo(id="ci", name="CI", token_hash="sha256:secret-hash"))
        try:
            _run(mcp.call_tool("host_get", {}))
            for name, arguments in (("host_get", {"fail": True}), ("host_get", {"nope": 1}), ("made_up", {})):
                with self.assertRaises(Exception):
                    _run(mcp.call_tool(name, arguments))
        finally:
            current_token_info.reset(token)
        s = self.series()
        ci = (("caller", "CI"), ("kind", "token"))
        self.assertEqual(s[("zabbix_mcp_tool_calls_total", *ci, ("tool", "host_get"), ("result", "ok"))], 1)
        self.assertEqual(s[("zabbix_mcp_tool_calls_total", *ci, ("tool", "host_get"), ("result", "error"))], 2)
        self.assertEqual(s[("zabbix_mcp_tool_calls_total", *ci, ("tool", "(unknown tool)"), ("result", "error"))], 1)
        text = render(self.parts.watch.metrics.families())
        self.assertNotIn("made_up", text)
        self.assertNotIn("secret-hash", text)

    def test_zabbix_requests_and_the_rate_limit(self):
        clients = self.parts.clients
        clients._call_shared = lambda server, method, params: []
        clients.call("a", "host.get", {})
        with self.assertRaises(RateLimitError):
            clients.call("a", "host.get", {})
        # as call() hands a caller's own token on: the call was counted there (a direct
        # call_with_session is counted itself and would be refused by the used-up limit)
        from zabbix_mcp.client import rate_limit_counted
        counted = rate_limit_counted.set(True)
        try:
            with self.assertRaises(OSError):
                clients.call_with_session("a", "host.get", {}, "session")      # nothing listens there
        finally:
            rate_limit_counted.reset(counted)
        s = self.series()
        self.assertEqual(s[("zabbix_mcp_zabbix_api_requests_total", ("server", "a"), ("result", "ok"))], 1)
        self.assertEqual(s[("zabbix_mcp_zabbix_api_requests_total", ("server", "a"), ("result", "error"))], 1,
                         "a call the limit refused was no request")
        self.assertEqual(s[("zabbix_mcp_rate_limited_total", ("caller", "(no authentication)"), ("kind", "none"))], 1)

    def test_every_reason_a_token_is_refused_for(self):
        store = self.parts.store
        store.load_from_config({
            "a": _token("ok", allow_metrics=True), "ip": _token("ip", allowed_ips=["10.0.0.0/8"]),
            "old": _token("old", expires_at="2020-01-01"), "off": _token("off", is_active=False)})
        self.assertIsNotNone(store.verify("ok", "127.0.0.1"))
        for value in ("wrong", "ip", "old", "off"):
            self.assertIsNone(store.verify(value, "127.0.0.1"))
        self.assertIsNone(store.verify("ip", None))
        mark = rejection_counted.set(True)
        store.verify("wrong", "127.0.0.1")
        rejection_counted.reset(mark)
        s = self.series()
        self.assertEqual({k[1][1]: v for k, v in s.items() if k[0] == "zabbix_mcp_auth_rejected_total"},
                         {"invalid_token": 1, "ip_not_allowed": 2, "expired": 1, "revoked": 1})

    def test_counting_that_fails_does_not_fail_the_call(self):
        metrics = self.parts.watch.metrics
        metrics.tool_call = metrics.zabbix_request = metrics.rate_limited = metrics.auth_rejected = None
        _run(self.parts.mcp.call_tool("host_get", {}))
        self.parts.clients._call_shared = lambda server, method, params: ["x"]
        self.assertEqual(self.parts.clients.call("a", "host.get", {}), ["x"])
        with self.assertRaises(RateLimitError):
            self.parts.clients.call("a", "host.get", {})
        self.assertIsNone(self.parts.store.verify("wrong"))

    def test_counts_from_many_threads_add_up(self):
        metrics = self.parts.watch.metrics
        threads = [threading.Thread(target=lambda: [metrics.tool_call("x", "token", "host_get", True, 0.1)
                                                    for _ in range(500)]) for _ in range(8)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(self.series()[("zabbix_mcp_tool_calls_total", ("caller", "x"), ("kind", "token"),
                                        ("tool", "host_get"), ("result", "ok"))], 4000)


class TestLeftOutOfTheExport(unittest.TestCase):

    def test_one_count_with_two_views(self):
        tokens = [SimpleNamespace(name=n, expires_at="2027-01-01", revoked=False, telemetry_metrics=n == "in")
                  for n in ("in", "out")]
        m = Metrics(version="1", servers=lambda: ["a"], tokens=lambda: tokens)
        for caller, sent in (("in", True), ("out", False)):
            m.tool_call(caller, "token", "host_get", True, 0.1, sent)
            m.zabbix_request("a", True, sent)
            m.rate_limited(caller, "token", sent)
        full = parse(render(m.families()))[1]
        sent = parse(render(m.families(only_sent=True)))[1]
        self.assertIn("out", repr(full))
        self.assertNotIn("'out'", repr(sent))
        for key, (both, one) in {
            ("zabbix_mcp_tool_duration_seconds_count", ("tool", "host_get")): (2, 1),
            ("zabbix_mcp_zabbix_api_requests_total", ("server", "a"), ("result", "ok")): (2, 1),
        }.items():
            self.assertEqual((full[key], sent[key]), (both, one))
        self.assertAlmostEqual(full[("zabbix_mcp_tool_duration_seconds_sum", ("tool", "host_get"))], 0.2)
        # switched on and off again: what was counted while it was off never goes out later
        m.tool_call("out", "token", "host_get", True, 0.1, True)
        key = ("zabbix_mcp_tool_calls_total", ("caller", "out"), ("kind", "token"), ("tool", "host_get"), ("result", "ok"))
        self.assertEqual(parse(render(m.families()))[1][key], 2)
        self.assertEqual(parse(render(m.families(only_sent=True)))[1][key], 1)


class TestWhatIsSwitchedOn(unittest.TestCase):
    """zabbix_mcp_setting_enabled and zabbix_mcp_telemetry_delivery_up."""

    def _states(self, parts, **kw) -> dict:
        parts.watch.tokens_loaded()
        series = parse(render(parts.watch._observer.metrics.families(**kw)))[1]
        return {tuple(v for _, v in key[1:]): value for key, value in series.items()
                if key[0] == "zabbix_mcp_setting_enabled"}

    def test_tokens_servers_and_the_server_itself(self):
        parts = _Parts({"m": _token("m", name="Monitoring", allow_metrics=True, read_only=True),
                        "w": _token("w", name="Writer", read_only=False, telemetry_traces=False),
                        "r": _token("r", name="Gone", is_active=False)})
        s = self._states(parts)
        self.assertEqual(s[("token", "Monitoring", "metrics")], 1)
        self.assertEqual(s[("token", "Monitoring", "write")], 0)
        self.assertEqual(s[("token", "Writer", "write")], 1)
        self.assertEqual(s[("zabbix", "a", "write")], 0)
        self.assertEqual(s[("server", "MCP server", "authentication")], 1)
        self.assertNotIn("Gone", repr(s))
        # off for the server is off for every token, whatever its own switch says
        self.assertEqual(s[("server", "MCP server", "telemetry_traces")], 0)
        self.assertEqual(s[("token", "Monitoring", "telemetry_traces")], 0)
        object.__setattr__(parts.config, "telemetry", TelemetryConfig(enabled=True, logs=False))
        s = self._states(parts)
        self.assertEqual([s[("token", n, "telemetry_traces")] for n in ("Monitoring", "Writer")], [1, 0])
        self.assertEqual(s[("token", "Monitoring", "telemetry_logs")], 0)

    def test_an_oauth_client_and_who_is_left_out(self):
        parts = _Parts({"m": _token("m", name="Monitoring", allow_metrics=True),
                        "o": _token("o", name="Out", telemetry_metrics=False)}, enabled=True)
        parts.watch.oauth_clients = lambda: {"c1": SimpleNamespace(_telemetry={"logs": False}),
                                             "c2": SimpleNamespace(_telemetry={"metrics": False})}
        s = self._states(parts)
        self.assertEqual((s[("oauth", "c1", "telemetry_logs")], s[("oauth", "c1", "telemetry_traces")]), (0, 1))
        self.assertEqual(s[("token", "Out", "telemetry_metrics")], 0)
        sent = {key[1] for key in self._states(parts, only_sent=True)}
        self.assertEqual(sent & {"Monitoring", "Out", "c1", "c2"}, {"Monitoring", "c1"})

    def test_limits_and_choices_of_the_server(self):
        parts = _Parts({"m": _token("m", allow_metrics=True)})
        parts.watch.tokens_loaded()
        series = parse(render(parts.watch._observer.metrics.families()))[1]
        server = (("kind", "server"), ("name", "MCP server"))
        numbers = {key[3][1]: value for key, value in series.items() if key[0] == "zabbix_mcp_setting_value"}
        choices = {key[3][1]: key[4][1] for key, value in series.items() if key[0] == "zabbix_mcp_setting_info"}
        self.assertEqual({key[1:3] for key in series if key[0].startswith("zabbix_mcp_setting_") and
                          key[0] != "zabbix_mcp_setting_enabled"}, {server})
        self.assertEqual((numbers["rate_limit"], numbers["usage_retention_days"], numbers["disabled_tools"]),
                         (parts.config.server.rate_limit, parts.config.server.usage_retention_days, 0))
        self.assertEqual(numbers["telemetry_sample_ratio"], 1)
        self.assertEqual(choices["log_level"], parts.config.server.log_level)
        self.assertEqual(choices["audit_tool_calls"], "writes")
        # a choice left empty is still a series, so that setting it later shows as a change
        self.assertEqual((choices["ai_provider"], choices["problem_min_severity"]), ("not set", "not set"))
        states = self._states(parts)
        self.assertEqual([states[("server", "MCP server", setting)] for setting in
                          ("tls", "usage_stats", "user_token", "ai_generation", "oauth_dynamic_registration")],
                         [0, 1, 0, 0, 0])

    def test_nothing_secret_and_no_address_is_a_setting(self):
        parts = _Parts({"m": _token("m", allow_metrics=True)})
        names = {setting for kind, _, setting, _ in parts.watch._settings(False) if kind == "server"}
        for word in ("key", "password", "secret", "header", "host", "url", "endpoint", "file", "address",
                     "recipient", "origin", "dir", "user_name", "smtp"):
            self.assertFalse([n for n in names if word in n.replace("user_token", "").replace("mask_secrets", "")], word)

    def test_telemetry_that_is_on_but_does_not_run(self):
        parts = _Parts({"m": _token("m", allow_metrics=True)}, enabled=True, logs=False)
        parts.watch.tokens_loaded()
        series = parse(render(parts.watch._observer.metrics.families()))[1]
        self.assertEqual({k[1:]: v for k, v in series.items() if k[0] == "zabbix_mcp_telemetry_delivery_up"}, {
            (("signal", s), ("transport", "none")): 0 for s in ("traces", "metrics")})


class TestAZabbixServerThatFails(unittest.TestCase):
    """The request a tool call could not even make is counted as a failed one."""

    @staticmethod
    def _server(url: str, token: str = "good-token", timeout: int = 1):
        return ZabbixServerConfig("x", url, token, request_timeout=timeout)

    def _failed_call(self, entry, calls: int = 1) -> dict:
        """What two kinds of tool calls to server x leave in the counters."""
        from zabbix_mcp.server import _register_tools
        parts = _Parts({"a": _token(allow_metrics=True)})
        object.__setattr__(parts.config, "zabbix_servers", {"x": entry})
        parts.watch.configure()
        _register_tools(parts.mcp, parts.clients, None, None, config=parts.config)
        for _ in range(calls):
            with self.assertRaises(Exception):
                _run(parts.mcp.call_tool("hostgroup_get", {"server": "x"}))
        parts.clients.warm_versions().join(10)          # the server's own: not counted
        with self.assertRaises(Exception):
            parts.clients.get_version("x")
        return parse(render(parts.watch.metrics.families()))[1]

    def _requests(self, s: dict) -> tuple[float, float]:
        return tuple(s[("zabbix_mcp_zabbix_api_requests_total", ("server", "x"), ("result", r))] for r in ("ok", "error"))

    def test_nothing_listens(self):
        s = self._failed_call(self._server("http://127.0.0.1:1"), calls=3)
        self.assertEqual(self._requests(s), (0, 3), "once per tool call")

    def test_it_does_not_answer_in_time(self):
        import socket
        with socket.socket() as hole:
            hole.bind(("127.0.0.1", 0))
            hole.listen(5)
            s = self._failed_call(self._server(f"http://127.0.0.1:{hole.getsockname()[1]}"))
        self.assertEqual(self._requests(s), (0, 1))

    def test_it_refuses_the_credentials(self):
        zabbix = FakeZabbix()
        self.addCleanup(zabbix.stop)
        from zabbix_mcp.server import _register_tools
        parts = _Parts({"a": _token(allow_metrics=True)})
        object.__setattr__(parts.config, "zabbix_servers", {"x": self._server(zabbix.url, "bad")})
        parts.watch.configure()
        _register_tools(parts.mcp, parts.clients, None, None, config=parts.config)
        with self.assertRaises(Exception):
            _run(parts.mcp.call_tool("hostgroup_get", {"server": "x"}))
        self.assertEqual(self._requests(parse(render(parts.watch.metrics.families()))[1]), (0, 1))

    def test_it_goes_away_after_it_worked(self):
        zabbix = FakeZabbix()
        from zabbix_mcp.server import _register_tools
        parts = _Parts({"a": _token(allow_metrics=True)})
        object.__setattr__(parts.config, "zabbix_servers", {"x": self._server(zabbix.url)})
        parts.watch.configure()
        _register_tools(parts.mcp, parts.clients, None, None, config=parts.config)
        _run(parts.mcp.call_tool("hostgroup_get", {"server": "x"}))
        zabbix.stop()
        for _ in range(2):      # the first one tries to reconnect, the second finds no connection
            with self.assertRaises(Exception):
                _run(parts.mcp.call_tool("hostgroup_get", {"server": "x"}))
        self.assertEqual(self._requests(parse(render(parts.watch.metrics.families()))[1]), (1, 2))

    def test_a_tool_that_goes_on_without_the_version_counts_once(self):
        from zabbix_mcp.server import _register_tools
        parts = _Parts({"a": _token(allow_metrics=True)})
        object.__setattr__(parts.config, "zabbix_servers", {"x": self._server("http://127.0.0.1:1")})
        parts.watch.configure()
        _register_tools(parts.mcp, parts.clients, None, None, config=parts.config)
        with self.assertRaises(Exception):
            _run(parts.mcp.call_tool("host_status_get", {"server": "x", "host": "web"}))
        self.assertEqual(self._requests(parse(render(parts.watch.metrics.families()))[1]), (0, 1))
        with self.assertRaises(Exception):      # it looks the graph up with a request of its own first
            _run(parts.mcp.call_tool("graph_render", {"server": "x", "graphid": "1"}))
        self.assertEqual(self._requests(parse(render(parts.watch.metrics.families()))[1]), (0, 2))


class TestTheTokenOption(unittest.TestCase):

    def _load(self, value) -> TokenInfo:
        store = TokenStore()
        store.load_from_config({"a": _token(**({} if value is None else {"allow_metrics": value}))})
        return store.get_token("a")

    def test_only_a_plain_true_switches_it_on(self):
        self.assertIs(self._load(None).allow_metrics, False)
        self.assertIs(self._load(True).allow_metrics, True)
        for odd in ("true", 1, "yes"):
            with self.assertLogs("zabbix_mcp.token_store", "WARNING"):
                self.assertIs(self._load(odd).allow_metrics, False)


class TestAnOAuthToken(unittest.TestCase):

    def test_it_never_has_the_switch_and_its_refusals_are_counted(self):
        import time
        from zabbix_mcp.oauth_provider import ZmcpOAuthProvider
        parts = _Parts({"a": _token("config-token", allow_metrics=True)})
        parts.watch.configure()
        provider = ZmcpOAuthProvider(public_url="https://mcp.example.com", token_store=parts.store)
        base = {"client_id": "claude.ai", "scopes": ["*"], "resource": None}
        # a token is accepted from a registered client only
        provider._clients["claude.ai"] = SimpleNamespace(client_id="claude.ai", scope=None)
        provider._access_tokens["good"] = SimpleNamespace(expires_at=int(time.time()) + 60, **base)
        provider._access_tokens["old"] = SimpleNamespace(expires_at=1, **base)

        async def allowed(token):
            current_token_info.set(None)
            access = await provider.load_access_token(token)
            return access is not None, getattr(current_token_info.get(), "allow_metrics", None)
        self.assertEqual(_run(allowed("good")), (True, False))
        self.assertEqual(_run(allowed("config-token")), (True, True))
        self.assertEqual(_run(allowed("old")), (False, None))
        self.assertEqual(_run(allowed("nobody")), (False, None))
        s = parse(render(parts.watch.metrics.families()))[1]
        self.assertEqual({k[1][1]: v for k, v in s.items() if k[0] == "zabbix_mcp_auth_rejected_total" and v},
                         {"expired": 1, "invalid_token": 1})


class TestThePortal(_Case):

    def test_create_edit_and_list(self):
        page = _Form(self.client().get("/tokens/create").text)
        self.assertFalse(page.checked("allow_metrics"))
        form = {"name": "Monitoring", "scopes": "monitoring", "allowed_servers": "a", "read_only": "1"}
        self.client().post("/tokens/create", data=form)
        self.assertNotIn("allow_metrics", self.doc()["tokens"]["monitoring"])
        self.client().post("/tokens/create", data={**form, "name": "Scraper", "allow_metrics": "1"})
        self.assertIs(self.doc()["tokens"]["scraper"]["allow_metrics"], True)
        self.assertTrue(self.admin.token_store.get_token("scraper").allow_metrics)
        self.assertTrue(_Form(self.client().get("/tokens/scraper").text).checked("allow_metrics"))
        self.assertIn("token may read GET /metrics", self.client().get("/tokens").text)
        copy = _Form(self.client().get("/tokens/create?duplicate_from=scraper").text)
        self.assertTrue(copy.checked("allow_metrics"))
        # a page opened before the update does not have the switch
        self.client().post("/tokens/scraper", data=form | {"name": "Scraper"})
        self.assertIs(self.doc()["tokens"]["scraper"]["allow_metrics"], True)
        self.client().post("/tokens/scraper", data=form | {"name": "Scraper", "_metrics_field": "1"})
        self.assertIs(self.doc()["tokens"]["scraper"]["allow_metrics"], False)

    def test_a_refused_form_keeps_the_switch(self):
        bad = {"name": "", "scopes": "*", "allowed_servers": "a", "allow_metrics": "1"}
        self.assertTrue(_Form(self.client().post("/tokens/create", data=bad).text).checked("allow_metrics"))


class TestOverHttp(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.zabbix = FakeZabbix()
        cls.server = _Server(
            _zabbix_section("alive", cls.zabbix.url)
            + _token_section("all", TOKEN_ALL) + "allow_metrics = true\n"
            + _token_section("one", TOKEN_ONE) + 'expires_at = "2099-01-01"\n'
            + _token_section("far", TOKEN_DEAD) + 'allow_metrics = true\nallowed_ips = ["10.9.9.9"]\n',
            server='log_file = "LOGDIR/server.log"')

    @classmethod
    def tearDownClass(cls):
        cls.server.stop()
        cls.zabbix.stop()

    def scrape(self) -> dict:
        status, body, headers = self.server.get("/metrics", TOKEN_ALL)
        self.assertEqual(status, 200, body)
        self.assertEqual(headers["content-type"], "text/plain; version=0.0.4; charset=utf-8")
        self.assertEqual(headers["cache-control"], "no-store")
        return parse(body.decode())[1]

    def test_1_who_may_read_it(self):
        for token, status, error in ((None, 401, "token_required"), ("wrong", 401, "invalid_token"),
                                     (TOKEN_DEAD, 401, "invalid_token"), (TOKEN_ONE, 403, "metrics_not_allowed")):
            with self.subTest(token=token):
                got, body, headers = self.server.get("/metrics", token)
                self.assertEqual((got, json.loads(body)["error"]), (status, error))
                self.assertNotIn(b"zabbix_mcp_", body)
                self.assertEqual("www-authenticate" in headers, status == 401)

    def test_2_what_it_says(self):
        before = self.scrape()
        rejected = ("zabbix_mcp_auth_rejected_total", ("reason", "invalid_token"))
        for path in ("/metrics", "/health", "/health/ready"):
            self.server.get(path, "wrong")
        self.server.mcp(token="wrong")
        _call(self.server, TOKEN_ONE, "host_get", {"limit": 1})
        _call(self.server, TOKEN_ONE, "host_get", {"no_such_argument": 1})
        s = self.scrape()
        self.assertEqual(s[rejected] - before[rejected], 4, "once per request")
        one = (("caller", "one"), ("kind", "token"), ("tool", "host_get"))
        self.assertEqual(s[("zabbix_mcp_tool_calls_total", *one, ("result", "ok"))], 1)
        self.assertEqual(s[("zabbix_mcp_tool_calls_total", *one, ("result", "error"))], 1)
        self.assertEqual(s[("zabbix_mcp_zabbix_api_requests_total", ("server", "alive"), ("result", "ok"))], 1)
        self.assertGreaterEqual(s[("zabbix_mcp_sessions",)], 2)
        self.assertEqual(s[("zabbix_mcp_token_expiry_timestamp_seconds", ("token", "one"))], 4070908800)
        text = self.server.get("/metrics", TOKEN_ALL)[1].decode()
        for secret in (TOKEN_ALL, TOKEN_ONE, TOKEN_DEAD, "good-token", "sha256"):
            self.assertNotIn(secret, text)

    def test_3_it_goes_away_with_the_last_token_that_may_read_it(self):
        text = self.server.cfg.read_text()
        self.server.cfg.write_text(text.replace("allow_metrics = true\n", ""))
        self.server.reload()
        for token in (None, TOKEN_ALL):
            status, body, headers = self.server.get("/metrics", token)
            nowhere = self.server.get("/no-such-path", token)
            self.assertEqual((status, body, headers.get("content-type")),
                             (nowhere[0], nowhere[1], nowhere[2].get("content-type")),
                             "switched off it is a path that does not exist")
        self.server.cfg.write_text(text)
        self.server.reload()
        self.scrape()


class TestWithoutAuthentication(unittest.TestCase):

    def test_it_is_never_open(self):
        zabbix = FakeZabbix()
        server = _Server(_zabbix_section("alive", zabbix.url))
        try:
            self.assertEqual(server.get("/metrics")[0], 404)
            self.assertNotIn("Metrics:", server.log())
            # the first token waits for a restart; until then nobody can prove to be it
            server.append(_token_section("all", TOKEN_ALL) + "allow_metrics = true\n")
            server.reload()
            for token in (None, TOKEN_ALL):
                status, body, _headers = server.get("/metrics", token)
                self.assertEqual(status, 401)
                self.assertNotIn(b"zabbix_mcp_", body)
            server.restart()
            self.assertEqual(server.get("/metrics", TOKEN_ALL)[0], 200)
            self.assertIn("/metrics, for tokens with allow_metrics: all", server.log())
        finally:
            server.stop()
            zabbix.stop()


if __name__ == "__main__":
    unittest.main()
