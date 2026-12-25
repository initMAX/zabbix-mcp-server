#
# Zabbix MCP Server
# Copyright (C) 2026 initMAX s.r.o.
#
# This program is free software: you can redistribute it and/or modify it under
# the terms of the GNU Affero General Public License as published by the Free
# Software Foundation, version 3.
#

"""[telemetry] (issue #128): the log as a third signal, callers that are left
out of one signal or another, client certificates, and a Zabbix server that
cannot be reached. Skipped without the ``otel`` extra.
"""

from __future__ import annotations

import asyncio
import logging
import signal
import socket
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))

from fake_zabbix import FakeZabbix  # noqa: E402
from otlp_receiver import AVAILABLE, Receiver, make_certificate  # noqa: E402
from test_metrics import _Parts, parse  # noqa: E402
from test_reload_e2e import (  # noqa: E402
    TOKEN_ALL, TOKEN_DEAD, TOKEN_ONE, _Server, _token_section, _zabbix_section,
)
from test_telemetry_export import _environ, _section, _stop_seconds, _tool_span  # noqa: E402
from test_usage_e2e import _call  # noqa: E402

from zabbix_mcp.token_store import TokenInfo, current_token_info, current_zabbix_tokens  # noqa: E402

CUMULATIVE = 2



def _environment():
    return _environ(OTEL_BLRP_SCHEDULE_DELAY="100")


@unittest.skipUnless(AVAILABLE, "needs the otel extra")
class TestEverySignalAndTransport(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.dir = Path(cls.tmp.name)
        cls.ca, *pair = make_certificate(cls.dir)
        cls.pair = tuple(pair)
        cls.zabbix = FakeZabbix()

    @classmethod
    def tearDownClass(cls):
        cls.zabbix.stop()
        cls.tmp.cleanup()

    def _server(self, receiver: Receiver, protocol: str, **options) -> _Server:
        options["protocol"] = receiver.option
        with _environment():
            return _Server(_zabbix_section("alive", self.zabbix.url) + _token_section("all", TOKEN_ALL)
                           + _section(receiver.url, **options))

    def test_each_one_alone(self):
        for protocol in ("http", "grpc"):
            for tls in (False, True):
                receiver = Receiver(protocol, self.pair if tls else None)
                # what a plain text connection does not use is no error
                options = {"certificate_file": f'"{self.ca}"' if tls else '"/not/used.pem"'}
                try:
                    for signal in ("traces", "metrics", "logs"):
                        with self.subTest(protocol=protocol, tls=tls, signal=signal):
                            for got in (receiver.trace_requests, receiver.metric_requests, receiver.log_requests):
                                got.clear()
                            on = {s: "true" if s == signal else "false" for s in ("traces", "metrics", "logs")}
                            server = self._server(receiver, protocol, **on, **options)
                            try:
                                _call(server, TOKEN_ALL, "host_get", {"no_such_argument": 1})
                                _call(server, TOKEN_ALL, "host_get", {"limit": 1})
                                self.assertLess(_stop_seconds(server), 3)
                            finally:
                                server.stop()
                            arrived = {"traces": bool(receiver.trace_requests), "metrics": bool(receiver.metric_requests),
                                       "logs": bool(receiver.log_requests)}
                            self.assertEqual(arrived, {s: s == signal for s in arrived})
                finally:
                    receiver.stop()

    def test_the_kinds_of_the_metrics(self):
        receiver = Receiver("grpc")
        server = self._server(receiver, "grpc")
        try:
            _call(server, TOKEN_ALL, "host_get", {"limit": 1})
            receiver.wait(lambda r: ("tool", "host_get") in {p for k in r.metrics() for p in k[1:]})
            counter, gauge = ("sum", "", True, CUMULATIVE), ("gauge", "", None, None)
            seconds = ("gauge", "s", None, None)
            self.assertEqual(receiver.metric_types(), {
                "zabbix_mcp_build_info": gauge,
                "zabbix_mcp_tool_calls_total": counter,
                "zabbix_mcp_tool_duration_seconds": ("histogram", "s", None, CUMULATIVE),
                "zabbix_mcp_caller_last_call_timestamp_seconds": seconds,
                "zabbix_mcp_auth_rejected_total": counter,
                "zabbix_mcp_rate_limited_total": counter,
                "zabbix_mcp_sessions": gauge,
                "zabbix_mcp_zabbix_api_requests_total": counter,
                "zabbix_mcp_setting_enabled": gauge,
                "zabbix_mcp_setting_value": gauge,
                "zabbix_mcp_setting_info": gauge,
                "zabbix_mcp_telemetry_delivery_up": gauge,
            })
        finally:
            server.stop()
            receiver.stop()

    def test_a_client_certificate(self):
        for protocol in ("http", "grpc"):
            receiver = Receiver(protocol, self.pair, client_ca=self.ca)
            try:
                with self.subTest(protocol=protocol, certificate=True):
                    server = self._server(
                        receiver, protocol, certificate_file=f'"{self.ca}"',
                        client_certificate_file=f'"{self.dir}/client.pem"', client_key_file=f'"{self.dir}/client.key"')
                    try:
                        _call(server, TOKEN_ALL, "host_get", {"limit": 1})
                        receiver.wait(_tool_span("host_get"))
                        receiver.wait(lambda r: r.metric_requests and r.log_requests)
                    finally:
                        server.stop()
                with self.subTest(protocol=protocol, certificate="from the environment"):
                    receiver.trace_requests.clear()
                    with _environ(OTEL_EXPORTER_OTLP_CLIENT_CERTIFICATE=str(self.dir / "client.pem"),
                                  OTEL_EXPORTER_OTLP_CLIENT_KEY=str(self.dir / "client.key")):
                        server = _Server(_zabbix_section("alive", self.zabbix.url) + _token_section("all", TOKEN_ALL)
                                         + _section(receiver.url, certificate_file=f'"{self.ca}"', protocol=receiver.option))
                    try:
                        _call(server, TOKEN_ALL, "host_get", {"limit": 1})
                        receiver.wait(_tool_span("host_get"))
                    finally:
                        server.stop()
                with self.subTest(protocol=protocol, certificate=False):
                    count = len(receiver.headers)
                    server = self._server(receiver, protocol, certificate_file=f'"{self.ca}"')
                    try:
                        _call(server, TOKEN_ALL, "host_get", {"limit": 1})
                        deadline = time.monotonic() + 20
                        while "Telemetry: traces cannot be sent" not in server.log():
                            self.assertLess(time.monotonic(), deadline, server.log()[-2000:])
                            time.sleep(0.1)
                        self.assertEqual(len(receiver.headers), count)
                    finally:
                        server.stop()
            finally:
                receiver.stop()

    def test_a_key_that_is_not_there_is_one_clear_error(self):
        parts = _Parts(enabled=True, otlp_endpoint="https://127.0.0.1:1",
                       client_certificate_file=str(self.dir / "client.pem"), client_key_file="/no/such.key")
        with self.assertLogs("zabbix_mcp", "ERROR") as logs:
            parts.watch.configure()
        self.assertEqual(len(logs.output), 1)
        self.assertIn("[telemetry].client_key_file /no/such.key does not exist", logs.output[0])


@unittest.skipUnless(AVAILABLE, "needs the otel extra")
class TestTheLog(unittest.TestCase):
    """A real server: what its log file says and what arrives."""

    CANARY = "canary5ecret"

    @classmethod
    def setUpClass(cls):
        cls.zabbix = FakeZabbix()
        cls.zabbix.answers["graph.get"] = [{"graphid": "1", "name": "CPU"}]
        cls.zabbix.answers["hostgroup.get"] = [{"groupid": "1", "name": "canary5ecret-answer"}]
        cls.receiver = Receiver("http")
        with _environment():
            cls.server = _Server(
                _zabbix_section("alive", cls.zabbix.url) + _zabbix_section("refuses", cls.zabbix.url, "bad-token-77x")
                + _zabbix_section("broken", "http://me:url-passw0rd@127.0.0.1:1") + _token_section("all", TOKEN_ALL)
                + _token_section("quiet", TOKEN_DEAD) + "telemetry_logs = false\n" + _section(cls.receiver.url),
                server='log_file = "LOGDIR/server.log"', admin=True)

    @classmethod
    def tearDownClass(cls):
        cls.server.stop()
        cls.receiver.stop()
        cls.zabbix.stop()

    def _record(self, text: str, **attributes) -> dict:
        return self.receiver.wait(lambda r: next(
            (x for x in r.logs() if text in x["body"]
             and all(x["attributes"].get(k) == v for k, v in attributes.items())), None))

    def test_a_record_of_a_call(self):
        _call(self.server, TOKEN_ALL, "host_get", {"server": "refuses", "search": {"host": f"{self.CANARY}-web"}})
        record = self._record("Zabbix rejected host.get on server 'refuses'")
        self.assertEqual((record["severity"], record["number"], record["logger"]), ("WARNING", 13, "zabbix_mcp.server"))
        self.assertIn("Not authorized", record["body"])
        self.assertEqual(record["attributes"], {"zabbix_mcp.caller": "all", "zabbix_mcp.caller_kind": "token",
                                                "zabbix.server": "refuses"})
        self.assertLess(abs(record["time"] - time.time()), 30)
        self.assertEqual(record["resource"]["service.name"], "zabbix-mcp-server")
        span = self.receiver.wait(lambda r: next((s for s in r.spans() if s["id"] == record["span"]), None))
        self.assertEqual((span["trace"], span["name"]), (record["trace"], "tools/call host_get"))

    def test_an_exception_is_its_type_its_text_and_where(self):
        _call(self.server, TOKEN_ALL, "host_get", {"server": "broken", "search": {"host": f"{self.CANARY}-x"}})
        record = self._record("Error calling host.get on server 'broken'")
        self.assertEqual(record["severity"], "ERROR")
        attributes = record["attributes"]
        self.assertEqual(attributes["exception.type"], "ProcessingError")
        self.assertIn("Unable to connect to", attributes["exception.message"])
        self.assertRegex(attributes["exception.stacktrace"], r"zabbix_mcp/client\.py:\d+ in _connect")
        self.assertNotIn("Unable", attributes["exception.stacktrace"], "places only")
        self.assertIn("Traceback", self.server.log(), "the log file is as it was")

    def test_secrets_that_are_planted_everywhere(self):
        c = self.CANARY
        hexa = "0424bd59b807674191e7d77572075f33"
        for server in ("refuses", "broken", "alive"):
            _call(self.server, TOKEN_ALL, "host_get", {"server": server, "search": {"host": f"{c}-{hexa}"}})
            _call(self.server, TOKEN_ALL, "hostgroup_get", {"server": server, f"{c}_unknown": c})
            _call(self.server, TOKEN_ALL, "zabbix_raw_api_call",
                  {"server": server, "method": f"{c}.get", "params": {"password": f"{c}-pw"}})
            _call(self.server, TOKEN_ALL, "graph_render", {"server": server, "graphid": "1"})
        self.zabbix.chart = (f"<html>{c} login page</html>".encode(), "text/html")
        _call(self.server, TOKEN_ALL, "graph_render", {"server": "alive", "graphid": "1"})
        self.assertIn("Content-Type 'text/html': [not sent]", self._record("Graph fetch returned non-image")["body"])
        self.server.mcp(token=f"{c}-token")
        import http.client
        import urllib.parse
        conn = http.client.HTTPConnection("127.0.0.1", self.server.admin_port, timeout=15)
        conn.request("POST", "/login", urllib.parse.urlencode({"username": f"{c}-typed", "password": f"{c}-pw"}),
                     {"Content-Type": "application/x-www-form-urlencoded"})
        conn.getresponse().read()
        conn.close()
        self._record("Failed login attempt for user '[not sent]'")
        _call(self.server, TOKEN_ALL, "nodata_tool", {})
        time.sleep(1)
        raw = self.receiver.raw()
        for secret in (c, hexa, TOKEN_ALL, "good-token", "bad-token-77x", "url-passw0rd"):
            self.assertNotIn(secret.encode(), raw, secret)
        self.assertIn(c, self.server.log(), "the canary did get into the log file")

    def test_only_this_servers_own_records(self):
        self.server.reload()        # the log file handler is made anew: the export stays in place
        self._record("Configuration reload (SIGHUP")
        loggers = {r["logger"] for r in self.receiver.logs()}
        self.assertTrue(all(name.startswith("zabbix_mcp") for name in loggers), loggers)
        self.assertFalse(loggers & {"zabbix_mcp.telemetry", "zabbix_mcp.metrics", "zabbix_mcp.observability"})
        self.assertFalse([r for r in self.receiver.logs() if r["number"] < 9])

    def test_the_log_level_decides(self):
        self.server.edit('log_level = "info"', 'log_level = "warning"')
        self.server.proc.send_signal(signal.SIGHUP)
        time.sleep(1)
        count = len(self.receiver.logs())
        self.server.edit('log_level = "warning"', 'log_level = "info"')
        self.server.proc.send_signal(signal.SIGHUP)
        self._record("Log level (warning -> info)")
        new = self.receiver.logs()[count:]
        self.assertTrue(new)

    def test_a_token_that_is_left_out(self):
        _call(self.server, TOKEN_DEAD, "host_get", {"server": "refuses", "limit": 7})
        self.receiver.wait(lambda r: next((s for s in r.spans() if s["attributes"].get("zabbix_mcp.caller") == "quiet"),
                                          None))
        time.sleep(0.5)
        self.assertFalse([r for r in self.receiver.logs() if r["attributes"].get("zabbix_mcp.caller") == "quiet"])


@unittest.skipUnless(AVAILABLE, "needs the otel extra")
class TestCleaningARecord(unittest.TestCase):
    """zabbix_mcp.telemetry._clean_record, without a server."""

    def _clean(self, template, *args, hidden=(), complete=True, error=None, secrets=("s3cr3t-value",), **extra):
        from zabbix_mcp import telemetry
        from zabbix_mcp.observability import Call
        call = Call("t", "t", "ci", "token", {"server": "prod"})
        call.hidden, call.complete = list(hidden), complete
        exc_info = None
        if error is not None:
            try:
                raise error
            except type(error):
                exc_info = sys.exc_info()
        record = logging.getLogger("zabbix_mcp.x").makeRecord(
            "zabbix_mcp.x", logging.WARNING, __file__, 1, template, args, exc_info, extra=extra)
        return telemetry._clean_record(telemetry._Note(record, call), telemetry._Cleaner(lambda: ["prod"], lambda: secrets))

    def test_the_wording_stays_and_the_values_are_cleaned(self):
        for expected, template, args, hidden in (
            ("host.get on 'prod': 3 of 4.5", "%s on '%s': %d of %.1f", ("host.get", "prod", 3, 4.5), ("host.get", "prod")),
            ("user '[argument]' asked", "user '%s' asked", ("ab",), ("ab",)),
            ("failed: Host with the same name \"[argument]\" already exists.", "failed: %s",
             (ValueError('Host with the same name "web01.example.com" already exists.'),), ("web01.example.com",)),
            ("uses ********", "uses %s", ("s3cr3t-value",), ()),
            ("list ['[argument]', 'b']", "list %s", (["secret-a", "b"],), ("secret-a",)),
            ("Report ******** stored", "Report %s stored", ("0424bd59b807674191e7d77572075f33",), ()),
            ("no arguments, 100%", "no arguments, 100%", (), ()),
            ("does not %s fit %d", "does not %s fit %d", ("value-that-is-lost",), ()),
        ):
            with self.subTest(template=template):
                self.assertEqual(self._clean(template, *args, hidden=hidden)[0], expected)

    def test_a_value_marked_at_its_place(self):
        self.assertEqual(self._clean("got %s: %s", 7, "an answer", not_sent=(1,))[0], "got 7: [not sent]")

    def test_more_arguments_than_are_collected(self):
        body, _ = self._clean("no: %s", 'object "web" does not exist', complete=False)
        self.assertEqual(body, 'no: object "[argument]" does not exist')

    def test_a_long_credential_at_the_cut(self):
        body, _ = self._clean("no: %s", "x" * 280 + " s3cr3t-value and more text behind it")
        self.assertNotIn("s3cr3t", body)
        self.assertNotIn("s3cr", body)

    def test_the_callers_own_zabbix_token(self):
        mark = current_zabbix_tokens.set({"*": "caller-zabbix-token-1"})
        self.addCleanup(current_zabbix_tokens.reset, mark)
        self.assertEqual(self._clean("sent %s", "x=caller-zabbix-token-1")[0], "sent x=[argument]")

    def test_an_exception(self):
        from zabbix_mcp.config import ConfigError
        _body, attributes = self._clean("failed", error=ConfigError("password=hunter2 for s3cr3t-value"))
        self.assertEqual(attributes["exception.type"], "ConfigError")
        self.assertEqual(attributes["exception.message"], "password=******** for ********")
        self.assertRegex(attributes["exception.stacktrace"], r"^tests/test_telemetry_signals\.py:\d+ in _clean$")

    def test_an_exception_that_is_not_this_servers_own(self):
        # its text quotes the value it stumbled over: only the type and the stack go out
        _body, attributes = self._clean("failed", error=RuntimeError("could not read 'item value 42'"))
        self.assertEqual(attributes["exception.type"], "RuntimeError")
        self.assertNotIn("exception.message", attributes)
        self.assertRegex(attributes["exception.stacktrace"], r"^tests/test_telemetry_signals\.py:\d+ in _clean$")

    def test_every_place_that_logs_has_a_constant_wording(self):
        """The wording of a line is sent as it is: a value must not be formatted into it."""
        import ast
        found = []
        for path in (Path(__file__).resolve().parents[1] / "src" / "zabbix_mcp").rglob("*.py"):
            for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
                if (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                        and node.func.attr in ("info", "warning", "error", "exception", "critical")
                        and isinstance(node.func.value, ast.Name) and node.func.value.id in ("logger", "log", "_log")
                        and node.args and not isinstance(node.args[0], ast.Constant)):
                    found.append(f"{path.name}:{ast.unparse(node.args[0])}")
        # config.py puts its line together from constants; reporting/store.py
        # hands a constant of each of its call sites to one "at most once a
        # minute" helper
        self.assertEqual(sorted(found), ["config.py:_message", "store.py:message"],
                         "those two are constants; anything else formats a value into the wording")


@unittest.skipUnless(AVAILABLE, "needs the otel extra")
class TestCallersThatAreLeftOut(unittest.TestCase):

    SIGNALS = ("traces", "metrics", "logs")

    def test_several_tokens_at_the_same_time(self):
        zabbix = FakeZabbix()
        zabbix.mode, zabbix.delay = "slow", 0.02          # the calls overlap
        receiver = Receiver("grpc")
        tokens = {"all": TOKEN_ALL} | {f"no-{s}": f"token-without-{s}-0123456789abcdef" for s in self.SIGNALS}
        with _environment():
            server = _Server(
                _zabbix_section("alive", zabbix.url) + _zabbix_section("refuses", zabbix.url, "bad-token-77x")
                + _token_section("all", TOKEN_ALL) + "allow_metrics = true\n"
                + "".join(_token_section(f"no-{s}", tokens[f"no-{s}"]) + f"telemetry_{s} = false\n" for s in self.SIGNALS)
                + _section(receiver.url, protocol='"grpc"'))
        calls = 8
        try:
            def work(value: str) -> None:
                for n in range(calls):
                    # each one makes a span, a request in a worker thread and, when refused, a log record
                    _call(server, value, "host_get", {"server": "refuses" if n % 2 else "alive", "limit": 1})
            threads = [threading.Thread(target=work, args=(value,)) for value in tokens.values() for _ in range(2)]
            for t in threads:
                t.start()
            for t in threads:
                t.join()
            calls *= 2
            scraped = parse(server.get("/metrics", TOKEN_ALL)[1].decode())[1]
            _stop_seconds(server)
            spans, records, sent = receiver.spans(), receiver.logs(), receiver.metrics()
        finally:
            server.stop()
            receiver.stop()
            zabbix.stop()

        def count(rows) -> dict:
            names = [r["attributes"].get("zabbix_mcp.caller") for r in rows]
            return {name: names.count(name) for name in tokens if name in names}
        tools = [s for s in spans if s["name"] == "tools/call host_get"]
        self.assertEqual(count(tools), {n: calls for n in tokens if n != "no-traces"})
        self.assertEqual(len(tools), calls * 3, "no span without a name of its caller either")
        ids = {s["id"] for s in spans}
        requests = [s for s in spans if s["name"] == "host.get"]
        self.assertEqual(len(requests), calls * 3)
        self.assertTrue(all(s["parent"] in ids for s in requests))
        refused = [r for r in records if "Zabbix rejected host.get" in r["body"]]
        self.assertEqual(count(refused), {n: calls // 2 for n in tokens if n != "no-logs"})
        self.assertEqual(len(refused), calls // 2 * 3)
        for record in refused:
            if record["attributes"]["zabbix_mcp.caller"] == "no-traces":
                self.assertEqual((record["trace"], record["span"]), ("", ""), "no trace that is nowhere to be found")
            else:
                self.assertIn(record["span"], ids)

        def total(series: dict, name: str, **labels) -> float:
            return sum(v for k, v in series.items() if k[0] == name and labels.items() <= dict(k[1:]).items())
        for series, callers in ((scraped, 4), (sent, 3)):
            self.assertEqual(total(series, "zabbix_mcp_tool_calls_total"), calls * callers)
            self.assertEqual(total(series, "zabbix_mcp_zabbix_api_requests_total"), calls * callers)
            self.assertEqual(total(series, "zabbix_mcp_zabbix_api_requests_total", result="error"), calls * callers / 2)
        self.assertEqual(total(scraped, "zabbix_mcp_tool_duration_seconds_count"), calls * 4)
        self.assertEqual(total(sent, "zabbix_mcp_tool_duration_seconds"), calls * 3)
        self.assertIn("no-metrics", repr(scraped))
        self.assertNotIn("no-metrics", repr(sent))

    def test_switched_while_the_server_runs(self):
        zabbix, receiver = FakeZabbix(), Receiver("http")
        with _environment():
            server = _Server(_zabbix_section("alive", zabbix.url) + _token_section("one", TOKEN_ONE)
                             + "telemetry_traces = true\n" + _section(receiver.url))
        try:
            _call(server, TOKEN_ONE, "host_get", {"limit": 1})
            receiver.wait(_tool_span("host_get"))
            server.edit("telemetry_traces = true", "telemetry_traces = false")
            server.reload()
            _call(server, TOKEN_ONE, "apiinfo_version", {})
            time.sleep(0.6)
            self.assertIsNone(_tool_span("apiinfo_version")(receiver))
            server.edit("telemetry_traces = false", "telemetry_traces = true")
            server.reload()
            _call(server, TOKEN_ONE, "apiinfo_version", {})
            receiver.wait(_tool_span("apiinfo_version"))
        finally:
            server.stop()
            receiver.stop()
            zabbix.stop()

    def test_the_trace_of_the_client_does_not_overrule_it(self):
        receiver = Receiver("http")
        self.addCleanup(receiver.stop)
        with _environment():
            parts = _Parts(enabled=True, otlp_endpoint=receiver.url, metrics=False, logs=False)
            self.assertEqual(parts.watch.configure(), "")
        from opentelemetry import context, trace
        remote = trace.NonRecordingSpan(trace.SpanContext(1, 2, True, trace.TraceFlags(1)))
        for included in (False, True):
            mark = current_token_info.set(TokenInfo(id="t", name=f"t-{included}", token_hash="", telemetry_traces=included))
            token = context.attach(trace.set_span_in_context(remote))
            asyncio.run(parts.mcp.call_tool("host_get", {}))
            context.detach(token)
            current_token_info.reset(mark)
        parts.watch.stop()
        self.assertEqual({s["attributes"]["zabbix_mcp.caller"] for s in receiver.spans()}, {"t-True"})

    def test_an_oauth_client(self):
        from types import SimpleNamespace
        from zabbix_mcp.oauth_provider import ZmcpOAuthProvider
        from zabbix_mcp.server import _oauth_client_from_config
        from zabbix_mcp.token_store import telemetry_includes
        provider = ZmcpOAuthProvider(public_url="https://mcp.example.com", token_store=None)
        table = {"redirect_uris": ["https://x.example.com/cb"], "telemetry_logs": False}
        provider._clients["c1"] = _oauth_client_from_config("c1", table)
        provider._access_tokens["t"] = SimpleNamespace(
            expires_at=int(time.time()) + 60, client_id="c1", scopes=["*"], resource=None)

        async def check():
            await provider.load_access_token("t")
            return [telemetry_includes(s) for s in self.SIGNALS]
        self.assertEqual(asyncio.run(check()), [True, True, False])
        self.assertEqual([telemetry_includes(s) for s in self.SIGNALS], [True] * 3, "no caller: the global settings")


@unittest.skipUnless(AVAILABLE, "needs the otel extra")
class TestAZabbixServerThatCannotBeReached(unittest.TestCase):

    def test_the_failed_request_is_in_the_trace(self):
        receiver = Receiver("http")
        zabbix = FakeZabbix()
        with socket.socket() as hole:
            hole.bind(("127.0.0.1", 0))
            hole.listen(20)
            with _environment():
                server = _Server(
                    _zabbix_section("broken", "http://127.0.0.1:1")
                    + _zabbix_section("silent", f"http://127.0.0.1:{hole.getsockname()[1]}") + "request_timeout = 1\n"
                    + _zabbix_section("refuses", zabbix.url, "bad-token-77x")
                    + _token_section("all", TOKEN_ALL) + "allow_metrics = true\n" + _section(receiver.url))
            try:
                for name, kind, reason, method in (
                        ("broken", "ProcessingError", "refused", "apiinfo.version"),
                        ("silent", None, "timed out", "apiinfo.version"),
                        ("refuses", "APIRequestError", "Not authorized", "host.get")):
                    with self.subTest(server=name):
                        _call(server, TOKEN_ALL, "host_get", {"server": name, "limit": 1})
                        span = receiver.wait(lambda r: next((
                            s for s in r.spans() if s["kind"] == 3 and s["attributes"]["zabbix.server"] == name), None))
                        self.assertEqual((span["status"], span["name"]), (2, method))
                        self.assertIn(reason, span["message"])
                        if kind:
                            self.assertEqual(span["attributes"]["error.type"], kind)
                        if name == "silent":
                            self.assertGreater(span["seconds"], 0.9)
                        tool = receiver.wait(lambda r: next((s for s in r.spans() if s["id"] == span["parent"]), None))
                        self.assertEqual(tool["name"], "tools/call host_get")
                        s = parse(server.get("/metrics", TOKEN_ALL)[1].decode())[1]
                        key = ("zabbix_mcp_zabbix_api_requests_total", ("server", name), ("result", "error"))
                        self.assertEqual(s[key], 1)
                        receiver.wait(lambda r: r.metrics().get(key) == 1)
                time.sleep(0.5)
                self.assertEqual(len([s for s in receiver.spans() if s["kind"] == 3]), 3)
            finally:
                server.stop()
                receiver.stop()
                zabbix.stop()


if __name__ == "__main__":
    unittest.main()
