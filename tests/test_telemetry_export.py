#
# Zabbix MCP Server
# Copyright (C) 2026 initMAX s.r.o.
#
# This program is free software: you can redistribute it and/or modify it under
# the terms of the GNU Affero General Public License as published by the Free
# Software Foundation, version 3.
#

"""[telemetry] (issue #128) against a collector: what arrives over HTTP, HTTPS
and gRPC, what never leaves the server, and that a collector that is away
costs nothing. Skipped without the ``otel`` extra.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import os
import signal
import socket
import statistics
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from types import SimpleNamespace
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).parent))

from fake_zabbix import FakeZabbix  # noqa: E402
from otlp_receiver import AVAILABLE, Receiver, make_certificate  # noqa: E402
from test_metrics import _Parts, parse  # noqa: E402
from test_reload_e2e import (  # noqa: E402
    _INIT, SRC, TOKEN_ALL, TOKEN_ONE, _Server, _token_section, _zabbix_section,
)
from test_usage_e2e import _call  # noqa: E402

SERVER, CLIENT, ERROR = 2, 3, 2         # SpanKind and StatusCode as numbers of OTLP
#: short intervals, for a test; everything else is the default
_FAST = {"OTEL_BSP_SCHEDULE_DELAY": "100", "OTEL_METRIC_EXPORT_INTERVAL": "1000"}


def _section(url: str, **options) -> str:
    lines = [f"{key} = {value}" for key, value in options.items()]
    return "\n".join(["\n[telemetry]", "enabled = true", f'otlp_endpoint = "{url}"', *lines, ""])


@contextlib.contextmanager
def _environ(**variables):
    clean = {k: v for k, v in os.environ.items() if not k.startswith("OTEL_")}
    with mock.patch.dict(os.environ, {**clean, **_FAST, **variables}, clear=True):
        yield


def _stop_seconds(server: _Server) -> float:
    started = time.monotonic()
    server.proc.send_signal(signal.SIGTERM)
    server.proc.wait(timeout=30)
    return time.monotonic() - started


def _tool_span(tool: str):
    return lambda r: next((s for s in r.spans() if s["name"] == f"tools/call {tool}"), None)


@unittest.skipUnless(AVAILABLE, "needs the otel extra")
class TestWhatArrives(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.ca, *pair = make_certificate(Path(cls.tmp.name))
        cls.pair = tuple(pair)
        cls.zabbix = FakeZabbix()

    @classmethod
    def tearDownClass(cls):
        cls.zabbix.stop()
        cls.tmp.cleanup()

    def _export(self, protocol: str, tls: bool) -> None:
        receiver = Receiver(protocol, self.pair if tls else None)
        options = {"headers": '{ Authorization = "Bearer ${ZMCP_TEST_OTLP}" }'}
        if protocol == "grpc" or tls:
            options["protocol"] = receiver.option
        if tls:
            options["certificate_file"] = f'"{self.ca}"'
        with _environ(ZMCP_TEST_OTLP="collector-secret-1"):
            server = _Server(_zabbix_section("alive", self.zabbix.url) + _token_section("all", TOKEN_ALL)
                             + "allow_metrics = true\n" + _section(receiver.url, **options))
        try:
            status, answer = _call(server, TOKEN_ALL, "host_get", {"limit": 1})
            self.assertEqual(status, 200)
            self.assertFalse(answer["result"].get("isError"), answer)
            tool = receiver.wait(_tool_span("host_get"))
            self.assertEqual((tool["kind"], tool["scope"], tool["status"]), (SERVER, "mcp-python-sdk", 0))
            attributes = tool["attributes"]
            self.assertEqual(attributes["mcp.method.name"], "tools/call")
            self.assertEqual(attributes["gen_ai.tool.name"], "host_get")
            self.assertEqual(attributes["zabbix_mcp.caller"], "all")
            self.assertEqual(attributes["zabbix_mcp.caller_kind"], "token")
            self.assertEqual(attributes["zabbix.server"], "alive")
            request = receiver.wait(lambda r: next((s for s in r.spans() if s["name"] == "host.get"), None))
            self.assertEqual((request["trace"], request["parent"]), (tool["trace"], tool["id"]),
                             "the request ran in a worker thread and still belongs to the call")
            self.assertEqual((request["kind"], request["scope"]), (CLIENT, "zabbix_mcp"))
            self.assertEqual(request["attributes"], {
                "rpc.system": "jsonrpc", "rpc.method": "host.get", "zabbix.server": "alive",
                "server.address": "127.0.0.1", "server.port": self.zabbix.port})
            self.assertLessEqual(request["seconds"], tool["seconds"])
            self.assertEqual(tool["resource"]["service.name"], "zabbix-mcp-server")
            from zabbix_mcp import __version__
            self.assertEqual(tool["resource"]["service.version"], __version__)
            self.assertRegex(tool["resource"]["service.instance.id"], r"^[0-9a-f-]{36}$")

            # the same numbers as the endpoint, the calls counted in between aside
            calls = ("zabbix_mcp_tool_calls_total", ("caller", "all"), ("kind", "token"), ("tool", "host_get"),
                     ("result", "ok"))
            receiver.wait(lambda r: r.metrics().get(calls) == 1)
            sent = receiver.metrics()
            _types, scraped = parse(server.get("/metrics", TOKEN_ALL)[1].decode())
            self.assertEqual(
                {k: v for k, v in sent.items() if k[0] != "zabbix_mcp_tool_duration_seconds"},
                {k: v for k, v in scraped.items() if not k[0].startswith("zabbix_mcp_tool_duration_seconds")})
            self.assertEqual(sent[("zabbix_mcp_tool_duration_seconds", ("tool", "host_get"))], 1)

            for headers in receiver.headers:
                self.assertEqual(headers["authorization"], "Bearer collector-secret-1")
            self.assertNotIn("collector-secret-1", server.log())
            for secret in (TOKEN_ALL, "good-token", "collector-secret-1"):
                self.assertNotIn(secret.encode(), receiver.raw())

            # a call just before the stop is sent as well, and the stop is quick
            _call(server, TOKEN_ALL, "apiinfo_version", {})
            self.assertLess(_stop_seconds(server), 3)
            receiver.wait(_tool_span("apiinfo_version"), timeout=1)
            self.assertIn(("tool", "apiinfo_version"), {p for key in receiver.metrics() for p in key[1:]})
        finally:
            server.stop()
            receiver.stop()

    def test_http(self):
        self._export("http", tls=False)

    def test_https_with_a_private_ca(self):
        self._export("http", tls=True)

    def test_grpc(self):
        self._export("grpc", tls=False)

    def test_grpc_with_tls_and_a_private_ca(self):
        self._export("grpc", tls=True)

    def test_https_without_the_ca_is_not_trusted(self):
        for protocol in ("http", "grpc"):
            with self.subTest(protocol=protocol):
                receiver = Receiver(protocol, self.pair)
                name = receiver.option
                with _environ():
                    server = _Server(_zabbix_section("alive", self.zabbix.url) + _token_section("all", TOKEN_ALL)
                                     + _section(receiver.url, protocol=name))
                try:
                    _call(server, TOKEN_ALL, "host_get", {"limit": 1})
                    deadline = time.monotonic() + 20
                    while "Telemetry: traces cannot be sent" not in server.log():
                        self.assertLess(time.monotonic(), deadline, server.log()[-2000:])
                        time.sleep(0.1)
                    self.assertEqual(receiver.headers, [])
                finally:
                    server.stop()
                    receiver.stop()

    def test_the_standard_variables_alone(self):
        receiver = Receiver("grpc")
        with _environ(OTEL_EXPORTER_OTLP_ENDPOINT=receiver.url, OTEL_EXPORTER_OTLP_PROTOCOL="grpc",
                      OTEL_EXPORTER_OTLP_HEADERS="x-org=from-env", OTEL_SERVICE_NAME="from-env",
                      OTEL_RESOURCE_ATTRIBUTES="deployment.environment=test"):
            server = _Server(_zabbix_section("alive", self.zabbix.url) + _token_section("all", TOKEN_ALL)
                             + "\n[telemetry]\nenabled = true\nmetrics = false\n")
        try:
            _call(server, TOKEN_ALL, "host_get", {"limit": 1})
            span = receiver.wait(_tool_span("host_get"))
            self.assertEqual(span["resource"]["service.name"], "from-env")
            self.assertEqual(span["resource"]["deployment.environment"], "test")
            self.assertEqual(receiver.headers[0]["x-org"], "from-env")
            self.assertEqual(receiver.metric_requests, [])
        finally:
            server.stop()
            receiver.stop()

    def test_over_stdio(self):
        """No /metrics there, but the export works, the last data included."""
        receiver = Receiver("http")
        with tempfile.TemporaryDirectory() as tmp, _environ(PYTHONPATH=SRC):
            path = Path(tmp) / "config.toml"
            path.write_text('[server]\ntransport = "stdio"\n' + _zabbix_section("alive", self.zabbix.url)
                            + _section(receiver.url))
            messages = [_INIT, {"jsonrpc": "2.0", "method": "notifications/initialized"},
                        {"jsonrpc": "2.0", "id": 2, "method": "tools/call",
                         "params": {"name": "host_get", "arguments": {"limit": 1}}}]
            with open(Path(tmp) / "log", "w") as log:
                process = subprocess.Popen(
                    [sys.executable, "-c", "from zabbix_mcp.cli import main; main()", "--config", str(path)],
                    stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=log, text=True)
                for message in messages:
                    process.stdin.write(json.dumps(message) + "\n")
                    process.stdin.flush()
                    if "id" in message:
                        self.assertIn("result", json.loads(process.stdout.readline()))
                started = time.monotonic()
                process.stdin.close()
                process.wait(timeout=20)
                process.stdout.close()
        self.assertEqual(process.returncode, 0)
        self.assertLess(time.monotonic() - started, 3)
        receiver.stop()
        span = _tool_span("host_get")(receiver)
        self.assertEqual(span["attributes"]["zabbix_mcp.caller"], "(no authentication)")
        self.assertNotIn(("zabbix_mcp_sessions",), receiver.metrics())
        self.assertEqual(receiver.metrics()[("zabbix_mcp_tool_duration_seconds", ("tool", "host_get"))], 1)

    def test_a_reload_moves_it_to_another_collector_and_switches_it_off_and_on(self):
        first, second = Receiver("http"), Receiver("grpc")
        with _environ():
            server = _Server(_zabbix_section("alive", self.zabbix.url) + _token_section("all", TOKEN_ALL)
                             + _section(first.url))
        try:
            _call(server, TOKEN_ALL, "host_get", {"limit": 1})
            first.wait(_tool_span("host_get"))
            server.edit(f'otlp_endpoint = "{first.url}"',
                        f'otlp_endpoint = "{second.url}"\nprotocol = "grpc"\nservice_name = "moved"')
            self.assertIn("Applied: OTLP protocol", server.reload())
            time.sleep(0.5)         # the old export ends in the background
            count = len(first.spans())
            _call(server, TOKEN_ALL, "apiinfo_version", {})
            self.assertEqual(second.wait(_tool_span("apiinfo_version"))["resource"]["service.name"], "moved")
            self.assertEqual(len(first.spans()), count)
            server.edit("[telemetry]\nenabled = true", "[telemetry]\nenabled = false")
            self.assertIn("OpenTelemetry export (on -> off)", server.reload())
            time.sleep(0.5)
            count, exports = len(second.spans()), len(second.metric_requests)
            _call(server, TOKEN_ALL, "host_get", {"limit": 1})
            time.sleep(1.5)
            self.assertEqual((len(second.spans()), len(second.metric_requests)), (count, exports))
            server.edit("[telemetry]\nenabled = false", "[telemetry]\nenabled = true")
            server.reload()
            _call(server, TOKEN_ALL, "host_get", {"limit": 1})
            second.wait(_tool_span("host_get"))
        finally:
            server.stop()
            first.stop()
            second.stop()


@unittest.skipUnless(AVAILABLE, "needs the otel extra")
class TestWhatNeverLeaves(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.zabbix = FakeZabbix()
        cls.receiver = Receiver("http")
        with _environ():
            cls.server = _Server(
                _zabbix_section("alive", cls.zabbix.url) + _zabbix_section("refuses", cls.zabbix.url, "bad-token-77")
                + _token_section("one", TOKEN_ONE) + _section(cls.receiver.url))

    @classmethod
    def tearDownClass(cls):
        cls.server.stop()
        cls.receiver.stop()
        cls.zabbix.stop()

    def _message(self, method: str, params: dict, request_id="7") -> None:
        _status, headers, _body = self.server.mcp(token=TOKEN_ONE)
        session = headers["mcp-session-id"]
        self.server.mcp({"jsonrpc": "2.0", "method": "notifications/initialized"}, token=TOKEN_ONE, session=session)
        self.server.mcp({"jsonrpc": "2.0", "id": request_id, "method": method, "params": params},
                        token=TOKEN_ONE, session=session)

    def test_arguments_answers_and_what_a_client_puts_into_names(self):
        canary = "canary5ecret"
        self.zabbix.hosts["good-token"] = [{"hostid": "1", "host": f"{canary}-answer"}]
        _call(self.server, TOKEN_ONE, "host_get", {"search": {"host": f"{canary}-argument"}})
        _call(self.server, TOKEN_ONE, f"{canary}-tool", {})
        _call(self.server, TOKEN_ONE, "host_get", {f"{canary}_name": f"{canary}-value"})
        _call(self.server, TOKEN_ONE, "host_get", {"server": f"{canary}-server"})
        _call(self.server, TOKEN_ONE, "zabbix_raw_api_call", {"method": f"{canary}.get", "params": {"a": canary}})
        self._message(f"{canary}/method", {})
        self._message("resources/read", {"uri": f"zabbix://{canary}/hosts"})
        self._message("prompts/get", {"name": f"{canary}-prompt"})
        self._message("tools/call", {"name": ["not", canary]}, request_id=f"{canary}-id")
        _call(self.server, TOKEN_ONE, "apiinfo_version", {})
        self.receiver.wait(_tool_span("apiinfo_version"))
        self.receiver.wait(lambda r: ("tool", "apiinfo_version") in {p for k in r.metrics() for p in k[1:]})
        names = {s["name"] for s in self.receiver.spans()}
        self.assertEqual([s for s in self.receiver.spans() if canary in repr(s)], [])
        self.assertNotIn(canary.encode(), self.receiver.raw())
        self.assertNotIn(b"good-token", self.receiver.raw())
        self.assertNotIn(TOKEN_ONE.encode(), self.receiver.raw())
        self.assertIn("tools/call (unknown tool)", names)
        self.assertIn("(unknown method)", names)
        self.assertEqual({s["events"] for s in self.receiver.spans()}, {0}, "no recorded exception with its text")

    def test_the_error_of_zabbix_is_there_without_the_arguments(self):
        _call(self.server, TOKEN_ONE, "host_get", {"server": "refuses", "search": {"host": "web"}})
        request = self.receiver.wait(lambda r: next(
            (s for s in r.spans() if s["attributes"].get("zabbix.server") == "refuses" and s["kind"] == CLIENT), None))
        self.assertEqual(request["status"], ERROR)
        self.assertEqual(request["attributes"]["error.type"], "APIRequestError")
        self.assertEqual(request["attributes"]["rpc.response.status_code"], "-32602")
        self.assertIn("Not authorized", request["message"])
        tool = self.receiver.wait(lambda r: next(
            (s for s in r.spans() if s["attributes"].get("zabbix.server") == "refuses" and s["kind"] == SERVER), None))
        self.assertEqual((tool["status"], tool["id"]), (ERROR, request["parent"]))
        self.assertEqual(tool["attributes"]["error.type"], "tool_error")
        self.assertTrue(tool["message"])
        self.assertNotIn(b"bad-token-77", self.receiver.raw())

    def test_the_trace_of_the_client_goes_on_without_its_tracestate(self):
        trace = "0af7651916cd43dd8448eb211c80319c"
        self._message("tools/call", {"name": "hostgroup_get", "arguments": {}, "_meta": {
            "traceparent": f"00-{trace}-b7ad6b7169203331-01", "tracestate": "vendor=canary5ecret"}})
        span = self.receiver.wait(_tool_span("hostgroup_get"))
        self.assertEqual((span["trace"], span["parent"], span["state"]), (trace, "b7ad6b7169203331", ""))

    def test_text_that_looks_like_a_credential(self):
        from zabbix_mcp.telemetry import mask_text
        for text, gone in (
            ("token zmcp_0123abc was refused", "0123abc"),
            ("session 0424bd59b807674191e7d77572075f33 ended", "0424bd59"),
            ("sent Authorization: Bearer abc.def-ghi", "abc.def"),
            ("cannot open https://me:hunter2@zabbix/api", "hunter2"),
            ('{"password": "hunter2", "host": "web"}', "hunter2"),
            ("api_token=hunter2&x=1", "hunter2"),
            ("X-Api-Key: 'hunter2 again'", "hunter2"),
        ):
            with self.subTest(text=text):
                masked = mask_text(text)
                self.assertNotIn(gone, masked)
                self.assertIn("********", masked)
        self.assertEqual(mask_text("No permissions to referred object."), "No permissions to referred object.")


def _black_hole() -> socket.socket:
    """Takes connections and never says a word."""
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(50)
    return listener


@unittest.skipUnless(AVAILABLE, "needs the otel extra")
class TestTheCollectorIsAway(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.zabbix = FakeZabbix()

    @classmethod
    def tearDownClass(cls):
        cls.zabbix.stop()

    def _measure(self, section: str, *, stop_after: str = "") -> tuple[float, float, str]:
        """(median seconds of a call, seconds of the stop, the log)"""
        with _environ():
            server = _Server(_zabbix_section("alive", self.zabbix.url) + _token_section("all", TOKEN_ALL) + section)
        try:
            _call(server, TOKEN_ALL, "host_get", {"limit": 1})
            times = []
            for _ in range(40):
                started = time.monotonic()
                status, answer = _call(server, TOKEN_ALL, "host_get", {"limit": 1})
                times.append(time.monotonic() - started)
                self.assertEqual(status, 200)
                self.assertFalse(answer["result"].get("isError"), answer)
            deadline = time.monotonic() + 20
            while stop_after not in server.log():
                self.assertLess(time.monotonic(), deadline, server.log()[-2000:])
                time.sleep(0.1)
            stopped = _stop_seconds(server)
            return statistics.median(times), stopped, server.log()
        finally:
            server.stop()

    def test_calls_are_as_fast_and_the_stop_does_not_wait(self):
        hole = _black_hole()
        dead = socket.socket()
        dead.bind(("127.0.0.1", 0))         # bound and not listening: refused
        try:
            plain, stop_plain, _log = self._measure("")
            for protocol in ('"http"', '"grpc"'):
                for name, port in (("refused", dead.getsockname()[1]), ("silent", hole.getsockname()[1])):
                    with self.subTest(protocol=protocol, collector=name):
                        section = _section(f"http://127.0.0.1:{port}", protocol=protocol)
                        # both with the failure known already and in the middle of the first attempt
                        for after in ("", "Telemetry: traces cannot be sent"):
                            call, stopped, log = self._measure(section, stop_after=after)
                            self.assertLess(call, plain + 0.05)
                            self.assertLess(stopped, stop_plain + 1.0)
                            self.assertLessEqual(log.count("Telemetry: traces cannot be sent"), 1, "said once")
                            self.assertNotIn("Traceback", log)
        finally:
            hole.close()
            dead.close()

    def test_the_log_says_why_and_when_it_works_again(self):
        receiver = Receiver("http")
        receiver.mode = "refuse"
        with _environ():
            server = _Server(_zabbix_section("alive", self.zabbix.url) + _token_section("all", TOKEN_ALL)
                             + _section(receiver.url, metrics="false"))
        try:
            deadline = time.monotonic() + 20
            while "Telemetry: traces cannot be sent" not in server.log():
                self.assertLess(time.monotonic(), deadline)
                _call(server, TOKEN_ALL, "host_get", {"limit": 1})
            self.assertIn("code: 400", server.log())
            receiver.mode = "ok"
            while "Telemetry: traces reach" not in server.log():
                self.assertLess(time.monotonic(), deadline)
                _call(server, TOKEN_ALL, "host_get", {"limit": 1})
        finally:
            server.stop()
            receiver.stop()


@unittest.skipUnless(AVAILABLE, "needs the otel extra")
class TestInsideTheProcess(unittest.TestCase):
    """The parts without a listener. They share the one tracer provider of this process."""

    def setUp(self):
        self.receiver = Receiver("http")
        environment = _environ()
        environment.__enter__()
        self.addCleanup(environment.__exit__, None, None, None)

    def tearDown(self):
        self.receiver.stop()

    def _parts(self, **telemetry) -> _Parts:
        parts = _Parts(enabled=True, otlp_endpoint=self.receiver.url, **telemetry)
        self.assertEqual(parts.watch.configure(), "")
        self.addCleanup(parts.watch.stop)
        return parts

    def test_a_span_of_our_own_where_the_library_makes_none(self):
        parts = self._parts()
        parts.clients._call_shared = lambda server, method, params: []

        @parts.mcp.tool()
        async def item_get() -> str:
            await asyncio.to_thread(parts.clients.call, "a", "item.get", {})
            return "[]"
        asyncio.run(parts.mcp.call_tool("item_get", {}))
        with self.assertRaises(Exception):
            asyncio.run(parts.mcp.call_tool("host_get", {"fail": True}))
        parts.watch.stop()
        spans = {s["name"]: s for s in self.receiver.spans()}
        self.assertEqual(set(spans), {"tools/call item_get", "item.get", "tools/call host_get"})
        tool = spans["tools/call item_get"]
        self.assertEqual((tool["scope"], tool["kind"], tool["parent"]), ("zabbix_mcp", SERVER, ""))
        self.assertEqual(spans["item.get"]["parent"], tool["id"])
        self.assertEqual(spans["tools/call host_get"]["status"], ERROR)

    def test_a_call_that_goes_on_after_its_message_was_answered(self):
        """A task of the tasks extension: the span of the message has ended by then."""
        from opentelemetry import trace
        parts = self._parts(metrics=False)
        message = trace.get_tracer("mcp-python-sdk").start_span(
            "tools/call host_get", kind=trace.SpanKind.SERVER,
            attributes={"mcp.method.name": "tools/call", "gen_ai.tool.name": "host_get"})
        with trace.use_span(message):
            message.end()
            asyncio.run(parts.mcp.call_tool("host_get", {}))
        parts.watch.stop()
        answered, work = sorted(self.receiver.spans(), key=lambda s: s["scope"])
        self.assertEqual((work["parent"], work["trace"], work["scope"]),
                         (answered["id"], answered["trace"], "zabbix_mcp"))
        self.assertEqual(work["attributes"]["zabbix_mcp.caller"], "(no authentication)")

    def test_what_the_server_asks_for_itself_is_no_trace(self):
        parts = self._parts()
        parts.clients._call_shared = lambda server, method, params: []
        parts.clients.call("a", "host.get", {})
        parts.watch.stop()
        self.assertEqual(self.receiver.spans(), [])
        self.assertEqual(self.receiver.metrics()[
            ("zabbix_mcp_zabbix_api_requests_total", ("server", "a"), ("result", "ok"))], 1, "but it is counted")

    def test_a_sample_ratio_of_zero_keeps_the_metrics(self):
        parts = self._parts(sample_ratio=0.0)
        for _ in range(5):
            asyncio.run(parts.mcp.call_tool("host_get", {}))
        parts.watch.stop()
        self.assertEqual(self.receiver.spans(), [])
        self.assertEqual(self.receiver.metrics()[("zabbix_mcp_tool_duration_seconds", ("tool", "host_get"))], 5)

    def test_the_queue_is_bounded(self):
        hole = _black_hole()
        self.addCleanup(hole.close)
        parts = _Parts(enabled=True, otlp_endpoint=f"http://127.0.0.1:{hole.getsockname()[1]}", metrics=False)
        parts.watch.configure()
        queue = parts.watch._export._senders[0]._queue._batch_processor._queue
        started = time.monotonic()

        async def many():
            for _ in range(5000):
                await parts.mcp.call_tool("host_get", {})
        asyncio.run(many())
        self.assertLess((time.monotonic() - started) / 5000, 0.005)
        self.assertLessEqual(len(queue), 2048)
        started = time.monotonic()
        parts.watch.stop()
        self.assertLess(time.monotonic() - started, 1.0)

    def test_telemetry_that_breaks_does_not_break_a_call(self):
        parts = self._parts()
        export = parts.watch._export
        for name in ("begin_tool", "end_tool", "begin_request", "end_request"):
            setattr(export, name, None)
        asyncio.run(parts.mcp.call_tool("host_get", {}))
        parts.clients._call_shared = lambda server, method, params: ["x"]
        self.assertEqual(parts.clients.call("a", "host.get", {}), ["x"])

    def test_a_certificate_that_is_not_there_is_one_clear_error(self):
        parts = _Parts(enabled=True, otlp_endpoint="https://127.0.0.1:1", certificate_file="/no/such/ca.pem")
        with self.assertLogs("zabbix_mcp", "ERROR") as logs:
            self.assertIn("certificate_file /no/such/ca.pem", parts.watch.configure())
        self.assertEqual(len(logs.output), 1)
        asyncio.run(parts.mcp.call_tool("host_get", {}))

    def test_a_header_value_in_an_error_of_a_library_is_masked(self):
        from zabbix_mcp.telemetry import _Delivery, _library_log
        delivery = _Delivery(SimpleNamespace(signal="traces", where="collector", transport="http", secrets=["hunter two"]))
        with mock.patch.object(type(_library_log), "last", "invalid metadata: hunter two"), \
                self.assertLogs("zabbix_mcp.telemetry", "WARNING") as logs:
            delivery.result(False)
            delivery.result(False)
        self.assertEqual(len(logs.output), 1, "once, not per failure")
        self.assertNotIn("hunter two", logs.output[0])

    def test_the_instance_id_is_stable_and_does_not_name_the_host(self):
        from zabbix_mcp.observability import instance_id
        self.assertEqual(instance_id("h", 1, "/c"), instance_id("h", 1, "/c"))
        self.assertNotEqual(instance_id("h", 1, "/c"), instance_id("h", 2, "/c"))
        self.assertNotIn(socket.gethostname(), instance_id("h", 1, "/c"))

    def test_threads_at_the_same_time_keep_their_own_caller(self):
        from zabbix_mcp.token_store import TokenInfo, current_token_info
        parts = self._parts(metrics=False)
        parts.clients._call_shared = lambda server, method, params: time.sleep(0.01)

        @parts.mcp.tool()
        async def item_get() -> str:
            await asyncio.to_thread(parts.clients.call, "a", "item.get", {})
            return "[]"

        def work(n: int) -> None:
            current_token_info.set(TokenInfo(id=f"t{n}", name=f"t{n}", token_hash=""))
            asyncio.run(parts.mcp.call_tool("item_get", {}))
        threads = [threading.Thread(target=work, args=(n,)) for n in range(10)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        parts.watch.stop()
        spans = self.receiver.spans()
        tools = {s["id"]: s for s in spans if s["kind"] == SERVER}
        self.assertEqual({s["attributes"]["zabbix_mcp.caller"] for s in tools.values()}, {f"t{n}" for n in range(10)})
        self.assertEqual(sorted(s["parent"] for s in spans if s["kind"] == CLIENT), sorted(tools))


if __name__ == "__main__":
    unittest.main()
