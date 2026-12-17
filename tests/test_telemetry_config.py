#
# Zabbix MCP Server
# Copyright (C) 2026 initMAX s.r.o.
#
# This program is free software: you can redistribute it and/or modify it under
# the terms of the GNU Affero General Public License as published by the Free
# Software Foundation, version 3.
#

"""[telemetry] (issue #128) without a collector: the section of config.toml,
the portal form, a reload, and what happens when the packages are missing.
These run with and without the ``otel`` extra.
"""

from __future__ import annotations

import os
import re
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).parent))

from test_metrics import _Parts  # noqa: E402
from test_portal_forms_1461 import _Case, _Form  # noqa: E402

from zabbix_mcp.config import ConfigError, TelemetryConfig, load_config, tomllib  # noqa: E402

_BASE = '[server]\ntransport = "http"\n[zabbix.a]\nurl = "http://127.0.0.1:9"\napi_token = "t"\n'


def _load(section: str) -> TelemetryConfig:
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "config.toml"
        path.write_text(_BASE + section)
        return load_config(path).telemetry


class TestTheSection(unittest.TestCase):

    def test_absent_is_off(self):
        self.assertEqual(_load(""), TelemetryConfig())
        self.assertFalse(TelemetryConfig().enabled)

    def test_the_example_loads_with_every_option_switched_on(self):
        lines, inside = [], False
        for line in (Path(__file__).resolve().parents[1] / "config.example.toml").read_text().splitlines():
            if re.match(r"(# )?\[", line):
                inside = line == "# [telemetry]"
            if inside and re.match(r"# (\[telemetry\]|[a-z_]+ = )", line):
                lines.append(line[2:])
        section = tomllib.loads("\n".join(lines))["telemetry"]
        self.assertEqual(set(section), set(TelemetryConfig.__dataclass_fields__))
        with mock.patch.dict(os.environ, {"OTLP_TOKEN": "abc"}):
            cfg = _load("\n".join(lines).replace("enabled = false", "enabled = true"))
        self.assertEqual(cfg.headers, {"Authorization": "Bearer abc"})
        self.assertEqual((cfg.protocol, cfg.traces, cfg.metrics, cfg.sample_ratio), ("http/protobuf", True, True, 1.0))

    def test_what_is_refused(self):
        for line, text in (
            ('protocol = "http"', "protocol"),
            ('protocol = "http/json"', "protocol"),
            ('otlp_endpoint = "collector:4317"', "http://"),
            ('otlp_endpoint = "grpc://collector:4317"', "http://"),
            ('otlp_endpoint = "https://"', "http://"),
            ('otlp_endpoint = "http://c:99999"', "valid address"),
            ('otlp_endpoint = "https://me:hunter2@collector:4318"', "user name or password"),
            ('otlp_endpoint = "https://collector:4318/?key=hunter2"', "query string"),
            ('otlp_endpoint = "https://collector:4318/v1/traces"', "leave out /v1/traces"),
            ('protocol = "grpc"\notlp_endpoint = "https://collector:4317/otlp"', "path"),
            ('certificate_file = "ca.pem"', "absolute path"),
            ("sample_ratio = 1.5", "0.0 to 1.0"),
            ("sample_ratio = true", "0.0 to 1.0"),
            ('sample_ratio = "half"', "0.0 to 1.0"),
            ('traces = "maybe"', "true or false"),
            ('headers = "Authorization: hunter2"', "table"),
            ('headers = { "bad name" = "hunter2" }', "not a header name"),
            ('headers = { A = 1 }', "text in quotes"),
            ('headers = { A = "" }', "empty"),
            ('headers = { A = "hunter2\\nX: y" }', "printable ASCII"),
            ('headers = { A = "hunter2", a = "hunter2" }', "twice"),
        ):
            for enabled in ("true", "false"):
                with self.subTest(line=line, enabled=enabled):
                    with self.assertRaises(ConfigError) as caught:
                        _load(f"[telemetry]\nenabled = {enabled}\n{line}\n")
                    self.assertIn(text, str(caught.exception))
                    self.assertNotIn("hunter2", str(caught.exception))
        with self.assertRaises(ConfigError):
            _load("[[telemetry]]\nenabled = true\n")

    def test_variables_are_needed_only_when_it_is_on(self):
        section = '[telemetry]\nenabled = {}\nheaders = {{ A = "Bearer ${{ZMCP_TEST_UNSET}}" }}\n'
        self.assertEqual(_load(section.format("false")).headers, {"A": "Bearer ${ZMCP_TEST_UNSET}"})
        with self.assertRaises(ConfigError) as caught:
            _load(section.format("true"))
        self.assertIn("ZMCP_TEST_UNSET", str(caught.exception))

    def test_the_headers_are_not_in_the_repr(self):
        self.assertNotIn("hunter2", repr(TelemetryConfig(headers={"A": "hunter2"})))


class TestThePackagesAreMissing(unittest.TestCase):

    def _without(self, *names: str):
        return mock.patch.dict(sys.modules, dict.fromkeys(names))     # None: the import fails

    def test_one_clear_error_and_the_server_works(self):
        for missing in (("opentelemetry.sdk", "opentelemetry.sdk.resources"),
                        ("opentelemetry.exporter", "opentelemetry.exporter.otlp.proto.http.trace_exporter")):
            with self.subTest(missing=missing), self._without(*missing):
                parts = _Parts(enabled=True)
                with self.assertLogs("zabbix_mcp", "ERROR") as logs:
                    problem = parts.watch.configure()
                self.assertEqual(len(logs.output), 1, logs.output)
                self.assertIn('-m pip install "zabbix-mcp-server[otel]"', logs.output[0])
                self.assertIn("pip install", problem)
                import asyncio
                asyncio.run(parts.mcp.call_tool("host_get", {}))
                parts.clients._call_shared = lambda server, method, params: ["x"]
                self.assertEqual(parts.clients.call("a", "host.get", {}), ["x"])
                parts.watch.stop()


class TestReload(unittest.TestCase):

    def test_the_change_is_applied_and_no_header_value_is_shown(self):
        from zabbix_mcp.reload import ConfigReloader
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "config.toml"
            path.write_text(_BASE)
            config = load_config(path)
            reloader = ConfigReloader(config, str(path))
            seen = []
            reloader.on_apply("t", lambda result, info: seen.append(set(info["changed"])))
            path.write_text(_BASE + '[telemetry]\nenabled = true\nheaders = { A = "hunter2" }\n')
            with self.assertLogs("zabbix_mcp", "INFO") as logs:
                result = reloader.apply()
            self.assertTrue(result.ok, result.error)
            self.assertEqual(seen, [{"telemetry.enabled", "telemetry.headers"}])
            self.assertIn("OTLP headers ((not set) -> (set))", result.summary())
            self.assertNotIn("hunter2", result.summary() + "".join(logs.output))
            self.assertEqual(config.telemetry.headers, {"A": "hunter2"})


class TestThePortalForm(_Case):

    FORM = {"enabled": "on", "traces": "on", "protocol": "grpc", "otlp_endpoint": "https://collector:4317",
            "certificate_file": "", "headers": "", "sample_ratio": "0.5", "service_name": "mcp"}

    def post(self, **changes):
        form = {k: v for k, v in {**self.FORM, **changes}.items() if v is not None}
        return self.client().post("/settings/telemetry", data=form)

    def test_what_is_saved_is_what_the_loader_reads(self):
        self.assertEqual(self.post(headers="Authorization: Bearer hunter2\nX-Org: 7:8\n").status_code, 303)
        self.assertEqual(load_config(str(self.path)).telemetry, TelemetryConfig(
            enabled=True, protocol="grpc", otlp_endpoint="https://collector:4317",
            headers={"Authorization": "Bearer hunter2", "X-Org": "7:8"}, traces=True, metrics=False,
            sample_ratio=0.5, service_name="mcp"))
        page = self.client().get("/settings").text
        self.assertIn("Stored: Authorization, X-Org", page)
        self.assertNotIn("hunter2", page)
        form = _Form(re.search(r'<form method="post" action="/settings/telemetry">(.*?)</form>', page, re.S)[1])
        self.assertTrue(form.checked("enabled") and form.checked("traces"))
        self.assertFalse(form.checked("metrics"))
        self.assertEqual(form.value("sample_ratio"), "0.5")
        self.assertEqual(form.selected["protocol"], ["grpc"])
        audit = self.audit.read_text()
        self.assertIn("settings_update", audit)
        self.assertNotIn("hunter2", audit)

    def test_blank_headers_stay_and_can_be_removed(self):
        self.post(headers="A: hunter2")
        self.post()
        self.assertEqual(dict(self.doc()["telemetry"]["headers"]), {"A": "hunter2"})
        self.refused(self.post(headers="B: x1", headers_clear="1"), "not both")
        self.post(headers="B: x1")
        self.assertEqual(dict(self.doc()["telemetry"]["headers"]), {"B": "x1"})
        self.post(headers_clear="1")
        self.assertNotIn("headers", self.doc()["telemetry"])

    def test_an_untouched_save_changes_nothing(self):
        self.post(sample_ratio="1")
        before = self.path.read_text()
        self.assertIn("Nothing was changed", self.flash(self.post(sample_ratio="1.0")))
        self.assertEqual(self.path.read_text(), before)

    def test_what_is_refused_never_shows_a_header_value(self):
        for changes, text in (({"otlp_endpoint": "collector:4317"}, "http://"),
                              ({"sample_ratio": "2"}, "from 0 to 1"), ({"sample_ratio": "nan"}, "from 0 to 1"),
                              ({"certificate_file": "/no/such/ca.pem"}, "does not exist"),
                              ({"headers": "hunter2"}, "line 1"), ({"headers": "A: ok\nb d: hunter2"}, "line 2"),
                              ({"headers": "A: hunter2\na: hunter2"}, "line 2")):
            with self.subTest(changes=changes):
                response = self.post(**{"headers": "A: hunter2", **changes})
                self.refused(response, text)
                self.assertNotIn("hunter2", response.text)
                self.assertNotIn("telemetry", self.doc())

    def test_only_an_administrator_may_save_it(self):
        self.client("oper", "operator").post("/settings/telemetry", data=self.FORM)
        self.assertNotIn("telemetry", self.doc())


if __name__ == "__main__":
    unittest.main()
