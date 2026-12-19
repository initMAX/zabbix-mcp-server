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
        self.assertEqual((cfg.protocol, cfg.traces, cfg.metrics, cfg.sample_ratio), ("http", True, True, 1.0))

    def test_what_is_refused(self):
        for line, text in (
            ('protocol = "http2"', "protocol"),
            ('protocol = "grpc"\notlp_endpoint = "https://collector:4317"', 'use protocol = "grpc+tls"'),
            ('protocol = "https"\notlp_endpoint = "http://collector:4318"', 'use protocol = "http"'),
            ('protocol = "http/json"', "protocol"),
            ('otlp_endpoint = "collector:4317"', "http://"),
            ('otlp_endpoint = "grpc://collector:4317"', "http://"),
            ('otlp_endpoint = "https://"', "http://"),
            ('otlp_endpoint = "http://c:99999"', "valid address"),
            ('otlp_endpoint = "https://me:hunter2@collector:4318"', "user name or password"),
            ('otlp_endpoint = "https://collector:4318/?key=hunter2"', "query string"),
            ('otlp_endpoint = "https://collector:4318/v1/traces"', "leave out /v1/traces"),
            ('protocol = "grpc+tls"\notlp_endpoint = "https://collector:4317/otlp"', "path"),
            ('certificate_file = "ca.pem"', "absolute path"),
            ('client_certificate_file = "/c.pem"', "client_key_file' is missing"),
            ('client_key_file = "/c.key"', "client_certificate_file' is missing"),
            ('client_certificate_file = "c.pem"\nclient_key_file = "/c.key"', "absolute path"),
            ('logs = "maybe"', "true or false"),
            ('otlp_endpoint = "https://collector:4318/v1/logs"', "leave out /v1/logs"),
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

    def test_the_tls_files_are_ignored_with_a_plain_text_address(self):
        for line in ('certificate_file = "ca.pem"', 'client_key_file = "/only/the.key"'):
            cfg = _load(f'[telemetry]\nenabled = true\notlp_endpoint = "http://c:4318"\n{line}\n')
            self.assertEqual(cfg.otlp_endpoint, "http://c:4318")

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


class TestTheFourProtocols(unittest.TestCase):

    def test_the_protocol_gives_the_scheme(self):
        for protocol, url in (("http", "http://c:1"), ("https", "https://c:1"), ("grpc", "http://c:1"),
                              ("grpc+tls", "https://c:1")):
            for written in ("c:1", url):
                cfg = _load(f'[telemetry]\nenabled = true\nprotocol = "{protocol}"\notlp_endpoint = "{written}"\n')
                self.assertEqual((cfg.protocol, cfg.otlp_endpoint), (protocol, url))

    def test_what_the_form_shows_for_other_spellings(self):
        from zabbix_mcp.admin.views.settings import _shown_protocol
        with mock.patch.dict(os.environ, clear=True):
            for stored, shown in ((("", ""), ("http", "")), (("", "https://c:1"), ("https", "c:1")),
                                  (("http/protobuf", "http://c:1"), ("http", "c:1")),
                                  (("grpc", "http://c:1"), ("grpc", "c:1")), (("grpc+tls", "c:1"), ("grpc+tls", "c:1"))):
                self.assertEqual(_shown_protocol(*stored), shown)
            os.environ.update(OTEL_EXPORTER_OTLP_PROTOCOL="grpc", OTEL_EXPORTER_OTLP_ENDPOINT="https://c:1")
            self.assertEqual(_shown_protocol("", ""), ("grpc+tls", ""))


class TestThePortalForm(_Case):

    FORM = {"enabled": "on", "traces": "on", "protocol": "grpc+tls", "otlp_endpoint": "collector:4317",
            "certificate_file": "", "headers": "", "sample_ratio": "0.5", "service_name": "mcp"}

    def post(self, **changes):
        form = {k: v for k, v in {**self.FORM, **changes}.items() if v is not None}
        return self.client().post("/settings/telemetry", data=form)

    def test_what_is_saved_is_what_the_loader_reads(self):
        self.assertEqual(self.post(headers="Authorization: Bearer hunter2\nX-Org: 7:8\n").status_code, 303)
        self.assertEqual(load_config(str(self.path)).telemetry, TelemetryConfig(
            enabled=True, protocol="grpc+tls", otlp_endpoint="https://collector:4317",
            headers={"Authorization": "Bearer hunter2", "X-Org": "7:8"}, traces=True, metrics=False,
            logs=False, sample_ratio=0.5, service_name="mcp"))
        page = self.client().get("/settings").text
        self.assertIn("Stored: Authorization, X-Org", page)
        self.assertNotIn("hunter2", page)
        form = _Form(re.search(r'<form method="post" action="/settings/telemetry">(.*?)</form>', page, re.S)[1])
        self.assertTrue(form.checked("enabled") and form.checked("traces"))
        self.assertFalse(form.checked("metrics"))
        self.assertEqual(form.value("sample_ratio"), "0.5")
        self.assertEqual(form.selected["protocol"], ["grpc+tls"])
        self.assertEqual(form.value("otlp_endpoint"), "collector:4317", "the protocol says the rest")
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
        for changes, text in (({"otlp_endpoint": "http://collector:4317"}, "Collector address"),
                              ({"otlp_endpoint": "ftp://collector:4317"}, "Collector address"),
                              ({"sample_ratio": "2"}, "from 0 to 1"), ({"sample_ratio": "nan"}, "from 0 to 1"),
                              ({"certificate_file": "/no/such/ca.pem"}, "does not exist"),
                              ({"headers": "hunter2"}, "line 1"), ({"headers": "A: ok\nb d: hunter2"}, "line 2"),
                              ({"headers": "A: hunter2\na: hunter2"}, "line 2")):
            with self.subTest(changes=changes):
                response = self.post(**{"headers": "A: hunter2", **changes})
                self.refused(response, text)
                self.assertNotIn("hunter2", response.text)
                self.assertNotIn("telemetry", self.doc())

    def test_fields_that_are_greyed_out_keep_what_is_stored(self):
        files = {}
        for name in ("certificate_file", "client_certificate_file", "client_key_file"):
            (self.dir / name).write_text("x")
            files[name] = str(self.dir / name)
        self.assertEqual(self.post(**files).status_code, 303)
        # a plain text protocol: the browser does not submit the three
        gone = dict.fromkeys(files)
        self.assertEqual(self.post(protocol="grpc", **gone).status_code, 303)
        stored = self.doc()["telemetry"]
        self.assertEqual({k: stored[k] for k in files}, files)
        self.assertEqual(stored["otlp_endpoint"], "http://collector:4317")
        # without JavaScript they are submitted, and a file that is gone does not matter then
        (self.dir / "client_key_file").unlink()
        self.assertEqual(self.post(protocol="http", otlp_endpoint="collector:4318", **files).status_code, 303)
        self.refused(self.post(**files), "Client key")
        self.refused(self.post(**{**files, "client_key_file": ""}), "only used together")
        self.post(**dict.fromkeys(files, ""))
        self.assertFalse(set(files) & set(self.doc()["telemetry"]), "emptied over TLS: removed")

    def test_the_page_names_the_hint_of_each_field_and_works_without_javascript(self):
        self.post(protocol="grpc")
        form = _Form(self.client().get("/settings").text)
        for name in ("certificate-file", "client-certificate-file", "client-key-file"):
            field = form.by_id[f"set-telemetry-{name}"]
            self.assertEqual(field["aria-describedby"], f"set-telemetry-{name}-hint")
            self.assertNotIn("disabled", field, "only the script greys it out")

    def test_only_an_administrator_may_save_it(self):
        self.client("oper", "operator").post("/settings/telemetry", data=self.FORM)
        self.assertNotIn("telemetry", self.doc())


class TestTheSwitchesOfOneCaller(_Case):
    """telemetry_traces / _metrics / _logs of a token and of an OAuth client."""

    TOKEN = {"name": "ci", "scopes": "*", "allowed_servers": "a"}

    def telemetry(self, **options) -> None:
        for key, value in options.items():
            object.__setattr__(self.admin.config.telemetry, key, value)

    def switches(self, text: str) -> dict[str, tuple[bool, bool]]:
        """signal -> (checked, greyed out)"""
        form = _Form(text)
        return {s: (form.checked(f"telemetry_{s}"), "disabled" in form.inputs[f"telemetry_{s}"][0])
                for s in ("traces", "metrics", "logs")}

    def test_every_spelling_in_the_file(self):
        from zabbix_mcp.token_store import TokenStore
        store = TokenStore()
        for written, included in ((None, True), (True, True), (False, False), ("false", False), ("maybe", False)):
            table = {"token_hash": "sha256:x"} | ({} if written is None else {"telemetry_logs": written})
            store.load_from_config({"a": table})
            token = store.get_token("a")
            self.assertEqual((token.telemetry_traces, token.telemetry_metrics, token.telemetry_logs),
                             (True, True, included), written)

    def test_greyed_out_and_kept_while_the_export_is_off(self):
        self.path.write_text(self.path.read_text().replace('[tokens.ci]\n', '[tokens.ci]\ntelemetry_logs = false\n'))
        from zabbix_mcp.admin.views.tokens import _reload_tokens
        _reload_tokens(self.admin)
        page = self.client().get("/tokens/ci").text
        self.assertEqual(self.switches(page), {"traces": (True, True), "metrics": (True, True), "logs": (False, True)})
        self.assertIn("The export is switched off for this server", page)
        self.assertIn('href="/settings#telemetry"', page)
        fields = _Form(page).value("_telemetry_fields")
        self.assertEqual(fields, "")
        before = dict(self.doc()["tokens"]["ci"])
        self.assertEqual(self.client().post("/tokens/ci", data={**self.TOKEN, "_telemetry_fields": fields}).status_code, 303)
        after = self.doc()["tokens"]["ci"]
        self.assertIs(after["telemetry_logs"], False)
        self.assertEqual({k for k in after if k.startswith("telemetry")}, {"telemetry_logs"})
        self.assertEqual(before["token_hash"], after["token_hash"])
        self.assertIs(self.admin.token_store.get_token("ci").telemetry_logs, False)

    def test_one_signal_off_for_everybody(self):
        self.telemetry(enabled=True, logs=False)
        page = self.client().get("/tokens/ci").text
        self.assertEqual(self.switches(page), {"traces": (True, False), "metrics": (True, False), "logs": (True, True)})
        self.assertIn("Logs are switched off for the whole server", " ".join(page.split()))
        # traces stays on, metrics is switched off, logs is not submitted
        self.client().post("/tokens/ci", data={**self.TOKEN, "_telemetry_fields": "traces,metrics",
                                               "telemetry_traces": "1"})
        stored = self.doc()["tokens"]["ci"]
        self.assertEqual({k: stored[k] for k in stored if k.startswith("telemetry")}, {"telemetry_metrics": False})
        token = self.admin.token_store.get_token("ci")
        self.assertEqual((token.telemetry_traces, token.telemetry_metrics, token.telemetry_logs), (True, False, True))
        self.client().post("/tokens/ci", data={**self.TOKEN, "_telemetry_fields": "traces,metrics",
                                               "telemetry_traces": "1", "telemetry_metrics": "1"})
        self.assertIs(self.doc()["tokens"]["ci"]["telemetry_metrics"], True)

    def test_a_page_from_before_the_update_changes_nothing(self):
        self.client().post("/tokens/ci", data=self.TOKEN)
        self.assertFalse([k for k in self.doc()["tokens"]["ci"] if k.startswith("telemetry")])

    def test_create_and_copy(self):
        form = {**self.TOKEN, "name": "First", "_telemetry_fields": "traces,metrics,logs", "telemetry_traces": "1"}
        self.telemetry(enabled=True)
        self.assertEqual(self.switches(self.client().get("/tokens/create").text),
                         {s: (True, False) for s in ("traces", "metrics", "logs")})
        refused = self.client().post("/tokens/create", data={**form, "name": ""}).text
        self.assertEqual(self.switches(refused), {"traces": (True, False), "metrics": (False, False), "logs": (False, False)})
        self.client().post("/tokens/create", data=form)
        stored = self.doc()["tokens"]["first"]
        self.assertEqual({k: stored[k] for k in stored if k.startswith("telemetry")},
                         {"telemetry_metrics": False, "telemetry_logs": False})
        # a copy made while the export is off has the switches of its source
        self.telemetry(enabled=False)
        page = _Form(self.client().get("/tokens/create?duplicate_from=first").text)
        self.client().post("/tokens/create", data={
            **self.TOKEN, "name": "Second", "_telemetry_fields": page.value("_telemetry_fields"),
            "_duplicated_from": page.value("_duplicated_from")})
        self.assertIs(self.doc()["tokens"]["second"]["telemetry_logs"], False)

    def test_an_oauth_client(self):
        self.telemetry(enabled=True, metrics=False)
        page = self.client().get("/oauth-clients/c1").text
        self.assertEqual(self.switches(page), {"traces": (True, False), "metrics": (True, True), "logs": (True, False)})
        self.client().post("/oauth-clients/c1/settings", data={
            "allowed_ips": "", "_telemetry_fields": "traces,logs", "telemetry_logs": "1"})
        stored = self.doc()["oauth_clients"]["c1"]
        self.assertEqual({k: stored[k] for k in stored if k.startswith("telemetry")}, {"telemetry_traces": False})
        from zabbix_mcp.server import _oauth_client_from_config
        self.assertEqual(_oauth_client_from_config("c1", stored)._telemetry,
                         {"traces": False, "metrics": True, "logs": True})
        refused = self.client().post("/oauth-clients/c1/settings", data={
            "allowed_ips": "nonsense", "_telemetry_fields": "traces,logs", "telemetry_traces": "1"}).text
        self.assertEqual(self.switches(refused), {"traces": (True, False), "metrics": (True, True), "logs": (False, False)})


if __name__ == "__main__":
    unittest.main()
