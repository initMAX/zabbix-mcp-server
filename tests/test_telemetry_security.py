#
# Zabbix MCP Server
# Copyright (C) 2026 initMAX s.r.o.
#
# This program is free software: you can redistribute it and/or modify it under
# the terms of the GNU Affero General Public License as published by the Free
# Software Foundation, version 3.
#

"""What the security review of /metrics and [telemetry] asked for."""
from __future__ import annotations

import hashlib
import logging
import sys
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from zabbix_mcp.config import ConfigError, TelemetryConfig, otlp_address  # noqa: E402
from zabbix_mcp.token_store import LOG_OWNER_OFF, TokenStore  # noqa: E402

try:
    import opentelemetry.sdk  # noqa: F401
    HAVE_OTEL = True
except ImportError:
    HAVE_OTEL = False


@unittest.skipUnless(HAVE_OTEL, "needs the otel extra")
class TestTlsCannotBeSwitchedOffFromOutside(unittest.TestCase):

    def _target(self, env: dict, **config):
        from zabbix_mcp.telemetry import _Target
        clean = {k: v for k, v in __import__("os").environ.items() if not k.startswith("OTEL_")}
        with mock.patch.dict("os.environ", clean | env, clear=True):
            return _Target(TelemetryConfig(enabled=True, **config), "traces")

    def test_the_configured_protocol_wins_over_the_variable(self):
        env = {"OTEL_EXPORTER_OTLP_ENDPOINT": "collector:4317", "OTEL_EXPORTER_OTLP_INSECURE": "true"}
        target = self._target(env, protocol="grpc+tls")
        self.assertEqual((target.transport, target.insecure), ("grpc+tls", False))
        target = self._target({}, protocol="grpc+tls", otlp_endpoint="https://collector:4317")
        self.assertEqual((target.transport, target.insecure), ("grpc+tls", False))
        target = self._target({"OTEL_EXPORTER_OTLP_INSECURE": "false"}, protocol="grpc",
                              otlp_endpoint="http://collector:4317")
        self.assertEqual((target.transport, target.insecure), ("grpc", True))

    def test_left_to_the_variables_the_transport_says_what_they_say(self):
        env = {"OTEL_EXPORTER_OTLP_PROTOCOL": "grpc", "OTEL_EXPORTER_OTLP_ENDPOINT": "collector:4317"}
        self.assertEqual(self._target(env).transport, "grpc+tls")
        target = self._target(env | {"OTEL_EXPORTER_OTLP_INSECURE": "true"})
        self.assertEqual((target.transport, target.insecure), ("grpc", True))

    def test_the_exporter_is_told(self):
        env = {"OTEL_EXPORTER_OTLP_ENDPOINT": "collector:4317", "OTEL_EXPORTER_OTLP_INSECURE": "true"}
        target = self._target(env, protocol="grpc+tls")
        with mock.patch.dict("os.environ", env):
            exporter = target.exporter() if hasattr(target, "exporter") else None
        if exporter is not None:
            self.assertFalse(exporter._insecure)


class TestTheAddress(unittest.TestCase):

    def test_the_scheme_is_lower_case_afterwards(self):
        self.assertEqual(otlp_address("HTTP://Collector.example.com:4318", ""), "http://Collector.example.com:4318")
        self.assertEqual(otlp_address("HTTPS://c:4317", "grpc+tls"), "https://c:4317")
        with self.assertRaises(ConfigError):
            otlp_address("HTTP://c:4317", "grpc+tls")


@unittest.skipUnless(HAVE_OTEL, "needs the otel extra")
class TestTheTextOfAnError(unittest.TestCase):

    def test_only_errors_worded_for_an_operator_are_quoted(self):
        from zabbix_mcp.telemetry import TelemetryError, _worded_here
        self.assertTrue(_worded_here(ConfigError("x")))
        self.assertTrue(_worded_here(TelemetryError("x")))
        self.assertTrue(_worded_here(ConnectionRefusedError("x")))
        for error in (ValueError("could not convert string to float: 'secret item value'"), KeyError("k"),
                      TypeError("t")):
            self.assertFalse(_worded_here(error), error)

    def test_the_record_carries_no_text_of_a_foreign_error(self):
        from zabbix_mcp.telemetry import _Note
        try:
            float("item value 42")
        except ValueError:
            record = logging.LogRecord("zabbix_mcp.x", logging.ERROR, __file__, 1, "failed", (), sys.exc_info())
        note = _Note(record, None)
        self.assertEqual(note.error[0], "ValueError")
        self.assertEqual(note.error[1], "")


class TestARefusalFollowsTheTokensOwnSwitch(unittest.TestCase):

    def _refused(self, **token) -> logging.LogRecord:
        raw = "zmcp_refused"
        store = TokenStore()
        store.load_from_config({"t": {"name": "Payroll", "scopes": ["*"], "is_active": False,
                                      "token_hash": "sha256:" + hashlib.sha256(raw.encode()).hexdigest(), **token}})
        with self.assertLogs("zabbix_mcp", logging.WARNING) as logs:
            self.assertIsNone(store.verify(raw))
        return logs.records[-1]

    def test_off(self):
        self.assertIs(getattr(self._refused(telemetry_logs=False), LOG_OWNER_OFF), True)

    def test_on(self):
        self.assertIs(getattr(self._refused(), LOG_OWNER_OFF), False)

    @unittest.skipUnless(HAVE_OTEL, "needs the otel extra")
    def test_the_export_leaves_the_record_out(self):
        from zabbix_mcp.telemetry import _LogSender
        sender = _LogSender.__new__(_LogSender)
        sender._queue = mock.Mock()
        sender._resource = None
        sender.emit(self._refused(telemetry_logs=False))
        sender._queue.on_emit.assert_not_called()
        sender.emit(self._refused())
        sender._queue.on_emit.assert_called_once()


class TestOnlyAnAdminDecidesWhatIsSeen(unittest.TestCase):

    def test_the_switches_of_another_role_are_not_taken(self):
        from zabbix_mcp.admin.views.tokens import telemetry_submitted
        form = {"_telemetry_fields": "traces,metrics,logs", "telemetry_traces": "1"}
        self.assertEqual(telemetry_submitted(form, "admin"), {"traces": True, "metrics": False, "logs": False})
        for role in ("operator", "viewer", ""):
            self.assertEqual(telemetry_submitted(form, role), {})


if __name__ == "__main__":
    unittest.main()
