#
# Zabbix MCP Server
# Copyright (C) 2026 initMAX s.r.o.
#
# This program is free software: you can redistribute it and/or modify it under
# the terms of the GNU Affero General Public License as published by the Free
# Software Foundation, version 3.
#

"""/health/ready for a token that may use no configured Zabbix server (#117).

allowed_servers is not checked against [zabbix.*] (a server renamed or removed,
by hand or by a reload). Such a token can call no tool; its readiness probe
must not say "ready" (README: 200 while at least one Zabbix server works,
503 when none does).
"""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from fake_zabbix import FakeZabbix  # noqa: E402
from test_reload_e2e import TOKEN_ALL, TOKEN_ONE, _Server, _token_section, _zabbix_section  # noqa: E402


class TestReadyWithoutAServer(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.zabbix = FakeZabbix()
        cls.server = _Server(
            _zabbix_section("prod", cls.zabbix.url)
            + _token_section("all", TOKEN_ALL) + _token_section("gone", TOKEN_ONE, '["staging"]'))
        cls.server.wait_health(lambda b: all(s["status"] != "unknown" for s in b["zabbix_servers"].values()))

    @classmethod
    def tearDownClass(cls):
        cls.server.stop()
        cls.zabbix.stop()

    def test_not_ready_for_a_token_without_a_server(self):
        status, body = self.server.health("/health/ready", TOKEN_ONE)
        self.assertEqual((status, body["status"], body["health"], body["zabbix_servers"]),
                         (503, "not ready", "unhealthy", {}))

    def test_liveness_of_the_same_token_stays_200(self):
        status, body = self.server.health("/health", TOKEN_ONE)
        self.assertEqual((status, body["status"], body["health"]), (200, "ok", "unhealthy"))

    def test_a_token_with_a_working_server_is_ready(self):
        status, body = self.server.health("/health/ready", TOKEN_ALL)
        self.assertEqual((status, body["status"], body["health"]), (200, "ready", "healthy"))


if __name__ == "__main__":
    unittest.main()
