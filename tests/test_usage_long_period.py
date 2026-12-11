#
# Zabbix MCP Server
# Copyright (C) 2026 initMAX s.r.o.
#
# This program is free software: you can redistribute it and/or modify it under
# the terms of the GNU Affero General Public License as published by the Free
# Software Foundation, version 3.
#

"""Request statistics (issue #116): the chart of a long custom period.

usage_retention_days goes up to 3650, the Usage page takes any from/to pair.
The series is bounded to 1000 slots; they must be the latest ones, or a period
longer than 1000 days shows an empty chart next to a total that is not zero.
"""

from __future__ import annotations

import time
import unittest

from zabbix_mcp.usage import UsageStats


class TestLongPeriod(unittest.TestCase):

    def setUp(self):
        self.now = time.time()
        self.stats = UsageStats(None)
        for i in range(2):
            self.stats.record("ci", "CI", "token", "host_get", True, 0.01, now=self.now - 3600 * i)

    def test_recent_calls_are_in_the_series(self):
        sm = self.stats.summary(self.now - 2000 * 86400, self.now + 1)
        self.assertEqual(sm["total"]["calls"], 2)
        self.assertLessEqual(len(sm["series"]), 1000)
        self.assertEqual(sum(s["calls"] for s in sm["series"]), 2)
        self.assertGreaterEqual(sm["series"][-1]["start"] + 86400, self.now)

    def test_short_period_unchanged(self):
        for days in (1, 30, 90):
            sm = self.stats.summary(self.now - days * 86400, self.now + 1)
            self.assertEqual(sum(s["calls"] for s in sm["series"]), 2, days)
        sm = self.stats.summary(self.now - 90 * 86400, self.now + 1)
        self.assertIn(len(sm["series"]), (90, 91, 92))


if __name__ == "__main__":
    unittest.main()
