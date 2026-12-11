#
# Zabbix MCP Server
# Copyright (C) 2026 initMAX s.r.o.
# Licensed under the GNU Affero General Public License v3.
# See LICENSE for details.
#

"""Audit entries written within one second are shown in the order they were written.

The stamp has whole seconds and a model sends several tool calls a second.
Newest first has to mean the last line written first, also across a rotated
file, and the dashboard's "Recent Activity" has to hold the newest twenty.
"""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from zabbix_mcp.admin import audit_writer
from zabbix_mcp.admin.views import audit


def _line(stamp: str, target: str) -> str:
    return json.dumps({"timestamp": stamp, "action": "tool_call", "user": "w", "target_type": "tool",
                       "target_id": target, "details": {}, "ip": ""}) + "\n"


class TestSameSecond(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.path = Path(self._tmp.name) / "audit.log"
        self._patch = patch.object(audit_writer, "AUDIT_LOG_PATH", self.path)
        self._patch.start()

    def tearDown(self):
        self._patch.stop()
        self._tmp.cleanup()

    def _targets(self, **kwargs) -> list[str]:
        return [e["target_id"] for e in audit._read_audit_entries(**kwargs)[0]]

    def test_recent_activity_holds_the_newest_of_a_burst(self):
        self.path.write_text("".join(_line("2026-12-06 11:00:00", f"call{i:02d}") for i in range(30)))
        self.assertEqual(self._targets(limit=20), [f"call{i:02d}" for i in range(29, 9, -1)])

    def test_pages_do_not_skip_or_repeat(self):
        self.path.write_text("".join(_line("2026-12-06 11:00:00", f"call{i:02d}") for i in range(30)))
        both = self._targets(limit=15) + self._targets(limit=15, offset=15)
        self.assertEqual(both, [f"call{i:02d}" for i in range(29, -1, -1)])

    def test_oldest_first_is_the_order_written(self):
        self.path.write_text(_line("2026-12-06 10:59:59", "before")
                             + "".join(_line("2026-12-06 11:00:00", f"call{i}") for i in range(3))
                             + _line("2026-12-06 11:00:01", "after"))
        self.assertEqual(self._targets(limit=10, sort_order="asc"), ["before", "call0", "call1", "call2", "after"])
        self.assertEqual(self._targets(limit=10), ["after", "call2", "call1", "call0", "before"])

    def test_a_second_split_by_a_rotation(self):
        Path(str(self.path) + ".1").write_text(_line("2026-12-06 11:00:00", "a") + _line("2026-12-06 11:00:00", "b"))
        self.path.write_text(_line("2026-12-06 11:00:00", "c") + _line("2026-12-06 11:00:00", "d"))
        self.assertEqual(self._targets(limit=10), ["d", "c", "b", "a"])
        self.assertEqual(self._targets(limit=10, sort_order="asc"), ["a", "b", "c", "d"])

    def test_another_sort_column_keeps_newest_first_among_equals(self):
        self.path.write_text(_line("2026-12-06 11:00:00", "x") + _line("2026-12-06 11:00:05", "x")
                             + _line("2026-12-06 11:00:09", "x"))
        stamps = [e["timestamp"][-2:] for e in audit._read_audit_entries(limit=10, sort_by="action")[0]]
        self.assertEqual(stamps, ["09", "05", "00"])


if __name__ == "__main__":
    unittest.main()
