"""``severity_min`` outside 0..5 is refused, not dropped.

``problem_get(severity_min=7)`` used to lose the parameter on the way and
return the problems of every severity: the caller believed it had filtered.
"""

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from zabbix_mcp.api import ALL_METHODS  # noqa: E402
from zabbix_mcp.server import _build_zabbix_params  # noqa: E402

TOOLS = {m.tool_name: m for m in ALL_METHODS}


class TestSeverityMin(unittest.TestCase):
    def test_in_range_becomes_severities(self):
        for tool in ("problem_get", "event_get"):
            self.assertEqual(_build_zabbix_params(TOOLS[tool], {"severity_min": 4}, "8.0.0")["severities"], [4, 5])
            self.assertEqual(_build_zabbix_params(TOOLS[tool], {"severity_min": 0}, "8.0.0")["severities"], [0, 1, 2, 3, 4, 5])
            self.assertNotIn("severities", _build_zabbix_params(TOOLS[tool], {}, "8.0.0"))

    def test_out_of_range_is_refused(self):
        for tool in ("problem_get", "event_get"):
            for value in (6, 7, -1):
                with self.assertRaises(ValueError, msg=f"{tool} {value}") as caught:
                    _build_zabbix_params(TOOLS[tool], {"severity_min": value}, "8.0.0")
                self.assertIn("from 0 (not classified) to 5 (disaster)", str(caught.exception))


if __name__ == "__main__":
    unittest.main()
