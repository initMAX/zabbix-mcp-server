"""``sla_create`` / ``sla_update``: ``effective_date`` is a calendar day.

Zabbix keeps it as that day's midnight in UTC and its frontend prints the UTC
date. The server converted "2026-11-28" like any other time field, in the
caller's zone: with Europe/Prague that is 2026-11-27T23:00Z, and the SLA
(seen on 7.2.15) started on 2026-11-27 while the answer showed
``effective_date_local`` 2026-11-28T00:00:00+01:00.
"""

import calendar
import sys
import unittest
from pathlib import Path
from zoneinfo import ZoneInfo

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from zabbix_mcp.server import _normalize_timestamps  # noqa: E402
from zabbix_mcp.timezones import add_local_times  # noqa: E402

DAY = calendar.timegm((2026, 11, 28, 0, 0, 0))      # 2026-11-28T00:00:00Z
ZONES = ("Europe/Prague", "America/New_York", "Pacific/Auckland", "UTC")


class TestEffectiveDateIsAUtcDay(unittest.TestCase):
    def test_a_date_is_that_day_in_every_zone(self):
        for zone in ZONES:
            for text in ("2026-11-28", "2026-11-28T00:00:00", "2026-11-28 00:00:00",
                         "2026-11-28T09:30:00+01:00", "2026-11-28T00:00:00Z"):
                sent = _normalize_timestamps({"name": "s", "effective_date": text}, ZoneInfo(zone))
                self.assertEqual(sent["effective_date"], DAY, (zone, text))

    def test_without_a_zone_as_before(self):
        self.assertEqual(_normalize_timestamps({"effective_date": "2026-11-28"})["effective_date"], DAY)

    def test_an_epoch_is_not_touched(self):
        # what sla_get returned goes back unchanged, also when it is not a midnight
        for value in (DAY, str(DAY), DAY - 3600, str(DAY - 3600)):
            sent = _normalize_timestamps({"effective_date": value}, ZoneInfo("Europe/Prague"))
            self.assertEqual(sent["effective_date"], value)

    def test_other_time_fields_stay_instants_in_the_callers_zone(self):
        sent = _normalize_timestamps(
            {"effective_date": "2026-11-28",
             "excluded_downtimes": [{"name": "x", "period_from": "2026-11-28", "period_to": "2026-11-29"}],
             "active_since": "2026-11-28"},
            ZoneInfo("Europe/Prague"))
        self.assertEqual(sent["excluded_downtimes"][0]["period_from"], DAY - 3600)
        self.assertEqual(sent["excluded_downtimes"][0]["period_to"], DAY + 86400 - 3600)
        self.assertEqual(sent["active_since"], DAY - 3600)

    def test_the_answer_shows_the_day_zabbix_stores(self):
        for zone in ZONES:
            shown = add_local_times({"slaid": "1", "effective_date": str(DAY), "clock": str(DAY)}, ZoneInfo(zone))
            self.assertTrue(shown["effective_date_local"].startswith("2026-11-28T00:00:00"), (zone, shown))
        # an instant keeps the caller's zone
        shown = add_local_times({"effective_date": str(DAY), "clock": str(DAY)}, ZoneInfo("America/New_York"))
        self.assertEqual(shown["clock_local"], "2026-11-27T19:00:00-05:00")


if __name__ == "__main__":
    unittest.main()
