"""problem_history_get takes the date-times every other tool takes (review 2026-12-11, finding 3).

time_from / time_till were integers only: an ISO 8601 date-time or "now-1h",
which event_get and the other get tools accept and the preamble of every
answer invites ("date-times sent without a zone use this zone"), was
refused by the schema. Against a real server process and a fake Zabbix.
"""

from __future__ import annotations

import json
import os
import sys
import time
import unittest
from datetime import datetime, timezone
from zoneinfo import ZoneInfo

sys.path.insert(0, os.path.dirname(__file__))

from fake_zabbix import FakeZabbix  # noqa: E402
from test_reload_e2e import TOKEN_ALL, _Server, _token_section, _zabbix_section  # noqa: E402
from test_user_token_e2e import _post, _session, _tool  # noqa: E402

PRAGUE = ZoneInfo("Europe/Prague")
FROM = int(datetime(2026, 12, 10, 22, 0, tzinfo=PRAGUE).timestamp())
TILL = int(datetime(2026, 12, 11, 6, 0, tzinfo=PRAGUE).timestamp())


class TestTheTimesOfProblemHistory(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.zabbix = FakeZabbix()
        cls.zabbix.answers = {"event.get": []}
        cls.server = _Server(_zabbix_section("main", cls.zabbix.url) + _token_section("all", TOKEN_ALL),
                             server='timezone = "Europe/Prague"')
        cls.session = _session(cls.server)

    @classmethod
    def tearDownClass(cls):
        cls.server.stop()
        cls.zabbix.stop()

    def setUp(self):
        self.zabbix.asked.clear()

    def call(self, **arguments):
        return _tool(self.server, self.session, "problem_history_get", arguments)

    def asked(self, **arguments) -> tuple:
        is_error, text = self.call(**arguments)
        self.assertFalse(is_error, text)
        params = [p for m, p in self.zabbix.asked if m == "event.get"][-1]
        return params["time_from"], params["time_till"]

    def test_a_date_time_without_a_zone_is_read_in_the_zone_of_the_call(self):
        self.assertEqual(self.asked(time_from="2026-12-10T22:00:00", time_till="2026-12-11 06:00"), (FROM, TILL))

    def test_a_date_time_with_a_zone_keeps_it(self):
        self.assertEqual(self.asked(time_from="2026-12-10T21:00:00Z", time_till="2026-12-11T06:00:00+01:00"),
                         (FROM, TILL))

    def test_a_relative_time(self):
        before = int(time.time())
        time_from, time_till = self.asked(time_from="now-2h", time_till="now-1h")
        self.assertAlmostEqual(time_from, before - 7200, delta=5)
        self.assertAlmostEqual(time_till, before - 3600, delta=5)

    def test_a_whole_day_as_in_the_other_tools(self):
        time_from, time_till = self.asked(time_from="now-1d/d", time_till="now-1d/d")
        start = datetime.fromtimestamp(time_from, PRAGUE)
        end = datetime.fromtimestamp(time_till, PRAGUE)
        self.assertEqual((start.hour, start.minute, start.second), (0, 0, 0))
        self.assertEqual((end.hour, end.minute, end.second), (23, 59, 59))
        self.assertEqual(start.date(), end.date())

    def test_integers_and_numeric_strings_are_what_they_were(self):
        self.assertEqual(self.asked(time_from=FROM, time_till=TILL), (FROM, TILL))
        self.assertEqual(self.asked(time_from=str(FROM), time_till=str(TILL)), (FROM, TILL))
        self.assertEqual(self.asked(time_from=float(FROM), time_till=TILL), (FROM, TILL))

    def test_the_period_still_counts_when_only_the_end_is_given(self):
        time_from, time_till = self.asked(period="2h", time_till="2026-12-11T06:00:00")
        self.assertEqual((time_from, time_till), (TILL - 7200, TILL))

    def test_what_cannot_be_read_is_a_clear_error(self):
        for name in ("time_from", "time_till"):
            self.zabbix.asked.clear()
            is_error, text = self.call(**{name: "yesterday evening"})
            self.assertTrue(is_error, text)
            self.assertIn(name, text)
            self.assertIn("yesterday evening", text)
            self.assertIn("ISO 8601", text)
            self.assertNotIn("validation error", text)
            self.assertNotIn("invalid literal", text)
            self.assertFalse([m for m, _p in self.zabbix.asked if m == "event.get"], "nothing was asked of Zabbix")

    def test_the_refusals_of_before_are_kept(self):
        is_error, text = self.call(time_from=TILL, time_till=FROM)
        self.assertTrue(is_error)
        self.assertIn("time_from must be before time_till", text)
        is_error, text = self.call(time_from="2026-12-11T06:00:00", time_till="2026-12-10T22:00:00")
        self.assertTrue(is_error)
        self.assertIn("time_from must be before time_till", text)
        is_error, text = self.call(time_from=FROM * 1000)
        self.assertTrue(is_error)
        self.assertIn("not milliseconds", text)
        is_error, text = self.call(time_from="-5")
        self.assertTrue(is_error)
        self.assertIn("must be Unix timestamps", text)

    def test_the_catalog_says_what_is_taken(self):
        _status, _headers, body = _post(self.server, {"jsonrpc": "2.0", "id": 3, "method": "tools/list"},
                                        session=self.session)
        for line in body.splitlines():
            if line.startswith("data: "):
                body = line[6:]
        tools = {t["name"]: t for t in json.loads(body)["result"]["tools"]}
        properties = tools["problem_history_get"]["inputSchema"]["properties"]
        for name in ("time_from", "time_till"):
            kinds = {option.get("type") for option in properties[name]["anyOf"]}
            self.assertEqual(kinds, {"integer", "string", "null"}, name)
            self.assertIn("ISO 8601", properties[name]["description"])
            self.assertIn("relative time", properties[name]["description"])
        self.assertEqual(set(tools["problem_history_get"]["inputSchema"].get("required", [])), set())


if __name__ == "__main__":
    unittest.main()
