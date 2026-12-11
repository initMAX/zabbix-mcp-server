"""What problem_history_get says when it did not see the whole range (review 2026-12-11, finding 4).

a) With status "resolved" or "unresolved" the filter is applied after the
   read, to the newest limit*4+50 problems (the oldest with sortorder ASC).
   The answer could be count 0, truncated true while matching problems lay
   further back, and nothing said the filter saw only a window.
b) The hint always named time_till. With sortorder ASC the next page starts
   at time_from: following the hint returned the same rows again.
"""

from __future__ import annotations

import json
import os
import sys
import unittest
from types import SimpleNamespace
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from zabbix_mcp.api import extensions  # noqa: E402

NOW = 1_800_000_000


def _event(eventid: int, clock: int, r_eventid: int = 0) -> dict:
    return {"eventid": str(eventid), "objectid": "500", "clock": str(clock), "name": "High CPU",
            "severity": "4", "acknowledged": "0", "r_eventid": str(r_eventid),
            "hosts": [{"hostid": "10", "name": "web01"}]}


class _Zabbix:
    """event.get as Zabbix answers it: the range, the order and the limit of the call."""

    def __init__(self, events):
        self.events = events
        self.config = SimpleNamespace(
            server=SimpleNamespace(problem_min_severity="", timezone="UTC"),
            zabbix_servers={"main": SimpleNamespace(problem_min_severity="", timezone="")})
        self.asked: list[dict] = []

    def call(self, server_name, method, params):
        assert method == "event.get", method
        self.asked.append(params)
        if "eventids" in params:
            return [{"eventid": i, "clock": str(NOW), "userid": "0"} for i in params["eventids"]]
        found = [e for e in self.events if params["time_from"] <= int(e["clock"]) <= params["time_till"]]
        found.sort(key=lambda e: (int(e["clock"]), int(e["eventid"])), reverse=params["sortorder"] == "DESC")
        return found[:params["limit"]]

    def get_zabbix_timezone(self, server_name):
        return "UTC"

    def reads(self) -> int:
        return sum(1 for params in self.asked if "eventids" not in params)


class _Case(unittest.TestCase):

    def run_tool(self, events, **kwargs):
        self.zabbix = _Zabbix(events)
        with mock.patch.object(extensions.time, "time", return_value=NOW):
            return json.loads(extensions.problem_history_get(self.zabbix, "main", **kwargs))


class TestAStatusFilterThatSawOnlyAWindow(_Case):

    # 300 resolved problems, the newest; the only three still open are the oldest
    EVENTS = ([_event(i, NOW - 10 - i, r_eventid=100000 + i) for i in range(1, 301)]
              + [_event(i, NOW - 5000 - i) for i in (301, 302, 303)])

    def test_nothing_found_in_the_window_is_not_said_as_nothing_in_the_range(self):
        answer = self.run_tool(self.EVENTS, status="unresolved", limit=10)
        self.assertEqual((answer["count"], answer["truncated"]), (0, True))
        reason = answer["truncated_reason"]
        self.assertIn("unresolved", reason)
        self.assertIn("newest 90 problems", reason)
        # the end that moves, and the one that has to stay (finding of the client skills)
        self.assertIn("time_till = ", reason)
        self.assertIn(f"time_from = {NOW - 86400} (give both ends, not period)", reason)
        self.assertEqual(self.zabbix.reads(), 1, "no extra call to Zabbix")

    def test_following_the_hint_reaches_what_was_behind_the_window(self):
        found: list[str] = []
        time_till = None
        for _page in range(10):
            answer = self.run_tool(self.EVENTS, status="unresolved", limit=10,
                                   **({"time_till": time_till, "time_from": NOW - 86400} if time_till else {}))
            found += [p["eventid"] for p in answer["problems"]]
            if not answer["truncated"]:
                break
            # the hint carries the time to go on with: with no row returned there is no other
            time_till = int(answer["truncated_reason"].rsplit("time_till = ", 1)[1].rstrip("."))
        self.assertEqual(found, ["301", "302", "303"])
        self.assertFalse(answer["truncated"])
        self.assertNotIn("truncated_reason", answer)

    def test_oldest_first_names_the_oldest_and_time_from(self):
        events = ([_event(i, NOW - 5000 + i, r_eventid=100000 + i) for i in range(1, 301)]
                  + [_event(i, NOW - 10 + (i - 300)) for i in (301, 302, 303)])
        answer = self.run_tool(events, status="unresolved", limit=10, sortorder="ASC")
        self.assertEqual((answer["count"], answer["truncated"]), (0, True))
        reason = answer["truncated_reason"]
        self.assertIn("oldest 90 problems", reason)
        self.assertIn(f"time_till = {NOW} (give both ends, not period)", reason)
        time_from = int(reason.rsplit("time_from = ", 1)[1].rstrip("."))
        self.assertEqual(time_from, NOW - 5000 + 90, "the clock of the last problem examined")

    def test_rows_cut_by_the_limit_are_paged_from_the_last_row_returned(self):
        # every problem matches: the window holds more matches than the limit,
        # so the next page starts after the last row, not after the window
        events = [_event(i, NOW - 10 - i, r_eventid=100000 + i) for i in range(1, 301)]
        answer = self.run_tool(events, status="resolved", limit=10)
        self.assertEqual((answer["count"], answer["truncated"]), (10, True))
        reason = answer["truncated_reason"]
        self.assertIn("newest 90 problems", reason)
        self.assertIn("time_till = the clock of the last problem returned", reason)

    def test_a_window_that_held_the_whole_range_says_nothing(self):
        answer = self.run_tool(self.EVENTS[:60] + self.EVENTS[-3:], status="unresolved", limit=10)
        self.assertEqual((answer["count"], answer["truncated"]), (3, False))
        self.assertNotIn("truncated_reason", answer)

    def test_without_a_status_filter_the_answer_is_as_before(self):
        answer = self.run_tool(self.EVENTS, limit=10)
        self.assertEqual((answer["count"], answer["truncated"]), (10, True))
        self.assertNotIn("truncated_reason", answer)
        self.assertEqual(set(answer), {"problems", "count", "returned", "resolved", "unresolved", "time_from",
                                       "time_till", "range", "severities", "severities_from", "truncated",
                                       "counts_note"})


class TestTheHintNamesTheEndThatMoves(_Case):

    EVENTS = [_event(i, NOW - 3000 + i) for i in range(1, 400)]

    def test_newest_first_pages_with_time_till_as_before(self):
        answer = self.run_tool(self.EVENTS, limit=300, max_chars=20000)
        self.assertTrue(answer["truncated"])
        self.assertEqual(
            answer["truncated_reason"],
            f"{answer['count']} rows fit the server's response size limit; narrow the time range "
            "or the filters, or page with time_till (the clock of the last problem returned), "
            f"keeping time_from = {NOW - 86400} (give both ends, not period).")

    def test_oldest_first_pages_with_time_from(self):
        answer = self.run_tool(self.EVENTS, limit=300, sortorder="ASC", max_chars=20000)
        self.assertTrue(answer["truncated"])
        self.assertIn("response size limit", answer["truncated_reason"])
        self.assertIn("page with time_from (the clock of the last problem returned), "
                      f"keeping time_till = {NOW} (give both ends, not period).", answer["truncated_reason"])
        # following it moves on, where time_till returned the same rows again
        last = int(answer["problems"][-1]["clock"])
        following = self.run_tool(self.EVENTS, limit=300, sortorder="ASC", max_chars=20000, time_from=last)
        self.assertEqual(following["problems"][0]["eventid"], answer["problems"][-1]["eventid"])
        self.assertGreater(int(following["problems"][-1]["clock"]), last)


if __name__ == "__main__":
    unittest.main()
