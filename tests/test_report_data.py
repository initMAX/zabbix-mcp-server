#
# Zabbix MCP Server
# Copyright (C) 2026 initMAX s.r.o.
# Licensed under the GNU Affero General Public License v3.
# See LICENSE for details.
#

"""What the report fetchers compute from what Zabbix returns.

Availability: a problem that began before the period counts for the part of
the period it was open in, and problems open at the same time are one outage.
Backup: a text value is not a success because it contains the digit 1, and a
period longer than a month keeps its months apart. Without a backup item the
days come from the backup triggers: every day a problem was open on is a
failed day, also when the problem began before the period.
"""

from __future__ import annotations

import unittest
from datetime import datetime, timezone

from zabbix_mcp.reporting.data_fetcher import fetch_availability_data, fetch_backup_data

DAY = 86400
# 2026-10-01 00:00 UTC
START = int(datetime(2026, 10, 1, tzinfo=timezone.utc).timestamp())
END = START + 10 * DAY

HOST = [{"hostid": "10", "host": "web01", "name": "web01"}]


class _Zabbix:
    """client_manager double that answers event.get the way Zabbix does.

    *problems* are (eventid, clock, recovery clock or None). ``time_from`` /
    ``time_till`` select by the moment the problem began; ``problem_time_from``
    / ``problem_time_till`` select every problem open inside the window.
    """

    def __init__(self, problems=(), **answers):
        self.problems = list(problems)
        self.answers = answers
        self.calls = []

    def call(self, server, method, params):
        self.calls.append((method, params))
        if method == "host.get":
            return HOST
        if method == "event.get" and "problems" not in self.answers:
            return self._events(params)
        return self.answers.get(method.replace(".", "_"), [])

    def _events(self, params):
        if "eventids" in params:
            wanted = {str(e) for e in params["eventids"]}
            return [
                {"eventid": f"r{eid}", "clock": str(rclock)}
                for eid, _clock, rclock in self.problems
                if rclock is not None and f"r{eid}" in wanted
            ]
        rows = []
        for eid, clock, rclock in self.problems:
            if "time_from" in params and clock < int(params["time_from"]):
                continue
            if "time_till" in params and clock > int(params["time_till"]):
                continue
            if "problem_time_from" in params and "problem_time_till" in params:
                if clock > int(params["problem_time_till"]):
                    continue
                if rclock is not None and rclock < int(params["problem_time_from"]):
                    continue
            rows.append({
                "eventid": str(eid), "clock": str(clock), "value": "1",
                "r_eventid": f"r{eid}" if rclock is not None else "0",
            })
        return rows


def _availability(problems):
    ctx = fetch_availability_data(
        _Zabbix(problems), "prod", {"hostids": ["10"], "period_from": START, "period_to": END},
    )
    return ctx


class TestAvailability(unittest.TestCase):

    def test_no_problem_is_fully_available(self):
        ctx = _availability([])
        self.assertEqual(ctx["hosts"][0]["availability_pct"], 100.0)
        self.assertEqual(ctx["total_events"], 0)

    def test_problem_inside_the_period(self):
        ctx = _availability([(1, START + DAY, START + 2 * DAY)])
        self.assertAlmostEqual(ctx["hosts"][0]["availability_pct"], 90.0)
        self.assertEqual(ctx["total_events"], 1)

    def test_host_down_since_before_the_period_is_not_available(self):
        # went down a day before the period and never recovered
        ctx = _availability([(1, START - DAY, None)])
        self.assertAlmostEqual(ctx["hosts"][0]["availability_pct"], 0.0)
        self.assertEqual(ctx["total_events"], 1)

    def test_problem_from_before_the_period_counts_for_its_part(self):
        # began two days before, recovered three days into the period
        ctx = _availability([(1, START - 2 * DAY, START + 3 * DAY)])
        self.assertAlmostEqual(ctx["hosts"][0]["availability_pct"], 70.0)

    def test_problem_over_before_the_period_does_not_count(self):
        ctx = _availability([(1, START - 5 * DAY, START - 4 * DAY)])
        self.assertEqual(ctx["hosts"][0]["availability_pct"], 100.0)
        self.assertEqual(ctx["total_events"], 0)

    def test_two_triggers_firing_at_once_are_one_outage(self):
        # the same five days reported by two triggers: the host was down half
        # the period, not all of it
        ctx = _availability([
            (1, START + DAY, START + 6 * DAY),
            (2, START + DAY, START + 6 * DAY),
        ])
        self.assertAlmostEqual(ctx["hosts"][0]["availability_pct"], 50.0)
        self.assertEqual(ctx["total_events"], 2)

    def test_partly_overlapping_problems(self):
        # days 1-4 and 3-6: five days down
        ctx = _availability([
            (1, START + DAY, START + 4 * DAY),
            (2, START + 3 * DAY, START + 6 * DAY),
        ])
        self.assertAlmostEqual(ctx["hosts"][0]["availability_pct"], 50.0)

    def test_separate_problems_add_up(self):
        ctx = _availability([
            (1, START + DAY, START + 2 * DAY),
            (2, START + 5 * DAY, START + 7 * DAY),
        ])
        self.assertAlmostEqual(ctx["hosts"][0]["availability_pct"], 70.0)

    def test_open_problem_runs_to_the_end_of_the_period(self):
        ctx = _availability([(1, START + 8 * DAY, None)])
        self.assertAlmostEqual(ctx["hosts"][0]["availability_pct"], 80.0)


def _backup(history, period_from=START, period_to=END, value_type="4"):
    zbx = _Zabbix(
        item_get=[{"itemid": "500", "key_": "backup.status", "name": "Backup", "value_type": value_type}],
        history_get=[{"clock": str(clock), "value": value} for clock, value in history],
    )
    return fetch_backup_data(
        zbx, "prod", {"hostids": ["10"], "period_from": period_from, "period_to": period_to},
    )


class TestBackup(unittest.TestCase):

    def test_text_with_the_digit_one_is_not_a_success(self):
        ctx = _backup([
            (START + 3600, "Backup failed: exit code 1"),
            (START + DAY + 3600, "FAILED 2026-10-01 23:10"),
            (START + 2 * DAY + 3600, "Backup completed"),
            (START + 3 * DAY + 3600, "OK"),
        ])
        statuses = ctx["backup_matrix"][0]["statuses"]
        self.assertEqual(statuses, {1: False, 2: False, 3: True, 4: True})

    def test_numeric_values_as_before(self):
        ctx = _backup([(START + 3600, "1"), (START + DAY + 3600, "0")], value_type="3")
        self.assertEqual(ctx["backup_matrix"][0]["statuses"], {1: True, 2: False})

    def test_period_inside_a_month_keeps_day_numbers(self):
        ctx = _backup([])
        self.assertEqual(ctx["days"], [1, 2, 3, 4, 5, 6, 7, 8, 9, 10])

    def test_period_across_a_month_end_is_in_order(self):
        # 20 October - 9 November: the columns follow the calendar
        start = START + 19 * DAY
        ctx = _backup([], period_from=start, period_to=start + 20 * DAY)
        self.assertEqual(ctx["days"], list(range(20, 32)) + list(range(1, 9)))

    def test_ninety_days_keep_the_months_apart(self):
        # failed on 5 October, fine on 5 November and 5 December
        history = [
            (START + 4 * DAY + 3600, "0"),
            (START + (31 + 4) * DAY + 3600, "1"),
            (START + (31 + 30 + 4) * DAY + 3600, "1"),
        ]
        ctx = _backup(history, period_to=START + 90 * DAY, value_type="3")
        statuses = ctx["backup_matrix"][0]["statuses"]
        self.assertEqual(len(ctx["days"]), 90)
        self.assertEqual(len(set(ctx["days"])), 90)
        self.assertEqual(statuses, {"5.10.": False, "5.11.": True, "5.12.": True})
        for key in statuses:
            self.assertIn(key, ctx["days"])


def _backup_by_trigger(problems):
    zbx = _Zabbix(problems, trigger_get=[{"triggerid": "900", "description": "Backup failed"}])
    ctx = fetch_backup_data(zbx, "prod", {"hostids": ["10"], "period_from": START, "period_to": END})
    statuses = ctx["backup_matrix"][0]["statuses"]
    return [day for day in ctx["days"] if not statuses[day]]


class TestBackupByTrigger(unittest.TestCase):
    """No backup item on the host: the matrix comes from its backup triggers."""

    def test_no_problem_is_all_green(self):
        self.assertEqual(_backup_by_trigger([]), [])

    def test_problem_of_one_day(self):
        self.assertEqual(_backup_by_trigger([(1, START + 2 * DAY + 3600, START + 2 * DAY + 7200)]), [3])

    def test_every_day_of_a_long_problem_is_failed(self):
        # failed on the 3rd, fixed on the 6th
        problems = [(1, START + 2 * DAY + 3600, START + 5 * DAY + 3600)]
        self.assertEqual(_backup_by_trigger(problems), [3, 4, 5, 6])

    def test_backup_failing_since_before_the_period(self):
        # failed two days before the period and nobody fixed it
        self.assertEqual(_backup_by_trigger([(1, START - 2 * DAY, None)]), list(range(1, 11)))

    def test_problem_from_before_the_period_until_its_recovery(self):
        problems = [(1, START - 2 * DAY, START + DAY + 3600)]
        self.assertEqual(_backup_by_trigger(problems), [1, 2])

    def test_open_problem_runs_to_the_last_day(self):
        self.assertEqual(_backup_by_trigger([(1, START + 8 * DAY + 60, None)]), [9, 10])

    def test_problem_over_at_midnight_stays_on_its_day(self):
        self.assertEqual(_backup_by_trigger([(1, START + 2 * DAY + 3600, START + 3 * DAY)]), [3])

    def test_problem_over_before_the_period(self):
        self.assertEqual(_backup_by_trigger([(1, START - 5 * DAY, START - 4 * DAY)]), [])


if __name__ == "__main__":
    unittest.main()
