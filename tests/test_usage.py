#
# Zabbix MCP Server
# Copyright (C) 2026 initMAX s.r.o.
#
# This program is free software: you can redistribute it and/or modify it under
# the terms of the GNU Affero General Public License as published by the Free
# Software Foundation, version 3.
#

"""Request statistics per MCP token (issue #116): the counting itself."""

from __future__ import annotations

import calendar
import json
import tempfile
import time
import unittest
from pathlib import Path
from types import SimpleNamespace

from zabbix_mcp import usage
from zabbix_mcp.usage import UsageStats, caller_of

#: 2026-12-01 10:30:00 UTC
T0 = calendar.timegm((2026, 12, 1, 10, 30, 0))


class _Case(unittest.TestCase):

    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        self.path = Path(self.dir.name) / "usage"
        # "now" for retention: the tests record around T0
        real = usage.time.time
        self.addCleanup(setattr, usage.time, "time", real)
        usage.time.time = lambda: T0 + 600

    def stats(self, **kw) -> UsageStats:
        return UsageStats(self.path, **kw)


class TestCounting(_Case):

    def test_calls_errors_and_durations_per_caller_and_tool(self):
        s = self.stats()
        s.record("ci", "CI pipeline", "token", "host_get", True, 0.100, now=T0)
        s.record("ci", "CI pipeline", "token", "host_get", True, 0.300, now=T0 + 5)
        s.record("ci", "CI pipeline", "token", "host_get", False, 0.050, now=T0 + 9)
        s.record("ci", "CI pipeline", "token", "item_get", True, 1.0, now=T0 + 10)
        s.record("claude", "Claude", "token", "host_get", True, 0.2, now=T0 + 11)
        got = s.summary(T0 - 3600, T0 + 3600)
        self.assertEqual((got["total"]["calls"], got["total"]["errors"], got["total"]["ok"]), (5, 1, 4))
        ci = next(e for e in got["by_caller"] if e["caller"] == "ci")
        self.assertEqual((ci["label"], ci["calls"], ci["errors"], ci["kind"]), ("CI pipeline", 4, 1, "token"))
        self.assertEqual(ci["avg_ms"], round((100 + 300 + 50 + 1000) / 4))
        self.assertEqual(ci["max_ms"], 1000)
        self.assertEqual(ci["error_pct"], 25.0)
        self.assertEqual(ci["last"], T0 + 10)
        host_get = next(e for e in got["by_tool"] if e["tool"] == "host_get")
        self.assertEqual((host_get["calls"], host_get["errors"]), (4, 1))
        self.assertEqual([e["caller"] for e in got["by_caller"]], ["ci", "claude"], "busiest first")

    def test_filters(self):
        s = self.stats()
        s.record("a", "A", "token", "host_get", True, 0.1, now=T0)
        s.record("a", "A", "token", "item_get", True, 0.1, now=T0)
        s.record("b", "B", "token", "host_get", False, 0.1, now=T0)
        self.assertEqual(s.summary(T0 - 60, T0 + 60, caller="a")["total"]["calls"], 2)
        self.assertEqual(s.summary(T0 - 60, T0 + 60, tool="host_get")["total"]["calls"], 2)
        self.assertEqual(s.summary(T0 - 60, T0 + 60, caller="b", tool="host_get")["total"]["errors"], 1)
        self.assertEqual(s.summary(T0 - 60, T0 + 60, caller="nobody")["total"]["calls"], 0)

    def test_a_period_takes_only_its_hours(self):
        s = self.stats()
        s.record("a", "A", "token", "host_get", True, 0.1, now=T0 - 5 * 3600)
        s.record("a", "A", "token", "host_get", True, 0.1, now=T0)
        self.assertEqual(s.summary(T0 - 3600, T0 + 60)["total"]["calls"], 1)
        self.assertEqual(s.summary(T0 - 6 * 3600, T0 + 60)["total"]["calls"], 2)

    def test_the_series_has_every_hour_of_the_period_the_empty_ones_too(self):
        s = self.stats()
        s.record("a", "A", "token", "host_get", True, 0.1, now=T0)
        s.record("a", "A", "token", "host_get", False, 0.1, now=T0 - 3 * 3600)
        got = s.summary(T0 - 5 * 3600, T0)
        self.assertTrue(got["hourly"])
        self.assertEqual(len(got["series"]), 6)
        self.assertEqual([slot["calls"] for slot in got["series"]], [0, 0, 1, 0, 0, 1])
        self.assertEqual(got["series"][2]["errors"], 1)

    def test_a_long_period_is_drawn_by_day(self):
        s = self.stats(retention_days=30)
        for back in (0, 1, 1, 6):
            s.record("a", "A", "token", "host_get", True, 0.1, now=T0 - back * 86400)
        got = s.summary(T0 - 7 * 86400, T0)
        self.assertFalse(got["hourly"])
        self.assertEqual(sum(slot["calls"] for slot in got["series"]), 4)
        self.assertIn(len(got["series"]), (8, 9))
        self.assertEqual(max(slot["calls"] for slot in got["series"]), 2)

    def test_the_last_calls_are_kept_one_by_one_newest_first(self):
        s = self.stats()
        for i in range(usage.RECENT_CALLS + 20):
            s.record("a", "A", "token", "host_get" if i % 2 else "item_get", i % 5 != 0, 0.01, now=T0 + i)
        recent = s.recent(limit=1000)
        self.assertEqual(len(recent), usage.RECENT_CALLS)
        self.assertEqual(recent[0]["time"], T0 + usage.RECENT_CALLS + 19)
        self.assertEqual({r["label"] for r in recent}, {"A"})
        self.assertEqual(len(s.recent(limit=10, tool="item_get")), 10)
        self.assertEqual(s.recent(caller="nobody"), [])

    def test_switched_off_nothing_is_counted(self):
        s = self.stats(enabled=False)
        s.record("a", "A", "token", "host_get", True, 0.1, now=T0)
        self.assertEqual(s.summary(T0 - 60, T0 + 60)["total"]["calls"], 0)
        s.configure(enabled=True, retention_days=30)
        s.record("a", "A", "token", "host_get", True, 0.1, now=T0)
        self.assertEqual(s.summary(T0 - 60, T0 + 60)["total"]["calls"], 1)

    def test_recording_never_raises(self):
        s = self.stats()
        s.record(None, None, None, None, True, float("nan"), now=T0)          # nonsense in, no exception out
        s.record("a", "A", "token", "host_get", True, -5, now=T0)
        self.assertEqual(s.summary(T0 - 60, T0 + 60, caller="a")["by_caller"][0]["max_ms"], 0)

    def test_what_a_client_sends_cannot_break_the_keys_or_grow_without_bound(self):
        s = self.stats()
        s.record("a|b\nc", "x\ny" * 200, "token", "tool|with|pipes\n", True, 0.1, now=T0)
        rows = s.rows(T0 - 60, T0 + 60)
        self.assertEqual(len(rows), 1)
        self.assertNotIn("|", rows[0]["caller"])
        self.assertNotIn("\n", rows[0]["tool"])
        self.assertLessEqual(len(rows[0]["label"]), 160)
        for i in range(usage.MAX_CALLERS + 50):
            s.record(f"c{i}", f"c{i}", "oauth", "host_get", True, 0.01, now=T0)
        self.assertLessEqual(len(s.callers()), usage.MAX_CALLERS + 1)
        self.assertIn(usage.OTHER, s.callers())


class TestPersistence(_Case):

    def test_counts_survive_a_restart(self):
        s = self.stats()
        s.record("ci", "CI pipeline", "token", "host_get", True, 0.2, now=T0)
        s.record("ci", "CI pipeline", "token", "host_get", False, 0.4, now=T0 + 1)
        s.close()
        self.assertTrue((self.path / "usage-2026-12-01.json").is_file())
        again = self.stats()
        got = again.summary(T0 - 3600, T0 + 3600)
        self.assertEqual((got["total"]["calls"], got["total"]["errors"], got["total"]["max_ms"]), (2, 1, 400))
        self.assertEqual(got["by_caller"][0]["label"], "CI pipeline")
        # ... and counting goes on in the same hour
        again.record("ci", "CI pipeline", "token", "host_get", True, 0.1, now=T0 + 2)
        again.close()
        self.assertEqual(self.stats().summary(T0 - 3600, T0 + 3600)["total"]["calls"], 3)

    def test_no_token_value_and_no_arguments_in_the_files(self):
        s = self.stats()
        s.record("ci", "CI pipeline", "token", "host_get", True, 0.2, now=T0)
        s.flush()
        text = "".join(p.read_text() for p in self.path.iterdir())
        data = json.loads((self.path / "usage-2026-12-01.json").read_text())
        self.assertEqual(data["buckets"], {"10|ci|host_get": [1, 0, 200, 200]})
        self.assertNotIn("sha256", text)
        self.assertNotIn("Bearer", text)

    def test_days_beyond_the_retention_are_dropped_from_memory_and_disk(self):
        s = self.stats(retention_days=7)
        s.record("a", "A", "token", "host_get", True, 0.1, now=T0 - 10 * 86400)
        s.record("a", "A", "token", "host_get", True, 0.1, now=T0)
        s.flush()
        names = sorted(p.name for p in self.path.iterdir() if p.name != ".lock")
        self.assertEqual(names, ["usage-2026-12-01.json", "usage-callers.json"])
        self.assertEqual(s.summary(T0 - 30 * 86400, T0 + 60)["total"]["calls"], 1)

    def test_a_shorter_retention_after_a_reload_removes_the_older_files(self):
        s = self.stats(retention_days=30)
        s.record("a", "A", "token", "host_get", True, 0.1, now=T0 - 10 * 86400)
        s.record("a", "A", "token", "host_get", True, 0.1, now=T0)
        s.flush()
        self.assertEqual(len(list(self.path.glob("usage-2026-*.json"))), 2)
        s.configure(enabled=True, retention_days=3)
        s.flush()
        self.assertEqual([p.name for p in self.path.glob("usage-2026-*.json")], ["usage-2026-12-01.json"])

    def test_a_damaged_file_is_left_out_not_fatal(self):
        self.path.mkdir()
        (self.path / "usage-2026-12-01.json").write_text("{not json")
        (self.path / "usage-2026-11-30.json").write_text(json.dumps(
            {"day": "2026-11-30", "buckets": {"09|a|host_get": [2, 0, 10, 7], "bad": [1], "09|a|x": [1, -1, 0, 0],
                                              "09|a|y": ["1", 0, 0, 0]}}))
        with self.assertLogs("zabbix_mcp.usage", level="WARNING"):
            s = self.stats()
        self.assertEqual(s.summary(T0 - 3 * 86400, T0)["total"]["calls"], 2, "only the well-formed bucket")

    def test_a_directory_that_cannot_be_written_keeps_counting_in_memory(self):
        blocker = Path(self.dir.name) / "file"
        blocker.write_text("x")
        s = UsageStats(blocker / "usage")           # a directory under a file cannot be made
        s.record("a", "A", "token", "host_get", True, 0.1, now=T0)
        with self.assertLogs("zabbix_mcp.usage", level="WARNING") as logs:
            s.flush()
        s.record("a", "A", "token", "host_get", True, 0.1, now=T0 + 1)
        s.flush()                                   # the warning is not repeated at every flush
        self.assertEqual(len(logs.output), 1)
        self.assertEqual(s.summary(T0 - 60, T0 + 60)["total"]["calls"], 2)

    def test_without_a_directory_nothing_is_written(self):
        s = UsageStats(None)
        s.record("a", "A", "token", "host_get", True, 0.1, now=T0)
        s.flush()
        s.start()
        self.assertEqual(s.summary(T0 - 60, T0 + 60)["total"]["calls"], 1)

    def test_files_are_not_world_readable(self):
        s = self.stats()
        s.record("a", "A", "token", "host_get", True, 0.1, now=T0)
        s.flush()
        mode = (self.path / "usage-2026-12-01.json").stat().st_mode & 0o777
        self.assertEqual(mode & 0o007, 0)


class TestRobustness(_Case):
    """What the second review of v1.45 found."""

    def test_a_directory_that_cannot_be_listed_does_not_stop_the_start(self):
        import os
        self.path.mkdir()
        (self.path / "usage-2026-12-01.json").write_text('{"day": "2026-12-01", "buckets": {}}')
        if os.geteuid() == 0:
            self.skipTest("root reads everything")
        self.path.chmod(0o000)
        self.addCleanup(self.path.chmod, 0o755)
        s = self.stats()                    # no exception
        s.record("a", "A", "token", "host_get", True, 0.1, now=T0)
        self.assertEqual(s.summary(T0 - 60, T0 + 60)["total"]["calls"], 1)

    def test_files_with_valid_json_of_the_wrong_shape_are_left_out(self):
        self.path.mkdir()
        (self.path / "usage-2026-12-01.json").write_text("[]")
        (self.path / "usage-2026-11-30.json").write_text("null")
        (self.path / "usage-2026-11-29.json").write_text(json.dumps(
            {"day": "2026-11-29", "buckets": {"xx|a|host_get": [1, 0, 1, 1], "99|a|host_get": [1, 0, 1, 1],
                                              "07|a|host_get": [3, 0, 9, 4]}}))
        (self.path / "usage-callers.json").write_text('["not", "a", "table"]')
        with self.assertLogs("zabbix_mcp.usage", level="WARNING"):
            s = self.stats()
        got = s.summary(T0 - 5 * 86400, T0)         # must not raise on the odd hours
        self.assertEqual(got["total"]["calls"], 3, "only the bucket with a real hour")

    def test_a_write_that_failed_is_tried_again(self):
        s = self.stats()
        s.record("a", "A", "token", "host_get", True, 0.1, now=T0)
        real = UsageStats.__dict__["_write"]            # the staticmethod object itself
        self.addCleanup(setattr, UsageStats, "_write", real)

        def full(path, data):
            raise OSError(28, "No space left on device")
        UsageStats._write = staticmethod(full)
        with self.assertLogs("zabbix_mcp.usage", level="WARNING"):
            s.flush()
        UsageStats._write = real
        s.flush()                           # no new call in between
        s.close()
        self.assertEqual(self.stats().summary(T0 - 60, T0 + 60)["total"]["calls"], 1,
                         "the day is on disk although nothing was counted after the failed write")

    def test_two_instances_on_one_directory_do_not_overwrite_each_other(self):
        first = self.stats()
        for _ in range(5):
            first.record("a", "A", "token", "host_get", True, 0.1, now=T0)
        first.flush()
        with self.assertLogs("zabbix_mcp.usage", level="WARNING") as logs:
            second = self.stats()
        self.assertIn("another server instance", logs.output[0])
        second.record("b", "B", "token", "item_get", True, 0.1, now=T0)
        second.flush()                      # writes nothing
        self.assertEqual(second.summary(T0 - 60, T0 + 60)["total"]["calls"], 1, "it still counts, in memory")
        first.close()
        self.assertEqual(self.stats().summary(T0 - 60, T0 + 60)["total"]["calls"], 5, "the first one's counts are intact")

    def test_a_period_only_touches_its_days(self):
        s = self.stats(retention_days=90)
        for back in range(60):
            for hour in range(3):
                s.record("a", "A", "token", "host_get", True, 0.01, now=T0 - back * 86400 - hour * 3600)
        touched = []
        real = usage._hour_start
        self.addCleanup(setattr, usage, "_hour_start", real)
        usage._hour_start = lambda day, hour: (touched.append(day), real(day, hour))[1]
        s.rows(T0 - 3600, T0)
        self.assertLessEqual(len(set(touched)), 2, "an hour of data is not paid for with ninety days of work")
        self.assertLessEqual(len(touched), 2, "and the start of a day is worked out once, not per bucket")


class TestCaller(unittest.TestCase):

    def test_a_token_from_the_config(self):
        info = SimpleNamespace(id="ci_pipeline", name="CI pipeline", token_hash="sha256:" + "a" * 64)
        self.assertEqual(caller_of(info), ("ci_pipeline", "CI pipeline", "token"))

    def test_an_oauth_access_token_is_its_client(self):
        info = SimpleNamespace(id="oauth:97ad8a6f", name="oauth:97ad8a6f:admin")
        self.assertEqual(caller_of(info), ("oauth:97ad8a6f", "oauth:97ad8a6f", "oauth"))

    def test_nobody(self):
        self.assertEqual(caller_of(None), (usage.ANONYMOUS, usage.ANONYMOUS_LABEL, "none"))


if __name__ == "__main__":
    unittest.main()
