"""Charts behind a link, problems of the past and the severity default (v1.47, issue #121).

1. The chart store: a PNG and its metadata on disk, an id that is the
   credential, an expiry, a ceiling that never drops a chart that is kept.
2. [charts] and problem_min_severity in config.toml: defaults (everything
   off), what is refused, which value wins for a Zabbix server.
3. graph_render with a store, problem_history_get and the severities the
   problem tools ask Zabbix for - against a client manager that records.
4. The portal: the Charts page (administrators only), its actions, the
   chart section of Settings, the severity default on a Zabbix server.
"""

from __future__ import annotations

import json
import os
import stat
import sys
import tempfile
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

sys.path.insert(0, os.path.dirname(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from fake_zabbix import TINY_PNG  # noqa: E402
from test_portal_forms_1461 import _Case as _PortalCase  # noqa: E402

from zabbix_mcp import charts as charts_mod  # noqa: E402
from zabbix_mcp import config as config_mod  # noqa: E402
from zabbix_mcp.api import extensions  # noqa: E402
from zabbix_mcp.charts import ChartStore, ChartStoreError  # noqa: E402


# 1 ---------------------------------------------------------------------------

class _StoreCase(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="zmcp-charts-")
        self.dir = Path(self.tmp.name) / "state" / "charts"
        self.store = ChartStore(self.dir)

    def tearDown(self):
        self.tmp.cleanup()


class TestTheStore(_StoreCase):

    def test_a_chart_comes_back_as_it_went_in(self):
        entry = self.store.put(TINY_PNG, ttl_s=3600, server="main", graphid="42", name="CPU load",
                               host="web01", period="1h", width=800, height=200,
                               created_by="CI", created_kind="token")
        png, found = self.store.get(entry.id)
        self.assertEqual(png, TINY_PNG)
        self.assertEqual((found.server, found.graphid, found.name, found.host, found.period),
                         ("main", "42", "CPU load", "web01", "1h"))
        self.assertEqual((found.width, found.height, found.created_by, found.created_kind),
                         (800, 200, "CI", "token"))
        self.assertEqual(found.size, len(TINY_PNG))
        self.assertAlmostEqual(found.expires - found.created, 3600, delta=1)

    def test_the_id_is_long_random_and_different_every_time(self):
        ids = {self.store.put(TINY_PNG, ttl_s=60).id for _ in range(20)}
        self.assertEqual(len(ids), 20)
        for chart_id in ids:
            self.assertRegex(chart_id, r"^[A-Za-z0-9_-]{32}$")

    def test_the_directory_and_the_files_are_not_world_readable(self):
        entry = self.store.put(TINY_PNG, ttl_s=60)
        self.assertEqual(stat.S_IMODE(self.dir.stat().st_mode) & 0o007, 0)
        for suffix in (".png", ".json"):
            mode = stat.S_IMODE((self.dir / f"{entry.id}{suffix}").stat().st_mode)
            self.assertEqual(mode & 0o007, 0, suffix)

    def test_only_a_png_is_stored(self):
        for body in (b"<html>Sign in</html>", b"", b"GIF89a....", b"\xff\xd8\xff\xe0JFIF"):
            with self.subTest(body=body[:6]):
                with self.assertRaises(ChartStoreError):
                    self.store.put(body, ttl_s=60)
        self.assertEqual(self.store.entries(), [])
        self.assertEqual(list(self.dir.glob("*")) if self.dir.is_dir() else [], [])

    def test_a_chart_that_is_too_large_is_refused(self):
        with self.assertRaises(ChartStoreError) as caught:
            self.store.put(TINY_PNG + b"\0" * charts_mod.MAX_CHART_BYTES, ttl_s=60)
        self.assertIn("smaller width and height", str(caught.exception))

    def test_an_expired_chart_is_gone_and_so_are_its_files(self):
        entry = self.store.put(TINY_PNG, ttl_s=60)
        with mock.patch.object(charts_mod.time, "time", return_value=time.time() + 61):
            self.assertIsNone(self.store.get(entry.id))
            self.assertEqual(self.store.entries(), [])
        self.assertEqual(list(self.dir.glob("*")), [])

    def test_without_a_lifetime_the_chart_is_kept(self):
        entry = self.store.put(TINY_PNG, ttl_s=None)
        self.assertTrue(entry.permanent)
        with mock.patch.object(charts_mod.time, "time", return_value=time.time() + 10 * 365 * 86400):
            self.assertIsNotNone(self.store.get(entry.id))

    def test_at_the_ceiling_the_oldest_expiring_chart_makes_room(self):
        first = self.store.put(TINY_PNG, ttl_s=3600, max_charts=2)
        kept = self.store.put(TINY_PNG, ttl_s=None, max_charts=2)
        third = self.store.put(TINY_PNG, ttl_s=3600, max_charts=2)
        self.assertIsNone(self.store.get(first.id))
        self.assertIsNotNone(self.store.get(kept.id))
        self.assertIsNotNone(self.store.get(third.id))

    def test_a_kept_chart_is_never_dropped_for_a_new_one(self):
        one = self.store.put(TINY_PNG, ttl_s=None, max_charts=2)
        two = self.store.put(TINY_PNG, ttl_s=None, max_charts=2)
        with self.assertRaises(ChartStoreError) as caught:
            self.store.put(TINY_PNG, ttl_s=3600, max_charts=2)
        self.assertIn("full", str(caught.exception))
        self.assertIn("Charts page", str(caught.exception))
        self.assertEqual({e.id for e in self.store.entries()}, {one.id, two.id})

    def test_an_id_that_is_not_an_id_touches_nothing(self):
        entry = self.store.put(TINY_PNG, ttl_s=60)
        outside = Path(self.tmp.name) / "secret.png"
        outside.write_bytes(TINY_PNG)
        for bad in ("", "x", "../secret", "../../secret", entry.id + "/", entry.id[:-1],
                    entry.id + "a", "a" * 31 + "/", "a" * 31 + ".", None, 5):
            with self.subTest(bad=bad):
                self.assertIsNone(self.store.get(bad))
                self.assertFalse(self.store.delete(bad))
                self.assertFalse(self.store.keep(bad))
        self.assertTrue(outside.exists())
        self.assertIsNotNone(self.store.get(entry.id))

    def test_a_restart_finds_what_was_stored(self):
        kept = self.store.put(TINY_PNG, ttl_s=None, name="kept", graphid="1")
        timed = self.store.put(TINY_PNG, ttl_s=3600, name="timed", graphid="2")
        again = ChartStore(self.dir)
        self.assertEqual({e.id: e.name for e in again.entries()}, {kept.id: "kept", timed.id: "timed"})
        self.assertTrue(again.get(kept.id)[1].permanent)
        self.assertAlmostEqual(again.get(timed.id)[1].expires, timed.expires, delta=0.01)

    def test_what_a_crash_left_unfinished_is_cleared_and_nothing_else_is_touched(self):
        entry = self.store.put(TINY_PNG, ttl_s=60)
        (self.dir / "notes.json").write_text("{}")                          # somebody's own file
        (self.dir / "README").write_text("x")
        (self.dir / ("b" * 32 + ".json")).write_text("{}")                 # no picture
        (self.dir / ("c" * 32 + ".json")).write_text("not json")
        (self.dir / ("c" * 32 + ".png")).write_bytes(TINY_PNG)
        (self.dir / ("e" * 32 + ".png")).write_bytes(TINY_PNG)             # no metadata
        (self.dir / ("f" * 32 + ".png.tmp")).write_bytes(b"half")
        (self.dir / (entry.id + ".json.tmp")).write_bytes(b"half")
        (self.dir / ("g" * 32 + ".json")).write_text('{"created": 1, "expires": Infinity}')
        (self.dir / ("g" * 32 + ".png")).write_bytes(TINY_PNG)
        target = Path(self.tmp.name) / "elsewhere.png"
        target.write_bytes(TINY_PNG)
        (self.dir / ("d" * 32 + ".json")).write_text(json.dumps({"created": 1, "expires": None}))
        os.symlink(target, self.dir / ("d" * 32 + ".png"))
        again = ChartStore(self.dir)
        self.assertEqual([e.id for e in again.entries()], [entry.id])
        self.assertIsNone(again.get("d" * 32))
        self.assertEqual(sorted(p.name for p in self.dir.iterdir()),
                         sorted(["notes.json", "README", f"{entry.id}.png", f"{entry.id}.json"]))
        self.assertEqual(target.read_bytes(), TINY_PNG, "the link was removed, not what it pointed to")

    def test_a_chart_whose_file_was_removed_is_gone_from_the_list(self):
        entry = self.store.put(TINY_PNG, ttl_s=None)
        (self.dir / f"{entry.id}.png").unlink()
        self.assertEqual(self.store.entries(), [])
        self.assertIsNone(self.store.get(entry.id))
        self.assertEqual(list(self.dir.glob("*")), [])

    def test_a_write_does_not_go_through_a_link_left_in_its_place(self):
        outside = Path(self.tmp.name) / "victim"
        outside.write_text("untouched")
        self.dir.mkdir(parents=True)
        with mock.patch.object(charts_mod.secrets, "token_urlsafe", return_value="k" * 32):
            os.symlink(outside, self.dir / ("k" * 32 + ".png.tmp"))
            entry = self.store.put(TINY_PNG, ttl_s=60)
        self.assertEqual(outside.read_text(), "untouched")
        self.assertEqual(self.store.get(entry.id)[0], TINY_PNG)

    def test_one_caller_holds_at_most_half_and_pays_with_its_own_oldest(self):
        others = [self.store.put(TINY_PNG, ttl_s=3600, max_charts=10, owner="bob") for _ in range(3)]
        mine = [self.store.put(TINY_PNG, ttl_s=3600, max_charts=10, owner="alice") for _ in range(8)]
        alive = {e.id for e in self.store.entries()}
        self.assertEqual(len([e for e in self.store.entries() if e.owner == "alice"]), 5)
        self.assertEqual([m.id in alive for m in mine], [False] * 3 + [True] * 5, "its own oldest went")
        self.assertTrue(all(o.id in alive for o in others), "nobody else lost a link")

    def test_a_full_store_makes_room_at_the_expense_of_whoever_holds_the_most(self):
        bob = [self.store.put(TINY_PNG, ttl_s=3600, max_charts=6, owner="bob") for _ in range(2)]
        alice = [self.store.put(TINY_PNG, ttl_s=3600, max_charts=6, owner="alice") for _ in range(3)]
        carol = [self.store.put(TINY_PNG, ttl_s=3600, max_charts=6, owner="carol") for _ in range(2)]
        alive = {e.id for e in self.store.entries()}
        self.assertEqual(len(alive), 6)
        self.assertNotIn(alice[0].id, alive, "the oldest of the largest holder")
        self.assertTrue(all(c.id in alive for c in bob + carol + alice[1:]))

    def test_among_several_callers_one_cannot_fill_the_store_with_kept_charts(self):
        self.store.put(TINY_PNG, ttl_s=None, max_charts=10, owner="bob")
        for _ in range(5):
            self.store.put(TINY_PNG, ttl_s=None, max_charts=10, owner="alice")
        with self.assertRaises(ChartStoreError) as caught:
            self.store.put(TINY_PNG, ttl_s=None, max_charts=10, owner="alice")
        self.assertIn("one caller may hold", str(caught.exception))
        self.assertIn("5 of [charts].max_charts = 10", str(caught.exception), "the limit that was hit")
        self.assertTrue(self.store.put(TINY_PNG, ttl_s=None, max_charts=10, owner="bob").permanent)

    def test_a_caller_alone_in_the_store_has_all_of_it(self):
        # one token, or no authentication: the usual installation
        mine = [self.store.put(TINY_PNG, ttl_s=3600, max_charts=10, owner="alice") for _ in range(12)]
        alive = {e.id for e in self.store.entries()}
        self.assertEqual([m.id in alive for m in mine], [False] * 2 + [True] * 10)

    def test_a_caller_alone_may_keep_as_many_as_the_store_holds(self):
        for _ in range(10):
            self.store.put(TINY_PNG, ttl_s=None, max_charts=10, owner="alice")
        with self.assertRaises(ChartStoreError) as caught:
            self.store.put(TINY_PNG, ttl_s=None, max_charts=10, owner="alice")
        self.assertIn("10 of [charts].max_charts = 10.", str(caught.exception), "the whole store, said as it is")

    def test_a_second_caller_does_not_cost_the_first_its_links_at_once(self):
        mine = [self.store.put(TINY_PNG, ttl_s=3600, max_charts=10, owner="alice") for _ in range(8)]
        self.store.put(TINY_PNG, ttl_s=3600, max_charts=10, owner="bob")
        self.store.put(TINY_PNG, ttl_s=3600, max_charts=10, owner="alice")
        alive = {e.id for e in self.store.entries()}
        self.assertEqual([m.id in alive for m in mine], [False] + [True] * 7, "one out for the one in")
        self.assertEqual(len([e for e in self.store.entries() if e.owner == "alice"]), 8)

    def test_the_caller_is_told_which_charts_made_room(self):
        first = self.store.put(TINY_PNG, ttl_s=3600, max_charts=2, owner="alice")
        dropped: list = []
        self.store.put(TINY_PNG, ttl_s=3600, max_charts=2, owner="alice", dropped=dropped)
        self.assertEqual(dropped, [])
        self.store.put(TINY_PNG, ttl_s=3600, max_charts=2, owner="alice", dropped=dropped)
        self.assertEqual([d.id for d in dropped], [first.id])
        expired: list = []
        with mock.patch.object(charts_mod.time, "time", return_value=time.time() + 7200):
            self.store.put(TINY_PNG, ttl_s=3600, max_charts=2, owner="alice", dropped=expired)
        self.assertEqual(expired, [], "a chart that ran out on its own is not one that made room")

    def test_two_first_uses_at_once_share_one_store(self):
        import threading
        from types import SimpleNamespace
        config, made, gate = SimpleNamespace(), [], threading.Barrier(8)

        class Slow(ChartStore):
            def __init__(self, directory):
                time.sleep(0.05)
                super().__init__(directory)
                made.append(self)

        def first_use():
            gate.wait()
            charts_mod.store_for(config)

        with mock.patch.object(charts_mod, "ChartStore", Slow), \
                mock.patch.object(charts_mod, "default_directory", return_value=self.dir):
            threads = [threading.Thread(target=first_use) for _ in range(8)]
            for t in threads:
                t.start()
            for t in threads:
                t.join()
        self.assertEqual(len(made), 1)

    def test_a_length_of_time_reads_the_same_everywhere(self):
        for seconds, text in ((86400, "24 hours"), (9000, "150 minutes"), (7 * 86400, "7 days"),
                              (3600, "1 hour"), (60, "1 minute"), (5400, "90 minutes"),
                              (8873, "2 hours"), (5 * 86400 + 7, "5 days"), (45, "less than 2 minutes")):
            self.assertEqual(charts_mod.span_text(seconds), text, seconds)

    def test_the_id_pattern_is_the_whole_string(self):
        self.assertTrue(charts_mod.valid_id("a" * 32))
        for bad in ("a" * 32 + "\n", "\n" + "a" * 32, "a" * 33, "a" * 31 + "\u00e9"):
            self.assertFalse(charts_mod.valid_id(bad), repr(bad))

    def test_a_file_that_stopped_being_a_png_is_not_served(self):
        entry = self.store.put(TINY_PNG, ttl_s=60)
        (self.dir / f"{entry.id}.png").write_text("<script>alert(1)</script>")
        self.assertIsNone(self.store.get(entry.id))

    def test_keep_and_expire_change_the_expiry_and_survive_a_restart(self):
        entry = self.store.put(TINY_PNG, ttl_s=60)
        self.assertTrue(self.store.keep(entry.id))
        self.assertTrue(ChartStore(self.dir).get(entry.id)[1].permanent)
        self.assertTrue(self.store.expire_in(entry.id, 600))
        again = ChartStore(self.dir).get(entry.id)[1]
        self.assertAlmostEqual(again.expires - time.time(), 600, delta=5)

    def test_delete_and_delete_all(self):
        one = self.store.put(TINY_PNG, ttl_s=60)
        kept = self.store.put(TINY_PNG, ttl_s=None)
        self.store.put(TINY_PNG, ttl_s=60)
        self.assertTrue(self.store.delete(one.id))
        self.assertFalse(self.store.delete(one.id))
        self.assertEqual(self.store.delete_all(only_expiring=True), 1)
        self.assertEqual([e.id for e in self.store.entries()], [kept.id])
        self.assertEqual(self.store.delete_all(), 1)
        self.assertEqual(list(self.dir.glob("*")), [])

    def test_metadata_is_one_bounded_line(self):
        entry = self.store.put(TINY_PNG, ttl_s=60, name="CPU\nload\x00\x1b[31m" + "x" * 500, host="a\r\nb")
        found = ChartStore(self.dir).get(entry.id)[1]
        self.assertNotIn("\n", found.name)
        self.assertNotIn("\x1b", found.name)
        self.assertLessEqual(len(found.name), 200)
        self.assertEqual(found.host, "a  b")

    def test_a_directory_that_cannot_be_written_is_said_not_raised_raw(self):
        blocker = Path(self.tmp.name) / "file"
        blocker.write_text("x")
        store = ChartStore(blocker / "charts")
        with self.assertRaises((ChartStoreError, OSError)):
            store.put(TINY_PNG, ttl_s=60)


# 2 ---------------------------------------------------------------------------

_BASE = '[server]\ntransport = "stdio"\n{server}\n[zabbix.a]\nurl = "https://a.example.com"\napi_token = "t"\n{a}\n' \
        '[zabbix.b]\nurl = "https://b.example.com"\napi_token = "t"\n{b}\n{rest}'


class _ConfigCase(unittest.TestCase):

    def load(self, server: str = "", a: str = "", b: str = "", rest: str = ""):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "config.toml"
            path.write_text(_BASE.format(server=server, a=a, b=b, rest=rest))
            return config_mod.load_config(str(path))


class TestAWrongTypeIsAConfigErrorNotATraceback(_ConfigCase):

    def test_one_zabbix_server_with_text_for_a_timeout_is_skipped_not_fatal(self):
        config = self.load(a='request_timeout = "five minutes"')
        self.assertEqual(list(config.zabbix_servers), ["b"])
        self.assertIn("[zabbix.a].request_timeout must be a whole number", config.skipped_zabbix_servers["a"])

    def test_what_loaded_before_still_loads(self):
        config = self.load(a='request_timeout = 7200', b='request_timeout = "45"',
                           rest='[oauth]\naccess_token_ttl_seconds = 0\n[admin.ai]\nmax_tokens = 64000\n')
        self.assertEqual((config.zabbix_servers["a"].request_timeout, config.zabbix_servers["b"].request_timeout),
                         (7200, 45))
        self.assertEqual((config.oauth.access_token_ttl_seconds, config.admin_ai.max_tokens), (3600, 64000))

    def test_the_sections_that_stopped_the_load_with_a_traceback(self):
        for rest, named in (('[oauth]\nrefresh_token_ttl_seconds = "a month"\n', "[oauth].refresh_token_ttl_seconds"),
                            ('[admin.ai]\ntimeout = "long"\n', "[admin.ai].timeout"),
                            ('[reporting.email]\nsmtp_port = "smtp"\n', "[reporting.email].smtp_port")):
            with self.subTest(rest=rest):
                with self.assertRaises(config_mod.ConfigError) as caught:
                    self.load(rest=rest)
                self.assertIn(named + " must be a whole number", str(caught.exception))
        with self.assertRaises(config_mod.ConfigError) as caught:
            self.load(server="log_level = 5")
        self.assertIn("Invalid log_level 5", str(caught.exception))


class TestChartSettings(_ConfigCase):

    def test_everything_is_off_when_the_file_says_nothing(self):
        config = self.load()
        self.assertEqual(config.charts, config_mod.ChartsConfig(
            links=False, link_ttl=86400, max_charts=200, default_output="image"))

    def test_the_section_is_read(self):
        config = self.load(rest='[charts]\nlinks = true\nlink_ttl = 0\nmax_charts = 50\ndefault_output = "URL"\n')
        self.assertEqual(config.charts, config_mod.ChartsConfig(
            links=True, link_ttl=0, max_charts=50, default_output="url"))

    def test_what_is_refused(self):
        for body, needle in (
            ("link_ttl = 30", "link_ttl"), ("link_ttl = -1", "link_ttl"), ("link_ttl = 99999999", "link_ttl"),
            ('link_ttl = "1d"', "link_ttl"), ("link_ttl = true", "link_ttl"),
            ("max_charts = 0", "max_charts"), ("max_charts = 5001", "max_charts"),
            ('default_output = "pdf"', "default_output"), ('links = "sometimes"', "links"),
        ):
            with self.subTest(body=body):
                with self.assertRaises(config_mod.ConfigError) as caught:
                    self.load(rest=f"[charts]\n{body}\n")
                self.assertIn(needle, str(caught.exception))


class TestTheSeverityDefault(_ConfigCase):

    def test_none_is_configured_by_default(self):
        config = self.load()
        self.assertEqual(config.server.problem_min_severity, "")
        self.assertEqual(config.zabbix_servers["a"].problem_min_severity, "")
        self.assertEqual(config_mod.problem_min_severity_for(config, "a"), ("", ""))

    def test_names_and_codes_are_read_alike(self):
        for raw, expected in (('"average"', "average"), ('"Average"', "average"), ("3", "average"),
                              ('"3"', "average"), ('"not classified"', "not_classified"),
                              ('"Not-Classified"', "not_classified"), ("0", "not_classified"),
                              ("5", "disaster"), ('""', ""), ("false", "")):
            with self.subTest(raw=raw):
                self.assertEqual(self.load(server=f"problem_min_severity = {raw}").server.problem_min_severity,
                                 expected)

    def test_what_is_refused(self):
        for where, body in (("server", 'problem_min_severity = "critical"'), ("server", "problem_min_severity = 6"),
                            ("server", "problem_min_severity = true"), ("a", 'problem_min_severity = "urgent"')):
            with self.subTest(body=body):
                with self.assertRaises((config_mod.ConfigError, Exception)) as caught:
                    config = self.load(**{where: body})
                    if where == "a" and "a" not in config.zabbix_servers:
                        raise config_mod.ConfigError(config.skipped_zabbix_servers["a"])
                self.assertIn("problem_min_severity", str(caught.exception))

    def test_which_value_wins_for_a_server(self):
        config = self.load(server='problem_min_severity = "average"', a='problem_min_severity = "high"',
                           b='problem_min_severity = "off"',
                           rest='[zabbix.c]\nurl = "https://c.example.com"\napi_token = "t"\n')
        self.assertEqual(config_mod.problem_min_severity_for(config, "a"),
                         ("high", "[zabbix.a].problem_min_severity"))
        self.assertEqual(config_mod.problem_min_severity_for(config, "b"), ("", ""))
        self.assertEqual(config_mod.problem_min_severity_for(config, "c"),
                         ("average", "[server].problem_min_severity"))
        self.assertEqual(config_mod.problem_min_severity_for(config, "no-such-server"),
                         ("average", "[server].problem_min_severity"))

    def test_off_is_a_value_of_a_server_only(self):
        self.assertEqual(self.load(server='problem_min_severity = "off"').server.problem_min_severity, "")
        self.assertEqual(self.load(a='problem_min_severity = "off"').zabbix_servers["a"].problem_min_severity, "off")

    def test_a_digit_that_is_no_severity_is_refused_as_a_setting_not_as_a_crash(self):
        for raw in ('"\u00b2"', '"05"', '"0003"', '"6"', '"\u0663"'):
            with self.subTest(raw=raw):
                with self.assertRaises(config_mod.ConfigError):
                    self.load(server=f"problem_min_severity = {raw}")

    def test_what_a_form_shows_for_a_stored_value(self):
        self.assertEqual(config_mod.shown_min_severity(3, allow_off=False), "average")
        self.assertEqual(config_mod.shown_min_severity("Not classified", allow_off=False), "not_classified")
        self.assertEqual(config_mod.shown_min_severity("off", allow_off=True), "off")
        self.assertEqual(config_mod.shown_min_severity("off", allow_off=False), "")
        self.assertEqual(config_mod.shown_min_severity("urgent", allow_off=True), "")

    def test_severities_from_a_floor(self):
        self.assertEqual(config_mod.severities_from("not_classified"), [0, 1, 2, 3, 4, 5])
        self.assertEqual(config_mod.severities_from("average"), [3, 4, 5])
        self.assertEqual(config_mod.severities_from("disaster"), [5])


# 3 ---------------------------------------------------------------------------

class _Manager:
    """A client manager that answers from a table and records what was asked."""

    def __init__(self, config=None, answers: dict | None = None):
        self.config = config
        self.answers = answers or {}
        self.asked: list[tuple[str, dict]] = []

    def call(self, server_name, method, params):
        self.asked.append((method, params))
        answer = self.answers.get(method, [])
        return answer(params) if callable(answer) else answer

    def caller_token(self, server_name):
        return None

    def get_server_config(self, server_name):
        return SimpleNamespace(url="https://zabbix.example.com", api_token="t", verify_ssl=True,
                               frontend_username="", frontend_password="")

    def _get_client(self, server_name):
        return SimpleNamespace()

    def get_zabbix_timezone(self, server_name):
        return "UTC"

    def params_of(self, method: str) -> list[dict]:
        return [params for seen, params in self.asked if seen == method]


def _config(server_floor: str = "", **servers: str):
    return SimpleNamespace(
        server=SimpleNamespace(problem_min_severity=server_floor, timezone="UTC"),
        zabbix_servers={name: SimpleNamespace(problem_min_severity=floor, timezone="")
                        for name, floor in (servers or {"main": ""}).items()})


class TestWhichSeveritiesAreAsked(unittest.TestCase):

    def test_the_call_wins_over_everything(self):
        manager = _Manager(_config("disaster", main="high"))
        self.assertEqual(extensions._resolve_severities(manager, "main", [0, 1]), ([0, 1], "the call"))

    def test_the_server_then_the_default_then_the_built_in(self):
        manager = _Manager(_config("average", main="high", other="", third="off"))
        self.assertEqual(extensions._resolve_severities(manager, "main", None),
                         ([4, 5], '[zabbix.main].problem_min_severity = "high"'))
        self.assertEqual(extensions._resolve_severities(manager, "other", None),
                         ([3, 4, 5], '[server].problem_min_severity = "average"'))
        self.assertEqual(extensions._resolve_severities(manager, "third", []),
                         ([2, 3, 4, 5], "built-in default (warning and above)"))
        self.assertEqual(extensions._resolve_severities(_Manager(_config()), "main", None),
                         ([2, 3, 4, 5], "built-in default (warning and above)"))

    def test_a_manager_without_a_configuration_keeps_the_built_in(self):
        self.assertEqual(extensions._resolve_severities(SimpleNamespace(), "main", None)[0], [2, 3, 4, 5])

    def test_problem_active_get_asks_for_them_and_says_so(self):
        manager = _Manager(_config("average"))
        answer = json.loads(extensions.problem_active_get(manager, "main"))
        self.assertEqual(manager.params_of("problem.get")[0]["severities"], [3, 4, 5])
        self.assertEqual(answer["severities"], [3, 4, 5])
        self.assertEqual(answer["severities_from"], '[server].problem_min_severity = "average"')

    def test_problem_active_get_is_unchanged_without_a_setting(self):
        manager = _Manager(_config())
        answer = json.loads(extensions.problem_active_get(manager, "main"))
        self.assertEqual(manager.params_of("problem.get")[0]["severities"], [2, 3, 4, 5])
        self.assertEqual((answer["problems"], answer["count"], answer["filtered_out"]), ([], 0, 0))

    def test_problem_active_get_takes_the_severities_of_the_call(self):
        manager = _Manager(_config("disaster"))
        answer = json.loads(extensions.problem_active_get(manager, "main", severities=[0, 1, 2, 3, 4, 5]))
        self.assertEqual(manager.params_of("problem.get")[0]["severities"], [0, 1, 2, 3, 4, 5])
        self.assertEqual(answer["severities_from"], "the call")


def _event(eventid, clock, *, name="High CPU", severity="4", r_eventid="0", host="web01",
           hostid="10", acknowledged="0", objectid="500", userid="0"):
    # as Zabbix answers: r_eventid and userid (who closed it by hand) are on the PROBLEM event
    return {"eventid": str(eventid), "objectid": objectid, "clock": str(clock), "name": name,
            "severity": severity, "acknowledged": acknowledged, "r_eventid": str(r_eventid),
            "userid": str(userid),
            "hosts": [{"hostid": hostid, "name": host}]}


class TestProblemsOfThePast(unittest.TestCase):

    NOW = 1_800_000_000

    def run_tool(self, events, recoveries=None, config=None, **kwargs):
        recoveries = recoveries or {}

        def event_get(params):
            if "eventids" in params:
                # a recovery event asked for by its own id: Zabbix answers userid 0
                # there, whoever closed the problem (event_recovery is keyed by the problem)
                return [{"eventid": i, "clock": str(recoveries[i]), "userid": "0"}
                        for i in params["eventids"] if i in recoveries]
            return list(events)

        self.manager = _Manager(config or _config(), {"event.get": event_get})
        with mock.patch.object(extensions.time, "time", return_value=self.NOW):
            return json.loads(extensions.problem_history_get(self.manager, "main", **kwargs))

    def test_it_asks_for_the_problem_events_of_the_range(self):
        self.run_tool([], period="7d", hostids=["10"], groupids=["4"])
        params = self.manager.params_of("event.get")[0]
        self.assertEqual((params["source"], params["object"], params["value"]), (0, 0, 1))
        self.assertEqual(params["time_till"], self.NOW)
        self.assertEqual(params["time_from"], self.NOW - 7 * 86400)
        self.assertEqual(params["severities"], [2, 3, 4, 5])
        self.assertEqual((params["hostids"], params["groupids"]), (["10"], ["4"]))
        self.assertEqual((params["sortfield"], params["sortorder"]), (["clock", "eventid"], "DESC"))
        self.assertEqual(params["limit"], 101)

    def test_the_default_range_is_the_last_24_hours(self):
        answer = self.run_tool([])
        self.assertEqual(self.manager.params_of("event.get")[0]["time_from"], self.NOW - 86400)
        self.assertEqual((answer["time_from"], answer["time_till"]), (str(self.NOW - 86400), str(self.NOW)))
        self.assertEqual((answer["count"], answer["truncated"]), (0, False))

    def test_an_explicit_range_overrides_the_period(self):
        self.run_tool([], period="7d", time_from=self.NOW - 100, time_till=self.NOW - 10)
        params = self.manager.params_of("event.get")[0]
        self.assertEqual((params["time_from"], params["time_till"]), (self.NOW - 100, self.NOW - 10))

    def test_a_resolved_problem_says_when_and_for_how_long(self):
        answer = self.run_tool([_event(1, self.NOW - 7200, r_eventid=2)], recoveries={"2": self.NOW - 3600})
        row = answer["problems"][0]
        self.assertEqual(row["status"], "resolved")
        self.assertEqual(row["resolved_clock"], str(self.NOW - 3600))
        self.assertEqual((row["duration_s"], row["duration"]), (3600, "1h 0m"))
        self.assertTrue(row["resolved_time"])
        self.assertFalse(row["closed_manually"])
        self.assertEqual((row["host"], row["hostid"], row["triggerid"]), ("web01", "10", "500"))
        self.assertEqual((row["severity"], row["severity_label"]), ("4", "high"))
        self.assertEqual((answer["resolved"], answer["unresolved"]), (1, 0))

    def test_a_problem_closed_by_hand_says_so(self):
        # as Zabbix has it: the user is on the problem event, not on its recovery
        answer = self.run_tool([_event(1, self.NOW - 600, r_eventid=2, userid="7")], recoveries={"2": self.NOW - 60})
        self.assertTrue(answer["problems"][0]["closed_manually"])
        self.assertIn("userid", self.manager.params_of("event.get")[0]["output"])
        self.assertEqual(self.manager.params_of("event.get")[1]["output"], ["eventid", "clock"])

    def test_an_open_problem_is_unresolved_and_has_no_end(self):
        answer = self.run_tool([_event(1, self.NOW - 600)])
        row = answer["problems"][0]
        self.assertEqual(row["status"], "unresolved")
        for key in ("resolved_clock", "resolved_time", "duration", "duration_s", "closed_manually"):
            self.assertNotIn(key, row)
        self.assertEqual(len(self.manager.params_of("event.get")), 1, "no recovery events to look up")

    def test_a_recovery_event_that_is_gone_still_counts_as_resolved(self):
        answer = self.run_tool([_event(1, self.NOW - 600, r_eventid=2)], recoveries={})
        row = answer["problems"][0]
        self.assertEqual(row["status"], "resolved")
        self.assertNotIn("resolved_time", row)
        self.assertIs(row["closed_manually"], False, "known from the problem event itself")

    def test_a_problem_closed_by_hand_says_so_without_its_recovery_event(self):
        answer = self.run_tool([_event(1, self.NOW - 600, r_eventid=2, userid="7")], recoveries={})
        self.assertIs(answer["problems"][0]["closed_manually"], True)

    def test_status_filters_after_the_read(self):
        events = [_event(1, self.NOW - 100, r_eventid=11), _event(2, self.NOW - 200),
                  _event(3, self.NOW - 300, r_eventid=13)]
        recoveries = {"11": self.NOW - 50, "13": self.NOW - 250}
        resolved = self.run_tool(events, recoveries, status="resolved")
        self.assertEqual([r["eventid"] for r in resolved["problems"]], ["1", "3"])
        self.assertGreater(self.manager.params_of("event.get")[0]["limit"], 101)
        unresolved = self.run_tool(events, recoveries, status="unresolved")
        self.assertEqual([r["eventid"] for r in unresolved["problems"]], ["2"])
        everything = self.run_tool(events, recoveries)
        self.assertEqual((everything["count"], everything["resolved"], everything["unresolved"]), (3, 2, 1))

    def test_more_than_the_limit_is_said(self):
        events = [_event(i, self.NOW - i) for i in range(1, 5)]
        answer = self.run_tool(events, limit=3)
        self.assertEqual((answer["count"], answer["truncated"]), (3, True))
        self.assertEqual(self.run_tool(events[:3], limit=3)["truncated"], False)

    def test_the_answer_fits_the_response_limit_and_says_what_was_left_out(self):
        events = [_event(i, self.NOW - i, name="Problem " + "x" * 200) for i in range(1, 301)]
        whole = self.run_tool(events, limit=300)
        self.assertEqual((whole["count"], whole["truncated"]), (300, False))
        self.assertNotIn("truncated_reason", whole)
        answer = self.run_tool(events, limit=300, max_chars=50000)
        self.assertTrue(answer["truncated"])
        self.assertIn("response size limit", answer["truncated_reason"])
        self.assertLess(answer["count"], 300)
        self.assertGreater(answer["count"], 20)
        self.assertEqual(answer["count"], len(answer["problems"]))
        self.assertEqual(answer["resolved"] + answer["unresolved"], answer["count"])
        # as it leaves the server: indented
        self.assertLess(len(json.dumps(answer, indent=2, ensure_ascii=False)), 50000)
        self.assertEqual([r["eventid"] for r in answer["problems"]][:3], ["1", "2", "3"], "the first rows are kept")

    def test_a_small_answer_is_not_cut_by_the_limit(self):
        answer = self.run_tool([_event(1, self.NOW - 5)], max_chars=50000)
        self.assertEqual((answer["count"], answer["truncated"]), (1, False))

    def test_the_configured_floor_applies_and_the_call_overrides_it(self):
        answer = self.run_tool([], config=_config("average"))
        self.assertEqual(self.manager.params_of("event.get")[0]["severities"], [3, 4, 5])
        self.assertEqual(answer["severities_from"], '[server].problem_min_severity = "average"')
        answer = self.run_tool([], config=_config("average"), severities=[0, 1, 2, 3, 4, 5])
        self.assertEqual(self.manager.params_of("event.get")[0]["severities"], [0, 1, 2, 3, 4, 5])
        self.assertEqual(answer["severities_from"], "the call")

    def test_what_is_refused(self):
        for kwargs, needle in (
            ({"status": "closed"}, "status"), ({"limit": 0}, "limit"), ({"limit": 5000}, "limit"),
            ({"sortorder": "sideways"}, "sortorder"), ({"period": "soon"}, "period"),
            ({"time_from": self.NOW, "time_till": self.NOW - 5}, "before"),
            ({"time_from": -5}, "Unix"),
            ({"time_from": self.NOW * 1000}, "not milliseconds"),
            ({"limit": "many"}, "Invalid argument"), ({"time_from": "yesterday"}, "Invalid argument"),
        ):
            with self.subTest(kwargs=kwargs):
                answer = self.run_tool([], **kwargs)
                self.assertIn(needle, answer["error"])
                self.assertEqual(self.manager.params_of("event.get"), [])

    def test_a_failure_of_zabbix_is_an_error_answer(self):
        def boom(params):
            raise RuntimeError("no permissions")
        manager = _Manager(_config(), {"event.get": boom})
        self.assertIn("no permissions", json.loads(extensions.problem_history_get(manager, "main"))["error"])


class _Frontend:
    """urlopen for chart2.php."""

    def __init__(self, body: bytes = TINY_PNG, ctype: str = "image/png"):
        self.body, self.ctype, self.urls = body, ctype, []

    def __call__(self, request, timeout=None, context=None):
        self.urls.append(request.full_url)
        return SimpleNamespace(read=lambda: self.body, headers={"Content-Type": self.ctype})


class TestGraphRenderWithAStore(_StoreCase):

    def render(self, frontend=None, manager=None, **kwargs):
        self.frontend = frontend or _Frontend()
        self.manager = manager or _Manager(_config(), {
            "graph.get": [{"graphid": "42", "name": "CPU load", "hosts": [{"name": "web01"}]}]})
        with mock.patch.object(extensions.urllib.request, "urlopen", self.frontend):
            return json.loads(extensions.graph_render(self.manager, "main", **kwargs))

    def keep(self, png, meta):
        entry = self.store.put(png, ttl_s=600, **meta)
        return {"url": f"https://mcp.example.com/charts/{entry.id}.png"}

    def test_without_a_store_the_answer_is_the_picture_as_before(self):
        answer = self.render(graphid="42")
        self.assertEqual(set(answer), {"image", "graphid", "period"})
        self.assertTrue(answer["image"].startswith("data:image/png;base64,"))
        self.assertEqual(self.manager.asked, [], "no extra call to Zabbix")
        self.assertEqual(self.store.entries(), [])

    def test_with_a_store_the_answer_is_what_the_store_returns(self):
        answer = self.render(graphid="42", period="6h", width=640, height=240, store=self.keep)
        self.assertNotIn("image", answer)
        self.assertNotIn("base64", json.dumps(answer))
        self.assertEqual((answer["graphid"], answer["period"]), ("42", "6h"))
        entry = self.store.entries()[0]
        self.assertEqual(answer["url"], f"https://mcp.example.com/charts/{entry.id}.png")
        self.assertEqual((entry.server, entry.graphid, entry.name, entry.host, entry.period, entry.width, entry.height),
                         ("main", "42", "CPU load", "web01", "6h", 640, 240))
        self.assertEqual(self.store.get(entry.id)[0], TINY_PNG)

    def test_the_link_does_not_depend_on_the_name_of_the_graph(self):
        def boom(params):
            raise RuntimeError("graph.get refused")
        answer = self.render(manager=_Manager(_config(), {"graph.get": boom}), graphid="42", store=self.keep)
        self.assertIn("url", answer)
        self.assertEqual(self.store.entries()[0].name, "")

    def test_what_is_not_a_png_is_not_stored(self):
        answer = self.render(frontend=_Frontend(b"\xff\xd8\xff\xe0JFIF", "image/jpeg"), graphid="42", store=self.keep)
        self.assertIn("did not return a PNG", answer["error"])
        self.assertEqual(self.store.entries(), [])

    def test_a_login_page_is_an_error_and_nothing_is_stored(self):
        answer = self.render(frontend=_Frontend(b"<html>login</html>", "text/html"), graphid="42", store=self.keep)
        self.assertIn("did not return an image", answer["error"])
        self.assertEqual(self.store.entries(), [])

    def test_a_full_store_is_said_to_the_caller(self):
        def full(png, meta):
            raise ChartStoreError("The chart store is full: delete some.")
        self.assertEqual(self.render(graphid="42", store=full)["error"], "The chart store is full: delete some.")

    def test_a_link_that_was_only_the_default_gives_way_to_the_picture(self):
        def full(png, meta):
            raise ChartStoreError("The chart store is full: delete some.")
        answer = self.render(graphid="42", store=full, store_fallback=True)
        self.assertNotIn("error", answer)
        self.assertTrue(answer["image"].startswith("data:image/png;base64,"))
        self.assertIn("The chart store is full", answer["note"])


class TestWhichOutputACallGets(unittest.TestCase):

    def decide(self, asked, *, links=True, default="image", public="https://mcp.example.com", transport="http"):
        from zabbix_mcp import server
        config = SimpleNamespace(charts=config_mod.ChartsConfig(links=links, default_output=default),
                                 server=SimpleNamespace(public_url=public))
        return server._chart_output(config, asked, transport)

    def test_the_picture_is_the_default(self):
        self.assertEqual(self.decide(None), ("image", None))
        self.assertEqual(self.decide("image"), ("image", None))
        self.assertEqual(self.decide(""), ("image", None))

    def test_a_link_when_asked_and_allowed(self):
        self.assertEqual(self.decide("url"), ("url", "https://mcp.example.com"))
        self.assertEqual(self.decide("URL"), ("url", "https://mcp.example.com"))
        self.assertEqual(self.decide(None, default="url"), ("url", "https://mcp.example.com"))

    def test_the_call_can_ask_for_the_picture_against_the_default(self):
        self.assertEqual(self.decide("image", default="url"), ("image", None))

    def test_a_link_asked_for_while_links_are_off_is_refused_with_where_to_switch_it_on(self):
        from mcp.server.mcpserver.exceptions import ToolError
        with self.assertRaises(ToolError) as caught:
            self.decide("url", links=False)
        text = str(caught.exception)
        self.assertIn("[charts].links", text)
        self.assertIn("Settings", text)
        self.assertIn('output="image"', text)

    def test_a_link_asked_for_without_an_address_is_refused_with_the_reason(self):
        from mcp.server.mcpserver.exceptions import ToolError
        for kwargs, needle in (({"public": ""}, "public_url"), ({"transport": "stdio"}, "stdio")):
            with self.subTest(kwargs=kwargs):
                with self.assertRaises(ToolError) as caught:
                    self.decide("url", **kwargs)
                self.assertIn(needle, str(caught.exception))
                self.assertIn("No chart URL", str(caught.exception))
                self.assertNotIn("report", str(caught.exception))

    def test_a_default_that_cannot_be_served_falls_back_to_the_picture(self):
        self.assertEqual(self.decide(None, default="url", links=False), ("image", None))
        self.assertEqual(self.decide(None, default="url", public=""), ("image", None))
        self.assertEqual(self.decide(None, default="url", transport="stdio"), ("image", None))

    def test_another_output_is_refused(self):
        from mcp.server.mcpserver.exceptions import ToolError
        with self.assertRaises(ToolError):
            self.decide("pdf")

    def test_without_a_configuration_it_is_the_picture(self):
        from zabbix_mcp import server
        self.assertEqual(server._chart_output(None, None, "http"), ("image", None))


# 4 ---------------------------------------------------------------------------

class _Portal(_PortalCase):

    def setUp(self):
        super().setUp()
        self.store = ChartStore(self.dir / "state" / "charts")
        object.__setattr__(self.admin.config, "_chart_store", self.store)

    def put(self, **meta):
        meta.setdefault("ttl_s", 3600)
        defaults = dict(server="a", graphid="42", name="CPU load", host="web01", period="1h",
                        width=800, height=200, created_by="CI", created_kind="token")
        defaults.update(meta)
        return self.store.put(TINY_PNG, **defaults)

    def set_charts(self, **values):
        object.__setattr__(self.admin.config, "charts", config_mod.ChartsConfig(**values))

    def audit_actions(self) -> list[str]:
        if not self.audit.exists():
            return []
        return [json.loads(line)["action"] for line in self.audit.read_text().splitlines() if line.strip()]


class TestTheChartsPage(_Portal):

    def test_only_an_administrator_gets_the_page_and_the_menu_entry(self):
        self.put()
        page = self.client().get("/charts")
        self.assertEqual(page.status_code, 200)
        self.assertIn("CPU load", page.text)
        self.assertIn('href="/charts"', self.client().get("/").text)
        for user, role in (("oper", "operator"), ("view", "viewer")):
            with self.subTest(role=role):
                client = self.client(user, role)
                refused = client.get("/charts")
                self.assertEqual(refused.status_code, 303)
                self.assertNotIn("CPU load", refused.text)
                self.assertNotIn('href="/charts"', client.get("/").text)

    def test_a_visitor_without_a_session_is_sent_to_the_login(self):
        entry = self.put()
        anonymous = self.TestClient(self.admin.app, follow_redirects=False)
        for path in ("/charts", f"/charts/{entry.id}/image"):
            response = anonymous.get(path)
            self.assertEqual(response.status_code, 303, path)
            self.assertNotEqual(response.content[:8], TINY_PNG[:8])

    def test_the_page_says_that_links_are_off_and_where_to_switch_them_on(self):
        self.put()
        page = self.client().get("/charts").text
        self.assertIn("Chart links are switched off", page)
        self.assertIn('href="/settings#charts"', page)
        self.assertIn("answer 404", page)

    def test_with_links_on_and_a_public_url_the_link_is_shown(self):
        entry = self.put()
        self.set_charts(links=True)
        object.__setattr__(self.admin.config.server, "public_url", "https://mcp.example.com")
        page = self.client().get("/charts").text
        self.assertNotIn("Chart links are switched off", page)
        self.assertIn(f"https://mcp.example.com/charts/{entry.id}.png", page)

    def test_with_links_on_and_no_public_url_the_page_says_what_is_missing(self):
        entry = self.put()
        self.set_charts(links=True)
        page = self.client().get("/charts").text
        self.assertIn("No Public URL is set", page)
        self.assertNotIn(f"/charts/{entry.id}.png", page)

    def test_an_empty_store_says_so(self):
        self.assertIn("No stored charts", self.client().get("/charts").text)

    def test_what_zabbix_named_the_graph_is_escaped(self):
        self.put(name='<img src=x onerror=alert(1)>"', host="</dd><script>alert(2)</script>")
        page = self.client().get("/charts").text
        self.assertNotIn("<img src=x", page)
        self.assertNotIn("<script>alert(2)", page)

    def test_the_picture_is_served_to_an_administrator_only(self):
        entry = self.put()
        response = self.client().get(f"/charts/{entry.id}/image")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.content, TINY_PNG)
        self.assertEqual(response.headers["content-type"], "image/png")
        self.assertEqual(response.headers["x-content-type-options"], "nosniff")
        self.assertIn("no-store", response.headers["cache-control"])
        self.assertEqual(self.client("oper", "operator").get(f"/charts/{entry.id}/image").status_code, 303)
        self.assertEqual(self.client().get("/charts/" + "z" * 32 + "/image").status_code, 404)
        self.assertEqual(self.client().get("/charts/nope/image").status_code, 404)

    def test_delete_keep_and_expire(self):
        entry = self.put()
        client = self.client()
        self.assertEqual(client.post(f"/charts/{entry.id}/keep").status_code, 303)
        self.assertTrue(self.store.get(entry.id)[1].permanent)
        self.assertIn("Kept", client.get("/charts").text)
        self.assertEqual(client.post(f"/charts/{entry.id}/expire").status_code, 303)
        self.assertFalse(self.store.get(entry.id)[1].permanent)
        response = client.post(f"/charts/{entry.id}/delete")
        self.assertIn("deleted", self.flash(response))
        self.assertIsNone(self.store.get(entry.id))
        self.assertEqual(self.audit_actions(), ["chart.keep", "chart.expire", "chart.delete"])
        self.assertNotIn(entry.id, self.audit.read_text(), "the link's credential is not in the audit log")

    def test_an_action_on_a_chart_that_is_gone_says_so(self):
        client = self.client()
        for action in ("delete", "keep", "expire"):
            response = client.post(f"/charts/{'q' * 32}/{action}")
            self.assertIn("no longer exists", self.flash(response), action)
        self.assertEqual(self.audit_actions(), [])

    def test_delete_many(self):
        self.put()
        self.put()
        kept = self.put(ttl_s=None)
        client = self.client()
        self.assertIn("2 charts deleted", self.flash(client.post("/charts/delete-many", data={"scope": "expiring"})))
        self.assertEqual([e.id for e in self.store.entries()], [kept.id])
        self.assertIn("1 chart deleted", self.flash(client.post("/charts/delete-many", data={"scope": "all"})))
        self.assertIn("Nothing to delete", self.flash(client.post("/charts/delete-many", data={"scope": "all"})))

    def test_no_other_role_can_change_a_chart(self):
        entry = self.put()
        for user, role in (("oper", "operator"), ("view", "viewer")):
            client = self.client(user, role)
            for path, data in ((f"/charts/{entry.id}/delete", None), (f"/charts/{entry.id}/keep", None),
                               (f"/charts/{entry.id}/expire", None), ("/charts/delete-many", {"scope": "all"})):
                with self.subTest(role=role, path=path):
                    self.assertEqual(client.post(path, data=data).status_code, 303)
        found = self.store.get(entry.id)
        self.assertIsNotNone(found)
        self.assertFalse(found[1].permanent)
        self.assertEqual(self.audit_actions(), [])

    def test_a_post_without_the_csrf_token_changes_nothing(self):
        entry = self.put()
        client = self.client()
        del client.headers["X-CSRF-Token"]
        self.assertEqual(client.post(f"/charts/{entry.id}/delete").status_code, 403)
        self.assertIsNotNone(self.store.get(entry.id))


class TestChartSettingsInThePortal(_Portal):

    def save(self, client=None, **fields):
        data = {"_cfg_mtime": self.mtime(), "link_ttl": "86400", "max_charts": "200", "default_output": "image"}
        data.update(fields)
        return (client or self.client()).post("/settings/charts", data=data)

    def test_the_section_is_on_the_page_with_everything_off(self):
        page = self.client().get("/settings").text
        self.assertIn('action="/settings/charts"', page)
        self.assertIn('id="set-charts-links"', page)
        self.assertNotRegex(page, r'id="set-charts-links"[^>]*checked')

    def test_a_save_writes_the_section(self):
        response = self.save(links="on", link_ttl="0", max_charts="50", default_output="url")
        self.assertEqual(response.status_code, 303, self.flash(response))
        self.assertEqual(dict(self.doc()["charts"]),
                         {"links": True, "link_ttl": 0, "max_charts": 50, "default_output": "url"})
        loaded = config_mod.load_config(str(self.path)).charts
        self.assertEqual(loaded, config_mod.ChartsConfig(links=True, link_ttl=0, max_charts=50, default_output="url"))

    def test_the_saved_values_come_back_on_the_page(self):
        self.save(links="on", link_ttl="604800", max_charts="50", default_output="url")
        page = self.client().get("/settings").text
        self.assertRegex(page, r'id="set-charts-links"[^>]*checked')
        self.assertRegex(page, r'<option value="604800" selected>')
        self.assertRegex(page, r'<option value="url" selected>')
        self.assertIn('name="max_charts" class="form-input" value="50"', page)

    def test_a_lifetime_from_the_file_that_is_no_preset_stays_selectable(self):
        self.path.write_text(self.path.read_text() + "\n[charts]\nlink_ttl = 7200\n")
        self.assertRegex(self.client().get("/settings").text, r'<option value="7200" selected>7200 seconds')

    def test_what_is_refused_comes_back_with_the_error(self):
        for fields, error in (({"link_ttl": "30"}, "Chart link lifetime"), ({"link_ttl": "soon"}, "Chart link lifetime"),
                              ({"max_charts": "0"}, "Stored charts limit"), ({"max_charts": "9999"}, "Stored charts limit"),
                              ({"default_output": "pdf"}, "Default chart output")):
            with self.subTest(fields=fields):
                self.refused(self.save(**fields), error)
                self.assertNotIn("charts", self.doc())

    def test_an_operator_cannot_change_it(self):
        response = self.save(self.client("oper", "operator"), links="on")
        self.assertEqual(response.status_code, 303)
        self.assertNotIn("charts", self.doc())


class TestTheSeverityDefaultInThePortal(_Portal):

    def test_settings_saves_and_clears_the_default(self):
        client = self.client()
        page = client.get("/settings").text
        self.assertIn('id="set-server-problem-min-severity"', page)
        response = client.post("/settings/server", data={
            "_cfg_mtime": self.mtime(), "host": "127.0.0.1", "port": "8080", "transport": "http",
            "problem_min_severity": "average"})
        self.assertEqual(response.status_code, 303, self.flash(response))
        self.assertEqual(self.doc()["server"]["problem_min_severity"], "average")
        self.assertRegex(client.get("/settings").text, r'<option value="average" selected>')
        client.post("/settings/server", data={
            "_cfg_mtime": self.mtime(), "host": "127.0.0.1", "port": "8080", "transport": "http",
            "problem_min_severity": ""})
        self.assertNotIn("problem_min_severity", self.doc()["server"])

    def test_settings_refuses_what_is_not_a_severity(self):
        response = self.client().post("/settings/server", data={
            "_cfg_mtime": self.mtime(), "host": "127.0.0.1", "port": "8080", "transport": "http",
            "problem_min_severity": "urgent"})
        self.refused(response, "Default problem severity")
        self.assertNotIn("problem_min_severity", self.doc()["server"])

    def edit(self, value, client=None):
        return (client or self.client()).post("/servers/a/edit", data={
            "_cfg_mtime": self.mtime(), "name": "a", "url": "https://zabbix.example.com",
            "read_only": "on", "verify_ssl": "on", "request_timeout": "300", "user_token": "off",
            "problem_min_severity": value})

    def test_a_zabbix_server_takes_its_own_value(self):
        for value in ("high", "off", "not_classified"):
            with self.subTest(value=value):
                response = self.edit(value)
                self.assertEqual(response.status_code, 303, self.flash(response))
                self.assertEqual(self.doc()["zabbix"]["a"]["problem_min_severity"], value)
                self.assertEqual(config_mod.load_config(str(self.path)).zabbix_servers["a"].problem_min_severity, value)
                self.assertRegex(self.client().get("/servers/a/edit").text, rf'<option value="{value}" selected>')
        self.edit("")
        self.assertNotIn("problem_min_severity", self.doc()["zabbix"]["a"])
        self.assertNotIn("problem_min_severity", self.doc()["zabbix"]["b"])

    def test_a_zabbix_server_refuses_what_is_not_a_severity(self):
        self.refused(self.edit("urgent"), "Default problem severity")
        self.assertNotIn("problem_min_severity", self.doc()["zabbix"]["a"])

    def test_a_value_the_file_spells_differently_survives_an_unrelated_save(self):
        """`problem_min_severity = 3` is valid in config.toml. The form showed no
        option for it, the browser sent the first one, and saving any other
        field of the page deleted the setting."""
        self.path.write_text(self.path.read_text()
                             .replace('transport = "http"', 'transport = "http"\nproblem_min_severity = 3')
                             .replace('[zabbix.b]', '[zabbix.b]\nproblem_min_severity = "Not classified"'))
        client = self.client()
        self.assertRegex(client.get("/settings").text, r'<option value="average" selected>')
        page = client.get("/servers/b/edit").text
        self.assertRegex(page, r'<option value="not_classified" selected>')
        self.assertIn("MCP server default (average and above)", client.get("/servers/a/edit").text)

    def test_the_server_page_names_the_default_it_would_inherit(self):
        self.assertIn("MCP server default (off, built-in warning and above)", self.client().get("/servers/a/edit").text)
        self.path.write_text(self.path.read_text().replace(
            'transport = "http"', 'transport = "http"\nproblem_min_severity = "not_classified"'))
        self.assertIn("MCP server default (not classified and above)", self.client().get("/servers/a/edit").text)


class TestTheWizardNamesTheSignInPageAtTheRoot(_Portal):
    """The OAuth sign-in page is at the root of the MCP port. The wizard
    printed it under the MCP path (https://host/mcp/oauth/login), which is 404."""

    def page(self, login_path: str = "") -> str:
        object.__setattr__(self.admin.config.oauth, "enabled", True)
        if login_path:
            object.__setattr__(self.admin.config.oauth, "login_path", login_path)
        object.__setattr__(self.admin.config.server, "public_url", "https://mcp.example.com")
        response = self.client().get("/wizard?server=a&token=none&client=claude-desktop&auth_mode=oauth")
        self.assertEqual(response.status_code, 200)
        return response.text

    def test_the_address_is_the_origin_and_the_login_path(self):
        page = self.page()
        self.assertIn("https://mcp.example.com/oauth/login", page)
        self.assertNotIn("/mcp/oauth/login", page)

    def test_a_login_path_from_the_configuration_is_used(self):
        page = self.page("/sso/sign-in")
        self.assertIn("https://mcp.example.com/sso/sign-in", page)
        self.assertNotIn("/mcp/sso/sign-in", page)


if __name__ == "__main__":
    unittest.main()
