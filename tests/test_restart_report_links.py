#
# Zabbix MCP Server
# Copyright (C) 2026 initMAX s.r.o.
#
# This program is free software: you can redistribute it and/or modify
# it under the terms of the GNU Affero General Public License as published by
# the Free Software Foundation, version 3.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
# GNU Affero General Public License for more details.
#
# You should have received a copy of the GNU Affero General Public License
# along with this program. If not, see <https://www.gnu.org/licenses/>.
#

"""Report links over a restart of the server ([reporting] links_over_restart).

A "restart" here is a second store built over the directory the first one
wrote to. What is checked: a link works again until its own lifetime ends
and not a second longer; the limits that held before hold after; the
directory gives nobody a link; a file that is not what the server wrote is
"not there" and never stops the start; a directory that cannot be written
leaves the links working in memory.
"""

from __future__ import annotations

import hashlib
import json
import os
import stat
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

sys.path.insert(0, os.path.dirname(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from test_portal_forms_1461 import _Case as _PortalCase  # noqa: E402

import zabbix_mcp.reporting as reporting  # noqa: E402
from zabbix_mcp import config as config_mod  # noqa: E402
from zabbix_mcp.reporting import store as store_mod  # noqa: E402
from zabbix_mcp.reporting.store import ReportStore  # noqa: E402

PDF = b"%PDF-1.7 " + b"x" * 2000
LOGGER = "zabbix_mcp.reporting.store"


def _digest(report_id: str) -> str:
    return hashlib.sha256(report_id.encode()).hexdigest()


class _Directory(unittest.TestCase):

    def setUp(self):
        held = tempfile.TemporaryDirectory()
        self.addCleanup(held.cleanup)
        self.state = Path(held.name) / "state"
        self.state.mkdir()
        self.dir = self.state / "reports"

    def store(self, **options) -> ReportStore:
        """A store as the server makes one at its start."""
        return ReportStore(directory=self.dir, **options)

    def file(self, report_id: str) -> Path:
        return self.dir / f"{_digest(report_id)}.report"

    def files(self) -> list[str]:
        return sorted(os.listdir(self.dir)) if self.dir.is_dir() else []

    def head(self, report_id: str) -> dict:
        return json.loads(self.file(report_id).read_bytes().split(b"\n", 1)[0])

    def rewrite_head(self, report_id: str, target: Path | None = None, **changes) -> None:
        """The file of a report with other values in its head, the report itself as it was."""
        line, body = self.file(report_id).read_bytes().split(b"\n", 1)
        head = dict(json.loads(line), **changes)
        (target or self.file(report_id)).write_bytes(json.dumps(head).encode() + b"\n" + body)

    def later(self, seconds: float):
        """The clocks as they are *seconds* from now: the downtime of a restart."""
        import time
        wall, mono = time.time() + seconds, time.monotonic() + seconds
        return mock.patch.multiple(store_mod.time, time=lambda: wall, monotonic=lambda: mono)


class TestALinkWorksAfterARestart(_Directory):

    def test_the_report_and_its_name_are_there_again(self):
        rid = self.store().put(PDF, "zabbix-availability-42-20260807-101500-0a1b2c3d.pdf", owner="ci")
        with self.assertLogs(LOGGER, level="INFO") as logged:
            after = self.store()
        self.assertEqual(after.get(rid), (PDF, "zabbix-availability-42-20260807-101500-0a1b2c3d.pdf"))
        self.assertEqual(len(after), 1)
        self.assertIn("1 report(s) kept over the restart", "\n".join(logged.output))
        self.assertNotIn(rid, "\n".join(logged.output))

    def test_a_large_report_too(self):
        big = b"%PDF-1.7 " + os.urandom(3 * 1024 * 1024)
        rid = self.store().put(big, "year.pdf")
        self.assertEqual(self.store().get(rid)[0], big)

    def test_an_id_nobody_was_given_is_still_unknown(self):
        rid = self.store().put(PDF, "a.pdf")
        after = self.store()
        self.assertIsNone(after.get("0" * 32))
        self.assertIsNone(after.get(_digest(rid)), "the name of the file is not a link")
        self.assertIsNone(after.get(""))

    def test_a_report_is_one_file_and_is_not_held_in_memory_as_well(self):
        store = self.store()
        rid = store.put(PDF, "a.pdf")
        self.assertEqual(self.files(), [f"{_digest(rid)}.report"])
        self.assertIsNone(next(iter(store._items.values())).data)
        self.assertEqual(store.get(rid), (PDF, "a.pdf"))


class TestTheDirectoryGivesNobodyALink(_Directory):

    def test_a_file_is_named_by_the_digest_of_the_id_and_is_private(self):
        store = self.store()
        ids = [store.put(PDF, f"{n}.pdf", owner="ci") for n in range(3)]
        self.assertEqual(self.files(), sorted(f"{_digest(rid)}.report" for rid in ids))
        for rid in ids:
            self.assertFalse(any(rid in name for name in self.files()))
            self.assertNotIn(rid.encode(), self.file(rid).read_bytes(), "the id is not in the file either")
            self.assertEqual(stat.S_IMODE(os.stat(self.file(rid)).st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(os.stat(self.dir).st_mode), 0o700)

    def test_the_store_does_not_keep_the_ids_either(self):
        store = self.store()
        rid = store.put(PDF, "a.pdf")
        self.assertNotIn(rid, store._items)
        self.assertNotIn(rid, repr(store._items))


class TestTheLifetimeCountsOverTheDowntime(_Directory):

    def test_a_link_that_expired_while_the_server_was_down_is_gone_and_so_is_its_file(self):
        rid = self.store(ttl_s=3600).put(PDF, "a.pdf")
        with self.later(3601):
            after = self.store(ttl_s=3600)
            self.assertEqual(self.files(), [], "expired files are deleted at the start")
            self.assertIsNone(after.get(rid))
            self.assertEqual(len(after), 0)

    def test_a_link_has_what_was_left_of_its_lifetime_and_no_more(self):
        rid = self.store(ttl_s=3600).put(PDF, "a.pdf")
        with self.later(1800):
            after = self.store(ttl_s=86400)       # a longer lifetime now is for new reports
            self.assertIsNotNone(after.get(rid))
        with self.later(3599):
            self.assertIsNotNone(after.get(rid))
        with self.later(3601):
            self.assertIsNone(after.get(rid))
            self.assertEqual(self.files(), [], "an expired file is deleted when the store is swept")

    def test_a_clock_that_was_set_back_does_not_make_a_link_live_longer(self):
        rid = self.store(ttl_s=600).put(PDF, "a.pdf")
        with self.later(-36000):
            after = self.store(ttl_s=600)
            self.assertIsNotNone(after.get(rid))
        with self.later(-36000 + 601):
            self.assertIsNone(after.get(rid), "never more than the lifetime the link was given")

    def test_a_file_that_claims_a_longer_lifetime_than_any_setting_allows_is_not_used(self):
        rid = self.store(ttl_s=3600).put(PDF, "a.pdf")
        head = self.head(rid)
        self.rewrite_head(rid, expires=head["created"] + 365 * 86400)
        with self.assertLogs(LOGGER, level="WARNING"):
            self.assertIsNone(self.store().get(rid))
        self.assertEqual(self.files(), [])


class TestTheLimitsHoldAfterARestart(_Directory):

    def test_the_ceiling_of_now_applies_at_the_start_newest_kept(self):
        store = self.store(max_reports=5)
        ids = []
        for n in range(5):
            with self.later(n):
                ids.append(store.put(PDF, f"{n}.pdf"))
        after = self.store(max_reports=2)
        self.assertEqual(len(after), 2)
        self.assertEqual([after.get(rid) is not None for rid in ids], [False, False, False, True, True])
        self.assertEqual(self.files(), sorted(f"{_digest(rid)}.report" for rid in ids[3:]))

    def test_a_report_that_makes_room_loses_its_file(self):
        store = self.store(max_reports=2)
        first, second, third = (store.put(PDF, f"{n}.pdf") for n in range(3))
        self.assertEqual(self.files(), sorted(f"{_digest(rid)}.report" for rid in (second, third)))
        after = self.store(max_reports=2)
        self.assertIsNone(after.get(first))
        self.assertIsNotNone(after.get(third))

    def test_the_share_of_a_caller_is_counted_with_what_was_stored_before_the_restart(self):
        before = self.store(max_reports=6)
        victim = [before.put(PDF, f"v{n}.pdf", owner="ci") for n in range(2)]
        old = [before.put(PDF, f"m{n}.pdf", owner="oauth-user:mallory") for n in range(3)]
        after = self.store(max_reports=6)
        mine = [after.put(PDF, f"a{n}.pdf", owner="oauth-user:mallory") for n in range(20)]
        for rid in victim:
            self.assertIsNotNone(after.get(rid), "another caller's report link stopped working")
        self.assertIsNone(after.get(old[0]), "the caller's own oldest made room, also one of before the restart")
        self.assertIsNotNone(after.get(mine[-1]))
        self.assertLessEqual(len(after), 6)
        self.assertLessEqual(len(self.files()), 6)

    def test_a_report_above_the_size_limit_is_not_written(self):
        store = self.store()
        with mock.patch.object(reporting, "MAX_PDF_BYTES", 1000, create=True):
            with self.assertRaises(ValueError):
                store.put(PDF, "big.pdf")
        self.assertEqual(self.files(), [])

    def test_a_file_above_the_size_limit_is_not_read(self):
        rid = self.store().put(PDF, "a.pdf")
        with mock.patch.object(reporting, "MAX_PDF_BYTES", 1000, create=True):
            with self.assertLogs(LOGGER, level="WARNING"):
                after = self.store()
            self.assertIsNone(after.get(rid))
        self.assertEqual(self.files(), [])


class TestAFileThatIsNotWhatTheServerWrote(_Directory):

    def damaged(self) -> tuple[dict[str, str], str]:
        """Reports whose files were changed in one way each (what was done ->
        the id), and the id of one that was left as it was written."""
        store = self.store(max_reports=50)
        good = store.put(PDF, "good.pdf")
        ids = {what: store.put(PDF, f"{n}.pdf", owner="ci") for n, what in enumerate((
            "not a report at all", "cut short", "longer than it says", "a name for a response header",
            "an owner that is not text", "a size that is not a number", "a time that is not a number",
            "no expiry", "an unknown format", "an empty file"))}
        self.file(ids["not a report at all"]).write_bytes(os.urandom(4000))
        whole = self.file(ids["cut short"]).read_bytes()
        self.file(ids["cut short"]).write_bytes(whole[:-500])
        with open(self.file(ids["longer than it says"]), "ab") as handle:
            handle.write(b"<script>")
        self.rewrite_head(ids["a name for a response header"], name='a.pdf"\r\nSet-Cookie: x=1')
        self.rewrite_head(ids["an owner that is not text"], owner=["ci"])
        self.rewrite_head(ids["a size that is not a number"], size="2009")
        self.rewrite_head(ids["a time that is not a number"], created=True)
        self.rewrite_head(ids["no expiry"], expires=None)
        self.rewrite_head(ids["an unknown format"], zabbix_mcp_report=2)
        self.file(ids["an empty file"]).write_bytes(b"")
        return ids, good

    def test_it_is_not_there_the_server_starts_and_says_so_once(self):
        ids, good = self.damaged()
        with self.assertLogs(LOGGER, level="WARNING") as logged:
            after = self.store(max_reports=50)
        self.assertEqual(len(logged.output), 1, logged.output)
        self.assertIn(f"{len(ids)} file(s)", logged.output[0])
        for what, rid in ids.items():
            with self.subTest(what):
                self.assertIsNone(after.get(rid))
        self.assertEqual(after.get(good), (PDF, "good.pdf"))
        self.assertEqual(self.files(), [f"{_digest(good)}.report"], "what is not readable is removed")

    def test_a_file_under_the_name_of_another_report_is_not_served(self):
        store = self.store()
        mine, other = store.put(PDF, "mine.pdf"), store.put(b"%PDF-1.7 other", "other.pdf")
        # somebody who can write there copies a report to the name of a link they know
        self.file(mine).write_bytes(self.file(other).read_bytes())
        with self.assertLogs(LOGGER, level="WARNING"):
            after = self.store()
        self.assertIsNone(after.get(mine))
        self.assertEqual(after.get(other), (b"%PDF-1.7 other", "other.pdf"))

    def test_a_link_in_the_place_of_a_file_is_not_followed(self):
        store = self.store()
        rid = store.put(PDF, "a.pdf")
        outside = self.state / "elsewhere.report"
        os.replace(self.file(rid), outside)
        os.symlink(outside, self.file(rid))
        with self.assertLogs(LOGGER, level="WARNING"):
            after = self.store()
        self.assertIsNone(after.get(rid))
        self.assertTrue(outside.is_file(), "the link was removed, not what it points to")
        self.assertEqual(self.files(), [])

    def test_a_file_that_changes_while_the_server_runs_is_not_served(self):
        store = self.store()
        rid = store.put(PDF, "a.pdf")
        self.file(rid).write_bytes(self.file(rid).read_bytes()[:-1])
        with self.assertLogs(LOGGER, level="WARNING"):
            self.assertIsNone(store.get(rid))
        self.assertEqual((len(store), self.files()), (0, []))

    def test_a_file_deleted_by_hand_ends_the_link(self):
        store = self.store()
        rid = store.put(PDF, "a.pdf")
        os.unlink(self.file(rid))
        with self.assertLogs(LOGGER, level="WARNING"):
            self.assertIsNone(store.get(rid))
        self.assertEqual(len(store), 0)

    def test_what_was_cut_short_is_cleared_and_other_files_are_left_alone(self):
        rid = self.store().put(PDF, "a.pdf")
        unfinished = self.dir / f"{'a' * 64}.report.tmp"
        unfinished.write_bytes(b"half")
        for name in ("notes.txt", "0123.report", f"{'A' * 64}.report", f"{'b' * 64}.pdf"):
            (self.dir / name).write_text("somebody else's")
        after = self.store()
        self.assertFalse(unfinished.exists())
        self.assertEqual(self.files(), sorted(
            ["notes.txt", "0123.report", f"{'A' * 64}.report", f"{'b' * 64}.pdf", f"{_digest(rid)}.report"]))
        self.assertIsNotNone(after.get(rid))

    def test_more_files_than_the_store_may_ever_hold(self):
        rid = self.store().put(PDF, "a.pdf")
        for n in range(store_mod.MAX_KEPT + 20):
            self.rewrite_head(rid, target=self.dir / f"{_digest(str(n))}.report", key=_digest(str(n)))
        after = self.store(max_reports=10 ** 6)
        self.assertEqual(len(after), store_mod.MAX_KEPT)
        self.assertEqual(len(self.files()), store_mod.MAX_KEPT)


class TestADirectoryThatCannotBeUsed(_Directory):

    def test_a_directory_that_cannot_be_written_leaves_the_links_in_memory(self):
        self.dir.write_text("a file where the directory should be")
        with self.assertLogs(LOGGER, level="WARNING") as logged:
            store = self.store()
            ids = [store.put(PDF, f"{n}.pdf") for n in range(5)]
        self.assertEqual(len(logged.output), 1, "said once, not for every report")
        self.assertIn("lost at the next restart", logged.output[0])
        for rid in ids:
            self.assertEqual(store.get(rid)[0], PDF)
        self.assertEqual(self.dir.read_text(), "a file where the directory should be")

    def test_a_write_that_fails_is_said_at_most_once_a_minute(self):
        store = self.store()
        with mock.patch.object(store_mod.os, "replace", side_effect=OSError(28, "No space left on device")):
            with self.assertLogs(LOGGER, level="WARNING") as logged:
                ids = [store.put(PDF, f"{n}.pdf") for n in range(4)]
                with self.later(61):
                    ids.append(store.put(PDF, "later.pdf"))
        self.assertEqual(len(logged.output), 2, logged.output)
        self.assertEqual(self.files(), [], "nothing half-written stays behind")
        self.assertTrue(all(store.get(rid) is not None for rid in ids))
        # the disk has room again: the next report is a file
        rid = store.put(PDF, "next.pdf")
        self.assertIsNotNone(self.store().get(rid))

    def test_a_link_in_the_place_of_the_directory_is_not_used(self):
        elsewhere = self.state / "elsewhere"
        elsewhere.mkdir()
        planted = elsewhere / f"{'c' * 64}.report"
        planted.write_bytes(b"not ours")
        os.symlink(elsewhere, self.dir)
        with self.assertLogs(LOGGER, level="WARNING"):
            store = self.store()
            rid = store.put(PDF, "a.pdf")
        self.assertEqual(store.get(rid)[0], PDF)
        self.assertEqual(os.listdir(elsewhere), [planted.name], "nothing written or removed through the link")

    def test_the_directory_is_made_with_its_parent(self):
        self.state.rmdir()
        rid = self.store().put(PDF, "a.pdf")
        self.assertTrue(self.file(rid).is_file())


class TestSwitchedOff(_Directory):

    def test_a_restart_ends_every_link_as_before_and_nothing_is_written(self):
        store = self.store(persist=False)
        rid = store.put(PDF, "a.pdf")
        self.assertEqual(store.get(rid), (PDF, "a.pdf"))
        self.assertFalse(self.dir.exists())
        self.assertIsNone(self.store(persist=False).get(rid))

    def test_a_start_with_it_off_deletes_the_files_of_an_earlier_run(self):
        rid = self.store().put(PDF, "a.pdf")
        (self.dir / "notes.txt").write_text("somebody else's")
        off = self.store(persist=False)
        self.assertEqual(self.files(), ["notes.txt"])
        self.assertIsNone(off.get(rid))
        self.assertIsNone(self.store().get(rid), "nothing comes back when it is switched on again")

    def test_switched_off_at_a_reload_the_links_work_until_the_process_ends(self):
        store = self.store()
        rid = store.put(PDF, "a.pdf")
        store.set_persistence(False)
        self.assertEqual(self.files(), [])
        self.assertEqual(store.get(rid), (PDF, "a.pdf"))
        store.put(PDF, "b.pdf")
        self.assertEqual(self.files(), [])
        self.assertIsNone(self.store().get(rid))

    def test_switched_on_at_a_reload_the_reports_in_memory_are_kept_too(self):
        store = self.store(persist=False)
        rid = store.put(PDF, "a.pdf", owner="ci")
        store.set_persistence(True)
        self.assertEqual(self.files(), [f"{_digest(rid)}.report"])
        self.assertEqual(self.store().get(rid), (PDF, "a.pdf"))

    def test_a_reload_that_changes_nothing_leaves_the_files_alone(self):
        store = self.store()
        rid = store.put(PDF, "a.pdf")
        being_written = self.dir / f"{'d' * 64}.report.tmp"
        being_written.write_bytes(b"half")
        store.set_persistence(True)
        self.assertTrue(being_written.exists())
        self.assertEqual(store.get(rid), (PDF, "a.pdf"))

    def test_a_store_without_a_directory_is_the_store_of_before(self):
        store = ReportStore()
        self.assertFalse(store.persistent)
        self.assertEqual(store.get(store.put(PDF, "a.pdf")), (PDF, "a.pdf"))


class TestTheOption(unittest.TestCase):

    def load(self, reporting_section: str):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "config.toml"
            path.write_text(reporting_section + '\n[zabbix.a]\nurl = "http://localhost"\napi_token = "t"\n')
            return config_mod.load_config(path)

    def test_on_unless_the_file_says_otherwise(self):
        self.assertTrue(self.load("").reporting.links_over_restart)
        self.assertTrue(self.load("[reporting]\n").reporting.links_over_restart)
        self.assertFalse(self.load("[reporting]\nlinks_over_restart = false\n").reporting.links_over_restart)
        with self.assertRaises(config_mod.ConfigError):
            self.load('[reporting]\nlinks_over_restart = "sometimes"\n')

    def test_it_applies_at_a_reload(self):
        from zabbix_mcp import reload
        self.assertEqual(reload.SETTINGS["reporting.links_over_restart"][0], reload.LIVE)

    def test_the_example_file_and_the_documents_name_it(self):
        root = Path(__file__).parent.parent
        self.assertIn("\n# links_over_restart = true\n", (root / "config.example.toml").read_text())
        for document in ("README.md", "docs/REPORTING.md"):
            self.assertIn("links_over_restart", (root / document).read_text(), document)

    def test_a_reload_hands_the_switch_to_the_store(self):
        from zabbix_mcp import server
        with tempfile.TemporaryDirectory() as tmp:
            store = ReportStore(directory=Path(tmp) / "reports")
            rid = store.put(PDF, "a.pdf")
            cfg = self.load("[reporting]\nlinks_over_restart = false\nlink_ttl = 120\n")
            object.__setattr__(cfg, "_report_store", store)
            object.__setattr__(cfg, "_report_engine", SimpleNamespace(
                custom_templates=[], reload_custom_templates=lambda templates: None))
            mcp = SimpleNamespace(_tool_manager=SimpleNamespace(get_tool=lambda name: None))
            server._refresh_report_tool(mcp, cfg)
            self.assertFalse(store.persistent)
            self.assertEqual(os.listdir(Path(tmp) / "reports"), [])
            self.assertEqual(store.get(rid), (PDF, "a.pdf"))

    def test_the_server_makes_the_store_over_the_data_directory(self):
        from zabbix_mcp import paths
        with mock.patch.object(paths, "BASE_DIR", Path("/somewhere/data")):
            self.assertEqual(store_mod.default_directory(), Path("/somewhere/data/state/reports"))
        import inspect
        from zabbix_mcp import server
        source = inspect.getsource(server)
        self.assertIn("persist=config.reporting.links_over_restart", source)
        # over the data directory, except over stdio (test_restart_leftovers)
        self.assertIn("else _report_directory()),", source)


class TestTheSwitchInThePortal(_PortalCase):

    def post(self, **fields):
        data = {"_cfg_mtime": self.mtime(), "link_ttl": "3600", "link_max_reports": "20", "download_urls": "on"}
        data.update(fields)
        return self.client().post("/settings/report_delivery", data=data)

    def test_it_is_on_until_switched_off_and_saves_both_ways(self):
        page = self.client().get("/settings").text
        self.assertRegex(page, r'id="set-report-delivery-links-over-restart"[^>]*checked')
        self.assertRegex(page, r'id="set-report-delivery-links-over-restart"[^>]*aria-describedby="set-report-delivery-links-over-restart-hint"')
        self.assertIn("[reporting] links_over_restart", page)
        response = self.post()
        self.assertEqual(response.status_code, 303, self.flash(response))
        self.assertIs(self.doc()["reporting"]["links_over_restart"], False)
        self.assertFalse(config_mod.load_config(str(self.path)).reporting.links_over_restart)
        self.assertNotRegex(self.client().get("/settings").text,
                            r'id="set-report-delivery-links-over-restart"[^>]*checked')
        response = self.post(links_over_restart="on")
        self.assertEqual(response.status_code, 303, self.flash(response))
        self.assertTrue(config_mod.load_config(str(self.path)).reporting.links_over_restart)


if __name__ == "__main__":
    unittest.main()
