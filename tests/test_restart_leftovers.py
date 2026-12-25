"""What a restart must NOT bring back, and what must not be left behind.

Found by a review of the "kept over a restart" work of v1.51.2:

- OAuth switched off (the way to cut every client off) left the file of
  refresh tokens in place, so switching it on again within their lifetime
  brought every sign-in back;
- a write that stopped after a part of a batch (a full disk) lost a
  removal without a word;
- a file that could be neither written nor removed stayed out of date in
  silence;
- a request cancelled while its task was written left a task that was
  "working" for ever and held a place of its caller;
- a server over stdio wrote its reports into the directory of the service.
"""

from __future__ import annotations

import asyncio
import concurrent.futures
import logging
import os
import sys
import threading
import unittest
from collections import OrderedDict
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).parent))
sys.path.insert(0, str(Path(__file__).parent.parent / "src"))

import test_oauth_restart_e2e as _oauth_e2e  # noqa: E402
import test_restart_tasks as _tasks  # noqa: E402

from mcp.types import TaskMetadata  # noqa: E402

from zabbix_mcp import oauth_refresh_file  # noqa: E402
from zabbix_mcp.oauth_refresh_file import RefreshTokenFile  # noqa: E402

SRC = Path(__file__).parent.parent / "src" / "zabbix_mcp"
NOT_ROOT = not (hasattr(os, "geteuid") and os.geteuid() == 0)


def _record(family: str = "f1") -> dict:
    return {"c": "client", "s": ["zabbix:read"], "e": 4102444800, "u": "user", "r": "admin",
            "p": "fp", "z": None, "zi": False, "a": None, "f": family}


def _digest(letter: str) -> str:
    return letter * 64


class TestOAuthSwitchedOffEndsTheSignInsForGood(_oauth_e2e._Server):

    def test_switching_oauth_off_and_on_again_brings_no_sign_in_back(self):
        client_id, pair = self.sign_in()
        self.assertTrue(self.file.exists())
        config = self.dir / "config.toml"
        on = "[oauth]\nenabled = true"
        self.assertIn(on, config.read_text())

        self.stop()
        config.write_text(config.read_text().replace(on, "[oauth]\nenabled = false"))
        self.start()
        self.assertFalse(self.file.exists(), "the refresh tokens of before outlived OAuth being switched off")

        self.stop()
        config.write_text(config.read_text().replace("[oauth]\nenabled = false", on))
        self.start()
        self.assertEqual(self.refresh(client_id, pair["refresh_token"])[0], 400)


class TestAWriteThatStopsHalfWay(unittest.TestCase):

    def setUp(self):
        import tempfile
        held = tempfile.TemporaryDirectory()
        self.addCleanup(held.cleanup)
        self.path = Path(held.name) / "state" / "oauth-refresh-tokens.jsonl"
        self.path.parent.mkdir()
        self.file = RefreshTokenFile(self.path)
        self.file.load()
        self.file.replace({}, OrderedDict())
        self.file.added(_digest("a"), _record("fa"))
        self.file.added(_digest("b"), _record("fb"))
        self.assertEqual(sorted(RefreshTokenFile(self.path).load()[0]), [_digest("a"), _digest("b")])

    def test_a_removal_is_not_lost_when_the_disk_takes_a_part_of_the_batch(self):
        real = os.write
        cut = {"left": 1}

        def one_line_only(fd, data):
            data = bytes(data)
            if cut["left"] and data.count(b"\n") > 1:
                cut["left"] -= 1
                return real(fd, data[:data.index(b"\n") + 1])
            return real(fd, data)

        with patch.object(oauth_refresh_file.os, "write", one_line_only):
            with self.file.batch():
                self.file.dropped(_digest("a"))
                self.file.dropped(_digest("b"))
        self.assertEqual(cut["left"], 0, "the batch was not written in one piece; the test cut nothing")

        active, _used = RefreshTokenFile(self.path).load()
        self.assertEqual(active, {}, "a token that was removed is live again after a restart")

    def test_a_disk_that_takes_nothing_is_a_failed_write(self):
        with patch.object(oauth_refresh_file.os, "write", lambda fd, data: 0):
            self.file.dropped(_digest("a"))
        self.assertIsNotNone(self.file.problem)
        self.assertFalse(self.path.exists(), "a file without the removal was left for the next start")


@unittest.skipUnless(NOT_ROOT, "root writes everywhere")
class TestAFileThatCanBeNeitherWrittenNorRemoved(unittest.TestCase):

    def setUp(self):
        import tempfile
        held = tempfile.TemporaryDirectory()
        self.addCleanup(held.cleanup)
        self.directory = Path(held.name) / "state"
        self.directory.mkdir()
        self.addCleanup(lambda: os.chmod(self.directory, 0o700))

    def test_the_refresh_token_file_says_that_it_is_out_of_date(self):
        path = self.directory / "oauth-refresh-tokens.jsonl"
        file = RefreshTokenFile(path)
        file.load()
        file.replace({}, OrderedDict())
        file.added(_digest("a"), _record())
        os.chmod(path, 0o400)
        os.chmod(self.directory, 0o500)

        with self.assertLogs("zabbix_mcp.oauth", level=logging.ERROR) as seen:
            file.dropped(_digest("a"))
        text = "\n".join(seen.output)
        self.assertIn("neither written nor removed", text)
        self.assertIn("out of date", text)
        self.assertIn(str(path), text)

    def test_the_portal_session_file_says_that_it_is_out_of_date(self):
        from zabbix_mcp.admin import session_file
        source = (SRC / "admin" / "session_file.py").read_text()
        self.assertIn("neither written nor removed", source)
        self.assertIn("os.path.lexists(self.path)", source)
        self.assertTrue(hasattr(session_file, "SessionFile"))


class TestACancelledRequestLeavesNoTask(_tasks._Case):

    async def test_a_task_whose_creation_was_cancelled_is_not_kept_as_working(self):
        store = self.store()
        release = threading.Event()

        def slow(entry):
            done: concurrent.futures.Future = concurrent.futures.Future()

            def later():
                release.wait(10)
                done.set_result(None)

            threading.Thread(target=later, daemon=True).start()
            return done

        with patch.object(store, "_save", slow):
            job = asyncio.create_task(store.create_task(TaskMetadata(ttl=600_000)))
            await asyncio.sleep(0.2)
            self.assertEqual(len(store._tasks), 1)      # in, and waiting for the disk
            job.cancel()
            release.set()
            with self.assertRaises(asyncio.CancelledError):
                await job
        self.assertEqual(len(store._tasks), 0, "a task nobody knows the id of stays 'working' and holds a place")

    async def test_a_task_that_was_created_is_kept(self):
        store = self.store()
        task = await store.create_task(TaskMetadata(ttl=600_000))
        self.assertIn(task.task_id, store._tasks)


class TestWhatIsNotStartedKeepsNothing(unittest.TestCase):
    """Structure: these places are reached only with a whole server."""

    def setUp(self):
        self.source = (SRC / "server.py").read_text()

    def test_reports_are_not_written_to_the_shared_directory_over_stdio(self):
        start = self.source.index("report_store = ReportStore(")
        call = self.source[start:self.source.index("persist=config.reporting.links_over_restart", start)]
        self.assertIn('"_runtime_transport"', call)
        self.assertIn('== "stdio"', call)
        self.assertIn("None if", call)

    def test_a_report_store_without_a_directory_writes_nothing(self):
        import tempfile
        from zabbix_mcp.reporting.store import ReportStore
        with tempfile.TemporaryDirectory() as held:
            store = ReportStore(ttl_s=600, max_reports=5, directory=None, persist=True)
            self.assertFalse(store.persistent if hasattr(store, "persistent") else bool(store._persist))
            self.assertEqual(os.listdir(held), [])

    def test_the_portal_switched_off_removes_its_sign_ins(self):
        start = self.source.index("if not admin_enabled and transport != \"stdio\":")
        block = self.source[start:start + 500]
        self.assertIn("SessionFile", block)
        self.assertIn(".remove()", block)

    def test_oauth_switched_off_is_checked_without_any_token_being_configured(self):
        # outside "if has_auth": a server without tokens and with OAuth off
        # has no authentication at all, and still has to drop the file
        removal = self.source.index('if transport in ("http", "sse") and not config.oauth.enabled:')
        gate = self.source.index('if has_auth and transport in ("http", "sse"):')
        self.assertLess(removal, gate)
        self.assertTrue(self.source[removal:gate].count("\n    if ") == 0)


def load_tests(loader, standard, pattern):
    """Only the classes of this file: the imported fixtures are not run twice."""
    suite = unittest.TestSuite()
    for case in (TestOAuthSwitchedOffEndsTheSignInsForGood, TestAWriteThatStopsHalfWay,
                 TestAFileThatCanBeNeitherWrittenNorRemoved, TestACancelledRequestLeavesNoTask,
                 TestWhatIsNotStartedKeepsNothing):
        suite.addTests(loader.loadTestsFromTestCase(case))
    return suite


if __name__ == "__main__":
    unittest.main()
