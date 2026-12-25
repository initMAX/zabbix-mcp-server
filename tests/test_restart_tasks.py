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

"""Background tasks over a restart of the server ([server] tasks_over_restart).

A "restart" here is a second store built over the directory of the first
one. ``test_restart_tasks_e2e.py`` does the same with a real server process.
"""

from __future__ import annotations

import asyncio
import json
import os
import stat
import sys
import tempfile
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).parent))
sys.path.insert(0, str(Path(__file__).parent.parent / "src"))

import test_portal_147 as _portal  # noqa: E402

from mcp.types import (  # noqa: E402
    CallToolRequestParams,
    CallToolResult,
    CancelTaskRequestParams,
    GetTaskPayloadRequestParams,
    GetTaskRequestParams,
    TaskMetadata,
    TextContent,
)

from zabbix_mcp import task_store  # noqa: E402
from zabbix_mcp.token_store import current_token_info  # noqa: E402


def _result(text: str = "the report") -> CallToolResult:
    return CallToolResult(content=[TextContent(type="text", text=text)])


class _Case(unittest.IsolatedAsyncioTestCase):

    def setUp(self):
        held = tempfile.TemporaryDirectory()
        self.addCleanup(held.cleanup)
        self.state = Path(held.name) / "state"
        self.dir = self.state / "tasks"
        self.stores: list = []
        self.addCleanup(lambda: [store.close() for store in self.stores])

    def store(self, **bounds):
        """The store of a server that has just started over the directory."""
        from zabbix_mcp.task_files import TaskFiles
        for earlier in self.stores:
            earlier.close()                     # the process of before is gone
        files = TaskFiles(self.dir)
        self.assertTrue(files.prepare())
        store = task_store.BoundedInMemoryTaskStore(files=files, **bounds)
        store.restore()
        self.stores.append(store)
        return store

    def files(self) -> list[Path]:
        return sorted(path for path in self.dir.iterdir() if path.name.endswith(".task"))

    @staticmethod
    def methods(store):
        return {binding.method: binding.handler
                for binding in task_store.build_tasks_extension(store, {"report_generate"}).methods()}

    async def get(self, store, task_id):
        return await self.methods(store)["tasks/get"](None, GetTaskRequestParams(taskId=task_id))

    async def result(self, store, task_id):
        return await self.methods(store)["tasks/result"](None, GetTaskPayloadRequestParams(taskId=task_id))

    @staticmethod
    def as_caller(token_id: str | None):
        """Make the calls that follow come from the MCP token *token_id*."""
        return current_token_info.set(None if token_id is None else SimpleNamespace(id=token_id, name=token_id))


class TestAFinishedTaskIsThereAfterARestart(_Case):

    async def test_a_completed_task_keeps_its_status_and_its_result(self):
        first = self.store()
        task = await first.create_task(TaskMetadata(ttl=600_000))
        first.complete(task.task_id, _result("PDF bytes"))
        before = await self.get(first, task.task_id)

        second = self.store()
        after = await self.get(second, task.task_id)
        self.assertEqual(after.status, "completed")
        self.assertEqual(after.task_id, task.task_id)
        self.assertEqual((after.created_at, after.last_updated_at, after.ttl, after.poll_interval),
                         (before.created_at, before.last_updated_at, before.ttl, before.poll_interval))
        payload = await self.result(second, task.task_id)
        self.assertEqual(payload.content[0].text, "PDF bytes")
        self.assertFalse(payload.is_error)
        # ... and after one more restart
        third = self.store()
        self.assertEqual((await self.result(third, task.task_id)).content[0].text, "PDF bytes")

    async def test_a_failed_and_a_cancelled_task_stay_what_they_were(self):
        first = self.store()
        failed = await first.create_task(TaskMetadata(ttl=600_000))
        first.fail(failed.task_id, "Task failed: Zabbix said no")
        cancelled = await first.create_task(TaskMetadata(ttl=600_000))
        self.assertTrue(first.cancel(cancelled.task_id))

        second = self.store()
        answer = await self.get(second, failed.task_id)
        self.assertEqual((answer.status, answer.status_message), ("failed", "Task failed: Zabbix said no"))
        payload = await self.result(second, failed.task_id)
        self.assertTrue(payload.is_error)
        self.assertEqual(payload.content[0].text, "Task failed: Zabbix said no")
        self.assertEqual((await self.get(second, cancelled.task_id)).status, "cancelled")
        with self.assertRaises(ValueError) as refused:
            await self.methods(second)["tasks/cancel"](None, CancelTaskRequestParams(taskId=cancelled.task_id))
        self.assertIn("cannot be cancelled", str(refused.exception))

    async def test_a_task_run_through_the_extension_is_kept(self):
        first = self.store()
        extension = task_store.build_tasks_extension(first, {"report_generate"})

        async def call_next(ctx):
            return _result("made in the background")

        answer = await extension.intercept_tool_call(
            CallToolRequestParams(name="report_generate", arguments={}, task=TaskMetadata(ttl=60_000)),
            ctx=None, call_next=call_next)
        task_id = answer.meta["io.modelcontextprotocol/tasks"]["taskId"]
        for _ in range(100):
            if first.get_entry(task_id).task.status == "completed":
                break
            await asyncio.sleep(0.01)
        second = self.store()
        self.assertEqual((await self.result(second, task_id)).content[0].text, "made in the background")


class TestATaskThatWasRunningIsReportedAsFailed(_Case):

    async def test_it_says_that_the_server_was_restarted_and_what_to_do(self):
        first = self.store()
        task = await first.create_task(TaskMetadata(ttl=600_000))
        self.assertEqual((await self.get(first, task.task_id)).status, "working")

        second = self.store()
        answer = await self.get(second, task.task_id)
        self.assertEqual(answer.status, "failed")
        self.assertIn("restarted while this task was running", answer.status_message)
        self.assertIn("Submit the request again", answer.status_message)
        payload = await self.result(second, task.task_id)
        self.assertTrue(payload.is_error)
        self.assertIn("restarted while this task was running", payload.content[0].text)
        self.assertFalse(second.cancel(task.task_id), "nothing of it runs any more")

        # it is failed on disk as well: one more restart changes nothing
        third = self.store()
        again = await self.get(third, task.task_id)
        self.assertEqual((again.status, again.status_message), ("failed", answer.status_message))
        self.assertEqual(again.last_updated_at, answer.last_updated_at)

    async def test_it_is_known_past_a_short_ttl_and_gone_past_the_longest(self):
        first = self.store()
        task = await first.create_task(TaskMetadata(ttl=1000))
        real = time.time
        # one hour down: its ttl is over, but it ran, and its owner has to learn how it ended
        with patch.object(time, "time", lambda: real() + 3600):
            second = self.store()
        self.assertEqual((await self.get(second, task.task_id)).status, "failed")
        # two days down: a task that ran that long is stopped and dropped by a running server too
        with patch.object(time, "time", lambda: real() + 2 * 86400):
            third = self.store()
        self.assertIsNone(third.get_entry(task.task_id))
        third.flush()
        self.assertEqual(self.files(), [])


class TestWhatEndedATaskBeforeEndsItAfterARestart(_Case):

    async def test_the_time_the_server_was_down_counts(self):
        first = self.store()
        task = await first.create_task(TaskMetadata(ttl=600_000))
        first.complete(task.task_id, _result())
        first.flush()
        self.assertEqual(len(self.files()), 1)
        real = time.time
        with patch.object(time, "time", lambda: real() + 300):
            half = self.store()
        self.assertIsNotNone(half.get_entry(task.task_id), "five of its ten minutes are left")
        with patch.object(time, "time", lambda: real() + 601):
            late = self.store()
        self.assertIsNone(late.get_entry(task.task_id))
        late.flush()
        self.assertEqual(self.files(), [], "the file of an expired task is deleted at the start")

    async def test_what_is_left_of_its_life_ends_while_the_server_runs(self):
        first = self.store()
        task = await first.create_task(TaskMetadata(ttl=600_000))
        first.complete(task.task_id, _result())
        second = self.store()
        entry = second.get_entry(task.task_id)
        left = entry.expires_at_monotonic - time.monotonic()
        self.assertTrue(590 < left <= 600, left)
        entry.expires_at_monotonic = time.monotonic() - 1
        self.assertIsNone(second.get_entry(task.task_id))
        second.flush()
        self.assertEqual(self.files(), [])

    async def test_a_clock_that_was_set_back_gives_no_longer_life_than_a_task_can_have(self):
        first = self.store()
        task = await first.create_task(TaskMetadata(ttl=600_000))
        first.complete(task.task_id, _result())
        real = time.time
        with patch.object(time, "time", lambda: real() - 30 * 86400):
            second = self.store()
        entry = second.get_entry(task.task_id)
        self.assertLessEqual(entry.expires_at_monotonic - time.monotonic(), task_store.MAX_TTL_MS / 1000 + 1)
        self.assertLessEqual(entry.created_monotonic, time.monotonic())

    async def test_only_the_caller_that_created_it_gets_it(self):
        self.as_caller("alice")
        # set, not reset: before Python 3.11 the clean-up of an async test
        # runs in another context than the test, where a token cannot be used
        self.addCleanup(current_token_info.set, None)
        first = self.store()
        extension = task_store.build_tasks_extension(first, {"report_generate"})

        async def call_next(ctx):
            return _result("for alice")

        answer = await extension.intercept_tool_call(
            CallToolRequestParams(name="report_generate", arguments={}, task=TaskMetadata(ttl=60_000)),
            ctx=None, call_next=call_next)
        task_id = answer.meta["io.modelcontextprotocol/tasks"]["taskId"]
        await asyncio.sleep(0.05)

        second = self.store()
        for other in ("bob", None):
            self.as_caller(other)
            for method, params in (("tasks/get", GetTaskRequestParams(taskId=task_id)),
                                   ("tasks/result", GetTaskPayloadRequestParams(taskId=task_id)),
                                   ("tasks/cancel", CancelTaskRequestParams(taskId=task_id))):
                with self.subTest(caller=other, method=method), self.assertRaises(ValueError) as refused:
                    await self.methods(second)[method](None, params)
                self.assertNotIn("for alice", str(refused.exception))
        self.as_caller("alice")
        self.assertEqual((await self.result(second, task_id)).content[0].text, "for alice")

    async def test_the_bounds_of_the_store_hold_for_what_comes_back(self):
        first = self.store()
        ids = []
        for number in range(6):
            task = await first.create_task(TaskMetadata(ttl=600_000), owner="alice" if number < 4 else "bob")
            first.complete(task.task_id, _result(str(number)))
            first._tasks[task.task_id].created_wall += number      # told apart by age
            first._save(first._tasks[task.task_id])
            ids.append(task.task_id)

        # one caller holds at most its share, and the newest of its tasks are the ones kept
        shared = self.store(max_live_tasks=10, max_tasks_per_caller=2)
        self.assertEqual([shared.get_entry(i) is not None for i in ids], [False, False, True, True, True, True])
        shared.flush()
        self.assertEqual(len(self.files()), 4, "what did not fit is off the disk as well")

        # the store holds at most its total
        small = self.store(max_live_tasks=3, max_tasks_per_caller=3)
        self.assertEqual(len(small._tasks), 3)
        self.assertEqual([small.get_entry(i) is not None for i in ids], [False, False, False, True, True, True])
        with self.assertRaises(task_store.TaskStoreFull):
            # (finished a moment ago: none of them makes room yet)
            await small.create_task(TaskMetadata(ttl=600_000), owner="carol")

    async def test_a_task_of_before_makes_room_like_any_other(self):
        first = self.store()
        old = await first.create_task(TaskMetadata(ttl=600_000), owner="alice")
        first.complete(old.task_id, _result())
        second = self.store(max_live_tasks=1, max_tasks_per_caller=1)
        for entry in second._tasks.values():
            entry.finished_monotonic -= task_store.RESULT_GRACE_S + 1
        new = await second.create_task(TaskMetadata(ttl=600_000), owner="bob")
        self.assertIsNone(second.get_entry(old.task_id))
        self.assertIsNotNone(second.get_entry(new.task_id))
        second.flush()
        self.assertEqual(len(self.files()), 1)


class TestWhatIsOnDisk(_Case):

    async def test_private_files_that_name_no_task(self):
        store = self.store()
        task = await store.create_task(TaskMetadata(ttl=600_000), owner="token:abc")
        store.complete(task.task_id, _result("secret report"))
        store.flush()
        self.assertEqual(stat.S_IMODE(os.stat(self.dir).st_mode), 0o700)
        (path,) = self.files()
        self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600)
        self.assertNotIn(task.task_id, path.name)
        self.assertNotIn(task.task_id.encode(), path.read_bytes())
        self.assertEqual([p.name for p in self.dir.iterdir()], [path.name], "no temporary file is left")

    async def test_a_task_is_on_disk_before_its_caller_learns_the_id(self):
        store = self.store()
        await store.create_task(TaskMetadata(ttl=600_000))
        self.assertEqual(len(self.files()), 1)          # without a flush

    async def test_a_dropped_task_takes_its_file_with_it(self):
        store = self.store(max_live_tasks=4, max_tasks_per_caller=1)
        first = await store.create_task(TaskMetadata(ttl=600_000), owner="alice")
        store.complete(first.task_id, _result())
        await store.create_task(TaskMetadata(ttl=600_000), owner="alice")     # the share of alice is 1
        store.flush()
        self.assertEqual(len(self.files()), 1)
        self.assertIsNone(self.store().get_entry(first.task_id))

    async def test_a_result_larger_than_is_kept_is_said_to_be_lost(self):
        first = self.store()
        task = await first.create_task(TaskMetadata(ttl=600_000))
        with patch.object(task_store, "_result_limit", lambda: 1000), self.assertLogs("zabbix_mcp.task_store", "WARNING"):
            first.complete(task.task_id, _result("x" * 5000))
            first.flush()
        self.assertLess(self.files()[0].stat().st_size, 2000)
        second = self.store()
        answer = await self.get(second, task.task_id)
        self.assertEqual(answer.status, "failed")
        self.assertIn("could not be kept over the restart", answer.status_message)
        self.assertTrue((await self.result(second, task.task_id)).is_error)

    async def test_the_result_is_read_when_it_is_asked_for_not_at_the_start(self):
        first = self.store()
        task = await first.create_task(TaskMetadata(ttl=600_000))
        first.complete(task.task_id, _result("y" * 100_000))
        second = self.store()
        entry = second.get_entry(task.task_id)
        self.assertIsNone(entry.payload)
        self.assertEqual(len((await self.result(second, task.task_id)).content[0].text), 100_000)
        self.assertIsNone(entry.payload, "a report is not held in memory after it was fetched")


class TestAFileThatIsNotWhatTheServerWrote(_Case):

    async def _one_finished(self) -> tuple[str, Path]:
        store = self.store()
        task = await store.create_task(TaskMetadata(ttl=600_000))
        store.complete(task.task_id, _result("kept"))
        store.flush()
        return task.task_id, self.files()[0]

    async def test_is_not_there_with_one_warning_and_the_others_are_used(self):
        task_id, good = await self._one_finished()
        name = "{:064x}.task"
        (self.dir / name.format(1)).write_bytes(b"\x00\xff not json\n")
        (self.dir / name.format(2)).write_bytes(b"")
        (self.dir / name.format(3)).write_bytes(b'{"zabbix_mcp_task":99}\n')
        (self.dir / name.format(4)).write_bytes(b"[]\n")
        (self.dir / name.format(5)).write_bytes(b"{" + b" " * 200_000 + b"}\n")
        (self.dir / name.format(6)).write_bytes(good.read_bytes())          # a copy under another name
        # ... and one that reads as a file of this server, but is not a task
        head, _, rest = good.read_bytes().partition(b"\n")
        seventh = name.format(7)
        (self.dir / seventh).write_bytes(
            json.dumps(dict(json.loads(head), h=seventh[:64], st="bogus")).encode() + b"\n" + rest)
        (self.dir / "notes.txt").write_text("not ours")
        with self.assertLogs("zabbix_mcp.task_store", "WARNING") as logged:
            second = self.store()
        self.assertEqual(len([r for r in logged.records if r.levelname == "WARNING"]), 1, logged.output)
        self.assertEqual(len(second._tasks), 1)
        self.assertEqual((await self.result(second, task_id)).content[0].text, "kept")
        second.flush()
        self.assertEqual(self.files(), [good], "what could not be used is deleted")
        self.assertTrue((self.dir / "notes.txt").exists(), "a file that is not a task file is left alone")

    async def test_fields_of_the_wrong_kind_do_not_stop_the_start_or_give_a_task(self):
        task_id, good = await self._one_finished()
        head, _, rest = good.read_bytes().partition(b"\n")
        record = json.loads(head)
        wrong = [
            {"st": "running"}, {"st": None}, {"o": 5}, {"o": "x" * 5000}, {"m": ["a"]}, {"cw": "now"},
            {"ew": True}, {"ew": float("inf")}, {"fw": "x"}, {"ttl": -1}, {"ttl": "1"}, {"p": 1.5},
            {"c": None}, {"u": "x" * 100}, {"r": "yes"}, {"r": None},
        ]
        for change in wrong:
            with self.subTest(change=change):
                good.write_bytes(json.dumps(dict(record, **change)).encode() + b"\n" + rest)
                with self.assertLogs("zabbix_mcp.task_store", "WARNING") as logged:
                    second = self.store()
                self.assertEqual(len(logged.records), 1, logged.output)
                self.assertEqual(len(second._tasks), 0)
                self.assertIsNone(second.get_entry(task_id))
                second.flush()
                self.assertEqual(self.files(), [])

    async def test_many_damaged_files_are_one_warning(self):
        store = self.store()
        for _ in range(5):
            await store.create_task(TaskMetadata(ttl=600_000))
        store.flush()
        for path in self.files():
            head, _, rest = path.read_bytes().partition(b"\n")
            path.write_bytes(json.dumps(dict(json.loads(head), st="bogus")).encode() + b"\n" + rest)
        with self.assertLogs("zabbix_mcp.task_store", "WARNING") as logged:
            self.store()
        self.assertEqual(len(logged.records), 1, logged.output)

    async def test_a_result_that_cannot_be_read_back_fails_the_task(self):
        for damage in ("cut", "not a result", "gone"):
            with self.subTest(damage=damage):
                task_id, good = await self._one_finished()
                head, _, rest = good.read_bytes().partition(b"\n")
                second = self.store()
                if damage == "cut":
                    good.write_bytes(head + b"\n" + rest[:10])
                elif damage == "not a result":
                    good.write_bytes(head + b"\n" + b'{"content":7}\n')
                else:
                    good.unlink()
                with self.assertLogs("zabbix_mcp.task_store", "WARNING") as logged:
                    payload = await self.result(second, task_id)
                    again = await self.result(second, task_id)
                self.assertEqual(len(logged.records), 1)
                self.assertTrue(payload.is_error)
                self.assertEqual(payload, again)
                self.assertIn("Submit the request again", payload.content[0].text)
                self.assertEqual((await self.get(second, task_id)).status, "failed")
                second.flush()
                for path in self.files():
                    path.unlink()

    @unittest.skipUnless(hasattr(os, "symlink"), "needs symbolic links")
    async def test_nothing_is_read_or_written_through_a_link(self):
        task_id, good = await self._one_finished()
        outside = self.state / "outside.task"
        os.replace(good, outside)
        os.symlink(outside, good)
        with self.assertLogs("zabbix_mcp.task_store", "WARNING"):
            second = self.store()
        self.assertIsNone(second.get_entry(task_id))
        self.assertTrue(outside.exists(), "the file the link points to is not touched")

        # a link in the place of a new file is replaced, not written through
        store = self.store()
        victim = self.state / "victim"
        victim.write_text("keep me")
        fixed = "0123456789abcdef0123456789abcdef"
        from zabbix_mcp.task_files import digest_of
        os.symlink(victim, self.dir / (digest_of(fixed) + ".task"))
        await store.create_task(TaskMetadata(ttl=600_000), task_id=fixed)
        self.assertEqual(victim.read_text(), "keep me")
        self.assertFalse((self.dir / (digest_of(fixed) + ".task")).is_symlink())

    @unittest.skipUnless(hasattr(os, "symlink"), "needs symbolic links")
    async def test_a_directory_that_is_a_link_is_not_used(self):
        from zabbix_mcp.task_files import TaskFiles
        elsewhere = self.state.parent / "elsewhere"
        elsewhere.mkdir()
        kept = elsewhere / ("a" * 64 + ".task")
        kept.write_text("x")
        self.state.mkdir()
        os.symlink(elsewhere, self.dir)
        files = TaskFiles(self.dir)
        with self.assertLogs("zabbix_mcp.task_store", "WARNING"):
            self.assertFalse(files.prepare())
        with self.assertLogs("zabbix_mcp.task_store", "WARNING"):
            files.remove_all()
        self.assertTrue(kept.exists())


class TestADiskThatCannotBeWritten(_Case):

    @unittest.skipIf(hasattr(os, "geteuid") and os.geteuid() == 0, "root writes everywhere")
    async def test_tasks_work_in_memory_and_the_log_says_it_once(self):
        store = self.store()
        os.chmod(self.dir, 0o500)
        self.addCleanup(os.chmod, self.dir, 0o700)
        with self.assertLogs("zabbix_mcp.task_store", "WARNING") as logged:
            tasks = [await store.create_task(TaskMetadata(ttl=600_000)) for _ in range(5)]
            for task in tasks:
                store.complete(task.task_id, _result("still here"))
            store.flush()
        self.assertEqual(len(logged.records), 1, logged.output)
        self.assertIn("lost at the next restart", logged.output[0])
        self.assertEqual((await self.result(store, tasks[0].task_id)).content[0].text, "still here")
        self.assertEqual(self.files(), [])

        # writable again: the next change is kept, and the log says so
        os.chmod(self.dir, 0o700)
        with self.assertLogs("zabbix_mcp.task_store", "INFO") as logged:
            late = await store.create_task(TaskMetadata(ttl=600_000))
        self.assertIn("written again", logged.output[0])
        store.complete(late.task_id, _result("kept"))
        self.assertEqual((await self.result(self.store(), late.task_id)).content[0].text, "kept")

    @unittest.skipIf(hasattr(os, "geteuid") and os.geteuid() == 0, "root writes everywhere")
    async def test_a_task_whose_end_could_not_be_written_is_not_left_as_running_on_disk(self):
        store = self.store()
        task = await store.create_task(TaskMetadata(ttl=600_000))
        (path,) = self.files()
        with patch("zabbix_mcp.task_files.os.replace", side_effect=OSError("disk full")), \
                self.assertLogs("zabbix_mcp.task_store", "WARNING"):
            store.complete(task.task_id, _result())
            store.flush()
        self.assertFalse(path.exists())
        self.assertEqual([p.name for p in self.dir.iterdir()], [])

    async def test_a_state_directory_that_cannot_be_created_is_one_warning(self):
        from zabbix_mcp.task_files import TaskFiles
        blocker = self.state.parent / "file"
        blocker.write_text("")
        files = TaskFiles(blocker / "state" / "tasks")
        with self.assertLogs("zabbix_mcp.task_store", "WARNING") as logged:
            self.assertFalse(files.prepare())
        self.assertEqual(len(logged.records), 1)


class TestSwitchedOff(_Case):

    async def test_without_files_nothing_is_written_and_a_restart_forgets(self):
        first = task_store.BoundedInMemoryTaskStore()
        task = await first.create_task(TaskMetadata(ttl=600_000))
        first.complete(task.task_id, _result())
        self.assertEqual(first.restore(), 0)
        self.assertTrue(first.flush())
        first.close()
        self.assertFalse(self.state.exists())
        self.assertIsNone(task_store.BoundedInMemoryTaskStore().get_entry(task.task_id))

    async def test_switching_it_off_deletes_the_files_of_an_earlier_run(self):
        from zabbix_mcp.task_files import TaskFiles
        store = self.store()
        await store.create_task(TaskMetadata(ttl=600_000))
        store.close()
        (self.dir / "notes.txt").write_text("not ours")
        TaskFiles(self.dir).remove_all()
        self.assertEqual([p.name for p in self.dir.iterdir()], ["notes.txt"])
        (self.dir / "notes.txt").unlink()
        TaskFiles(self.dir).remove_all()
        self.assertFalse(self.dir.exists())
        TaskFiles(self.dir).remove_all()            # nothing there: nothing to do, nothing said

    def test_the_option_is_on_by_default_and_read_from_the_file(self):
        from zabbix_mcp import config as config_mod, reload as reload_mod
        self.assertTrue(config_mod.ServerConfig().tasks_over_restart)
        self.state.parent.mkdir(exist_ok=True)
        path = self.state.parent / "config.toml"
        body = '[server]\ntransport = "http"\n{}\n[zabbix.main]\nurl = "https://zabbix.example.com"\napi_token = "x"\n'
        path.write_text(body.format(""))
        self.assertTrue(config_mod.load_config(str(path)).server.tasks_over_restart)
        path.write_text(body.format("tasks_over_restart = false"))
        self.assertFalse(config_mod.load_config(str(path)).server.tasks_over_restart)
        kind, _label, reason = reload_mod.SETTINGS["server.tasks_over_restart"]
        self.assertEqual(kind, reload_mod.RESTART)
        self.assertTrue(reason)


class TestTheSwitchInThePortal(_portal.TestSettingsThatWereInTheFileOnly):
    """Only the test below: the ones of the class this one borrows its portal from run in their own file."""

    def test_the_server_section_shows_saves_and_loads_it(self):
        from zabbix_mcp import config as config_mod
        page = self.client().get("/settings").text
        self.assertRegex(page, r'id="set-server-tasks-restart"[^>]*name="tasks_over_restart"[^>]*checked',
                         "tasks are kept over a restart unless the file says otherwise")
        self.assertIn('aria-describedby="set-server-tasks-restart-hint"', page)
        self.assertIn("[server] tasks_over_restart", page)
        fields = {"host": "127.0.0.1", "port": "8080", "transport": "http", "log_level": "info"}
        response = self.post("server", **fields)
        self.assertEqual(response.status_code, 303, self.flash(response))
        self.assertIs(self.doc()["server"]["tasks_over_restart"], False)
        self.assertFalse(config_mod.load_config(str(self.path)).server.tasks_over_restart)
        self.assertNotRegex(self.client().get("/settings").text, r'id="set-server-tasks-restart"[^>]*checked')
        response = self.post("server", tasks_over_restart="true", **fields)
        self.assertEqual(response.status_code, 303, self.flash(response))
        self.assertTrue(config_mod.load_config(str(self.path)).server.tasks_over_restart)


def load_tests(loader, standard, pattern):
    """The borrowed portal class brings its own tests along: leave them to their file."""
    suite = unittest.TestSuite()
    for case in (TestAFinishedTaskIsThereAfterARestart, TestATaskThatWasRunningIsReportedAsFailed,
                 TestWhatEndedATaskBeforeEndsItAfterARestart, TestWhatIsOnDisk,
                 TestAFileThatIsNotWhatTheServerWrote, TestADiskThatCannotBeWritten, TestSwitchedOff):
        suite.addTests(loader.loadTestsFromTestCase(case))
    suite.addTest(TestTheSwitchInThePortal("test_the_server_section_shows_saves_and_loads_it"))
    return suite


if __name__ == "__main__":
    unittest.main()
