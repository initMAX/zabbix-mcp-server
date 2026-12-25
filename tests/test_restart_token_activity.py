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

""""Last Used" of an MCP token after a restart of the server.

A restart is a second ``TokenStore`` built over the same directory, as in
``test_oauth_refresh_over_restart``. The same thing on a running server is in
``test_restart_button_e2e``.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import stat
import sys
import tempfile
import time
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).parent.parent / "src"))

from zabbix_mcp import token_activity  # noqa: E402
from zabbix_mcp.token_activity import FILE_NAME, TokenActivityFile, secret_mark  # noqa: E402
from zabbix_mcp.token_store import TokenStore  # noqa: E402

SECRET = "zmcp_" + "a1" * 32
OTHER_SECRET = "zmcp_" + "b2" * 32
LOGGER = "zabbix_mcp.token_store"


def _hash(secret: str) -> str:
    return "sha256:" + hashlib.sha256(secret.encode()).hexdigest()


def _tokens(**secrets: str) -> dict:
    return {token_id: {"name": token_id.upper(), "token_hash": _hash(secret)} for token_id, secret in secrets.items()}


class _Directory(unittest.TestCase):

    def setUp(self):
        held = tempfile.TemporaryDirectory()
        self.addCleanup(held.cleanup)
        self.dir = Path(held.name)
        self.path = self.dir / FILE_NAME

    def start(self, tokens: dict | None = None) -> TokenStore:
        """A server start over the directory: the file first, then config.toml."""
        store = TokenStore()
        store.keep_activity(TokenActivityFile(self.path))
        store.load_from_config(_tokens(ci=SECRET) if tokens is None else tokens)
        return store

    def restart(self, store: TokenStore, tokens: dict | None = None) -> TokenStore:
        store.stop_activity_flush()
        return self.start(tokens)

    def entries(self) -> dict:
        return json.loads(self.path.read_text())["tokens"]


class TestLastUseIsThereAfterARestart(_Directory):

    def test_time_address_and_count_of_a_token_that_was_used(self):
        store = self.start()
        self.assertIsNotNone(store.verify(SECRET, client_ip="192.0.2.7"))
        self.assertIsNotNone(store.verify(SECRET, client_ip="192.0.2.8"))
        before = store.get_token("ci")

        after = self.restart(store).get_token("ci")
        self.assertEqual(after.last_used_at, before.last_used_at)
        self.assertIsNotNone(after.last_used_at, "the Tokens page said Never after every restart")
        self.assertEqual(after.last_used_ip, "192.0.2.8")
        self.assertEqual(after.use_count, 2)
        self.assertEqual(after.use_count_since, before.use_count_since)

    def test_the_count_goes_on_and_keeps_the_time_it_began(self):
        store = self.start()
        store.verify(SECRET, client_ip="192.0.2.7")
        began = store.get_token("ci").use_count_since
        store = self.restart(store)
        time.sleep(0.01)
        store.verify(SECRET, client_ip="192.0.2.7")
        store = self.restart(store)
        token = store.get_token("ci")
        self.assertEqual(token.use_count, 2)
        self.assertEqual(token.use_count_since, began)
        self.assertGreater(token.last_used_at, began)

    def test_a_token_that_was_never_used_still_says_never(self):
        store = self.start(_tokens(ci=SECRET, idle=OTHER_SECRET))
        store.verify(SECRET)
        token = self.restart(store, _tokens(ci=SECRET, idle=OTHER_SECRET)).get_token("idle")
        self.assertIsNone(token.last_used_at)
        self.assertEqual(token.use_count, 0)
        self.assertNotIn("idle", self.entries())

    def test_a_refused_request_is_not_a_use(self):
        store = self.start({"ci": {"name": "CI", "token_hash": _hash(SECRET), "allowed_ips": ["10.0.0.0/8"]}})
        self.assertIsNone(store.verify(SECRET, client_ip="192.0.2.7"))
        self.assertIsNone(store.verify("zmcp_" + "00" * 32))
        store.stop_activity_flush()
        self.assertFalse(self.path.exists(), "nothing was used, nothing is written")

    def test_the_legacy_token_of_auth_token_as_well(self):
        store = TokenStore()
        store.keep_activity(TokenActivityFile(self.path))
        store.load_legacy_token("legacy-secret-0123456789abcdef")
        store.verify("legacy-secret-0123456789abcdef", client_ip="192.0.2.9")
        store.stop_activity_flush()

        again = TokenStore()
        again.keep_activity(TokenActivityFile(self.path))
        again.load_legacy_token("legacy-secret-0123456789abcdef")
        self.assertEqual(again.get_token("_legacy").use_count, 1)
        self.assertEqual(again.get_token("_legacy").last_used_ip, "192.0.2.9")

    def test_tokens_loaded_before_the_file_get_their_numbers_too(self):
        store = self.start()
        store.verify(SECRET)
        store.stop_activity_flush()
        late = TokenStore()
        late.load_from_config(_tokens(ci=SECRET))
        late.keep_activity(TokenActivityFile(self.path))
        self.assertEqual(late.get_token("ci").use_count, 1)

    def test_without_a_file_the_store_works_as_before(self):
        store = TokenStore()
        store.load_from_config(_tokens(ci=SECRET))
        store.verify(SECRET)
        store.flush_activity()
        store.start_activity_flush()
        store.stop_activity_flush()
        self.assertEqual(store.get_token("ci").use_count, 1)
        self.assertEqual(list(self.dir.iterdir()), [])


class TestWhatTheFileHolds(_Directory):

    def test_the_token_id_and_no_token_and_no_hash(self):
        store = self.start()
        store.verify(SECRET, client_ip="192.0.2.7")
        store.stop_activity_flush()
        text = self.path.read_text()
        self.assertEqual(list(self.entries()), ["ci"])
        self.assertNotIn(SECRET, text)
        self.assertNotIn(SECRET[5:], text)
        digest = hashlib.sha256(SECRET.encode()).hexdigest()
        self.assertNotIn(digest, text)
        self.assertNotIn(digest[:16], text)
        self.assertNotIn(digest[-16:], text)
        self.assertEqual(set(self.entries()["ci"]), {"at", "ip", "n", "since", "k"})

    def test_it_is_for_the_owner_only_and_no_temporary_file_stays(self):
        store = self.start()
        store.verify(SECRET)
        store.stop_activity_flush()
        self.assertEqual(stat.S_IMODE(os.stat(self.path).st_mode), 0o600)
        self.assertEqual([entry.name for entry in self.dir.iterdir()], [FILE_NAME])

    def test_nothing_is_written_while_nothing_changed(self):
        store = self.start()
        store.verify(SECRET)
        store.flush_activity()
        first = os.stat(self.path).st_ino
        store.flush_activity()
        self.assertEqual(os.stat(self.path).st_ino, first, "a flush without a use rewrote the file")
        store.verify(SECRET)
        store.flush_activity()
        self.assertEqual(self.entries()["ci"]["n"], 2)

    def test_a_request_does_not_write_the_file_itself(self):
        store = self.start()
        with mock.patch.object(TokenActivityFile, "write", side_effect=AssertionError("written in a request")):
            self.assertIsNotNone(store.verify(SECRET))

    def test_the_thread_writes_it_while_the_server_runs(self):
        store = self.start()
        store.start_activity_flush(0.05)
        self.addCleanup(store.stop_activity_flush)
        store.verify(SECRET)
        deadline = time.time() + 5
        while not self.path.exists() and time.time() < deadline:
            time.sleep(0.02)
        self.assertEqual(self.entries()["ci"]["n"], 1, "a kill would lose everything since the start")


class TestWhoseNumbersTheyAre(_Directory):

    def test_a_new_secret_under_the_same_id_starts_from_never(self):
        store = self.start()
        store.verify(SECRET)
        token = self.restart(store, _tokens(ci=OTHER_SECRET)).get_token("ci")
        self.assertIsNone(token.last_used_at, "the numbers of the old secret were shown for the new one")
        self.assertEqual(token.use_count, 0)

    def test_a_new_secret_while_running_starts_from_never_and_stays_so(self):
        store = self.start()
        store.verify(SECRET)
        store.load_from_config(_tokens(ci=OTHER_SECRET))        # regenerated in the portal
        self.assertEqual(store.get_token("ci").use_count, 0)
        store = self.restart(store, _tokens(ci=OTHER_SECRET))
        self.assertEqual(store.get_token("ci").use_count, 0)
        self.assertNotIn("ci", self.entries())

    def test_a_token_that_one_reload_lost_has_its_numbers_back(self):
        store = self.start()
        store.verify(SECRET, client_ip="192.0.2.7")
        store.load_from_config({"ci": {"name": "CI", "token_hash": 1234}})   # a line that does not load
        self.assertIsNone(store.get_token("ci"))
        store.flush_activity()
        self.assertIn("ci", self.entries(), "the numbers went with the bad line")
        store.load_from_config(_tokens(ci=SECRET))
        self.assertEqual(store.get_token("ci").use_count, 1)
        self.assertEqual(store.get_token("ci").last_used_ip, "192.0.2.7")

    def test_a_deleted_token_leaves_the_file_after_a_while(self):
        store = self.start()
        store.verify(SECRET)
        store.load_from_config({})
        store.flush_activity()
        self.assertIn("ci", self.entries())
        old = (datetime.now(timezone.utc) - timedelta(seconds=token_activity.KEEP_UNKNOWN_SECONDS + 60)).isoformat()
        store._idle["ci"]["at"] = store._idle["ci"]["since"] = old
        store._activity_dirty = True
        store.flush_activity()
        self.assertEqual(self.entries(), {})

    def test_a_reload_keeps_the_numbers_of_the_tokens_that_stay(self):
        store = self.start()
        store.verify(SECRET)
        store.load_from_config(_tokens(ci=SECRET, more=OTHER_SECRET))
        self.assertEqual(store.get_token("ci").use_count, 1)
        self.assertIsNotNone(store.get_token("ci").use_count_since)


class TestAFileThatIsNotWhatTheServerWrote(_Directory):
    """Nothing in it stops a start, and nothing in it is shown."""

    def _starts_empty(self, why: str) -> TokenStore:
        with self.assertLogs(LOGGER, logging.WARNING) as seen:
            store = self.start()
        warnings = [r for r in seen.records if r.levelno >= logging.WARNING]
        self.assertEqual(len(warnings), 1, [r.getMessage() for r in warnings])
        self.assertIn(why, warnings[0].getMessage())
        self.assertIsNone(store.get_token("ci").last_used_at)
        self.assertEqual(store.get_token("ci").use_count, 0)
        return store

    def _good(self, **changes) -> dict:
        now = datetime.now(timezone.utc).isoformat()
        entry = {"at": now, "ip": "192.0.2.7", "n": 3, "since": now, "k": secret_mark(_hash(SECRET))}
        entry.update(changes)
        return entry

    def _write(self, tokens) -> None:
        self.path.write_text(json.dumps({"zabbix_mcp_token_activity": 1, "tokens": tokens}))

    def test_a_good_file_is_taken(self):
        self._write({"ci": self._good()})
        self.assertEqual(self.start().get_token("ci").use_count, 3)

    def test_not_json(self):
        self.path.write_text('{"zabbix_mcp_token_activity": 1, "tokens": {"ci": ')
        store = self._starts_empty("not JSON")
        store.verify(SECRET)
        store.stop_activity_flush()
        self.assertEqual(self.entries()["ci"]["n"], 1, "the file is written anew")

    def test_another_format(self):
        self.path.write_text(json.dumps({"zabbix_mcp_token_activity": 2, "tokens": {"ci": self._good()}}))
        self._starts_empty("format")

    def test_not_an_object_and_no_table(self):
        for text in ("[]", "null", '"x"', json.dumps({"zabbix_mcp_token_activity": 1, "tokens": []})):
            with self.subTest(text):
                self.path.write_text(text)
                self._starts_empty("is not used")

    def test_a_link_is_not_followed(self):
        elsewhere = self.dir / "elsewhere.json"
        elsewhere.write_text(json.dumps({"zabbix_mcp_token_activity": 1, "tokens": {"ci": self._good()}}))
        os.symlink(elsewhere, self.path)
        before = elsewhere.read_text()
        store = self._starts_empty("is not used")
        store.verify(SECRET)
        store.stop_activity_flush()
        self.assertEqual(elsewhere.read_text(), before, "written through the link")
        self.assertFalse(self.path.is_symlink())
        self.assertEqual(self.entries()["ci"]["n"], 1)

    def test_a_link_at_the_temporary_name_is_not_written_through(self):
        target = self.dir / "target"
        target.write_text("keep")
        os.symlink(target, self.dir / f".{FILE_NAME}.{os.getpid()}.tmp")
        store = self.start()
        store.verify(SECRET)
        store.stop_activity_flush()
        self.assertEqual(target.read_text(), "keep")
        self.assertEqual(self.entries()["ci"]["n"], 1)

    def test_a_directory_or_a_pipe_in_its_place(self):
        self.path.mkdir()
        self._starts_empty("is not used")
        self.path.rmdir()
        if hasattr(os, "mkfifo"):
            os.mkfifo(self.path)
            self._starts_empty("not a regular file")        # and does not hang on it

    def test_too_large(self):
        with mock.patch.object(token_activity, "_MAX_FILE_BYTES", 100):
            self._write({"ci": self._good()})
            self._starts_empty("larger than")

    def test_entries_that_are_not_entries_are_left_out_with_one_warning(self):
        future = (datetime.now(timezone.utc) + timedelta(days=30)).isoformat()
        bad = {
            "text": "x", "list": [1], "no_time": self._good(at=None), "bad_time": self._good(at="yesterday"),
            "naive_time": self._good(at="2026-01-01T00:00:00", since=None), "future": self._good(at=future),
            "count_text": self._good(n="3"), "count_bool": self._good(n=True), "count_negative": self._good(n=-1),
            "count_zero": self._good(n=0), "count_huge": self._good(n=2 ** 80), "count_float": self._good(n=1.5),
            "no_mark": self._good(k=None), "bad_mark": self._good(k="Z" * 16), "long_mark": self._good(k="a" * 64),
            "bad_address": self._good(ip="<script>alert(1)</script>"), "address_list": self._good(ip=["192.0.2.7"]),
            "since_after": self._good(since=future), "since_number": self._good(since=5),
            "x" * 300: self._good(),
        }
        self._write(dict(bad, ci=self._good(), other=self._good(ip=None, since=None)))
        with self.assertLogs(LOGGER, logging.WARNING) as seen:
            store = self.start(_tokens(ci=SECRET, **{name: SECRET for name in bad if len(name) < 100}))
        self.assertEqual(len(seen.records), 1, [r.getMessage() for r in seen.records])
        self.assertIn(f"{len(bad)} of {len(bad) + 2} entries", seen.records[0].getMessage())
        self.assertEqual(store.get_token("ci").use_count, 3)
        for name in bad:
            if len(name) < 100:
                self.assertEqual(store.get_token(name).use_count, 0, name)
                self.assertIsNone(store.get_token(name).last_used_at, name)
        self.assertEqual(set(store._idle), {"other"})

    def test_no_more_entries_than_the_bound(self):
        with mock.patch.object(token_activity, "MAX_ENTRIES", 5):
            self._write({f"t{i}": self._good() for i in range(9)})
            with self.assertLogs(LOGGER, logging.WARNING) as seen:
                store = self.start()
            self.assertEqual(len(seen.records), 1)
            self.assertEqual(len(store._idle), 5)
            # and no more than the bound is written: the most recently used stay
            tokens = {f"n{i}": "zmcp_" + f"{i:02d}" * 32 for i in range(8)}
            store.load_from_config(_tokens(**tokens))
            for secret in tokens.values():
                store.verify(secret)
                time.sleep(0.002)
            store.stop_activity_flush()
            self.assertEqual(len(self.entries()), 5)
            self.assertIn("n7", self.entries())

    def test_an_entry_of_another_secret_is_not_shown(self):
        self._write({"ci": self._good(k=secret_mark(_hash(OTHER_SECRET)))})
        store = self.start()
        self.assertEqual(store.get_token("ci").use_count, 0)


class TestADirectoryThatCannotBeWritten(_Directory):

    def setUp(self):
        super().setUp()
        self.path = self.dir / "missing" / FILE_NAME        # its directory is not there

    def test_the_token_works_and_the_log_says_it_once(self):
        store = self.start()
        with self.assertLogs(LOGGER, logging.WARNING) as seen:
            for _ in range(5):
                self.assertIsNotNone(store.verify(SECRET, client_ip="192.0.2.7"))
                store.flush_activity()
        self.assertEqual(len(seen.records), 1, "one warning a minute, not one a flush")
        self.assertIn("could not write", seen.records[0].getMessage())
        self.assertEqual(store.get_token("ci").use_count, 5)

    def test_it_is_written_when_the_directory_is_back(self):
        store = self.start()
        store.verify(SECRET)
        with self.assertLogs(LOGGER, logging.WARNING):
            store.flush_activity()
        self.path.parent.mkdir()
        store.flush_activity()          # nothing was used in between: still owed
        self.assertEqual(self.entries()["ci"]["n"], 1)

    def test_a_write_that_raises_something_else_is_not_the_end_either(self):
        store = self.start()
        store.verify(SECRET)
        with mock.patch.object(TokenActivityFile, "write", side_effect=RuntimeError("boom")):
            with self.assertLogs(LOGGER, logging.ERROR):
                store.flush_activity()
        self.assertTrue(store._activity_dirty)


class TestThePageSaysWhatItShows(unittest.TestCase):

    def test_the_count_is_not_called_since_the_start_any_more(self):
        page = (Path(__file__).parent.parent / "src/zabbix_mcp/admin/templates/tokens/detail.html").read_text()
        self.assertNotIn("Since the start", page)
        self.assertIn("token.use_count_since", page)


if __name__ == "__main__":
    unittest.main()
