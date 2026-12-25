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

"""Portal sign-ins are kept over a restart of the server.

A "restart" here is a second SessionManager (or a second portal) built over
the same directory: nothing of the first one's memory reaches it, only the
file. tests/test_restart_portal_signins_e2e.py does the same with a real
server process.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import stat
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).parent))
sys.path.insert(0, str(Path(__file__).parent.parent / "src"))

from test_portal_forms_1461 import _Case as _PortalCase  # noqa: E402

from zabbix_mcp.admin import auth  # noqa: E402
from zabbix_mcp.admin.auth import SessionManager, password_fingerprint  # noqa: E402

PASSWORD_HASH = "scrypt:16384:8:1$00$aa"
FINGERPRINT = password_fingerprint(PASSWORD_HASH)


def _session_file(directory: Path):
    # imported late: on a tree without the feature every test fails, not the import of the module
    from zabbix_mcp.admin.session_file import SessionFile
    return SessionFile(directory)


class _Case(unittest.TestCase):

    def setUp(self):
        held = tempfile.TemporaryDirectory()
        self.addCleanup(held.cleanup)
        self.dir = Path(held.name)
        self.directory = self.dir / "state" / "portal-sessions"
        (self.dir / "state").mkdir()
        self.file = self.directory / "sessions.json"
        self.config = self.dir / "config.toml"
        self.users({"boss": ("admin", PASSWORD_HASH), "olga": ("operator", PASSWORD_HASH)})

    def users(self, users: dict, disabled: tuple = ()) -> None:
        text = "[admin]\nenabled = true\n"
        for name, (role, password_hash) in users.items():
            text += f'\n[admin.users.{name}]\npassword_hash = "{password_hash}"\nrole = "{role}"\n'
            if name in disabled:
                text += "disabled = true\n"
        self.config.write_text(text)

    def start(self, config: bool = True) -> SessionManager:
        """A server start: a new manager that knows only the directory."""
        return SessionManager("key", session_file=_session_file(self.directory),
                              config_path=str(self.config) if config else None)

    def records(self) -> list[dict]:
        return json.loads(self.file.read_text())["sessions"]

    def write(self, sessions: list, version: object = 1) -> None:
        self.directory.mkdir(exist_ok=True)
        self.file.write_text(json.dumps({"zabbix_mcp_portal_sessions": version, "sessions": sessions}))

    @staticmethod
    def record(token: str, **over) -> dict:
        import time
        now = time.time()
        record = {"h": hashlib.sha256(token.encode()).hexdigest(), "u": "boss", "r": "admin", "p": FINGERPRINT,
                  "c": now - 60, "e": now - 60 + 8 * 3600, "ip": "10.0.0.1"}
        record.update(over)
        return record


class TestASessionOutlivesARestart(_Case):

    def test_the_cookie_of_before_is_the_same_session_after(self):
        first = self.start()
        token = first.create_session("boss", "admin", "10.0.0.1", FINGERPRINT)
        before = first.validate_session(token)
        second = self.start()
        after = second.validate_session(token)
        self.assertIsNotNone(after, "the user is signed out by the restart")
        self.assertIsNot(after, before)
        self.assertEqual((after.user, after.role, after.ip, after.password_fingerprint),
                         ("boss", "admin", "10.0.0.1", FINGERPRINT))
        self.assertEqual((after.created_at, after.expires_at), (before.created_at, before.expires_at))
        self.assertEqual(after.token, token)
        self.assertIs(second.validate_session(token), after)

    def test_a_page_opened_before_the_restart_can_be_sent_after_it(self):
        first = self.start()
        token = first.create_session("boss", "admin", "10.0.0.1", FINGERPRINT)
        in_the_page = first.validate_session(token).csrf_token
        self.assertGreaterEqual(len(in_the_page), 40)
        self.assertEqual(self.start().validate_session(token).csrf_token, in_the_page)

    def test_every_sign_in_has_a_csrf_token_of_its_own(self):
        manager = self.start()
        one = manager.validate_session(manager.create_session("boss", "admin", "10.0.0.1", FINGERPRINT))
        two = manager.validate_session(manager.create_session("boss", "admin", "10.0.0.1", FINGERPRINT))
        self.assertNotEqual(one.csrf_token, two.csrf_token)
        self.assertNotIn(one.csrf_token, one.token)
        self.assertNotEqual(one.csrf_token, one.digest)

    def test_more_than_one_restart(self):
        token = self.start().create_session("olga", "operator", "10.0.0.2", FINGERPRINT)
        self.start()                      # a start in which the session is not used
        self.start()
        self.assertEqual(self.start().validate_session(token).user, "olga")

    def test_the_start_says_how_many_were_kept(self):
        self.start().create_session("boss", "admin", "10.0.0.1", FINGERPRINT)
        with self.assertLogs("zabbix_mcp.admin", level="INFO") as logs:
            self.start()
        self.assertTrue(any("1 sign-in(s) kept over the restart" in line for line in logs.output), logs.output)


class TestWhatTheFileHolds(_Case):

    def test_no_cookie_and_no_csrf_token_only_a_digest(self):
        manager = self.start()
        token = manager.create_session("boss", "admin", "10.0.0.1", FINGERPRINT)
        session = manager.validate_session(token)
        text = self.file.read_text()
        self.assertNotIn(token, text)
        self.assertNotIn(session.csrf_token, text)
        self.assertEqual(self.records(), [{
            "h": hashlib.sha256(token.encode()).hexdigest(), "u": "boss", "r": "admin", "p": FINGERPRINT,
            "c": session.created_at, "e": session.expires_at, "ip": "10.0.0.1"}])

    def test_the_file_is_for_the_service_account_alone(self):
        self.start().create_session("boss", "admin", "10.0.0.1", FINGERPRINT)
        self.assertEqual(stat.S_IMODE(os.stat(self.file).st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(os.stat(self.directory).st_mode), 0o700)
        self.assertEqual(sorted(p.name for p in self.directory.iterdir()), ["sessions.json"], "no temporary file stays")

    def test_what_the_file_holds_signs_nobody_in(self):
        token = self.start().create_session("boss", "admin", "10.0.0.1", FINGERPRINT)
        digest = self.records()[0]["h"]
        after = self.start()
        self.assertIsNone(after.validate_session(digest))
        self.assertIsNone(after.validate_session(""))
        self.assertIsNotNone(after.validate_session(token))

    def test_a_session_without_a_password_fingerprint_is_not_kept(self):
        # nothing could end it after a restart when the password is changed
        token = self.start().create_session("boss", "admin", "10.0.0.1")
        self.assertEqual(self.records(), [])
        self.assertIsNone(self.start().validate_session(token))

    def test_without_a_file_nothing_is_written_and_nothing_comes_back(self):
        manager = SessionManager("key")
        token = manager.create_session("boss", "admin", "10.0.0.1", FINGERPRINT)
        self.assertIsNotNone(manager.validate_session(token))
        self.assertFalse(self.directory.exists())
        self.assertIsNone(SessionManager("key").validate_session(token))


class TestWhatEndedASessionBeforeEndsItAfter(_Case):

    def test_a_sign_out(self):
        first = self.start()
        token = first.create_session("boss", "admin", "10.0.0.1", FINGERPRINT)
        other = first.create_session("olga", "operator", "10.0.0.2", FINGERPRINT)
        first.destroy_session(token)
        second = self.start()
        self.assertIsNone(second.validate_session(token))
        self.assertIsNotNone(second.validate_session(other))

    def test_a_sign_out_as_the_first_thing_after_the_restart(self):
        token = self.start().create_session("boss", "admin", "10.0.0.1", FINGERPRINT)
        second = self.start()
        second.destroy_session(token)
        self.assertIsNone(second.validate_session(token))
        self.assertEqual(self.records(), [])
        self.assertIsNone(self.start().validate_session(token))

    def test_the_sessions_of_a_user_that_were_ended(self):
        first = self.start()
        mine = first.create_session("boss", "admin", "10.0.0.1", FINGERPRINT)
        theirs = first.create_session("olga", "operator", "10.0.0.2", FINGERPRINT)
        self.assertEqual(first.destroy_user_sessions("olga"), 1)
        second = self.start()
        self.assertIsNone(second.validate_session(theirs))
        self.assertIsNotNone(second.validate_session(mine))

    def test_the_sessions_of_a_user_ended_before_they_were_used_again(self):
        first = self.start()
        used = first.create_session("olga", "operator", "10.0.0.2", FINGERPRINT)
        unused = first.create_session("olga", "operator", "10.0.0.3", FINGERPRINT)
        second = self.start()
        self.assertIsNotNone(second.validate_session(used))
        self.assertEqual(second.destroy_user_sessions("olga", keep=used), 1)
        self.assertIsNone(second.validate_session(unused))
        self.assertIsNone(self.start().validate_session(unused))
        self.assertEqual(self.start().destroy_user_sessions("olga", keep=used), 0, "the kept one is kept unused too")

    def test_the_eight_hours_count_over_the_time_the_server_was_down(self):
        first = self.start()
        token = first.create_session("boss", "admin", "10.0.0.1", FINGERPRINT)
        ends = first.validate_session(token).expires_at
        with mock.patch("time.time", return_value=ends - 5):
            self.assertIsNotNone(self.start().validate_session(token))
        with mock.patch("time.time", return_value=ends + 5):
            late = self.start()
            self.assertIsNone(late.validate_session(token))
            self.assertEqual(self.records(), [], "an expired session is taken out of the file at the start")

    def test_a_session_that_expires_while_it_waits_for_its_cookie(self):
        token = self.start().create_session("boss", "admin", "10.0.0.1", FINGERPRINT)
        second = self.start()
        ends = self.records()[0]["e"]
        with mock.patch("time.time", return_value=ends + 5):
            self.assertIsNone(second.validate_session(token))
            self.assertEqual(self.records(), [])
        self.assertIsNone(second.validate_session(token))

    def test_a_file_cannot_give_more_than_eight_hours_from_the_sign_in(self):
        import time
        now = time.time()
        self.write([self.record("long", c=now - 7 * 3600, e=now + 30 * 86400),
                    self.record("over", c=now - 9 * 3600, e=now + 30 * 86400),
                    self.record("tomorrow", c=now + 86400, e=now + 86400 + 3600)])
        manager = self.start()
        self.assertAlmostEqual(manager.validate_session("long").expires_at, now + 3600, delta=1)
        self.assertIsNone(manager.validate_session("over"))
        self.assertIsNone(manager.validate_session("tomorrow"), "a session that begins in the future is not ours")


class TestTheUserIsCheckedAgain(_Case):

    def signed_in(self, user: str = "olga", role: str = "operator") -> str:
        return self.start().create_session(user, role, "10.0.0.2", FINGERPRINT)

    def test_a_user_deleted_while_the_server_was_down(self):
        token = self.signed_in()
        self.users({"boss": ("admin", PASSWORD_HASH)})
        self.assertIsNone(self.start().validate_session(token))
        self.assertEqual(self.records(), [])

    def test_a_user_disabled_while_the_server_was_down(self):
        token = self.signed_in()
        self.users({"boss": ("admin", PASSWORD_HASH), "olga": ("operator", PASSWORD_HASH)}, disabled=("olga",))
        self.assertIsNone(self.start().validate_session(token))

    def test_a_role_changed_while_the_server_was_down(self):
        for role in ("admin", "viewer"):
            with self.subTest(role=role):
                token = self.signed_in()
                self.users({"boss": ("admin", PASSWORD_HASH), "olga": (role, PASSWORD_HASH)})
                self.assertIsNone(self.start().validate_session(token))
                self.users({"boss": ("admin", PASSWORD_HASH), "olga": ("operator", PASSWORD_HASH)})

    def test_a_password_changed_while_the_server_was_down(self):
        token = self.signed_in()
        self.users({"boss": ("admin", PASSWORD_HASH), "olga": ("operator", "scrypt:16384:8:1$00$bb")})
        self.assertIsNone(self.start().validate_session(token))

    def test_a_user_changed_after_the_start_and_before_the_first_use(self):
        token = self.signed_in()
        second = self.start()
        self.users({"boss": ("admin", PASSWORD_HASH), "olga": ("viewer", PASSWORD_HASH)})
        with self.assertLogs("zabbix_mcp.admin", level="INFO") as logs:
            self.assertIsNone(second.validate_session(token))
        self.assertTrue(any("from before the restart ended" in line for line in logs.output), logs.output)
        self.assertEqual(self.records(), [])
        # and it stays ended when the role is put back
        self.users({"boss": ("admin", PASSWORD_HASH), "olga": ("operator", PASSWORD_HASH)})
        self.assertIsNone(second.validate_session(token))

    def test_a_config_that_cannot_be_read_lets_nobody_in_and_ends_nothing(self):
        token = self.signed_in()
        good = self.config.read_text()
        self.config.write_text("[admin\nbroken")
        with self.assertLogs("zabbix_mcp.admin", level="ERROR"):
            second = self.start()
            self.assertIsNone(second.validate_session(token), "nobody is vouched for")
        self.config.write_text(good + "\n")
        self.assertEqual(second.validate_session(token).user, "olga", "the session waited for the file")

    def test_a_role_that_is_no_role_is_not_restored(self):
        self.write([self.record("t", r="root")])
        with self.assertLogs("zabbix_mcp.admin", level="WARNING"):
            self.assertIsNone(self.start().validate_session("t"))

    def test_ones_own_edit_is_kept_with_what_it_changed(self):
        """Users > Edit of one's own account sets the new role and password
        fingerprint on the session and ends the other sessions of the user."""
        first = self.start()
        token = first.create_session("boss", "admin", "10.0.0.1", FINGERPRINT)
        elsewhere = first.create_session("boss", "admin", "10.0.0.9", FINGERPRINT)
        new_hash = "scrypt:16384:8:1$00$cc"
        session = first.validate_session(token)
        session.password_fingerprint = password_fingerprint(new_hash)
        first.destroy_user_sessions("boss", keep=token)
        self.users({"boss": ("admin", new_hash)})
        second = self.start()
        self.assertIsNotNone(second.validate_session(token), "the session that changed its own password carries on")
        self.assertIsNone(second.validate_session(elsewhere))


class TestAFileThatIsNotOurs(_Case):

    def damaged(self, text=None, sessions=None, version: object = 1) -> SessionManager:
        if text is not None:
            self.directory.mkdir(exist_ok=True)
            self.file.write_bytes(text if isinstance(text, bytes) else text.encode())
        else:
            self.write(sessions, version)
        with self.assertLogs("zabbix_mcp.admin", level="WARNING") as logs:
            manager = self.start()
        warnings = [line for line in logs.output if line.startswith("WARNING")]
        self.assertEqual(len(warnings), 1, warnings)
        self.assertIn("is not used", warnings[0])
        self.assertIn("sign in again", warnings[0])
        return manager

    def test_it_is_not_used_and_the_portal_starts(self):
        good = self.record("good")
        cases = {
            "not JSON": dict(text="{"),
            "not text": dict(text=b"\xff\xfe\x00"),
            "a list": dict(text="[]"),
            "no version": dict(text='{"sessions": []}'),
            "another version": dict(sessions=[good], version=2),
            "true as the version": dict(sessions=[good], version=True),
            "sessions not a list": dict(sessions={"a": good}),
            "a session that is a text": dict(sessions=[good, "x"]),
            "a short digest": dict(sessions=[dict(good, h="abc")]),
            "an upper case digest": dict(sessions=[dict(good, h=good["h"].upper())]),
            "no user": dict(sessions=[dict(good, u="")]),
            "a user that is a number": dict(sessions=[dict(good, u=7)]),
            "a very long user": dict(sessions=[dict(good, u="u" * 300)]),
            "an unknown role": dict(sessions=[dict(good, r="owner")]),
            "no fingerprint": dict(sessions=[dict(good, p="")]),
            "an expiry that is a text": dict(sessions=[dict(good, e="never")]),
            "an expiry that is true": dict(sessions=[dict(good, e=True)]),
            "an expiry without end": dict(text=json.dumps({"zabbix_mcp_portal_sessions": 1, "sessions": [good]})
                                          .replace(str(good["e"]), "Infinity")),
            "a start before 1970": dict(sessions=[dict(good, c=-1)]),
            "a long address": dict(sessions=[dict(good, ip="1" * 65)]),
            "more sessions than the file can hold": dict(sessions=[good] * 10001),
            "deeply nested": dict(text="[" * 100000),
        }
        for name, case in cases.items():
            with self.subTest(name):
                manager = self.damaged(**case)
                self.assertIsNone(manager.validate_session("good"), "one bad entry: nothing of the file is used")
                self.assertEqual(self.records(), [], "written anew")
                token = manager.create_session("boss", "admin", "10.0.0.1", FINGERPRINT)
                self.assertIsNotNone(self.start().validate_session(token), "and kept from then on")

    def test_a_link_in_the_place_of_the_file_is_not_followed(self):
        elsewhere = self.dir / "elsewhere.json"
        elsewhere.write_text(json.dumps({"zabbix_mcp_portal_sessions": 1, "sessions": [self.record("good")]}))
        before = elsewhere.read_text()
        self.directory.mkdir()
        os.symlink(elsewhere, self.file)
        with self.assertLogs("zabbix_mcp.admin", level="WARNING"):
            manager = self.start()
        self.assertIsNone(manager.validate_session("good"))
        self.assertEqual(elsewhere.read_text(), before, "nothing is written through the link")
        self.assertFalse(self.file.is_symlink(), "the link was replaced by a file of our own")

    def test_a_link_in_the_place_of_the_directory_is_not_used(self):
        elsewhere = self.dir / "elsewhere"
        elsewhere.mkdir()
        (elsewhere / "sessions.json").write_text(
            json.dumps({"zabbix_mcp_portal_sessions": 1, "sessions": [self.record("good")]}))
        before = (elsewhere / "sessions.json").read_text()
        os.symlink(elsewhere, self.directory)
        with self.assertLogs("zabbix_mcp.admin", level="WARNING"):
            manager = self.start()
            self.assertIsNone(manager.validate_session("good"))
            token = manager.create_session("boss", "admin", "10.0.0.1", FINGERPRINT)
        self.assertIsNotNone(manager.validate_session(token))
        self.assertEqual(sorted(p.name for p in elsewhere.iterdir()), ["sessions.json"])
        self.assertEqual((elsewhere / "sessions.json").read_text(), before)

    def test_a_missing_file_is_no_warning(self):
        with self.assertNoLogs("zabbix_mcp.admin", level="WARNING"):      # Python 3.10 has it
            self.start()


class TestADiskThatCannotBeWritten(_Case):

    def test_sign_ins_work_in_memory_and_the_log_says_it_once(self):
        first = self.start()
        kept = first.create_session("boss", "admin", "10.0.0.1", FINGERPRINT)
        with mock.patch("zabbix_mcp.admin.session_file.os.replace", side_effect=OSError(28, "No space left on device")):
            with self.assertLogs("zabbix_mcp.admin", level="WARNING") as logs:
                tokens = [first.create_session("olga", "operator", "10.0.0.2", FINGERPRINT) for _ in range(3)]
                first.destroy_session(kept)
            for token in tokens:
                self.assertEqual(first.validate_session(token).user, "olga")
        warnings = [line for line in logs.output if "could not write" in line]
        self.assertEqual(len(warnings), 1, logs.output)
        self.assertIn("lost at the next restart", warnings[0])
        self.assertFalse(self.file.exists(), "a file without the sign-out could bring the session back")
        self.assertEqual(sorted(p.name for p in self.directory.iterdir()), [], "no temporary file stays")
        self.assertIsNone(self.start().validate_session(kept))

    def test_the_file_is_written_again_when_the_disk_takes_it(self):
        manager = self.start()
        with mock.patch("zabbix_mcp.admin.session_file.os.replace", side_effect=OSError(28, "No space left on device")):
            with self.assertLogs("zabbix_mcp.admin", level="WARNING"):
                token = manager.create_session("boss", "admin", "10.0.0.1", FINGERPRINT)
        self.assertFalse(self.file.exists())
        # nothing changes about the sessions; a request a minute later is enough
        manager._file.retry_at = 0.0
        with self.assertLogs("zabbix_mcp.admin", level="INFO") as logs:
            self.assertIsNotNone(manager.validate_session(token))
        self.assertTrue(any("is written again" in line for line in logs.output), logs.output)
        self.assertIsNotNone(self.start().validate_session(token))

    def test_a_directory_that_cannot_be_created(self):
        (self.dir / "state").rmdir()
        (self.dir / "state").write_text("a file where the directory should be")
        with self.assertLogs("zabbix_mcp.admin", level="WARNING"):
            manager = self.start()
            token = manager.create_session("boss", "admin", "10.0.0.1", FINGERPRINT)
        self.assertEqual(manager.validate_session(token).user, "boss")

    def test_switching_the_option_off_removes_what_an_earlier_run_kept(self):
        self.start().create_session("boss", "admin", "10.0.0.1", FINGERPRINT)
        self.assertTrue(self.file.exists())
        _session_file(self.directory).remove()
        self.assertFalse(self.directory.exists())
        _session_file(self.directory).remove()       # and nothing to remove is no error


class TestThePortal(_PortalCase):
    """The portal itself, signed in through its own form, over two starts."""

    PASSWORD = "Portal-forms-147!"

    def portal(self):
        from zabbix_mcp.admin.app import AdminApp
        return AdminApp(config=self.admin.config, config_path=str(self.path), client_manager=self.admin.client_manager,
                        token_store=self.admin.token_store, oauth_provider=None,
                        session_file=_session_file(self.dir / "state" / "portal-sessions"))

    def setUp(self):
        super().setUp()
        (self.dir / "state").mkdir()
        self.first = self.portal()

    def sign_in(self, portal):
        browser = self.TestClient(portal.app, follow_redirects=False)
        answer = browser.post("/login", data={"username": "boss", "password": self.PASSWORD})
        self.assertEqual(answer.status_code, 303, answer.text[:300])
        return browser, answer

    @staticmethod
    def csrf(page: str) -> str:
        return re.search(r'name="csrf-token" content="([^"]+)"', page).group(1)

    def moved(self, browser, portal):
        """The same browser (its cookies), talking to the portal of the next start."""
        after = self.TestClient(portal.app, follow_redirects=False)
        after.cookies.set("admin_session", browser.cookies.get("admin_session"))
        return after

    def test_the_cookie_is_set_as_before(self):
        _browser, answer = self.sign_in(self.first)
        cookie = answer.headers["set-cookie"].lower()
        self.assertIn("admin_session=", cookie)
        self.assertIn("httponly", cookie)
        self.assertIn("samesite=strict", cookie)
        self.assertIn("max-age=28800", cookie)

    def test_signed_in_before_the_restart_signed_in_after_it(self):
        browser, _ = self.sign_in(self.first)
        self.assertEqual(browser.get("/settings").status_code, 200)
        after = self.moved(browser, self.portal())
        page = after.get("/settings")
        self.assertEqual(page.status_code, 200, "sent to the sign-in page: the restart ended the session")
        self.assertIn("boss", page.text)

    def test_a_form_opened_before_the_restart_is_accepted_after_it(self):
        browser, _ = self.sign_in(self.first)
        page = browser.get("/settings").text
        token, mtime = self.csrf(page), self.mtime()
        after = self.moved(browser, self.portal())
        answer = after.post("/settings/admin", data={
            "csrf_token": token, "_cfg_mtime": mtime, "port": "9191", "update_check_enabled": "true",
            "sessions_over_restart": "on"})
        self.assertEqual(answer.status_code, 303, answer.text[:300])
        self.assertEqual(self.doc()["admin"]["port"], 9191)
        refused = after.post("/settings/admin", data={"csrf_token": "x" * 43, "port": "9292"})
        self.assertEqual(refused.status_code, 403, "the CSRF check is as strict as before")
        self.assertEqual(self.doc()["admin"]["port"], 9191)

    def test_signed_out_stays_signed_out(self):
        browser, _ = self.sign_in(self.first)
        token = self.csrf(browser.get("/settings").text)
        # the sign-out deletes the cookie in the browser: somebody who kept a copy presents it
        cookie = browser.cookies.get("admin_session")
        self.assertEqual(browser.post("/logout", data={"csrf_token": token}).status_code, 303)
        after = self.TestClient(self.portal().app, follow_redirects=False)
        after.cookies.set("admin_session", cookie)
        self.assertEqual(after.get("/settings").status_code, 303)

    def test_a_password_changed_in_the_file_ends_the_session_of_before(self):
        browser, _ = self.sign_in(self.first)
        text = self.path.read_text()
        old_hash = re.search(r'\[admin\.users\.boss\]\npassword_hash = "([^"]+)"', text).group(1)
        self.path.write_text(text.replace(old_hash, old_hash[:-2] + ("00" if not old_hash.endswith("00") else "11")))
        after = self.moved(browser, self.portal())
        self.assertEqual(after.get("/settings").status_code, 303)
        self.assertEqual(after.get("/settings").headers["location"], "/login")

    def test_the_setting_is_on_the_page_and_saved_from_it(self):
        from zabbix_mcp import reload as reload_mod
        client = self.client()
        page = client.get("/settings").text
        self.assertRegex(page, r'id="set-admin-sessions"[^>]*checked', "on unless the file says otherwise")
        self.assertIn("[admin] sessions_over_restart", page)
        self.assertRegex(page, r'id="set-admin-sessions"[^>]*aria-describedby="set-admin-sessions-hint"')
        answer = client.post("/settings/admin", data={"_cfg_mtime": self.mtime(), "port": "9090",
                                                      "update_check_enabled": "true"})
        self.assertEqual(answer.status_code, 303, self.flash(answer))
        self.assertIs(self.doc()["admin"]["sessions_over_restart"], False)
        self.assertNotRegex(self.client().get("/settings").text, r'id="set-admin-sessions"[^>]*checked')
        try:
            import tomllib
        except ImportError:  # Python 3.10
            import tomli as tomllib
        values = reload_mod._admin_values(tomllib.loads(self.path.read_text()))
        self.assertIs(values["admin.sessions_over_restart"], False)
        self.assertIs(reload_mod._admin_values({"admin": {}})["admin.sessions_over_restart"], True)
        self.assertIs(reload_mod._admin_values({"admin": {"sessions_over_restart": "false"}})
                      ["admin.sessions_over_restart"], False)
        self.assertEqual(reload_mod.SETTINGS["admin.sessions_over_restart"][0], reload_mod.RESTART)

    def test_the_option_is_documented(self):
        root = Path(__file__).parent.parent
        self.assertIn("sessions_over_restart = true", (root / "config.example.toml").read_text())
        self.assertIn("<code>sessions_over_restart</code>", (root / "README.md").read_text())


if __name__ == "__main__":
    unittest.main()
