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

"""Portal sign-ins on a running server: sign in, stop the process, start it
again, and carry on with the same cookie and the form that was open."""

from __future__ import annotations

import contextlib
import hashlib
import json
import os
import re
import signal
import stat
import subprocess
import sys
import tempfile
import unittest
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
sys.path.insert(0, str(Path(__file__).parent.parent / "src"))

import test_oauth_e2e as e2e  # noqa: E402

REPO_ROOT = Path(__file__).parent.parent
SRC = str(REPO_ROOT / "src")
PASSWORD = "Restart-e2e-Pw-1"


def _password_hash(password: str, salt: bytes = b"0123456789abcdef") -> str:
    digest = hashlib.scrypt(password.encode(), salt=salt, n=16384, r=8, p=1, dklen=32)
    return f"scrypt:16384:8:1${salt.hex()}${digest.hex()}"


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


class _Server(unittest.TestCase):
    """A real server with the portal, over a data directory that outlives the process."""

    keep = True

    def setUp(self):
        held = tempfile.TemporaryDirectory()
        self.addCleanup(held.cleanup)
        self.dir = Path(held.name)
        self.port, self.admin_port = e2e._free_port(), e2e._free_port()
        self.portal = f"http://127.0.0.1:{self.admin_port}"
        self.config = self.dir / "config.toml"
        self.config.write_text(f"""\
[server]
host = "127.0.0.1"
port = {self.port}
transport = "http"
log_level = "info"

[admin]
enabled = true
port = {self.admin_port}
update_check_enabled = false
sessions_over_restart = {"true" if self.keep else "false"}

[admin.users.boss]
password_hash = "{_password_hash(PASSWORD)}"
role = "admin"

[zabbix.placeholder]
url = "https://127.0.0.1:65535"
api_token = "fake-token-for-restart-test"
read_only = true
verify_ssl = false
""")
        self.proc = None
        self.addCleanup(self.stop)
        self.start()

    def start(self) -> None:
        env = dict(os.environ, PYTHONUNBUFFERED="1", ZABBIX_MCP_DATA_DIR=str(self.dir), PYTHONPATH=SRC)
        self.log = open(self.dir / "server.out", "ab")
        self.proc = subprocess.Popen(
            [sys.executable, "-c", "from zabbix_mcp.cli import main; main()", "--config", str(self.config)],
            stdout=self.log, stderr=subprocess.STDOUT, cwd=str(REPO_ROOT), env=env)
        try:
            e2e._wait_for_health(f"http://127.0.0.1:{self.port}/health", timeout=40)
            e2e._wait_for_health(f"{self.portal}/health", timeout=40)
        except Exception:
            self.stop()
            raise RuntimeError("server did not start:\n" + (self.dir / "server.out").read_text()[-3000:])

    def stop(self, how: int = signal.SIGTERM) -> None:
        if self.proc is not None:
            self.proc.send_signal(how)
            with contextlib.suppress(Exception):
                self.proc.wait(timeout=40)
            if self.proc.poll() is None:
                self.proc.kill()
                self.proc.wait(timeout=10)
            self.proc = None
            self.log.close()

    def output(self) -> str:
        return (self.dir / "server.out").read_text(errors="replace")

    @property
    def file(self) -> Path:
        return self.dir / "state" / "portal-sessions" / "sessions.json"

    # -- what a browser does ----------------------------------------------

    def request(self, path: str, fields: dict | None = None, cookie: str = "") -> tuple[int, str, dict]:
        """(status, body, headers) of a GET, or of a form POST when *fields* is given; no redirect is followed."""
        data = urllib.parse.urlencode(fields).encode() if fields is not None else None
        request = urllib.request.Request(self.portal + path, data=data)
        if cookie:
            request.add_header("Cookie", f"admin_session={cookie}")
        try:
            with urllib.request.build_opener(_NoRedirect).open(request, timeout=30) as answer:
                return answer.status, answer.read().decode("utf-8", "replace"), dict(answer.headers)
        except urllib.error.HTTPError as other:
            return other.code, other.read().decode("utf-8", "replace"), dict(other.headers)

    def sign_in(self) -> str:
        status, body, headers = self.request("/login", {"username": "boss", "password": PASSWORD})
        self.assertEqual(status, 303, body[:300])
        cookie = re.search(r"admin_session=([^;]+)", headers.get("set-cookie") or headers.get("Set-Cookie") or "")
        self.assertIsNotNone(cookie, headers)
        return cookie.group(1)

    def page(self, cookie: str, path: str = "/settings") -> tuple[int, str]:
        status, body, _ = self.request(path, cookie=cookie)
        return status, body

    @staticmethod
    def csrf(page: str) -> str:
        return re.search(r'name="csrf-token" content="([^"]+)"', page).group(1)

    @staticmethod
    def mtime(page: str) -> str:
        return re.search(r'name="_cfg_mtime" value="([^"]*)"', page).group(1)


class TestAPortalSignInOutlivesARestartOfTheServer(_Server):

    def test_after_an_orderly_stop_and_after_a_kill(self):
        cookie = self.sign_in()
        status, page = self.page(cookie)
        self.assertEqual(status, 200)
        token = self.csrf(page)
        self.assertEqual(stat.S_IMODE(os.stat(self.file).st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(os.stat(self.file.parent).st_mode), 0o700)
        text = self.file.read_text()
        self.assertNotIn(cookie, text)
        self.assertNotIn(token, text)
        self.assertEqual([s["u"] for s in json.loads(text)["sessions"]], ["boss"])

        for how in (signal.SIGTERM, signal.SIGKILL):
            with self.subTest(signal.Signals(how).name):
                self.stop(how)
                self.start()
                status, after = self.page(cookie)
                self.assertEqual(status, 200, "sent to the sign-in page: the restart ended the session")
                self.assertEqual(self.csrf(after), token, "the page of before the restart still fits")
        self.assertIn("1 sign-in(s) kept over the restart", self.output())

        # the form that was open before the restarts is sent now, with what it carried then
        status, body, headers = self.request("/settings/admin", {
            "csrf_token": token, "_cfg_mtime": self.mtime(page), "port": str(self.admin_port), "update_check_enabled": "true",
            "sessions_over_restart": "on"}, cookie=cookie)
        self.assertEqual(status, 303, body[:300])
        self.assertIn("update_check_enabled = true", self.config.read_text(), "the form was taken and saved")
        self.assertNotIn("CSRF", self.output())

        # the digest in the file is no cookie
        digest = json.loads(self.file.read_text())["sessions"][0]["h"]
        self.assertEqual(self.page(digest)[0], 303)

        # a sign-out holds over a restart too
        status, _, _ = self.request("/logout", {"csrf_token": token}, cookie=cookie)
        self.assertEqual(status, 303)
        self.assertEqual(json.loads(self.file.read_text())["sessions"], [])
        self.stop()
        self.start()
        self.assertEqual(self.page(cookie)[0], 303)

    def test_a_password_changed_while_the_server_was_down_ends_the_session(self):
        cookie = self.sign_in()
        self.assertEqual(self.page(cookie)[0], 200)
        self.stop()
        text = self.config.read_text()
        self.config.write_text(text.replace(_password_hash(PASSWORD), _password_hash("Another-Pw-22", b"fedcba9876543210")))
        self.start()
        status, _, headers = self.request("/settings", cookie=cookie)
        self.assertEqual((status, headers.get("location") or headers.get("Location")), (303, "/login"))
        self.assertEqual(json.loads(self.file.read_text())["sessions"], [])

    def test_a_damaged_file_does_not_stop_the_server(self):
        cookie = self.sign_in()
        self.stop()
        self.file.write_text('{"zabbix_mcp_portal_sessions": 1, "sessions": [{"h": "x"}]}')
        self.start()
        self.assertEqual(self.page(cookie)[0], 303, "everybody signs in again")
        self.assertEqual(self.output().count("sessions.json is not used"), 1)
        again = self.sign_in()
        self.stop()
        self.start()
        self.assertEqual(self.page(again)[0], 200)


class TestSwitchedOffARestartSignsEverybodyOut(_Server):

    keep = False

    def test_as_before_and_without_a_file(self):
        cookie = self.sign_in()
        self.assertEqual(self.page(cookie)[0], 200)
        self.assertFalse(self.file.parent.exists())
        self.stop()
        self.start()
        self.assertEqual(self.page(cookie)[0], 303)

    def test_switching_it_off_deletes_the_file_of_an_earlier_run(self):
        self.stop()
        self.config.write_text(self.config.read_text().replace("sessions_over_restart = false", "sessions_over_restart = true"))
        self.start()
        cookie = self.sign_in()
        self.assertTrue(self.file.exists())
        self.stop()
        self.config.write_text(self.config.read_text().replace("sessions_over_restart = true", "sessions_over_restart = false"))
        self.start()
        self.assertFalse(self.file.parent.exists())
        self.assertEqual(self.page(cookie)[0], 303)


if __name__ == "__main__":
    unittest.main()
