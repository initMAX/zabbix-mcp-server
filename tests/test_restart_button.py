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

"""The Restart button of the portal, and "Last Used" on a running server.

The button used to end the process on the spot: what the usage statistics
had counted since their last write was lost and the token activity was never
written. Here: the pieces of ``zabbix_mcp.stopping`` one by one, then a real
server process that is restarted by the button, by a stop signal and by a
kill, with a token that was used before.
"""

from __future__ import annotations

import contextlib
import hashlib
import http.cookiejar
import json
import os
import re
import signal
import stat
import subprocess
import sys
import tempfile
import threading
import time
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
TOKEN = "zmcp_" + "c3" * 32
ADMIN_PASSWORD = "Restart-e2e-pass-1512!"


class _Exit(Exception):
    """What ``os._exit`` is replaced with: the process of the test goes on."""


class TestStopping(unittest.TestCase):

    def setUp(self):
        global stopping
        from zabbix_mcp import stopping
        stopping._reset()
        self.addCleanup(stopping._reset)
        self.exits: list[int] = []

    def _exit(self, status: int) -> None:
        self.exits.append(status)

    def test_what_is_registered_is_written_and_the_status_is_1(self):
        written: list[str] = []
        stopping.on_stop("usage", lambda: written.append("usage"))
        stopping.on_stop("activity", lambda: written.append("activity"))
        stopping.restart(answer=0, drain=0.1, flush=2, _exit=self._exit)
        self.assertEqual(written, ["usage", "activity"])
        self.assertEqual(self.exits, [1], "systemd units with Restart=on-failure need a failure")
        self.assertTrue(stopping.restarting())

    def test_one_write_that_fails_does_not_cost_the_others(self):
        written: list[str] = []

        def broken() -> None:
            raise OSError("disk full")

        stopping.on_stop("broken", broken)
        stopping.on_stop("activity", lambda: written.append("activity"))
        with self.assertLogs("zabbix_mcp.stopping", "ERROR"):
            stopping.restart(answer=0, drain=0, flush=2, _exit=self._exit)
        self.assertEqual(written, ["activity"])
        self.assertEqual(self.exits, [1])

    def test_a_write_that_hangs_does_not_keep_the_button_from_restarting(self):
        release = threading.Event()
        self.addCleanup(release.set)
        stopping.on_stop("hangs", release.wait)
        started = time.monotonic()
        with self.assertLogs("zabbix_mcp.stopping", "WARNING"):
            stopping.restart(answer=0, drain=0, flush=0.3, _exit=self._exit)
        self.assertLess(time.monotonic() - started, 3)
        self.assertEqual(self.exits, [1])

    def test_the_listeners_are_stopped_and_the_orderly_stop_ends_the_process(self):
        order: list[str] = []
        stopping.on_stop("usage", lambda: order.append("written by the button"))

        def main_thread_stops() -> None:
            # what run_server does once uvicorn has returned
            order.append("drained")
            threading.Timer(0.05, lambda: (order.append("orderly stop"),
                                           stopping.stop_finished(_exit=self._exit))).start()

        stopping.on_drain(main_thread_stops)
        stopping.restart(answer=0, drain=5, flush=2, _exit=self._exit)
        self.assertEqual(order, ["drained", "orderly stop"], "the orderly stop wrote everything already")
        self.assertEqual(self.exits, [1, 1])

    def test_a_call_that_does_not_end_does_not_keep_the_button_from_restarting(self):
        written: list[str] = []
        stopping.on_stop("usage", lambda: written.append("usage"))
        stopping.on_drain(lambda: None)          # the listeners are told, and never finish
        started = time.monotonic()
        with self.assertLogs("zabbix_mcp.stopping", "WARNING") as seen:
            stopping.restart(answer=0, drain=0.2, flush=2, _exit=self._exit)
        self.assertLess(time.monotonic() - started, 3)
        self.assertIn("did not stop in order", seen.output[0])
        self.assertEqual(written, ["usage"])
        self.assertEqual(self.exits, [1])

    def test_listeners_that_cannot_be_told_do_not_stop_the_restart(self):
        def broken() -> None:
            raise RuntimeError("no servers")

        stopping.on_drain(broken)
        with self.assertLogs("zabbix_mcp.stopping", "ERROR"):
            stopping.restart(answer=0, drain=5, flush=1, _exit=self._exit)
        self.assertEqual(self.exits, [1])

    def test_an_ordinary_stop_does_not_exit_with_a_failure(self):
        stopping.stop_finished(_exit=self._exit)
        self.assertEqual(self.exits, [], "systemctl stop must stay a stop")
        self.assertFalse(stopping.restarting())

    def test_a_name_registered_again_replaces_the_earlier_hook(self):
        written: list[str] = []
        stopping.on_stop("usage", lambda: written.append("old"))
        stopping.on_stop("usage", lambda: written.append("new"))
        stopping.run_hooks()
        self.assertEqual(written, ["new"])

    def test_the_bound_is_a_few_seconds(self):
        self.assertLessEqual(stopping.ANSWER_SECONDS + stopping.DRAIN_SECONDS + stopping.FLUSH_SECONDS, 10)
        self.assertEqual(stopping.RESTART_EXIT_CODE, 1)


class _Portal:
    """A signed-in administrator."""

    def __init__(self, base: str) -> None:
        self.base = base
        self.jar = http.cookiejar.CookieJar()

        class _NoRedirect(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, *args, **kwargs):
                return None

        self.opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(self.jar), _NoRedirect)
        data = urllib.parse.urlencode({"username": "admin", "password": ADMIN_PASSWORD}).encode()
        try:
            self.opener.open(urllib.request.Request(self.base + "/login", data), timeout=20).close()
        except urllib.error.HTTPError as redirect:      # 303 to the dashboard
            redirect.close()

    def get(self, path: str) -> str:
        with self.opener.open(self.base + path, timeout=20) as answer:
            return answer.read().decode()

    def restart(self) -> tuple[int, dict]:
        csrf = re.search(r'name="csrf-token" content="([^"]*)"', self.get("/tokens")).group(1)
        request = urllib.request.Request(self.base + "/servers/restart", b"", method="POST", headers={
            "X-CSRF-Token": csrf, "Accept": "application/json"})
        with self.opener.open(request, timeout=20) as answer:
            return answer.status, json.loads(answer.read())


class _Server(unittest.TestCase):
    """A real server with its portal, over directories that outlive the process."""

    def setUp(self):
        held = tempfile.TemporaryDirectory()
        self.addCleanup(held.cleanup)
        self.dir = Path(held.name)
        self.port, self.admin_port = e2e._free_port(), e2e._free_port()
        self.base = f"http://127.0.0.1:{self.port}"
        self.portal_base = f"http://127.0.0.1:{self.admin_port}"
        digest = hashlib.sha256(TOKEN.encode()).hexdigest()
        (self.dir / "config.toml").write_text(f"""\
[server]
host = "127.0.0.1"
port = {self.port}
transport = "http"
log_level = "info"
log_file = "{self.dir}/logs/server.log"

[admin]
enabled = true
port = {self.admin_port}
update_check_enabled = false

[admin.users.admin]
password_hash = "{e2e._hash_password(ADMIN_PASSWORD)}"
role = "admin"

[tokens.ci]
name = "CI pipeline"
token_hash = "sha256:{digest}"
scopes = ["*"]
read_only = true

[tokens.spare]
name = "Spare"
token_hash = "sha256:{hashlib.sha256(b'zmcp_spare').hexdigest()}"
scopes = ["*"]
read_only = true

[zabbix.placeholder]
url = "https://127.0.0.1:65535"
api_token = "fake-token-for-restart-test"
read_only = true
verify_ssl = false
""")
        (self.dir / "logs").mkdir()
        self.proc = None
        self.addCleanup(self.stop)
        self.start()

    def start(self) -> None:
        env = dict(os.environ, PYTHONUNBUFFERED="1", PYTHONPATH=SRC, ZABBIX_MCP_DATA_DIR=str(self.dir))
        self.out = open(self.dir / "server.out", "ab")
        self.proc = subprocess.Popen(
            [sys.executable, "-c", "from zabbix_mcp.cli import main; main()", "--config", str(self.dir / "config.toml")],
            stdout=self.out, stderr=subprocess.STDOUT, cwd=str(REPO_ROOT), env=env)
        try:
            e2e._wait_for_health(f"{self.base}/health", timeout=40)
            e2e._wait_for_health(f"{self.portal_base}/health", timeout=20)
        except Exception:
            self.stop()
            raise RuntimeError("server did not start:\n" + self.output()[-3000:])

    def stop(self, how: int = signal.SIGTERM) -> None:
        if self.proc is not None:
            if self.proc.poll() is None:
                self.proc.send_signal(how)
                with contextlib.suppress(Exception):
                    self.proc.wait(timeout=40)
            if self.proc.poll() is None:
                self.proc.kill()
                self.proc.wait(timeout=10)
            self.proc = None
            self.out.close()

    def output(self) -> str:
        text = (self.dir / "server.out").read_text(errors="replace")
        log = self.dir / "logs" / "server.log"
        return text + (log.read_text(errors="replace") if log.exists() else "")

    @property
    def activity(self) -> Path:
        return self.dir / "state" / "token-activity.json"

    def use_the_token(self) -> None:
        """Sign in over MCP and call a tool (one that does not exist is counted as well)."""
        headers = {"Authorization": f"Bearer {TOKEN}", "Accept": "application/json, text/event-stream"}
        status, _, answered = e2e._http_post_json(f"{self.base}/mcp", {
            "jsonrpc": "2.0", "id": 1, "method": "initialize",
            "params": {"protocolVersion": "2025-06-18", "capabilities": {},
                       "clientInfo": {"name": "restart-e2e", "version": "1"}}}, headers=headers)
        self.assertEqual(status, 200)
        session = {k.lower(): v for k, v in dict(answered).items()}.get("mcp-session-id")
        if session:
            headers["Mcp-Session-Id"] = session
        headers["Mcp-Protocol-Version"] = "2025-06-18"
        e2e._http_post_json(f"{self.base}/mcp", {"jsonrpc": "2.0", "method": "notifications/initialized"},
                            headers=headers)
        status, _, _ = e2e._http_post_json(f"{self.base}/mcp", {
            "jsonrpc": "2.0", "id": 2, "method": "tools/call",
            "params": {"name": "no_such_tool_of_the_restart_test", "arguments": {}}}, headers=headers)
        self.assertEqual(status, 200)

    def usage_calls(self) -> int:
        """Tool calls of the token in the usage files on disk."""
        calls = 0
        for path in (self.dir / "logs" / "usage").glob("usage-2*.json"):
            for key, bucket in json.loads(path.read_text())["buckets"].items():
                if key.split("|")[1] == "ci":
                    calls += bucket[0]
        return calls

    def last_used_cell(self, page: str, name: str) -> str:
        """The "Last Used" of the token *name* on the Tokens page."""
        row = page[page.index(f">{name}<"):]
        row = row[:row.index("</tr>")]
        return re.search(r'<td class="text-sm text-muted" data-sort-value="([^"]*)">', row).group(1)


class TestTheRestartButton(_Server):

    def test_it_writes_what_a_stop_writes_and_the_token_keeps_its_last_use(self):
        self.use_the_token()
        portal = _Portal(self.portal_base)
        page = portal.get("/tokens")
        used_at = self.last_used_cell(page, "CI pipeline")
        self.assertTrue(used_at, "the token was used a moment ago")
        self.assertEqual(self.last_used_cell(page, "Spare"), "")
        self.assertEqual(self.usage_calls(), 0, "the test is too slow to show anything: the 30 s flush came first")

        pid = self.proc.pid
        started = time.monotonic()
        status, answer = portal.restart()
        self.assertEqual((status, answer), (200, {"status": "restarting"}))
        # while the old process finishes, the portal does not pass for the new one
        try:
            with urllib.request.urlopen(f"{self.portal_base}/health", timeout=5) as health:
                self.fail(f"the stopping portal still answers ok: {health.read()!r}")
        except urllib.error.HTTPError as busy:
            busy.close()
        except OSError:
            pass  # it does not listen any more: not taken for the new process either
        self.assertEqual(self.proc.wait(timeout=20), 1,
                         "exit status 1: a unit with Restart=on-failure starts the server again")
        self.assertLess(time.monotonic() - started, 12, "the button restarts within a few seconds")
        self.assertIn("Restart: stopped in order", self.output())

        # what the 30 second flush had not written yet is on disk
        self.assertEqual(self.usage_calls(), 1, "the call of before the restart is not in the usage statistics")
        entry = json.loads(self.activity.read_text())["tokens"]["ci"]
        self.assertEqual(entry["at"], used_at)
        self.assertEqual(stat.S_IMODE(os.stat(self.activity).st_mode), 0o600)
        text = self.activity.read_text()
        self.assertNotIn(TOKEN, text)
        self.assertNotIn(hashlib.sha256(TOKEN.encode()).hexdigest(), text)

        # the service manager starts it again
        self.proc = None
        self.out.close()
        self.start()
        self.assertNotEqual(self.proc.pid, pid)
        portal = _Portal(self.portal_base)
        page = portal.get("/tokens")
        self.assertEqual(self.last_used_cell(page, "CI pipeline"), used_at,
                         'the token read "Never" after the restart although it is in use')
        self.assertEqual(self.last_used_cell(page, "Spare"), "", "a token nobody used still says Never")
        detail = portal.get("/tokens/ci")
        self.assertNotIn("Since the start", detail)
        self.assertRegex(detail, r"In Total</div>\s*<div><strong>3</strong> authenticated requests since <time")

        # used again, the count goes on from where it was
        self.use_the_token()
        self.assertRegex(portal.get("/tokens/ci"), r"<strong>6</strong> authenticated requests since <time")


class TestAStopAndAKill(_Server):

    def test_last_use_is_there_after_a_stop_signal(self):
        self.use_the_token()
        self.stop(signal.SIGTERM)
        entry = json.loads(self.activity.read_text())["tokens"]["ci"]
        self.assertEqual(entry["n"], 3)
        self.assertEqual(entry["ip"], "127.0.0.1")
        self.start()
        page = _Portal(self.portal_base).get("/tokens")
        self.assertEqual(self.last_used_cell(page, "CI pipeline"), entry["at"])

    def test_a_damaged_file_does_not_stop_the_start(self):
        self.stop()
        self.activity.parent.mkdir(exist_ok=True)
        self.activity.write_text('{"zabbix_mcp_token_activity": 1, "tokens": {"ci": {"at": ')
        self.start()
        self.assertIn("token-activity.json is not used", self.output())
        page = _Portal(self.portal_base).get("/tokens")
        self.assertEqual(self.last_used_cell(page, "CI pipeline"), "")
        self.use_the_token()
        self.stop()
        self.assertEqual(json.loads(self.activity.read_text())["tokens"]["ci"]["n"], 3)


if __name__ == "__main__":
    unittest.main()
