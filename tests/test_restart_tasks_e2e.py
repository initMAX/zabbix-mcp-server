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

"""Tasks over a restart on a running server: run report_generate as a task,
stop the process, start it again, and ask for the task with the id of before.

The Zabbix of this server is a socket in the test that accepts a connection
and never answers, so a report stays "working" for as long as the test wants.
A report that is refused for its arguments ends at once: that is the finished
task. Where the PDF library is not installed, an empty module of its name is
put on the path of the server process, which is enough for the tool to be
registered; no PDF is made here.
"""

from __future__ import annotations

import contextlib
import os
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
sys.path.insert(0, str(Path(__file__).parent.parent / "src"))

import test_protocol_e2e as e2e  # noqa: E402

REPO_ROOT = Path(__file__).parent.parent
_HEADERS = {"MCP-Protocol-Version": "2026-07-28"}


class _SilentZabbix:
    """Accepts connections and says nothing."""

    def __init__(self) -> None:
        self.listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.listener.bind(("127.0.0.1", 0))
        self.listener.listen(16)
        self.port = self.listener.getsockname()[1]
        self.held: list[socket.socket] = []
        self.thread = threading.Thread(target=self._accept, daemon=True)
        self.thread.start()

    def _accept(self) -> None:
        while True:
            try:
                connection, _ = self.listener.accept()
            except OSError:
                return
            self.held.append(connection)

    def close(self) -> None:
        with contextlib.suppress(OSError):
            self.listener.close()
        for connection in self.held:
            with contextlib.suppress(OSError):
                connection.close()


class _Server(unittest.TestCase):
    """A real server over a data directory that outlives the process."""

    keep = True

    def setUp(self):
        held = tempfile.TemporaryDirectory()
        self.addCleanup(held.cleanup)
        self.dir = Path(held.name)
        self.zabbix = _SilentZabbix()
        self.addCleanup(self.zabbix.close)
        self.port = e2e._free_port()
        self.url = f"http://127.0.0.1:{self.port}/mcp"
        self.config = self.dir / "config.toml"
        self.config.write_text(f"""\
[server]
host = "127.0.0.1"
port = {self.port}
transport = "http"
log_level = "info"
auth_token = "{e2e.BEARER}"
tasks_over_restart = {"true" if self.keep else "false"}
health_check_interval = 3600

[admin]
enabled = false

[zabbix.silent]
url = "http://127.0.0.1:{self.zabbix.port}"
api_token = "fake-token-for-the-task-test"
read_only = true
""")
        stub = self.dir / "stub"
        stub.mkdir()
        try:
            import weasyprint  # noqa: F401
        except (ImportError, OSError):
            (stub / "weasyprint.py").write_text("# stands in for the PDF library; nothing is rendered in this test\n")
        self.proc = None
        self.addCleanup(self.stop, signal.SIGKILL)
        self.start()

    def start(self) -> None:
        path = os.pathsep.join([str(REPO_ROOT / "src"), str(self.dir / "stub")])
        env = dict(os.environ, PYTHONUNBUFFERED="1", ZABBIX_MCP_DATA_DIR=str(self.dir), PYTHONPATH=path)
        self.log = open(self.dir / "server.out", "ab")
        self.proc = subprocess.Popen(
            [sys.executable, "-c", "from zabbix_mcp.cli import main; main()", "--config", str(self.config)],
            stdout=self.log, stderr=subprocess.STDOUT, cwd=str(REPO_ROOT), env=env)
        try:
            e2e._wait_for_health(f"http://127.0.0.1:{self.port}/health", timeout=60)
        except Exception:
            self.stop(signal.SIGKILL)
            raise RuntimeError("server did not start:\n" + self.output()[-3000:])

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
    def files(self) -> list[Path]:
        directory = self.dir / "state" / "tasks"
        return sorted(directory.iterdir()) if directory.is_dir() else []

    # -- what a client does ----------------------------------------------

    def call(self, method: str, params: dict, bearer: str | None = None) -> dict:
        headers = dict(_HEADERS, **{"Mcp-Method": method})
        if "name" in params:
            headers["Mcp-Name"] = params["name"]
        if bearer is not None:
            headers["Authorization"] = f"Bearer {bearer}"
        status, answer = e2e._post(self.url, {
            "jsonrpc": "2.0", "id": 1, "method": method,
            "params": dict(params, _meta=e2e._META_ENVELOPE)}, headers)
        self.assertEqual(status, 200, answer)
        return answer

    def submit(self, **arguments) -> str:
        answer = self.call("tools/call", {"name": "report_generate", "arguments": arguments,
                                          "task": {"ttl": 600_000}})
        handle = answer["result"]["_meta"]["io.modelcontextprotocol/tasks"]
        self.assertEqual(handle["status"], "working", answer)
        return handle["taskId"]

    def status(self, task_id: str) -> dict:
        return self.call("tasks/get", {"taskId": task_id})

    def wait_finished(self, task_id: str) -> dict:
        for _ in range(100):
            answer = self.status(task_id)
            if answer["result"]["status"] != "working":
                return answer["result"]
            time.sleep(0.1)
        self.fail(f"the task did not finish: {answer}")

    def result_text(self, task_id: str) -> str:
        answer = self.call("tasks/result", {"taskId": task_id})
        return answer["result"]["content"][0]["text"]


class TestTasksOutliveARestartOfTheServer(_Server):

    def test_a_finished_task_keeps_its_result_and_a_running_one_is_failed(self):
        finished = self.submit(report_type="no_such_report", hostgroupid="1")
        before = self.wait_finished(finished)
        text = self.result_text(finished)
        self.assertTrue(text)

        for how in (signal.SIGTERM, signal.SIGKILL):
            with self.subTest(signal.Signals(how).name):
                running = self.submit(report_type="availability", hostgroupid="1")
                time.sleep(1.0)
                self.assertEqual(self.status(running)["result"]["status"], "working")
                for path in self.files:
                    self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600)
                    self.assertNotIn(finished, path.name)
                    self.assertNotIn(running, path.name)
                    self.assertNotIn(finished.encode(), path.read_bytes())
                self.assertEqual(stat.S_IMODE(os.stat(self.dir / "state" / "tasks").st_mode), 0o700)

                self.stop(how)
                self.start()

                after = self.status(finished)["result"]
                self.assertEqual({k: after.get(k) for k in ("taskId", "status", "createdAt", "lastUpdatedAt", "ttl")},
                                 {k: before.get(k) for k in ("taskId", "status", "createdAt", "lastUpdatedAt", "ttl")})
                self.assertEqual(self.result_text(finished), text)

                interrupted = self.status(running)["result"]
                self.assertEqual(interrupted["status"], "failed", interrupted)
                self.assertIn("restarted while this task was running", interrupted["statusMessage"])
                self.assertIn("Submit the request again", self.result_text(running))

        self.assertIn("kept over the restart", self.output())
        # an id nobody was given is unknown, as before
        unknown = self.call("tasks/get", {"taskId": "0" * 32})
        self.assertIn("error", unknown)
        self.assertNotIn("result", unknown)


class TestSwitchedOffARestartForgetsTheTasks(_Server):

    keep = False

    def test_as_before_and_without_files(self):
        finished = self.submit(report_type="no_such_report", hostgroupid="1")
        self.wait_finished(finished)
        self.assertEqual(self.files, [])
        self.stop()
        self.start()
        answer = self.call("tasks/get", {"taskId": finished})
        self.assertIn("error", answer)
        self.assertNotIn("result", answer)

    def test_switching_it_off_deletes_the_files_of_an_earlier_run(self):
        self.stop()
        self.config.write_text(self.config.read_text().replace("tasks_over_restart = false", "tasks_over_restart = true"))
        self.start()
        finished = self.submit(report_type="no_such_report", hostgroupid="1")
        self.wait_finished(finished)
        self.assertEqual(len(self.files), 1)
        self.stop()
        self.config.write_text(self.config.read_text().replace("tasks_over_restart = true", "tasks_over_restart = false"))
        self.start()
        self.assertFalse((self.dir / "state" / "tasks").exists())
        self.assertIn("error", self.call("tasks/get", {"taskId": finished}))


if __name__ == "__main__":
    unittest.main()
