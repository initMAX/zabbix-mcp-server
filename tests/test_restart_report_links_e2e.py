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

"""Report links on a running server: generate a report, stop the process,
start it again, and open the link that was handed out before.

A real server process over a data directory that outlives it, and a fake
Zabbix. Only the renderer is replaced (the PDF libraries are an optional
extra and are not what is tested): ``report_generate``, the store, the
``/reports/<id>.pdf`` route and the ``zabbix://reports/<id>`` resource are
the server's own.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import signal
import stat
import subprocess
import sys
import time
import unittest
from pathlib import Path

sys.path.insert(0, os.path.dirname(__file__))

from fake_zabbix import FakeZabbix  # noqa: E402
from test_reload_e2e import SRC, TOKEN_ALL, _Server, _token_section, _zabbix_section  # noqa: E402
from test_user_token_e2e import _post, _session, _tool  # noqa: E402

PDF = b"%PDF-1.7 a report of the restart test " + b"r" * 5000

_LAUNCH = f"""
import zabbix_mcp.reporting.engine as engine
from zabbix_mcp.reporting import data_fetcher


class Renderer:
    def __init__(self, logo_path=None, company_name="", subtitle=""):
        self.logo_path, self.company_name, self.subtitle = logo_path, company_name, subtitle
        self.custom_templates = []

    def load_custom_templates(self, templates):
        pass

    def reload_custom_templates(self, templates):
        pass

    def generate_report(self, report_type, data, template=None, **options):
        return {PDF!r}


engine.REPORTING_AVAILABLE = True
engine.ReportEngine = Renderer
data_fetcher.fetch_availability_data = lambda *args, **options: {{}}
from zabbix_mcp.cli import main
main()
"""


class _ReportServer(_Server):
    """The server of the reload tests with a renderer that needs no PDF
    libraries, and with its data in a directory of its own."""

    def _start(self) -> None:
        self.data = self.dir / "data"
        self.data.mkdir(exist_ok=True)
        self.proc = subprocess.Popen(
            [sys.executable, "-c", _LAUNCH, "--config", str(self.cfg)],
            cwd=str(self.dir), stdout=self._log, stderr=subprocess.STDOUT,
            env=dict(os.environ, PYTHONPATH=SRC, PYTHONUNBUFFERED="1", ZABBIX_MCP_DATA_DIR=str(self.data)),
        )
        deadline = time.time() + 40
        while True:
            try:
                if self.get("/health")[0] == 200:
                    break
            except Exception:
                pass  # not listening yet: poll again until the deadline below
            if self.proc.poll() is not None or time.time() > deadline:
                text = self.log()
                self.stop()
                raise RuntimeError(f"server did not start:\n{text[-3000:]}")
            time.sleep(0.2)

    def halt(self, how: int = signal.SIGTERM) -> None:
        self.proc.send_signal(how)
        self.proc.wait(timeout=30)

    def start(self) -> None:
        self._start()


class _Case(unittest.TestCase):
    REPORTING = ""

    def setUp(self):
        self.zabbix = FakeZabbix()
        self.addCleanup(self.zabbix.stop)
        self.server = _ReportServer(
            _zabbix_section("main", self.zabbix.url) + f"\n[reporting]\n{self.REPORTING}\n"
            + _token_section("all", TOKEN_ALL))
        self.addCleanup(self.server.stop)
        self.reports = self.server.data / "state" / "reports"

    def generate(self) -> str:
        """A report behind a link, as a client asks for one; the id of the link."""
        is_error, text = _tool(self.server, _session(self.server), "report_generate",
                               {"report_type": "availability", "hostgroupid": "42"})
        self.assertFalse(is_error, text)
        uri = json.loads(text[text.index("{"):])["report_uri"]
        self.assertTrue(uri.startswith("zabbix://reports/"), uri)
        return uri[len("zabbix://reports/"):]

    def download(self, report_id: str) -> tuple[int, bytes, dict]:
        """What a browser gets at the link: no token."""
        return self.server.get(f"/reports/{report_id}.pdf")

    def resource(self, report_id: str) -> tuple[bool, bytes]:
        """(refused, the PDF) of ``resources/read`` in a new session."""
        status, _headers, body = _post(
            self.server, {"jsonrpc": "2.0", "id": 9, "method": "resources/read",
                          "params": {"uri": f"zabbix://reports/{report_id}"}},
            session=_session(self.server))
        self.assertEqual(status, 200, body)
        for line in body.splitlines():
            if line.startswith("data: "):
                body = line[6:]
        answer = json.loads(body)
        if "error" in answer:
            return True, b""
        return False, base64.b64decode(answer["result"]["contents"][0]["blob"])

    def files(self) -> list[str]:
        return sorted(os.listdir(self.reports)) if self.reports.is_dir() else []


class TestAReportLinkOutlivesARestartOfTheServer(_Case):

    def test_after_an_orderly_stop_and_after_a_kill(self):
        rid = self.generate()
        status, body, headers = self.download(rid)
        self.assertEqual((status, body), (200, PDF))
        self.assertEqual(self.resource(rid), (False, PDF))

        name = hashlib.sha256(rid.encode()).hexdigest() + ".report"
        self.assertEqual(self.files(), [name], "one file, named by the digest of the id")
        self.assertEqual(stat.S_IMODE(os.stat(self.reports / name).st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(os.stat(self.reports).st_mode), 0o700)
        self.assertNotIn(rid.encode(), (self.reports / name).read_bytes())

        for how in (signal.SIGTERM, signal.SIGKILL):
            with self.subTest(signal.Signals(how).name):
                self.server.halt(how)
                self.server.start()
                status, body, after = self.download(rid)
                self.assertEqual((status, body), (200, PDF), "the link of before the restart opens")
                self.assertEqual(after.get("content-disposition"), headers.get("content-disposition"))
                self.assertEqual(after.get("cache-control"), "no-store, private")
                self.assertEqual(self.resource(rid), (False, PDF))
        self.assertIn("1 report(s) kept over the restart", self.server.log())
        self.assertNotIn(rid, self.server.log(), "the id is the credential of the link")
        self.assertEqual(self.download("0" * 32)[0], 404)
        self.assertEqual(self.download(name[:-len(".report")])[0], 404, "the name of the file is not a link")

    def test_a_link_whose_lifetime_ended_while_the_server_was_down_is_gone(self):
        rid, kept = self.generate(), self.generate()
        self.server.halt()
        # the first report as if it had been stored two hours ago, with the lifetime of one hour
        path = self.reports / (hashlib.sha256(rid.encode()).hexdigest() + ".report")
        line, body = path.read_bytes().split(b"\n", 1)
        head = json.loads(line)
        head["created"] -= 7200
        head["expires"] -= 7200
        path.write_bytes(json.dumps(head).encode() + b"\n" + body)
        self.server.start()
        self.assertEqual(self.download(rid)[0], 404)
        self.assertEqual(self.resource(rid)[0], True)
        self.assertFalse(path.exists(), "the expired file is deleted at the start")
        self.assertEqual(self.download(kept)[0], 200)

    def test_a_damaged_file_does_not_stop_the_server_and_its_link_is_gone(self):
        rid, kept = self.generate(), self.generate()
        self.server.halt()
        path = self.reports / (hashlib.sha256(rid.encode()).hexdigest() + ".report")
        path.write_bytes(path.read_bytes()[:-100])
        self.server.start()
        self.assertEqual(self.download(rid)[0], 404)
        self.assertEqual(self.download(kept)[:2], (200, PDF))
        self.assertIn("1 file(s)", self.server.log())
        self.assertFalse(path.exists())

    def test_switched_off_at_a_reload_and_on_again(self):
        rid = self.generate()
        self.server.edit("[reporting]\n", "[reporting]\nlinks_over_restart = false\n")
        self.server.reload()
        self.assertEqual(self.files(), [], "the files are removed when it is switched off")
        self.assertEqual(self.download(rid)[:2], (200, PDF), "the link works until the process ends")
        self.server.edit("links_over_restart = false", "links_over_restart = true")
        self.server.reload()
        self.assertEqual(len(self.files()), 1)
        self.server.halt()
        self.server.start()
        self.assertEqual(self.download(rid)[:2], (200, PDF))


class TestSwitchedOffARestartEndsEveryLink(_Case):
    REPORTING = "links_over_restart = false"

    def test_as_before_and_without_a_file(self):
        rid = self.generate()
        self.assertEqual(self.download(rid)[:2], (200, PDF))
        self.assertEqual(self.files(), [])
        self.server.halt()
        self.server.start()
        self.assertEqual(self.download(rid)[0], 404)
        self.assertEqual(self.resource(rid)[0], True)

    def test_switching_it_off_deletes_the_files_of_an_earlier_run(self):
        self.server.edit("links_over_restart = false", "links_over_restart = true")
        self.server.halt()
        self.server.start()
        rid = self.generate()
        self.assertEqual(len(self.files()), 1)
        self.server.edit("links_over_restart = true", "links_over_restart = false")
        self.server.halt()
        self.server.start()
        self.assertEqual(self.files(), [])
        self.assertEqual(self.download(rid)[0], 404)


if __name__ == "__main__":
    unittest.main()
