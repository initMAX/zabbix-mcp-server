#
# Zabbix MCP Server
# Copyright (C) 2026 initMAX s.r.o.
# Licensed under the GNU Affero General Public License v3.
# See LICENSE for details.
#

"""Tool calls are audited when the transport comes from the command line.

``[server]`` without a ``transport`` line means "stdio" in the config object;
a server started with ``--transport http`` serves HTTP all the same, and its
write calls belong in the audit log like those of any other HTTP server.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, os.path.dirname(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from test_reload_e2e import SRC, TOKEN_ALL, _Server, _token_section, _zabbix_section  # noqa: E402
from test_user_token_e2e import _fake, _session, _tool  # noqa: E402


class _CliTransportServer(_Server):
    """The same server, with the transport named only on the command line."""

    def _start(self) -> None:
        text = self.cfg.read_text()
        self.cfg.write_text(text.replace('transport = "http"\n', "", 1))
        popen = subprocess.Popen

        def with_flag(args, **kwargs):
            return popen(list(args) + ["--transport", "http"], **kwargs)

        subprocess.Popen = with_flag
        try:
            super()._start()
        finally:
            subprocess.Popen = popen


class TestAuditWithTransportFromTheCommandLine(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.dir = Path(tempfile.mkdtemp(prefix="zmcp-audit-cli-"))
        cls.audit = cls.dir / "audit.log"
        cls._env = os.environ.get("ZABBIX_MCP_AUDIT_LOG")
        os.environ["ZABBIX_MCP_AUDIT_LOG"] = str(cls.audit)
        cls.zabbix = _fake()
        cls.server = _CliTransportServer(
            _zabbix_section("main", cls.zabbix.url) + "read_only = false\n"
            + _token_section("all", TOKEN_ALL).replace("read_only = true", "read_only = false"))

    @classmethod
    def tearDownClass(cls):
        cls.server.stop()
        cls.zabbix.stop()
        if cls._env is None:
            os.environ.pop("ZABBIX_MCP_AUDIT_LOG", None)
        else:
            os.environ["ZABBIX_MCP_AUDIT_LOG"] = cls._env
        import shutil
        shutil.rmtree(cls.dir, ignore_errors=True)

    def test_the_config_has_no_transport_line(self):
        self.assertNotIn("transport =", self.server.cfg.read_text())

    def test_a_write_call_leaves_a_row(self):
        session = _session(self.server)
        _tool(self.server, session, "host_delete", {"server": "main", "ids": ["10084"]})
        rows = [json.loads(line) for line in self.audit.read_text().splitlines() if line.strip()] \
            if self.audit.exists() else []
        calls = [r for r in rows if r["action"] == "tool_call"]
        self.assertEqual([r["target_id"] for r in calls], ["host_delete"])


if __name__ == "__main__":
    unittest.main()
