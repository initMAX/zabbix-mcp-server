#
# Zabbix MCP Server
# Copyright (C) 2026 initMAX s.r.o.
# Licensed under the GNU Affero General Public License v3.
# See LICENSE for details.
#

"""[server].stdio_allow_raw_json = true has to let raw_json through over stdio.

Until v1.44 the check imported ``config.get_config``, which never existed;
the ImportError took the fail-closed branch, so the opt-in was refused with
the message that tells the operator to set it. The end-to-end case starts
the real server over stdio (the gate runs before any Zabbix call, so the
Zabbix entry only has to parse).
"""

from __future__ import annotations

import asyncio
import os
import sys
import tempfile
import unittest
from pathlib import Path

from zabbix_mcp.token_store import current_token_info

SRC = str(Path(__file__).resolve().parents[1] / "src")

CONFIG = """
[server]
transport = "stdio"
{line}
[zabbix.lab]
url = "http://127.0.0.1:9"
api_token = "dummy"
skip_version_check = true
"""


class TestGate(unittest.TestCase):

    def setUp(self):
        import zabbix_mcp.server as server
        self.server = server
        self._saved = server._STDIO_ALLOW_RAW_JSON
        current_token_info.set(None)

    def tearDown(self):
        self.server._STDIO_ALLOW_RAW_JSON = self._saved

    def test_opt_in_allows(self):
        self.server._STDIO_ALLOW_RAW_JSON = True
        self.assertIsNone(self.server._check_raw_json_allowed(True))

    def test_default_denies(self):
        self.server._STDIO_ALLOW_RAW_JSON = False
        self.assertIn("stdio mode", self.server._check_raw_json_allowed(True))


async def _call(config_line: str) -> tuple[bool, str]:
    from mcp import ClientSession
    from mcp.client.stdio import StdioServerParameters, stdio_client
    with tempfile.TemporaryDirectory() as tmp:
        cfg = os.path.join(tmp, "config.toml")
        with open(cfg, "w") as f:
            f.write(CONFIG.format(line=config_line))
        params = StdioServerParameters(
            command=sys.executable, args=["-m", "zabbix_mcp", "--config", cfg],
            env={**os.environ, "PYTHONPATH": SRC}, cwd=tmp)
        async with stdio_client(params) as (r, w):
            async with ClientSession(r, w) as session:
                await session.initialize()
                res = await asyncio.wait_for(
                    session.call_tool("apiinfo_version", {"raw_json": True}), 60)
                return bool(res.is_error), res.content[0].text


class TestOverStdio(unittest.TestCase):

    def test_opt_in_reaches_zabbix(self):
        _, text = asyncio.run(_call("stdio_allow_raw_json = true"))
        # past the gate: the call goes to the (absent) Zabbix
        self.assertNotIn("not allowed in stdio mode", text)

    def test_without_opt_in_refused(self):
        is_error, text = asyncio.run(_call(""))
        self.assertTrue(is_error)
        self.assertIn("not allowed in stdio mode", text)

    def test_quoted_false_refused(self):
        is_error, text = asyncio.run(_call('stdio_allow_raw_json = "false"'))
        self.assertTrue(is_error)
        self.assertIn("not allowed in stdio mode", text)


if __name__ == "__main__":
    unittest.main()
