#
# Zabbix MCP Server
# Copyright (C) 2026 initMAX s.r.o.
# Licensed under the GNU Affero General Public License v3.
# See LICENSE for details.
#

"""An entry of ``tools`` / ``disabled_tools`` that selects nothing.

The filter goes by group and by tool prefix. ``disabled_tools =
["host_delete", "zabbix_raw_api"]`` named neither: both tools stayed in the
catalog, ``--check-config`` said the file is valid and the start line listed
the entries as disabled. The loader says so now, and an entry with a stray
space means what it says.
"""

from __future__ import annotations

import logging
import os
import tempfile
import unittest

from zabbix_mcp.api import ALL_METHODS
from zabbix_mcp.config import TOOL_GROUPS, load_config, unknown_tool_entries

SRV = '[zabbix.lab]\nurl = "http://zabbix.example.com"\napi_token = "tok"\n'


def _load(server_lines: str):
    with tempfile.NamedTemporaryFile("w", suffix=".toml", delete=False) as f:
        f.write("[server]\n" + server_lines + "\n" + SRV)
    try:
        return load_config(f.name)
    finally:
        os.unlink(f.name)


class TestUnknownEntryIsSaid(unittest.TestCase):

    def test_whole_tool_name_in_the_denylist(self):
        with self.assertLogs("zabbix_mcp.config", level="WARNING") as logs:
            cfg = _load('disabled_tools = ["host_delete", "users"]')
        text = "\n".join(logs.output)
        self.assertIn("disabled_tools", text)
        self.assertIn("'host_delete'", text)
        self.assertIn("nothing is switched off", text)
        self.assertNotIn("'users'", text)
        self.assertIn("user", cfg.server.disabled_tools)       # the good entry still works

    def test_typo_in_the_denylist(self):
        with self.assertLogs("zabbix_mcp.config", level="WARNING") as logs:
            _load('disabled_tools = ["zabbix_raw_api", "administraton"]')
        text = "\n".join(logs.output)
        self.assertIn("'zabbix_raw_api'", text)
        self.assertIn("'administraton'", text)

    def test_typo_in_the_allowlist(self):
        with self.assertLogs("zabbix_mcp.config", level="WARNING") as logs:
            _load('tools = ["monitorng"]')
        self.assertIn("no tool is registered", "\n".join(logs.output))

    def test_known_entries_are_silent(self):
        logger = logging.getLogger("zabbix_mcp.config")
        with self.assertNoLogs(logger, level="WARNING"):
            _load('tools = ["monitoring", "Template", "graph_render"]\n'
                  'disabled_tools = ["script", "extensions", "zabbix_raw_api_call"]')

    def test_entry_with_a_space_means_what_it_says(self):
        logger = logging.getLogger("zabbix_mcp.config")
        with self.assertNoLogs(logger, level="WARNING"):
            cfg = _load('tools = ["monitoring "]\ndisabled_tools = [" users", "script "]')
        self.assertIn("host", cfg.server.tools)
        self.assertIn("user", cfg.server.disabled_tools)
        self.assertIn("script", cfg.server.disabled_tools)


class TestKnownSetIsTheCatalog(unittest.TestCase):
    """The warning must never name an entry that does select a tool."""

    def test_every_api_prefix_is_known(self):
        prefixes = {m.tool_name.rsplit("_", 1)[0] for m in ALL_METHODS}
        self.assertEqual(unknown_tool_entries(sorted(prefixes)), [])

    def test_every_group_and_member_is_known(self):
        entries = list(TOOL_GROUPS) + [p for g in TOOL_GROUPS.values() for p in g]
        self.assertEqual(unknown_tool_entries(entries), [])

    def test_every_extension_tool_is_known(self):
        import re
        from pathlib import Path
        import zabbix_mcp.server as server
        names = set(re.findall(r'_ext_allowed\("([a-z_]+)"\)', Path(server.__file__).read_text()))
        self.assertGreaterEqual(len(names), 14)
        self.assertEqual(unknown_tool_entries(sorted(names)), [])

    def test_the_entry_decides_registration(self):
        """What the warning says is what _register_tools does: the entry removes nothing."""
        cfg = _load('disabled_tools = ["host_delete"]')
        prefixes = {m.tool_name.rsplit("_", 1)[0] for m in ALL_METHODS}
        self.assertFalse(prefixes & set(cfg.server.disabled_tools))


if __name__ == "__main__":
    unittest.main()
