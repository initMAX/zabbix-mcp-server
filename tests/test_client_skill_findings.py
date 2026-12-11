"""What a live run of the client-side skills against the server found.

Each class is one finding: the tool answered, and the answer could not be
used the way its description said.
"""
from __future__ import annotations

import asyncio
import json
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from mcp.server.mcpserver import MCPServer  # noqa: E402

from zabbix_mcp.client import ClientManager  # noqa: E402
from zabbix_mcp.config import AppConfig, ServerConfig, ZabbixServerConfig  # noqa: E402
from zabbix_mcp.server import _register_tools  # noqa: E402


def _text(result) -> str:
    return "\n".join(c.text for c in result.content if hasattr(c, "text"))


def _body(result) -> dict:
    """The JSON of an answer, without the first line that names the time zone."""
    text = _text(result)
    return json.loads(text[text.index("{"):])


class TestHealthCheckNamesItsServers(unittest.TestCase):
    """The entries were server_1, server_2: nothing said which configured
    server each one is, so the answer could not be used for `server`."""

    def setUp(self):
        cfg = AppConfig(server=ServerConfig(timezone="UTC"), zabbix_servers={
            "production": ZabbixServerConfig(name="production", url="http://localhost", api_token="x"),
            "lab": ZabbixServerConfig(name="lab", url="http://localhost", api_token="x"),
        })
        self.mgr = ClientManager(cfg)
        self.mcp = MCPServer(name="test")
        _register_tools(self.mcp, self.mgr)

    def test_an_entry_carries_the_configured_name(self):
        with patch.object(self.mgr, "check_connection", return_value={}), \
                patch.object(self.mgr, "get_version", return_value="7.0.5"), \
                patch.object(self.mgr, "get_zabbix_timezone", return_value="UTC"):
            servers = _body(asyncio.run(self.mcp.call_tool("health_check", {})))["zabbix_servers"]
        self.assertEqual(list(servers), ["server_1", "server_2"], "the keys stay as they were")
        self.assertEqual([entry["name"] for entry in servers.values()], ["production", "lab"])

    def test_a_server_that_does_not_answer_is_named_too(self):
        with patch.object(self.mgr, "check_connection", side_effect=ConnectionError("down")):
            servers = _body(asyncio.run(self.mcp.call_tool("health_check", {})))["zabbix_servers"]
        self.assertEqual(servers["server_2"], {"name": "lab", "status": "error"})


if __name__ == "__main__":
    unittest.main()
