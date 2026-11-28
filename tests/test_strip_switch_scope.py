"""[server].strip_write_params = false turns off the measured write contract only.

The hand-written rules (an action's operation IDs and escalation fields, a
script's fields by type, a time period's fields by type, the select echoes of a
host, ...) run whatever the switch says. The switch was documented as "send
every payload as-is" in the README, config.example.toml and the admin portal,
which an operator turning it off to see Zabbix's own answer cannot rely on.
"""

import asyncio
import unittest
from pathlib import Path
from unittest.mock import patch

from mcp.server.mcpserver import MCPServer

from zabbix_mcp.client import ClientManager
from zabbix_mcp.config import AppConfig, ServerConfig, ZabbixServerConfig
from zabbix_mcp.server import _register_tools

ROOT = Path(__file__).resolve().parents[1]
DOCS = {
    "README.md": ROOT / "README.md",
    "config.example.toml": ROOT / "config.example.toml",
    "settings.html": ROOT / "src" / "zabbix_mcp" / "admin" / "templates" / "settings.html",
}


def _sent(tool: str, params: dict) -> dict:
    cfg = AppConfig(server=ServerConfig(timezone="UTC", strip_write_params=False),
                    zabbix_servers={"t": ZabbixServerConfig(name="t", url="http://localhost", api_token="x",
                                                            read_only=False)})
    mgr = ClientManager(cfg)
    mcp = MCPServer(name="off")
    _register_tools(mcp, mgr, strip_write=False)
    sent = []
    with patch.object(mgr, "call", side_effect=lambda s, m, p, *a, **k: sent.append((m, p)) or {"ids": ["1"]}), \
            patch.object(mgr, "get_version", return_value="7.4.14"):
        asyncio.run(mcp.call_tool(tool, {"params": params}))
    return [p for m, p in sent if not m.endswith(".get")][0]


class TestStripSwitchScope(unittest.TestCase):
    def test_hand_rules_run_with_the_switch_off(self):
        # what the documentation has to account for
        out = _sent("action_update", {"actionid": "3", "eventsource": "0",
                                      "operations": [{"operationid": "9", "operationtype": "0"}]})
        self.assertNotIn("operationid", out["operations"][0])
        out = _sent("script_update", {"scriptid": "4", "type": "0", "command": "x", "url": "http://a"})
        self.assertNotIn("url", out)
        # the measured contract is what the switch turns off
        out = _sent("item_update", {"itemid": "1", "templateid": "0"})
        self.assertEqual(out, {"itemid": "1", "templateid": "0"})

    @staticmethod
    def _switch_text(name: str, text: str) -> str:
        """The one place in each document that says what the switch does."""
        if name == "README.md":
            return next(line for line in text.splitlines() if "<code>strip_write_params</code></td>" in line)
        if name == "config.example.toml":
            end = text.index("# strip_write_params = true")
            return text[text.rindex("\n\n", 0, end):end]
        start = text.index("Strip Write Params")
        return text[start:text.index("Restart required", start)]

    def test_docs_do_not_promise_an_unchanged_payload(self):
        for name, path in DOCS.items():
            part = self._switch_text(name, path.read_text(encoding="utf-8"))
            with self.subTest(doc=name):
                self.assertNotIn("as-is", part)
                self.assertIn("hand-written", part)


if __name__ == "__main__":
    unittest.main()
