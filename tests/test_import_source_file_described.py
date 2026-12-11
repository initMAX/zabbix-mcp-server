"""configuration_import / configuration_importcompare: 'source_file' is described.

_build_zabbix_params reads 'source_file' (a file under [server]
allowed_import_dirs) in place of 'source' since v1.8, but neither the tool
description nor the schema of 'params' named it: the description said
'source' is required. An operator who set allowed_import_dirs had a feature
no model could find; only README's config table mentions the key.
"""

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from zabbix_mcp.client import ClientManager  # noqa: E402
from zabbix_mcp.config import AppConfig, ServerConfig, ZabbixServerConfig  # noqa: E402
from zabbix_mcp.server import ZabbixMCPServer, _register_tools  # noqa: E402


def _tools():
    cfg = AppConfig(server=ServerConfig(timezone="UTC"),
                    zabbix_servers={"t": ZabbixServerConfig(name="t", url="http://localhost", api_token="x",
                                                            read_only=False)})
    mcp = ZabbixMCPServer(name="test")
    _register_tools(mcp, ClientManager(cfg))
    return {t.name: t for t in mcp._tool_manager.list_tools()}


TOOLS = _tools()


def _what_the_model_reads(name: str) -> str:
    tool = TOOLS[name]
    schema = tool.parameters["properties"]["params"]
    return (tool.description or "") + " " + str(schema.get("description", ""))


class TestSourceFileIsDescribed(unittest.TestCase):
    def test_import_names_source_file_and_its_switch(self):
        text = _what_the_model_reads("configuration_import")
        self.assertIn("source_file", text)
        self.assertIn("allowed_import_dirs", text)

    def test_importcompare_names_source_file(self):
        self.assertIn("source_file", _what_the_model_reads("configuration_importcompare"))


if __name__ == "__main__":
    unittest.main()
