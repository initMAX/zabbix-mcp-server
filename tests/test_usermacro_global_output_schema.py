#
# Zabbix MCP Server
# Copyright (C) 2026 initMAX s.r.o.
#
# This program is free software: you can redistribute it and/or modify it under
# the terms of the GNU Affero General Public License as published by the Free
# Software Foundation, version 3.
#
# This program is distributed in the hope that it will be useful, but WITHOUT
# ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or FITNESS
# FOR A PARTICULAR PURPOSE. See the GNU Affero General Public License for more
# details.
#
# You should have received a copy of the GNU Affero General Public License
# along with this program. If not, see <https://www.gnu.org/licenses/>.
#

"""usermacro_get with globalmacro: the schema offers the global macro properties.

With ``globalmacro`` Zabbix returns global macros (``globalmacroid``, no
``hostid``); the handler checks ``output`` against the global macro object
and its own default is ``globalmacroid, macro, value``. The ``output`` enum
listed only the host macro properties, so a client that holds the model to
the schema could not send ``output: ["globalmacroid", "macro"]``, and a
model picking from the enum got ``hostmacroid``, which the handler refuses.
"""

import sys
import unittest

sys.path.insert(0, "src")

import jsonschema  # noqa: E402
from mcp.server.mcpserver import MCPServer  # noqa: E402

from zabbix_mcp.api.contracts import GetParamError, validate_get_params  # noqa: E402
from zabbix_mcp.client import ClientManager  # noqa: E402
from zabbix_mcp.config import AppConfig, ServerConfig, ZabbixServerConfig  # noqa: E402
from zabbix_mcp.server import _register_tools  # noqa: E402


def _tools():
    cfg = AppConfig(server=ServerConfig(timezone="UTC"),
                    zabbix_servers={"t": ZabbixServerConfig(name="t", url="http://localhost", api_token="x")})
    mcp = MCPServer(name="test")
    _register_tools(mcp, ClientManager(cfg))
    return {t.name: t for t in mcp._tool_manager.list_tools()}


TOOLS = _tools()


def _schema_takes(args):
    try:
        jsonschema.Draft202012Validator(TOOLS["usermacro_get"].parameters).validate(args)
        return True
    except jsonschema.ValidationError:
        return False


class TestGlobalMacroOutput(unittest.TestCase):
    def test_the_schema_takes_what_the_handler_takes(self):
        args = {"globalmacro": True, "output": ["globalmacroid", "macro", "value"]}
        validate_get_params("usermacro.get", {k: v for k, v in args.items()}, "7.0.0")
        self.assertTrue(_schema_takes(args))

    def test_host_macro_output_is_still_offered(self):
        self.assertTrue(_schema_takes({"output": ["hostmacroid", "hostid", "macro"]}))

    def test_the_handler_still_checks_the_object_by_globalmacro(self):
        with self.assertRaises(GetParamError):
            validate_get_params("usermacro.get", {"output": ["globalmacroid"]}, "7.0.0")
        with self.assertRaises(GetParamError):
            validate_get_params("usermacro.get", {"globalmacro": True, "output": ["hostid"]}, "7.0.0")


if __name__ == "__main__":
    unittest.main()
