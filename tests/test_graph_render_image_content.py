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

"""``graph_render`` hands the picture over as MCP image content.

A base64 data URI inside the text of a tool result is text to a model: it
cannot look at it, and a chart of 20 kB costs 27 000 characters of context
(issue #121). The picture belongs into an ``image`` content block, which a
client passes to the model as a picture; the text next to it stays short.
``raw_json=true`` (programs, not models) keeps the JSON with the data URI.
"""

import asyncio
import base64
import json
import os
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, "src")

from mcp.server.mcpserver import MCPServer  # noqa: E402
from mcp.server.mcpserver.exceptions import ToolError  # noqa: E402

from zabbix_mcp.client import ClientManager  # noqa: E402
from zabbix_mcp.config import AppConfig, ServerConfig, ZabbixServerConfig  # noqa: E402
from zabbix_mcp.server import _register_tools  # noqa: E402

# the size of an ordinary Zabbix chart; the bytes behind the signature do not matter here
PNG = b"\x89PNG\r\n\x1a\n" + os.urandom(20000)


class _Answer:
    def __init__(self, body, content_type):
        self._body = body
        self.headers = {"Content-Type": content_type}

    def read(self):
        return self._body


class TestGraphRenderResult(unittest.TestCase):
    def setUp(self):
        cfg = AppConfig(server=ServerConfig(timezone="Europe/Prague"),
                        zabbix_servers={"t": ZabbixServerConfig(
                            name="t", url="https://zabbix.example", api_token="x", read_only=True)})
        self.mgr = ClientManager(cfg)
        self.mcp = MCPServer(name="test")
        _register_tools(self.mcp, self.mgr, config=cfg)

    def _call(self, args, body=PNG, content_type="image/png"):
        seen = []

        def fake_urlopen(req, *a, **k):
            seen.append(req.full_url)
            return _Answer(body, content_type)
        with patch("zabbix_mcp.api.extensions.urllib.request.urlopen", side_effect=fake_urlopen), \
                patch.object(self.mgr, "_get_client", return_value=object()), \
                patch.object(self.mgr, "call", return_value=[{"graphid": "42"}]), \
                patch.object(self.mgr, "get_version", return_value="7.0.0"), \
                patch("zabbix_mcp.server._STDIO_ALLOW_RAW_JSON", True):
            res = asyncio.run(self.mcp.call_tool("graph_render", args))
        return res, seen

    def test_picture_is_image_content_and_the_text_stays_short(self):
        res, seen = self._call({"graphid": "42", "period": "6h", "width": 900, "height": 300})
        self.assertFalse(res.is_error)
        self.assertIn("graphid=42", seen[0])
        images = [c for c in res.content if c.type == "image"]
        texts = [c for c in res.content if c.type == "text"]
        self.assertEqual(len(images), 1, "the picture has to be an image content block")
        self.assertEqual(images[0].mime_type, "image/png")
        self.assertEqual(base64.b64decode(images[0].data), PNG)
        text = "\n".join(c.text for c in texts)
        self.assertLess(len(text), 1000, "the base64 must not be repeated in the text")
        self.assertNotIn("base64,", text)
        self.assertTrue(text.startswith("[System:"), "the answer keeps its first line")
        summary = json.loads(text.split("\n", 1)[1])
        self.assertEqual(summary["graphid"], "42")
        self.assertEqual(summary["period"], "6h")
        self.assertEqual(summary["size_bytes"], len(PNG))
        self.assertEqual(summary["mime_type"], "image/png")

    def test_raw_json_keeps_the_data_uri_for_programs(self):
        res, _ = self._call({"graphid": "42", "raw_json": True})
        self.assertFalse(res.is_error)
        self.assertEqual([c.type for c in res.content], ["text"])
        answer = json.loads(res.content[0].text)
        self.assertEqual(set(answer), {"image", "graphid", "period"})
        self.assertEqual(answer["image"], "data:image/png;base64," + base64.b64encode(PNG).decode("ascii"))

    def test_an_error_is_still_a_tool_error(self):
        with self.assertRaises(ToolError) as ctx:
            self._call({"graphid": "42"}, body=b"<html>login</html>", content_type="text/html")
        self.assertIn("did not return an image", str(ctx.exception))
        with self.assertRaises(ToolError) as ctx:
            self._call({"graphid": "abc"})
        self.assertIn("graphid is required and must be numeric", str(ctx.exception))

    def test_description_says_what_comes_back(self):
        tool = self.mcp._tool_manager.get_tool("graph_render")
        self.assertIn("image content", tool.description)
        self.assertNotIn("data URI\n        that multimodal", tool.description)
        # no output schema: the answer is content blocks, not a structured object
        self.assertIsNone(getattr(tool, "output_schema", None))


if __name__ == "__main__":
    unittest.main()
