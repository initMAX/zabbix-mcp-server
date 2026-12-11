#
# Zabbix MCP Server
# Copyright (C) 2026 initMAX s.r.o.
# Licensed under the GNU Affero General Public License v3.
# See LICENSE for details.
#

"""graph_create / graphprototype_create name the color every graph item needs.

Zabbix answers 'No "color" given for graph.' to gitems of an itemid alone,
which is all the descriptions asked for.
"""

from __future__ import annotations

import unittest

from zabbix_mcp.api import ALL_METHODS


class TestGraphCreateDescribed(unittest.TestCase):
    def test_color_is_named_with_an_example(self):
        by_name = {m.tool_name: m for m in ALL_METHODS}
        for tool in ("graph_create", "graphprototype_create"):
            with self.subTest(tool):
                description = by_name[tool].description
                self.assertIn("'color'", description)
                self.assertIn("'gitems': [{'itemid': '<id>', 'color': '1A7C11'}]", description)


if __name__ == "__main__":
    unittest.main()
