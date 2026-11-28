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

"""configuration_import: what an export imported back under its old uuids does.

Measured on Zabbix 7.4: an export of a template, renamed and imported with
the old uuids and the description's own example rules (createMissing only),
answers ``true`` and creates nothing; with updateExisting it renames the
original. "already exists" is the answer to NEW uuids under the OLD name.
The description said the old uuids give "already exists" or update the
original, so a model that got ``true`` reported a copy that was never made.
"""

import sys
import unittest

sys.path.insert(0, "src")

from zabbix_mcp.api import ALL_METHODS  # noqa: E402

DESC = next(m for m in ALL_METHODS if m.tool_name == "configuration_import").description


class TestImportCopyDescription(unittest.TestCase):
    def test_the_silent_true_is_described(self):
        self.assertIn("answers true and creates nothing", DESC)

    def test_old_uuids_are_not_said_to_answer_already_exists(self):
        self.assertNotIn('with the old uuids the import answers "already exists"', DESC)

    def test_the_copy_is_checked_afterwards(self):
        self.assertIn("template_get", DESC)


if __name__ == "__main__":
    unittest.main()
