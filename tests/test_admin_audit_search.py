#
# Zabbix MCP Server
# Copyright (C) 2026 initMAX s.r.o.
# Licensed under the GNU Affero General Public License v3.
# See LICENSE for details.
#

"""The audit log search finds text with diacritics.

The entries are stored with ``\\u`` escapes; the search has to look at the text.
"""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from zabbix_mcp.admin import audit_writer
from zabbix_mcp.admin.views import audit


class TestAuditSearch(unittest.TestCase):
    def test_search(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "audit.log"
            # the view reads the path from audit_writer at call time
            with patch.object(audit_writer, "AUDIT_LOG_PATH", path):
                audit_writer.write_audit("login_failure", user="Šárka")
                audit_writer.write_audit("login_failure", user="bob")
                for word, found in (("šárka", 1), ("bob", 1), ("login", 2), ("nobody", 0)):
                    with self.subTest(word=word):
                        self.assertEqual(audit._read_audit_entries(limit=10, search=word)[1], found)


if __name__ == "__main__":
    unittest.main()
