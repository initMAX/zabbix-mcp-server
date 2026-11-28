#
# Zabbix MCP Server
# Copyright (C) 2026 initMAX s.r.o.
#
# This program is free software: you can redistribute it and/or modify it under
# the terms of the GNU Affero General Public License as published by the Free
# Software Foundation, version 3.
#

"""``source_file`` import on a platform without O_NOFOLLOW / O_NONBLOCK.

Windows has neither constant, so the open raised AttributeError instead of
reading the file (found in the ggeorge-git fork, Gaven George).
"""

import errno
import os
import tempfile
import unittest
from pathlib import Path

from zabbix_mcp.server import _resolve_source_file

_MISSING = object()


class TestWithoutPosixOpenFlags(unittest.TestCase):

    def setUp(self):
        self._saved = {}
        for module, name in ((os, "O_NOFOLLOW"), (os, "O_NONBLOCK"), (errno, "ELOOP")):
            self._saved[(module, name)] = getattr(module, name, _MISSING)
            if hasattr(module, name):
                delattr(module, name)
        self.dir = tempfile.TemporaryDirectory()
        self.root = Path(self.dir.name).resolve()

    def tearDown(self):
        for (module, name), value in self._saved.items():
            if value is not _MISSING:
                setattr(module, name, value)
        self.dir.cleanup()

    def test_a_regular_file_is_read(self):
        target = self.root / "template.yaml"
        target.write_text("zabbix_export: {}\n")
        result = _resolve_source_file(
            {"source_file": str(target), "format": "yaml"}, allowed_import_dirs=[str(self.root)])
        self.assertEqual(result["source"], "zabbix_export: {}\n")

    def test_a_missing_file_is_a_clean_error(self):
        with self.assertRaises(ValueError):
            _resolve_source_file(
                {"source_file": str(self.root / "nope.yaml"), "format": "yaml"},
                allowed_import_dirs=[str(self.root)])


if __name__ == "__main__":
    unittest.main()
