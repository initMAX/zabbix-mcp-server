#
# Zabbix MCP Server
# Copyright (C) 2026 initMAX s.r.o.
#
# This program is free software: you can redistribute it and/or modify it under
# the terms of the GNU Affero General Public License as published by the Free
# Software Foundation, version 3.
#

"""The oldest Python the project supports is 3.10 (Ubuntu 22.04, RHEL 9 with
the 3.10+ packages). v1.45 almost shipped a server that did not start there:
``import tomllib`` (3.11+) in a module that is imported at start.

The whole suite on a 3.10 interpreter is the real check; these two keep the
two ways it went wrong from coming back on a developer's newer Python.
"""

from __future__ import annotations

import ast
import re
import unittest
from pathlib import Path

SRC = Path(__file__).resolve().parents[1] / "src" / "zabbix_mcp"

#: where the 3.10 fallback (tomli) is spelled out
_TOML_FALLBACK = {"config.py", "admin/auth.py"}
#: stdlib modules that do not exist on Python 3.10
_NEWER_MODULES = ("tomllib",)


class TestPython310(unittest.TestCase):

    def test_every_module_is_python_3_10_syntax(self):
        for path in sorted(SRC.rglob("*.py")):
            with self.subTest(path=str(path.relative_to(SRC))):
                ast.parse(path.read_text(encoding="utf-8"), feature_version=(3, 10))

    def test_no_import_of_a_module_python_3_10_does_not_have(self):
        offenders = []
        for path in sorted(SRC.rglob("*.py")):
            rel = str(path.relative_to(SRC))
            if rel in _TOML_FALLBACK:
                continue
            for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
                for module in _NEWER_MODULES:
                    if re.match(rf"\s*(import {module}\b|from {module} import)", line):
                        offenders.append(f"{rel}:{number}: {line.strip()}")
        self.assertEqual(offenders, [], "use: from zabbix_mcp.config import tomllib")

    def test_the_fallback_is_what_config_exports(self):
        from zabbix_mcp import config
        self.assertTrue(hasattr(config.tomllib, "load"))
        self.assertTrue(hasattr(config.tomllib, "loads"))


if __name__ == "__main__":
    unittest.main()
