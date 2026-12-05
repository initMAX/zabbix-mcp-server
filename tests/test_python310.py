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


class TestGlobalBeforeUse(unittest.TestCase):
    """``global X`` after X is used or assigned in the same function is a SyntaxError
    on Python 3.10 - 3.12 and accepted by newer ones. The unit run here is on a
    newer Python, so this is checked on the syntax tree. v1.46 nearly shipped
    such a function in the audit writer: the server would not have started on
    Ubuntu 22.04."""

    def test_no_function_declares_a_global_after_touching_the_name(self):
        import ast
        from pathlib import Path
        root = Path(__file__).resolve().parent.parent / "src" / "zabbix_mcp"
        offenders = []
        for path in sorted(root.rglob("*.py")):
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
            for func in ast.walk(tree):
                if not isinstance(func, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    continue
                def own(node):
                    """The nodes of this function's own scope (nested functions and classes are scopes of their own)."""
                    for child in ast.iter_child_nodes(node):
                        if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda, ast.ClassDef)):
                            continue
                        yield child
                        yield from own(child)
                nodes = list(own(func))
                declared = {}
                for node in nodes:
                    if isinstance(node, (ast.Global, ast.Nonlocal)):
                        for name in node.names:
                            declared.setdefault(name, node)
                if not declared:
                    continue
                # Python <= 3.12 walks a try statement as body, else, handlers,
                # finally - not in source order - so "earlier line" is not the
                # rule. The rule checked: within this function, the name occurs
                # only AFTER the declaration and in the same block as it (the
                # statements that follow it in the list it stands in).
                for name, decl in declared.items():
                    allowed: set[int] = set()
                    for holder in [func] + nodes:
                        for field in ("body", "orelse", "finalbody"):
                            block = getattr(holder, field, None)
                            if isinstance(block, list) and decl in block:
                                for stmt in block[block.index(decl) + 1:]:
                                    allowed.update(id(n) for n in ast.walk(stmt))
                    for node in nodes:
                        if isinstance(node, ast.Name) and node.id == name and id(node) not in allowed:
                            offenders.append(f"{path.relative_to(root)}:{node.lineno} {name} is used outside the "
                                             f"statements that follow its global/nonlocal declaration (line {decl.lineno})")
        self.assertEqual(offenders, [])
