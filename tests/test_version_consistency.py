"""One version number, written in five places: they have to agree.

v1.46 was nearly cut with ``__version__`` still at 1.45 (the portal footer,
``/health`` and the update check read that one); nothing noticed.
"""

from __future__ import annotations

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def _find(path: str, pattern: str) -> str:
    match = re.search(pattern, (ROOT / path).read_text(encoding="utf-8"), re.M)
    assert match, f"{path}: no match for {pattern}"
    return match.group(1)


class TestVersion(unittest.TestCase):

    def test_every_place_that_states_the_version_agrees_with_pyproject(self):
        version = _find("pyproject.toml", r'^version = "([^"]+)"')
        self.assertEqual(_find("src/zabbix_mcp/__init__.py", r'^__version__ = "([^"]+)"'), version)
        self.assertEqual(_find("Dockerfile", r'org\.opencontainers\.image\.version="([^"]+)"'), version)
        self.assertEqual(_find("SECURITY.md", r"^\| ([0-9.]+) \(latest\) \|"), version)
        self.assertEqual(_find("CHANGELOG.md", r"^## v([0-9.]+) - "), version, "the newest changelog entry")


if __name__ == "__main__":
    unittest.main()
