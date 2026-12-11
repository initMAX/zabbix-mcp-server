#
# Zabbix MCP Server
# Copyright (C) 2026 initMAX s.r.o.
#
# This program is free software: you can redistribute it and/or modify it under
# the terms of the GNU Affero General Public License as published by the Free
# Software Foundation, version 3.
#

"""A [tokens.*] entry whose token_hash is not a string (0x1234, 1234, true).

It passes load_config and --check-config. Before: TokenStore.load_from_config
raised on it, so at start no token was loaded and the server accepted
unauthenticated connections; a reload reported "Applied: MCP tokens" and kept
the previous tokens, a revoked one included. Now only that entry is skipped.
"""

from __future__ import annotations

import hashlib
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from zabbix_mcp.token_store import TokenStore  # noqa: E402


def _h(value: str) -> str:
    return "sha256:" + hashlib.sha256(value.encode()).hexdigest()


class TestTokenStore(unittest.TestCase):

    def test_bad_entry_does_not_drop_the_others(self):
        store = TokenStore()
        store.load_from_config({"good": {"name": "Good", "token_hash": _h("good-secret")},
                                "bad": {"name": "Bad", "token_hash": 0x1234}})
        self.assertEqual(store.token_count, 1)
        self.assertIsNotNone(store.verify("good-secret"))

    def test_revocation_applies_next_to_a_bad_entry(self):
        store = TokenStore()
        store.load_from_config({"leaked": {"name": "Leaked", "token_hash": _h("leaked-secret")}})
        self.assertIsNotNone(store.verify("leaked-secret"))
        store.load_from_config({"leaked": {"name": "Leaked", "token_hash": _h("leaked-secret"), "is_active": False},
                                "new": {"name": "New", "token_hash": 0x1234}})
        self.assertIsNone(store.verify("leaked-secret"))

    def test_other_non_string_values(self):
        store = TokenStore()
        store.load_from_config({"a": {"token_hash": 1234}, "b": {"token_hash": True},
                                "c": {"token_hash": ["x"]}, "ok": {"token_hash": _h("s")}})
        self.assertEqual(store.token_count, 1)


class TestServerStaysAuthenticated(unittest.TestCase):
    """The real server process with one good and one bad token entry."""

    @classmethod
    def setUpClass(cls):
        from fake_zabbix import FakeZabbix
        from test_reload_e2e import TOKEN_ALL, _Server, _token_section, _zabbix_section
        cls.token = TOKEN_ALL
        cls.zabbix = FakeZabbix()
        cls.server = _Server(_zabbix_section("prod", cls.zabbix.url) + _token_section("all", TOKEN_ALL)
                             + '\n[tokens.bad]\nname = "bad"\ntoken_hash = 0x1234\n')

    @classmethod
    def tearDownClass(cls):
        cls.server.stop()
        cls.zabbix.stop()

    def test_a_request_without_a_token_is_refused(self):
        status, body, _h = self.server.get("/health/ready", None)
        self.assertEqual(status, 401, body)

    def test_the_good_token_works(self):
        status, _body = self.server.health("/health", self.token)
        self.assertEqual(status, 200)


if __name__ == "__main__":
    unittest.main()
