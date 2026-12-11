#
# Zabbix MCP Server
# Copyright (C) 2026 initMAX s.r.o.
#
# This program is free software: you can redistribute it and/or modify it under
# the terms of the GNU Affero General Public License as published by the Free
# Software Foundation, version 3.
#

"""Request statistics (issue #116): a token keeps its name and its own row.

The name of a token is what the operator typed, diacritics included, and two
token ids from config.toml that differ in one character are two tokens. Only
what cannot be stored is removed: control characters and "|", the separator
of a bucket key.
"""

from __future__ import annotations

import time
import unittest
from types import SimpleNamespace

from zabbix_mcp.usage import UsageStats, caller_of, clean_id


def _record(stats: UsageStats, token_id: str, name: str, now: float) -> None:
    stats.record(*caller_of(SimpleNamespace(id=token_id, name=name)), "host_get", True, 0.01, now=now)


class TestTokenNames(unittest.TestCase):

    def setUp(self):
        self.now = time.time()
        self.stats = UsageStats(None)

    def by_caller(self):
        sm = self.stats.summary(self.now - 3600, self.now + 1)
        return {e["caller"]: (e["label"], e["calls"]) for e in sm["by_caller"]}

    def test_name_with_diacritics_is_kept(self):
        _record(self.stats, "prehled", "Přehled Tomáš", self.now)
        self.assertEqual(self.by_caller(), {"prehled": ("Přehled Tomáš", 1)})

    def test_two_ids_that_differ_in_one_character_stay_two(self):
        _record(self.stats, "ci+prod", "CI produkce", self.now)
        _record(self.stats, "ci#prod", "CI jiný", self.now)
        self.assertEqual(self.by_caller(), {"ci+prod": ("CI produkce", 1), "ci#prod": ("CI jiný", 1)})

    def test_token_page_finds_its_calls(self):
        # admin/views/tokens.py token_detail asks for the token's own id
        _record(self.stats, "ci+prod", "CI produkce", self.now)
        for token_id in ("ci+prod", clean_id("ci+prod")):
            got = self.stats.summary(self.now - 30 * 86400, self.now + 1, caller=token_id)["total"]["calls"]
            self.assertEqual(got, 1, token_id)

    def test_separator_and_control_characters_are_removed(self):
        self.assertEqual(clean_id("a|b\nc\x00d"), "a_b_c_d")
        _record(self.stats, "a|b", "x\ny", self.now)
        self.assertEqual(self.by_caller(), {"a_b": ("x_y", 1)})

    def test_name_seen_again_does_not_rewrite_the_caller(self):
        _record(self.stats, "prehled", "Přehled Tomáš", self.now)
        self.stats._callers_dirty = False
        first = dict(self.stats._callers["prehled"])
        _record(self.stats, "prehled", "Přehled Tomáš", self.now + 5)
        self.assertEqual(self.stats._callers["prehled"]["label"], first["label"])
        self.assertEqual(self.stats._callers["prehled"]["last"], self.now + 5)

    def test_empty_stays_anonymous(self):
        self.assertEqual(clean_id(""), clean_id(None))


if __name__ == "__main__":
    unittest.main()
