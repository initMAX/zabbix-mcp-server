"""Odd values in config.toml: what the portal shows and what the loader does.

1. The "disabled" badge of the Users list follows what the sign-in reads
   (``user_disabled``), not the raw value.
2. The edit page of a Zabbix server whose ``request_timeout`` is no number
   says what the file holds and offers the default, not 5.
3. ``inf`` for a whole number is a configuration error like any other value
   that is no number: one Zabbix server is skipped, the rest is loaded.
4. ``api_token`` without quotes skips that server, it does not stop the start.
"""

from __future__ import annotations

import html
import os
import re
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from test_portal_forms_1461 import _Case, _Form  # noqa: E402

from zabbix_mcp.config import ConfigError, load_config, user_disabled  # noqa: E402

_BADGE = ">disabled</span>"

_TWO = '''[server]
transport = "http"
[zabbix.a]
url = "http://a.example.com"
api_token = "t"
{a}[zabbix.b]
url = "http://b.example.com"
api_token = "t"
{rest}'''


def _load(text: str):
    with tempfile.TemporaryDirectory() as tmp:
        path = os.path.join(tmp, "config.toml")
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(text)
        return load_config(path)


# 1 ---------------------------------------------------------------------------

class TestTheDisabledBadgeFollowsTheSignIn(_Case):

    def badge(self, value: str) -> bool:
        stored = self.path.read_text()
        self.path.write_text(stored.replace('role = "operator"', f'role = "operator"\ndisabled = {value}'))
        try:
            self.assertEqual(user_disabled(self.doc()["admin"]["users"]["oper"]), value not in self.ENABLED)
            return _BADGE in self.client().get("/users").text
        finally:
            self.path.write_text(stored)

    ENABLED = ('"false"', '"no"', '"off"', '"0"', "0", "false")

    def test_no_badge_for_a_user_who_can_sign_in(self):
        for value in self.ENABLED:
            with self.subTest(disabled=value):
                self.assertFalse(self.badge(value))

    def test_a_badge_for_a_user_who_cannot(self):
        for value in ("true", '"true"', "1", '"yes"', '"maybe"', "2", '""', "[]"):
            with self.subTest(disabled=value):
                self.assertTrue(self.badge(value))

    def test_no_badge_without_the_option(self):
        self.assertNotIn(_BADGE, self.client().get("/users").text)


# 2 ---------------------------------------------------------------------------

class TestAServerTimeoutThatIsNoNumber(_Case):

    def page(self, line: str):
        self.path.write_text(self.path.read_text().replace(
            'api_token = "stored-zabbix-token"\n', f'api_token = "stored-zabbix-token"\n{line}\n'))
        response = self.client().get("/servers/a/edit")
        self.assertEqual(response.status_code, 200)
        notes = [html.unescape(re.sub(r"\s+", " ", re.sub("<[^>]+>", "", note))).strip()
                 for note in re.findall(r'<div class="form-hint" role="note"[^>]*>(.*?)</div>', response.text, re.S)]
        return _Form(response.text).value("request_timeout"), " ".join(notes)

    def test_the_page_says_what_the_file_holds_and_offers_the_default(self):
        for line, written in (('request_timeout = "five minutes"', '"five minutes"'),
                              ("request_timeout = [60]", "[60]"),
                              ('request_timeout = ""', '""'),
                              ("request_timeout = inf", "inf")):
            with self.subTest(line=line):
                stored = self.path.read_text()
                try:
                    field, note = self.page(line)
                finally:
                    self.path.write_text(stored)
                self.assertEqual(field, "300")
                self.assertIn(f"config.toml has {written} here", note)
                self.assertIn("not a whole number", note)
                self.assertIn("default 300", note)
                self.assertNotIn("changes it to 5", note)

    def test_a_number_is_shown_as_before(self):
        for line, shown, noted in (("request_timeout = 120", "120", False), ('request_timeout = "60"', "60", False),
                                   ("request_timeout = 1", "5", True), ("request_timeout = 7200", "3600", True)):
            with self.subTest(line=line):
                stored = self.path.read_text()
                try:
                    field, note = self.page(line)
                finally:
                    self.path.write_text(stored)
                self.assertEqual(field, shown)
                self.assertEqual("saving this page changes it to" in note, noted)
                self.assertNotIn("not a whole number", note)

    def test_no_note_without_the_option(self):
        response = self.client().get("/servers/a/edit")
        self.assertEqual(_Form(response.text).value("request_timeout"), "300")
        self.assertNotIn("not a whole number", response.text)


# 3 ---------------------------------------------------------------------------

class TestInfinityIsAConfigurationError(unittest.TestCase):

    def test_one_zabbix_server_is_skipped_the_other_is_loaded(self):
        for value in ("inf", "-inf", "+inf"):
            with self.subTest(value=value):
                config = _load(_TWO.format(a=f"request_timeout = {value}\n", rest=""))
                self.assertEqual(list(config.zabbix_servers), ["b"])
                self.assertIn("[zabbix.a].request_timeout must be a whole number", config.skipped_zabbix_servers["a"])

    def test_the_other_numbers_name_their_option(self):
        for section, key in (("oauth", "auth_code_ttl_seconds"), ("oauth", "access_token_ttl_seconds"),
                             ("oauth", "refresh_token_ttl_seconds"), ("admin.ai", "max_tokens"),
                             ("admin.ai", "timeout"), ("reporting.email", "smtp_port"),
                             ("reporting.email", "timeout")):
            with self.subTest(option=f"[{section}].{key}"):
                with self.assertRaises(ConfigError) as caught:
                    _load(_TWO.format(a="", rest=f"[{section}]\n{key} = inf\n"))
                self.assertIn(f"[{section}].{key} must be a whole number", str(caught.exception))


# 4 ---------------------------------------------------------------------------

class TestAnApiTokenWithoutQuotes(unittest.TestCase):

    def test_that_server_is_skipped_with_the_option_named(self):
        for value in ("12345", "1.5", "true", '["t"]'):
            with self.subTest(api_token=value):
                config = _load(_TWO.format(a="", rest="").replace('api_token = "t"', f"api_token = {value}", 1))
                self.assertEqual(list(config.zabbix_servers), ["b"])
                self.assertIn("'api_token'", config.skipped_zabbix_servers["a"])

    def test_a_quoted_token_is_loaded_as_before(self):
        config = _load(_TWO.format(a="", rest="").replace('api_token = "t"', 'api_token = "12345"', 1))
        self.assertEqual(config.zabbix_servers["a"].api_token, "12345")


if __name__ == "__main__":
    unittest.main()
