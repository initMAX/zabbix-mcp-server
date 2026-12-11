#
# Zabbix MCP Server
# Copyright (C) 2026 initMAX s.r.o.
# Licensed under the GNU Affero General Public License v3.
# See LICENSE for details.
#

"""The failure reason in the audit row of a tool call holds nothing of the arguments.

Not only a whole argument value is quoted by an error message: a tag out of an
imported document, a method name the server lowercased, a host name of two
letters, and a value past the first 400 or nested deeper than six levels.
"""

from __future__ import annotations

import unittest

from zabbix_mcp.server import _audit_error_text

SECRET = "S3CR3T-PASSWORD-VALUE"
KEEP = {"main"}


def _text(message: str, arguments) -> str:
    return _audit_error_text(RuntimeError(message), [arguments, []], KEEP)


class TestNothingOfTheArguments(unittest.TestCase):
    def test_a_piece_of_a_long_string_argument(self):
        source = '{"zabbix_export": {"version": "7.0", "pw-Zx81-import-secret": 1}}'
        text = _text('Invalid tag "/zabbix_export": unexpected tag "pw-Zx81-import-secret".',
                     {"server": "main", "params": {"format": "json", "source": source}})
        self.assertNotIn("pw-Zx81", text)
        self.assertIn('Invalid tag "/zabbix_export"', text, "a path is not an argument and stays")

    def test_a_value_the_server_lowercased(self):
        text = _text("Token 'scoped' scope does not include 's3cr3tobj'",
                     {"server": "main", "method": "S3CR3TOBJ.get", "params": {}})
        self.assertNotIn("s3cr3tobj", text.lower())
        self.assertIn("Token 'scoped'", text)

    def test_a_value_after_the_first_four_hundred(self):
        text = _text(f"Unknown Zabbix server '{SECRET}'",
                     {"ids": [str(100000 + i) for i in range(450)], "server": SECRET})
        self.assertNotIn(SECRET, text)

    def test_a_value_nested_deeper_than_the_walk_goes(self):
        deep: dict = {"name": SECRET}
        for _ in range(9):
            deep = {"filter": deep}
        text = _text(f'Invalid parameter "/filter": value "{SECRET}" is not allowed.', {"server": "main", "params": deep})
        self.assertNotIn(SECRET, text)

    def test_a_quoted_name_of_two_letters(self):
        text = _text('Host with the same name "db" already exists.',
                     {"server": "main", "params": {"host": "db", "groups": [{"groupid": "2"}]}})
        self.assertEqual(text, 'Host with the same name "[argument]" already exists.')


class TestTheReasonStaysReadable(unittest.TestCase):
    def test_what_is_no_argument_stays(self):
        message = 'Zabbix rejected host.create (error -32602): Invalid parameter "/1/groups": cannot be empty.'
        self.assertEqual(_text(message, {"server": "main", "params": {"host": "web01", "groups": []}}), message)

    def test_a_configured_server_name_stays(self):
        self.assertEqual(_text("Zabbix server 'main' is read-only.", {"server": "main", "ids": ["1"]}),
                         "Zabbix server 'main' is read-only.")

    def test_a_short_quoted_name_that_is_only_part_of_an_argument_stays(self):
        # the token is called "ro"; "production" contains those two letters
        self.assertEqual(_text("Token 'ro' is read-only.", {"server": "main", "params": {"host": "production"}}),
                         "Token 'ro' is read-only.")

    def test_a_whole_value_is_replaced_as_before(self):
        text = _text(f'No permissions to referred object "{SECRET}" or it does not exist!',
                     {"server": "main", "ids": [SECRET]})
        self.assertEqual(text, 'No permissions to referred object "[argument]" or it does not exist!')

    def test_no_arguments(self):
        self.assertEqual(_text('Session "x" expired', {}), 'Session "x" expired')
        self.assertEqual(_text('Session "x" expired', None), 'Session "x" expired')


if __name__ == "__main__":
    unittest.main()
