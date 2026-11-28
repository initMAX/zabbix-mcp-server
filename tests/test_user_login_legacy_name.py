"""``user.login`` names the account ``user`` before Zabbix 5.4.

The tool's parameter is ``username`` (the name since 5.4). Sent as it is,
5.0 and 5.2 answer 'Invalid parameter "/": unexpected parameter "username"',
so ``user_login`` could not open a session on the two ``legacy_auth``
releases and the session tools had nothing to work with.
"""

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from zabbix_mcp.api import ALL_METHODS  # noqa: E402
from zabbix_mcp.server import _build_zabbix_params  # noqa: E402

LOGIN = next(m for m in ALL_METHODS if m.api_method == "user.login")


class TestUserLoginAccountName(unittest.TestCase):
    def test_before_5_4_it_is_sent_as_user(self):
        for version in ("5.0.47", "5.2.7"):
            params = _build_zabbix_params(LOGIN, {"username": "Admin", "password": "x", "userData": True}, version)
            self.assertEqual(params, {"user": "Admin", "password": "x", "userData": True}, version)

    def test_from_5_4_on_and_on_an_unknown_release_it_stays_username(self):
        for version in ("5.4.12", "6.0.49", "6.4.21", "7.0.30", "8.0.0", None):
            params = _build_zabbix_params(LOGIN, {"username": "Admin", "password": "x"}, version)
            self.assertEqual(params, {"username": "Admin", "password": "x"}, version)


if __name__ == "__main__":
    unittest.main()
