"""Where ``call_with_session`` puts the caller's session id.

Zabbix reads ``Authorization: Bearer`` from 6.4 on. Before that the session
travels in the ``auth`` field of the request body and the header is not
looked at: ``user_logout`` on 5.4 / 6.0 / 6.2 was answered "Not authorized"
and the session opened by ``user_login`` stayed behind.
"""

import json
import sys
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from zabbix_mcp.client import ClientManager  # noqa: E402
from zabbix_mcp.config import AppConfig, ServerConfig, ZabbixServerConfig  # noqa: E402


def _sent(version: str | None, method: str, params: dict | None = None):
    """The request ``call_with_session`` posts to a Zabbix of *version*."""
    mgr = ClientManager(
        AppConfig(
            server=ServerConfig(),
            zabbix_servers={"t": ZabbixServerConfig(name="t", url="http://z", api_token="tok")},
        )
    )
    if version:
        mgr._versions["t"] = version
    answer = MagicMock()
    answer.__enter__.return_value.read.return_value = b'{"jsonrpc": "2.0", "result": true, "id": 1}'
    with patch("urllib.request.urlopen", return_value=answer) as urlopen:
        self_result = mgr.call_with_session("t", method, params if params is not None else {}, "SESSION")
    assert self_result is True
    request = urlopen.call_args.args[0]
    return json.loads(request.data), {k.lower(): v for k, v in request.header_items()}


class TestSessionPlacement(unittest.TestCase):
    def test_before_6_4_the_session_goes_into_the_body(self):
        for version in ("5.0.47", "5.2.7", "5.4.12", "6.0.49", "6.2.9"):
            body, headers = _sent(version, "user.logout")
            self.assertEqual(body.get("auth"), "SESSION", version)
            self.assertNotIn("authorization", headers, version)

    def test_from_6_4_on_it_goes_into_the_header_only(self):
        # 7.2 refuses a body that still carries ``auth``
        for version in ("6.4.21", "7.0.30", "7.2.15", "7.4.9", "8.0.0", None):
            body, headers = _sent(version, "user.logout")
            self.assertNotIn("auth", body, version)
            self.assertEqual(headers.get("authorization"), "Bearer SESSION", version)

    def test_check_authentication_never_carries_credentials(self):
        for version in ("5.4.12", "6.0.49", "7.0.30", "8.0.0"):
            body, headers = _sent(version, "user.checkAuthentication")
            self.assertNotIn("auth", body, version)
            self.assertNotIn("authorization", headers, version)
            self.assertEqual(body["params"], {"sessionid": "SESSION"}, version)


if __name__ == "__main__":
    unittest.main()
