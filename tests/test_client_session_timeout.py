"""``request_timeout = 0`` means the default for the session tools too.

``_connect`` reads 0 as the 300 s default (``or 300``), so every regular tool
works with it. ``call_with_session`` (user_logout, user_checkauthentication,
userdirectory_test with ``auth_sessionid``) handed the 0 to ``urlopen``, which
takes it as a non-blocking socket: BlockingIOError before anything is sent
(seen on 7.2.15: "API call failed for user.logout").
"""

import sys
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from zabbix_mcp.client import ClientManager  # noqa: E402
from zabbix_mcp.config import AppConfig, ServerConfig, ZabbixServerConfig  # noqa: E402


def _timeout_used(request_timeout: int) -> float:
    mgr = ClientManager(AppConfig(server=ServerConfig(), zabbix_servers={
        "t": ZabbixServerConfig(name="t", url="http://z", api_token="tok", request_timeout=request_timeout)}))
    answer = MagicMock()
    answer.__enter__.return_value.read.return_value = b'{"jsonrpc":"2.0","result":true,"id":1}'
    with patch("urllib.request.urlopen", return_value=answer) as urlopen:
        mgr.call_with_session("t", "user.logout", {}, "abc")
    return urlopen.call_args.kwargs["timeout"]


class TestSessionCallTimeout(unittest.TestCase):
    def test_zero_is_the_default_not_no_wait(self):
        self.assertEqual(_timeout_used(0), 300)

    def test_a_configured_timeout_is_kept(self):
        self.assertEqual(_timeout_used(45), 45)
        self.assertEqual(_timeout_used(300), 300)


if __name__ == "__main__":
    unittest.main()
