"""``user.logout`` never goes out on the server's own Zabbix connection.

``ClientManager.call`` signs a call with the configured credentials. On a
``legacy_auth`` server (Zabbix 5.0 / 5.2) that is ONE password session shared
by every tool and every MCP token: ``zabbix_raw_api_call`` with
``user.logout``, or ``user_logout`` with an empty ``auth_sessionid``, logged
that session out and every later call answered "Session terminated,
re-login, please." until the MCP server was restarted (seen on 5.0.47).
"""

import asyncio
import sys
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from zabbix_mcp.api import ALL_METHODS  # noqa: E402
from zabbix_mcp.client import ClientManager  # noqa: E402
from zabbix_mcp.config import AppConfig, ServerConfig, ZabbixServerConfig  # noqa: E402


def _manager(**server) -> ClientManager:
    return ClientManager(AppConfig(
        server=ServerConfig(),
        zabbix_servers={"t": ZabbixServerConfig(name="t", url="http://z", **server)},
    ))


class TestOwnSessionIsNotLoggedOut(unittest.TestCase):
    def test_call_refuses_user_logout_and_sends_nothing(self):
        for server in ({"api_token": "tok"},
                       {"api_token": "", "legacy_auth": True, "username": "u", "password": "p"}):
            for method in ("user.logout", "User.Logout", "USER.LOGOUT"):
                mgr = _manager(**server)
                with patch("zabbix_mcp.client.ZabbixAPI") as cls:
                    api = cls.return_value
                    api.version = 5.0
                    with self.assertRaises(ValueError) as ctx:
                        mgr.call("t", method, {})
                    self.assertIn("auth_sessionid", str(ctx.exception))
                    api.user.logout.assert_not_called()
                    cls.assert_not_called()      # not even a connection was opened for it

    def test_other_user_methods_still_go_out(self):
        mgr = _manager(api_token="tok")
        with patch("zabbix_mcp.client.ZabbixAPI") as cls:
            api = cls.return_value
            api.user.get.return_value = [{"userid": "1"}]
            api.user.login.return_value = "S"
            self.assertEqual(mgr.call("t", "user.get", {"limit": 1}), [{"userid": "1"}])
            self.assertEqual(mgr.call("t", "user.login", {"username": "a", "password": "b"}), "S")

    def test_a_callers_session_is_still_logged_out(self):
        # the path user_logout takes with a real auth_sessionid is untouched
        mgr = _manager(api_token="tok")
        answer = MagicMock()
        answer.__enter__.return_value.read.return_value = b'{"jsonrpc":"2.0","result":true,"id":1}'
        with patch("urllib.request.urlopen", return_value=answer) as urlopen:
            self.assertIs(mgr.call_with_session("t", "user.logout", {}, "abc"), True)
            self.assertEqual(urlopen.call_count, 1)


class TestToolsThatReachedTheOwnSession(unittest.TestCase):
    """The two ways in, through the registered tools."""

    def _tools(self, mgr):
        from mcp.server.mcpserver import MCPServer
        from zabbix_mcp import server as srv
        mcp = MCPServer("t")
        srv._register_tools(mcp, mgr)
        return mcp

    def _call(self, mcp, name, args):
        async def run():
            return await mcp.call_tool(name, args)
        return asyncio.run(run())

    def test_empty_auth_sessionid_and_raw_call_are_refused(self):
        mgr = _manager(api_token="", legacy_auth=True, username="u", password="p", read_only=False)
        with patch("zabbix_mcp.client.ZabbixAPI") as cls:
            api = cls.return_value
            api.version = 5.0
            api.api_version.return_value = "5.0.47"
            mcp = self._tools(mgr)
            for name, args in (("user_logout", {"auth_sessionid": ""}),
                               ("zabbix_raw_api_call", {"method": "user.logout", "params": {}})):
                with self.assertRaises(Exception) as ctx:
                    self._call(mcp, name, args)
                self.assertIn("user.logout was not sent", str(ctx.exception), name)
            api.user.logout.assert_not_called()

    def test_user_logout_is_a_registered_write(self):
        tool = next(m for m in ALL_METHODS if m.api_method == "user.logout")
        self.assertFalse(tool.read_only)


if __name__ == "__main__":
    unittest.main()
