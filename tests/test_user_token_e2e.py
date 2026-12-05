"""[zabbix.<name>].user_token end to end: a real server process, a fake Zabbix.

The caller's own Zabbix API token (header X-Zabbix-Token) signs the Zabbix
call instead of the shared api_token - only on a server that switched it on,
only for the request that brought it, and never past what the MCP token
itself allows.
"""

from __future__ import annotations

import http.client
import json
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(__file__))

from fake_zabbix import FakeZabbix  # noqa: E402
from test_reload_e2e import (  # noqa: E402
    TOKEN_ALL, _Server, _token_section, _zabbix_section,
)

SHARED = "good-token"
ALICE = "a" * 64
BOB = "b" * 64
HOSTS = {ALICE: [{"hostid": "1", "host": "alice-host"}], BOB: [{"hostid": "2", "host": "bob-host"}]}
TOKEN_RW = "e2e-user-token-rw-0123456789abcdef"


def _fake() -> FakeZabbix:
    zabbix = FakeZabbix({
        SHARED: {"tokenid": "1", "name": "mcp", "userid": "1", "expires_at": 0, "status": "0"},
        ALICE: {"tokenid": "2", "name": "alice", "userid": "2", "expires_at": 0, "status": "0"},
        BOB: {"tokenid": "3", "name": "bob", "userid": "3", "expires_at": 0, "status": "0"},
    })
    zabbix.hosts = dict(HOSTS)
    return zabbix


def _post(server: _Server, payload: dict, *, session: str | None = None, zabbix_token: str | None = None,
          token: str = TOKEN_ALL) -> tuple[int, dict, str]:
    headers = {"Content-Type": "application/json", "Accept": "application/json, text/event-stream",
               "Host": f"127.0.0.1:{server.port}", "Authorization": f"Bearer {token}"}
    if session:
        headers["Mcp-Session-Id"] = session
        headers["Mcp-Protocol-Version"] = "2025-06-18"
    if zabbix_token is not None:
        headers["X-Zabbix-Token"] = zabbix_token
    conn = http.client.HTTPConnection("127.0.0.1", server.port, timeout=20)
    try:
        conn.request("POST", "/mcp", body=json.dumps(payload), headers=headers)
        r = conn.getresponse()
        return r.status, {k.lower(): v for k, v in r.getheaders()}, r.read().decode()
    finally:
        conn.close()


_INIT = {"jsonrpc": "2.0", "id": 1, "method": "initialize",
         "params": {"protocolVersion": "2025-06-18", "capabilities": {},
                    "clientInfo": {"name": "user-token-e2e", "version": "0"}}}


def _session(server: _Server, zabbix_token: str | None = None, token: str = TOKEN_ALL) -> str:
    status, headers, body = _post(server, _INIT, zabbix_token=zabbix_token, token=token)
    assert status == 200, (status, body)
    session = headers["mcp-session-id"]
    _post(server, {"jsonrpc": "2.0", "method": "notifications/initialized"}, session=session,
          zabbix_token=zabbix_token, token=token)
    return session


def _tool(server: _Server, session: str, tool: str, arguments: dict, zabbix_token: str | None = None,
          token: str = TOKEN_ALL) -> tuple[bool, str]:
    """(is_error, the text of the answer)."""
    status, _headers, body = _post(
        server, {"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {"name": tool, "arguments": arguments}},
        session=session, zabbix_token=zabbix_token, token=token)
    assert status == 200, (status, body)
    for line in body.splitlines():
        if line.startswith("data: "):
            body = line[6:]
    answer = json.loads(body)
    if "error" in answer:
        return True, json.dumps(answer["error"])
    result = answer["result"]
    return bool(result.get("isError")), " ".join(c.get("text", "") for c in result.get("content", []))


def _signed_with(zabbix: FakeZabbix, method: str = "host.get") -> list[str]:
    return [token for seen, token in zabbix.seen if seen == method]


class _Case(unittest.TestCase):
    MODE = "allowed"

    @classmethod
    def setUpClass(cls):
        cls.zabbix = _fake()
        cls.server = _Server(
            _zabbix_section("main", cls.zabbix.url) + f'user_token = "{cls.MODE}"\n'
            + _token_section("all", TOKEN_ALL), server="allow_user_token = true")

    @classmethod
    def tearDownClass(cls):
        cls.server.stop()
        cls.zabbix.stop()

    def setUp(self):
        self.zabbix.seen.clear()


class TestAllowed(_Case):

    def test_without_the_header_the_shared_token_signs_the_call(self):
        session = _session(self.server)
        error, text = _tool(self.server, session, "host_get", {"server": "main"})
        self.assertFalse(error, text)
        self.assertEqual(_signed_with(self.zabbix), [SHARED])

    def test_with_the_header_the_callers_token_signs_it_and_zabbix_answers_for_that_user(self):
        session = _session(self.server, ALICE)
        error, text = _tool(self.server, session, "host_get", {"server": "main"}, ALICE)
        self.assertFalse(error, text)
        self.assertEqual(_signed_with(self.zabbix), [ALICE])
        self.assertIn("alice-host", text)
        self.assertNotIn("bob-host", text)

    def test_the_token_belongs_to_the_request_not_to_the_session(self):
        session = _session(self.server)
        _tool(self.server, session, "host_get", {"server": "main"})
        _tool(self.server, session, "host_get", {"server": "main"}, ALICE)
        _tool(self.server, session, "host_get", {"server": "main"}, BOB)
        _tool(self.server, session, "host_get", {"server": "main"})
        self.assertEqual(_signed_with(self.zabbix), [SHARED, ALICE, BOB, SHARED])

    def test_a_session_opened_with_a_token_does_not_keep_it(self):
        session = _session(self.server, ALICE)
        _tool(self.server, session, "host_get", {"server": "main"})
        self.assertEqual(_signed_with(self.zabbix), [SHARED])

    def test_a_token_zabbix_refuses_is_an_error_and_the_shared_one_is_not_tried_instead(self):
        session = _session(self.server)
        error, text = _tool(self.server, session, "host_get", {"server": "main"}, "c" * 64)
        self.assertTrue(error, text)
        self.assertIn("Not authorized", text)
        self.assertEqual(_signed_with(self.zabbix), ["c" * 64])

    def test_the_named_form_reaches_the_named_server_only(self):
        session = _session(self.server)
        _tool(self.server, session, "host_get", {"server": "main"}, f"other={BOB}, main={ALICE}")
        self.assertEqual(_signed_with(self.zabbix), [ALICE])

    def test_a_token_named_for_another_server_is_not_used(self):
        session = _session(self.server)
        _tool(self.server, session, "host_get", {"server": "main"}, f"other={BOB}")
        self.assertEqual(_signed_with(self.zabbix), [SHARED])

    def test_what_is_not_a_token_is_dropped(self):
        session = _session(self.server)
        _tool(self.server, session, "host_get", {"server": "main"}, "short")
        self.assertEqual(_signed_with(self.zabbix), [SHARED])

    def test_the_health_check_keeps_the_shared_token(self):
        status, body, _ = self.server.get("/health", TOKEN_ALL, headers={"X-Zabbix-Token": ALICE})
        self.assertEqual(status, 200)
        self.assertNotIn(ALICE, [token for _method, token in self.zabbix.seen + self.zabbix.health_seen])


class TestRequired(_Case):
    MODE = "required"

    def test_a_call_without_the_callers_token_is_refused_and_zabbix_is_not_asked(self):
        session = _session(self.server)
        error, text = _tool(self.server, session, "host_get", {"server": "main"})
        self.assertTrue(error, text)
        self.assertIn("X-Zabbix-Token", text)
        self.assertEqual(_signed_with(self.zabbix), [])

    def test_with_it_the_call_runs_as_the_caller(self):
        session = _session(self.server)
        error, text = _tool(self.server, session, "host_get", {"server": "main"}, BOB)
        self.assertFalse(error, text)
        self.assertEqual(_signed_with(self.zabbix), [BOB])
        self.assertIn("bob-host", text)

    def test_the_server_itself_still_works_on_the_shared_token(self):
        status, body = self.server.health("/health/ready")
        self.assertEqual(status, 200, body)


class TestOff(_Case):
    MODE = "off"

    def test_the_header_is_ignored(self):
        session = _session(self.server, ALICE)
        _tool(self.server, session, "host_get", {"server": "main"}, ALICE)
        self.assertEqual(_signed_with(self.zabbix), [SHARED])


class TestTheMcpTokenStillLimits(unittest.TestCase):
    """What this server refuses stays refused, whatever the caller's Zabbix token may do."""

    @classmethod
    def setUpClass(cls):
        cls.zabbix = _fake()
        cls.other = _fake()
        cls.server = _Server(
            _zabbix_section("main", cls.zabbix.url) + 'user_token = "allowed"\nread_only = false\n'
            + _zabbix_section("second", cls.other.url) + 'user_token = "allowed"\n'
            + _token_section("all", TOKEN_ALL)                      # read_only MCP token, every server
            + _token_section("rw", TOKEN_RW, '["main"]'),           # limited to "main"
            server="allow_user_token = true")

    @classmethod
    def tearDownClass(cls):
        cls.server.stop()
        cls.zabbix.stop()
        cls.other.stop()

    def setUp(self):
        self.zabbix.seen.clear()
        self.other.seen.clear()

    def test_a_read_only_mcp_token_cannot_write_with_a_zabbix_token_that_could(self):
        session = _session(self.server)
        error, text = _tool(self.server, session, "host_delete", {"server": "main", "ids": ["1"]}, f"main={ALICE}")
        self.assertTrue(error, text)
        self.assertEqual([m for m, _t in self.zabbix.seen if m == "host.delete"], [])

    def test_a_server_outside_allowed_servers_stays_out_of_reach(self):
        session = _session(self.server, token=TOKEN_RW)
        error, text = _tool(self.server, session, "host_get", {"server": "second"}, f"second={ALICE}", token=TOKEN_RW)
        self.assertTrue(error, text)
        self.assertEqual(_signed_with(self.other), [])

    def test_a_token_without_a_name_is_refused_when_two_servers_take_one(self):
        session = _session(self.server)
        error, text = _tool(self.server, session, "host_get", {"server": "main"}, ALICE)
        self.assertTrue(error, text)
        self.assertIn("main=", text.replace("<server>=", "main="))
        self.assertEqual(_signed_with(self.zabbix) + _signed_with(self.other), [])

    def test_each_named_token_goes_to_its_own_server(self):
        session = _session(self.server)
        both = f"main={ALICE}, second={BOB}"
        _tool(self.server, session, "host_get", {"server": "main"}, both)
        _tool(self.server, session, "host_get", {"server": "second"}, both)
        self.assertEqual(_signed_with(self.zabbix), [ALICE])
        self.assertEqual(_signed_with(self.other), [BOB])


if __name__ == "__main__":
    unittest.main()


class TestSwitchedOffForTheWholeServer(unittest.TestCase):
    """[server].allow_user_token (off unless set) stands above every [zabbix.<name>].user_token."""

    @classmethod
    def setUpClass(cls):
        cls.zabbix = _fake()
        cls.strict = _fake()
        cls.server = _Server(
            _zabbix_section("main", cls.zabbix.url) + 'user_token = "allowed"\n'
            + _zabbix_section("strict", cls.strict.url) + 'user_token = "required"\n'
            + _token_section("all", TOKEN_ALL))                     # allow_user_token left at its default

    @classmethod
    def tearDownClass(cls):
        cls.server.stop()
        cls.zabbix.stop()
        cls.strict.stop()

    def setUp(self):
        self.zabbix.seen.clear()
        self.strict.seen.clear()

    def test_1_an_allowed_server_behaves_as_off(self):
        session = _session(self.server)
        error, text = _tool(self.server, session, "host_get", {"server": "main"}, f"main={ALICE}")
        self.assertFalse(error, text)
        self.assertEqual(_signed_with(self.zabbix), [SHARED])

    def test_2_a_required_server_takes_no_call_rather_than_the_shared_token(self):
        session = _session(self.server)
        for header in (None, f"strict={ALICE}"):
            error, text = _tool(self.server, session, "host_get", {"server": "strict"}, header)
            self.assertTrue(error, text)
            self.assertIn("allow_user_token", text)
        self.assertEqual(_signed_with(self.strict), [])

    def test_3_switching_it_on_takes_effect_with_a_reload(self):
        self.server.edit('log_level = "info"', 'log_level = "info"\nallow_user_token = true')
        self.server.reload()
        session = _session(self.server)
        both = f"main={ALICE}, strict={BOB}"
        _tool(self.server, session, "host_get", {"server": "main"}, both)
        _tool(self.server, session, "host_get", {"server": "strict"}, both)
        self.assertEqual(_signed_with(self.zabbix), [ALICE])
        self.assertEqual(_signed_with(self.strict), [BOB])
        # and off again
        self.server.edit("allow_user_token = true", "allow_user_token = false")
        self.server.reload()
        self.zabbix.seen.clear()
        _tool(self.server, _session(self.server), "host_get", {"server": "main"}, both)
        self.assertEqual(_signed_with(self.zabbix), [SHARED])
