#
# Zabbix MCP Server
# Copyright (C) 2026 initMAX s.r.o.
#
# This program is free software: you can redistribute it and/or modify it under
# the terms of the GNU Affero General Public License as published by the Free
# Software Foundation, version 3.
#
# This program is distributed in the hope that it will be useful, but WITHOUT
# ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or FITNESS
# FOR A PARTICULAR PURPOSE. See the GNU Affero General Public License for more
# details.
#
# You should have received a copy of the GNU Affero General Public License
# along with this program. If not, see <https://www.gnu.org/licenses/>.
#

"""Tool-side fixes of 1.51.1, one class each.

``[server].disabled_tools`` did not hold for the tools that send a method by
its name (zabbix_raw_api_call, action_prepare). ``graph_render`` sent the
server's API token and frontend session on to wherever a redirect pointed.
``[server].mask_secrets`` let script credentials through in the answers of
script.getscriptsbyhosts / getscriptsbyevents, and item credentials in
``relatedObject`` of an event and in the before / after objects of
configuration.importcompare.
"""

from __future__ import annotations

import asyncio
import copy
import json
import os
import sys
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest.mock import patch

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from mcp.server.mcpserver import MCPServer  # noqa: E402
from mcp.server.mcpserver.exceptions import ToolError  # noqa: E402

from zabbix_mcp.api import extensions  # noqa: E402
from zabbix_mcp.client import ClientManager  # noqa: E402
from zabbix_mcp.config import AppConfig, ServerConfig, ZabbixServerConfig, _expand_tool_groups  # noqa: E402
from zabbix_mcp.secret_mask import MASK  # noqa: E402
from zabbix_mcp.server import _register_tools  # noqa: E402


def _text(result) -> str:
    return "\n".join(c.text for c in result.content if hasattr(c, "text"))


def _json(result):
    """The JSON of an answer, behind the line that introduces it."""
    return json.loads(_text(result).split("\n", 1)[1])


class _Zabbix:
    """A ClientManager whose Zabbix is a table: method -> answer. Everything
    above ``_do_call`` is the real code. ``sent`` is what reached Zabbix."""

    def __init__(self, test: unittest.TestCase, answers: dict | None = None, *, mask: bool = False,
                 disabled_tools: list[str] | None = None):
        self.cfg = AppConfig(
            server=ServerConfig(timezone="UTC", mask_secrets=mask, disabled_tools=disabled_tools),
            zabbix_servers={"t": ZabbixServerConfig(name="t", url="http://localhost", api_token="x",
                                                    read_only=False)})
        self.mgr = ClientManager(self.cfg)
        self.answers = answers or {}
        self.sent: list[tuple[str, object]] = []
        for name, value in (("_do_call", self._do_call), ("_get_client", lambda name: object()),
                            ("get_version", lambda name: "7.0.5"),
                            ("get_zabbix_timezone", lambda name: "UTC")):
            patcher = patch.object(self.mgr, name, side_effect=value)
            patcher.start()
            test.addCleanup(patcher.stop)
        self.mcp = MCPServer(name="test")
        _register_tools(self.mcp, self.mgr, None, disabled_tools, config=self.cfg)

    def _do_call(self, client, method, params):
        self.sent.append((method, params))
        return copy.deepcopy(self.answers.get(method, []))

    def tool(self, name: str, arguments: dict):
        return asyncio.run(self.mcp.call_tool(name, arguments))

    def refused(self, name: str, arguments: dict) -> str:
        """The text of the error the call ends with."""
        try:
            result = self.tool(name, arguments)
        except ToolError as exc:
            return str(exc)
        if not result.is_error:
            raise AssertionError(f"{name} was not refused: {_text(result)[:300]}")
        return _text(result)

    def methods(self) -> list[str]:
        return [m for m, _ in self.sent]


# --------------------------------------------------------------------------- disabled_tools

class TestDisabledToolsHoldForMethodsSentByName(unittest.TestCase):
    def setUp(self):
        # as the configuration loader hands it over: groups expanded to prefixes
        self.z = _Zabbix(self, {"host.get": [{"hostid": "1"}]},
                         disabled_tools=_expand_tool_groups(["script", "users"]))

    def test_the_tools_of_a_disabled_family_are_not_registered(self):
        names = {t.name for t in asyncio.run(self.z.mcp.list_tools())}
        self.assertNotIn("script_execute", names)
        self.assertIn("zabbix_raw_api_call", names)
        self.assertIn("action_prepare", names)

    def test_the_raw_call_does_not_send_a_method_of_a_disabled_family(self):
        error = self.z.refused("zabbix_raw_api_call",
                               {"method": "script.execute", "params": {"scriptid": "1", "hostid": "1"}})
        self.assertIn("disabled_tools", error)
        self.assertEqual(self.z.sent, [], "nothing may reach Zabbix")

    def test_a_read_method_of_a_disabled_family_is_refused_as_well(self):
        self.assertIn("disabled_tools", self.z.refused("zabbix_raw_api_call", {"method": "script.get", "params": {}}))
        self.assertEqual(self.z.sent, [])

    def test_a_family_disabled_through_its_group_is_refused(self):
        self.assertIn("'user'", self.z.refused("zabbix_raw_api_call", {"method": "user.get", "params": {}}))
        self.assertEqual(self.z.sent, [])

    def test_the_spelling_of_the_method_does_not_get_around_it(self):
        for method in ("Script.execute", "SCRIPT.EXECUTE", " script.execute", "script .execute"):
            with self.subTest(method=method):
                self.assertIn("disabled_tools",
                              self.z.refused("zabbix_raw_api_call", {"method": method, "params": {}}))
        self.assertEqual(self.z.sent, [])

    def test_a_write_of_a_disabled_family_cannot_be_prepared(self):
        error = self.z.refused("action_prepare",
                               {"action": "script.execute", "params": {"scriptid": "1", "hostid": "1"}})
        self.assertIn("disabled_tools", error)
        self.assertNotIn("confirmation_token", error)
        self.assertEqual(self.z.sent, [])

    def test_the_raw_call_still_sends_the_other_methods(self):
        res = self.z.tool("zabbix_raw_api_call", {"method": "host.get", "params": {"output": ["hostid"]}})
        self.assertFalse(res.is_error, _text(res))
        self.assertEqual(self.z.methods(), ["host.get"])
        # a method without a tool family of its own stays reachable
        res = self.z.tool("zabbix_raw_api_call", {"method": "trends.get", "params": {}})
        self.assertFalse(res.is_error, _text(res))

    def test_another_write_is_prepared_and_confirmed_as_before(self):
        res = self.z.tool("action_prepare", {"action": "host.update", "params": {"hostid": "1", "status": 1}})
        self.assertFalse(res.is_error, _text(res))
        token = json.loads(_text(res))["confirmation_token"]
        res = self.z.tool("action_confirm", {"confirmation_token": token})
        self.assertFalse(res.is_error, _text(res))
        self.assertEqual(self.z.sent, [("host.update", {"hostid": "1", "status": 1})])


class TestWithoutDisabledToolsNothingIsRefused(unittest.TestCase):
    def test_every_family_is_sent(self):
        z = _Zabbix(self)
        res = z.tool("zabbix_raw_api_call", {"method": "script.execute", "params": {"scriptid": "1", "hostid": "1"}})
        self.assertFalse(res.is_error, _text(res))
        res = z.tool("action_prepare", {"action": "script.execute", "params": {"scriptid": "1"}})
        self.assertFalse(res.is_error, _text(res))
        self.assertEqual(z.methods(), ["script.execute"])


# --------------------------------------------------------------------------- graph_render

PNG = b"\x89PNG\r\n\x1a\n" + b"\x00" * 2000
API_TOKEN = "zbx-api-token-0123456789abcdef"
SESSION = "frontend-session-fedcba9876543210"


class _Site:
    """A tiny HTTP server that records the headers it is sent."""

    def __init__(self, redirect_to: str | None = None) -> None:
        self.requests: list[dict] = []
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_GET(self):
                outer.requests.append({"path": self.path,
                                       "authorization": self.headers.get("Authorization", ""),
                                       "cookie": self.headers.get("Cookie", "")})
                if redirect_to:
                    self.send_response(302)
                    self.send_header("Location", redirect_to)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                self.send_response(200)
                self.send_header("Content-Type", "image/png")
                self.send_header("Content-Length", str(len(PNG)))
                self.end_headers()
                self.wfile.write(PNG)

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.httpd.server_address[1]}"
        threading.Thread(target=self.httpd.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()

    def stop(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()

    def saw(self, secret: str) -> bool:
        return any(secret in r["authorization"] or secret in r["cookie"] for r in self.requests)


class _Client:
    """What graph_render reads the API session from."""
    _ZabbixAPI__session_id = None


class TestGraphRenderCredentialsStayWithTheFrontend(unittest.TestCase):
    def _render(self, frontend: _Site, *, session: str | None = None, signed: str | None = None) -> dict:
        cfg = AppConfig(server=ServerConfig(timezone="UTC"),
                        zabbix_servers={"t": ZabbixServerConfig(
                            name="t", url=frontend.url + "/api_jsonrpc.php", api_token=API_TOKEN)})
        mgr = ClientManager(cfg)
        client = _Client()
        client._ZabbixAPI__session_id = session
        extensions._GRAPH_SESSION_CACHE.pop("t", None)
        self.addCleanup(extensions._GRAPH_SESSION_CACHE.pop, "t", None)
        # a kept frontend session is only used over https and with the frontend
        # credentials it was opened with; this site is plain http, so the session
        # is handed over at the point graph_render takes it from
        with patch.object(mgr, "call", return_value=[{"graphid": "42"}]), \
                patch.object(mgr, "_get_client", return_value=client), \
                patch.object(extensions, "_cached_frontend_session", return_value=signed):
            return json.loads(extensions.graph_render(mgr, "t", graphid="42"))

    def setUp(self):
        self.other = _Site()
        self.addCleanup(self.other.stop)

    def test_a_redirect_to_another_host_does_not_get_the_api_token(self):
        frontend = _Site(redirect_to=self.other.url + "/login")
        self.addCleanup(frontend.stop)
        answer = self._render(frontend)
        self.assertTrue(frontend.saw(API_TOKEN), "the frontend itself is still sent the token")
        # the redirect is not followed: nothing at all goes to the address it names
        self.assertEqual(self.other.requests, [], "a request went to where the redirect points")
        self.assertFalse(self.other.saw(API_TOKEN), self.other.requests)
        self.assertIn("error", answer)

    def test_a_redirect_does_not_get_the_session_cookie(self):
        frontend = _Site(redirect_to=self.other.url + "/login")
        self.addCleanup(frontend.stop)
        self._render(frontend, session=SESSION)
        self.assertTrue(frontend.saw(SESSION))
        self.assertFalse(self.other.saw(SESSION), self.other.requests)

    def test_a_redirect_does_not_get_the_signed_frontend_session(self):
        frontend = _Site(redirect_to=self.other.url + "/login")
        self.addCleanup(frontend.stop)
        self._render(frontend, signed=f"zbx_session={SESSION}")
        self.assertTrue(frontend.saw(SESSION))
        self.assertFalse(self.other.saw(SESSION), self.other.requests)

    def test_a_redirected_answer_is_not_taken_for_the_picture(self):
        # the other host answers with a PNG: it is still not Zabbix's graph
        frontend = _Site(redirect_to=self.other.url + "/chart2.php")
        self.addCleanup(frontend.stop)
        answer = self._render(frontend)
        self.assertNotIn("image", answer)
        self.assertIn("redirect", answer["error"])
        self.assertIn(self.other.url, answer["error"])
        self.assertNotIn(API_TOKEN, answer["error"])

    def test_the_picture_is_fetched_with_the_credentials_as_before(self):
        frontend = _Site()
        self.addCleanup(frontend.stop)
        answer = self._render(frontend, session=SESSION)
        self.assertNotIn("error", answer)
        self.assertTrue(answer["image"].startswith("data:image/png;base64,"))
        self.assertEqual(len(frontend.requests), 1)
        self.assertIn("/chart2.php?graphid=42", frontend.requests[0]["path"])
        self.assertEqual(frontend.requests[0]["authorization"], f"Bearer {API_TOKEN}")
        self.assertEqual(frontend.requests[0]["cookie"], f"zbx_sessionid={SESSION}")
        self.assertEqual(self.other.requests, [])

    def test_the_signed_session_is_sent_to_the_frontend_as_before(self):
        frontend = _Site()
        self.addCleanup(frontend.stop)
        answer = self._render(frontend, session=SESSION, signed="zbx_session=signed-value")
        self.assertNotIn("error", answer)
        self.assertEqual(frontend.requests[0]["cookie"], "zbx_session=signed-value")


# --------------------------------------------------------------------------- mask_secrets

SCRIPTS = {
    "10084": [
        {"scriptid": "3", "name": "Restart service", "type": "2", "username": "ops",
         "password": "ssh-secret", "privatekey": "id_ops", "command": "systemctl restart app",
         "parameters": []},
        {"scriptid": "4", "name": "Open ticket", "type": "5", "password": "",
         "parameters": [{"name": "api_token", "value": "tkn-123"}, {"name": "project", "value": "OPS"},
                        {"name": "password", "value": "{$TICKET.PASSWORD}"}]},
    ],
    "10085": [],
}

ITEM = {
    "itemid": "500", "name": "Orders API", "key_": "orders.api", "type": "19", "username": "monitor",
    "password": "item-secret", "ssl_key_password": "key-secret",
    "headers": [{"name": "Authorization", "value": "Bearer abc"}, {"name": "Accept", "value": "text/json"}],
}
TRIGGER = {"triggerid": "13", "description": "CPU is high", "expression": "{13}>5", "comments": "password: see wiki"}

COMPARE = {
    "templates": {
        "updated": [{
            "before": {"uuid": "t1", "template": "App", "name": "App"},
            "after": {"uuid": "t1", "template": "App", "name": "App"},
            "items": {
                "updated": [{
                    "before": {"uuid": "i1", "name": "Orders API", "key": "orders.api", "username": "monitor",
                               "password": "stored-secret", "ssl_key_password": "stored-key",
                               "headers": [{"name": "X-Api-Key", "value": "stored-header"},
                                           {"name": "Accept", "value": "text/json"}]},
                    "after": {"uuid": "i1", "name": "Orders API", "key": "orders.api", "username": "monitor",
                              "password": "{$ORDERS.PASSWORD}"},
                }],
                "removed": [{"before": {"uuid": "i2", "name": "Old", "key": "old", "password": "removed-secret"}}],
            },
            "discovery_rules": {
                "removed": [{"before": {"uuid": "d1", "name": "LLD", "key": "lld", "password": "lld-secret"}}],
            },
        }],
    },
}


class TestScriptsByHostsAndEventsAreMasked(unittest.TestCase):
    def setUp(self):
        self.z = _Zabbix(self, {"script.getscriptsbyhosts": SCRIPTS, "script.getscriptsbyevents": SCRIPTS,
                                "script.get": SCRIPTS["10084"]}, mask=True)

    def _check(self, answer):
        ssh, webhook = answer["10084"]
        self.assertEqual(ssh["password"], MASK)
        self.assertEqual(ssh["privatekey"], MASK)
        self.assertEqual(webhook["parameters"][0], {"name": "api_token", "value": MASK})
        # what is no credential stays as it is
        self.assertEqual(ssh["name"], "Restart service")
        self.assertEqual(ssh["username"], "ops")
        self.assertEqual(ssh["command"], "systemctl restart app")
        self.assertEqual(webhook["password"], "")
        self.assertEqual(webhook["parameters"][1], {"name": "project", "value": "OPS"})
        self.assertEqual(webhook["parameters"][2], {"name": "password", "value": "{$TICKET.PASSWORD}"})
        self.assertEqual(answer["10085"], [])

    def test_scripts_listed_by_host_have_their_credentials_masked(self):
        self._check(self.z.mgr.call("t", "script.getscriptsbyhosts", ["10084", "10085"]))

    def test_scripts_listed_by_event_have_their_credentials_masked(self):
        self._check(self.z.mgr.call("t", "script.getscriptsbyevents", ["10084", "10085"]))

    def test_the_tool_answer_holds_no_credential(self):
        text = _text(self.z.tool("script_getscriptsbyhosts", {"hostids": ["10084", "10085"]}))
        self.assertNotIn("ssh-secret", text)
        self.assertNotIn("tkn-123", text)
        self.assertIn("Restart service", text)

    def test_the_raw_call_answer_holds_no_credential(self):
        text = _text(self.z.tool("zabbix_raw_api_call",
                                 {"method": "script.getscriptsbyhosts", "params": ["10084", "10085"]}))
        self.assertNotIn("ssh-secret", text)
        self.assertNotIn("tkn-123", text)

    def test_script_get_is_masked_as_before(self):
        ssh, webhook = self.z.mgr.call("t", "script.get", {"output": "extend"})
        self.assertEqual(ssh["password"], MASK)
        self.assertEqual(webhook["parameters"][0]["value"], MASK)

    def test_with_the_option_off_the_answer_is_what_zabbix_returned(self):
        z = _Zabbix(self, {"script.getscriptsbyhosts": SCRIPTS}, mask=False)
        self.assertEqual(z.mgr.call("t", "script.getscriptsbyhosts", ["10084", "10085"]), SCRIPTS)


class TestTheRelatedObjectOfAnEventIsMasked(unittest.TestCase):
    def setUp(self):
        self.z = _Zabbix(self, {"event.get": [
            {"eventid": "1", "source": "3", "object": "4", "objectid": "500", "relatedObject": ITEM},
            {"eventid": "2", "source": "0", "object": "0", "objectid": "13", "relatedObject": TRIGGER},
            {"eventid": "3", "source": "3", "object": "4", "objectid": "9", "relatedObject": []},
        ]}, mask=True)

    def test_the_item_of_an_internal_event_has_its_credentials_masked(self):
        item = self.z.mgr.call("t", "event.get", {"selectRelatedObject": "extend"})[0]["relatedObject"]
        self.assertEqual(item["password"], MASK)
        self.assertEqual(item["ssl_key_password"], MASK)
        self.assertEqual(item["headers"][0], {"name": "Authorization", "value": MASK})
        self.assertEqual(item["headers"][1], {"name": "Accept", "value": "text/json"})
        self.assertEqual(item["name"], "Orders API")
        self.assertEqual(item["username"], "monitor")

    def test_the_trigger_of_a_trigger_event_is_returned_as_it_is(self):
        events = self.z.mgr.call("t", "event.get", {"selectRelatedObject": "extend"})
        self.assertEqual(events[1]["relatedObject"], TRIGGER)
        self.assertEqual(events[2]["relatedObject"], [])

    def test_the_tool_answer_holds_no_credential(self):
        text = _text(self.z.tool("event_get", {"extra_params": {"selectRelatedObject": "extend"}}))
        self.assertNotIn("item-secret", text)
        self.assertNotIn("key-secret", text)
        self.assertNotIn("Bearer abc", text)
        self.assertIn("CPU is high", text)


class TestAnImportComparisonIsMasked(unittest.TestCase):
    PARAMS = {"format": "yaml", "source": "zabbix_export:\n  version: '7.0'\n",
              "rules": {"templates": {"updateExisting": True}}}

    def setUp(self):
        self.z = _Zabbix(self, {"configuration.importcompare": COMPARE}, mask=True)

    def test_the_stored_credentials_of_a_changed_or_removed_object_are_masked(self):
        answer = self.z.mgr.call("t", "configuration.importcompare", dict(self.PARAMS))
        items = answer["templates"]["updated"][0]["items"]
        before = items["updated"][0]["before"]
        self.assertEqual(before["password"], MASK)
        self.assertEqual(before["ssl_key_password"], MASK)
        self.assertEqual(before["headers"][0], {"name": "X-Api-Key", "value": MASK})
        self.assertEqual(items["removed"][0]["before"]["password"], MASK)
        rule = answer["templates"]["updated"][0]["discovery_rules"]["removed"][0]["before"]
        self.assertEqual(rule["password"], MASK)

    def test_the_rest_of_the_comparison_is_returned_as_it_is(self):
        answer = self.z.mgr.call("t", "configuration.importcompare", dict(self.PARAMS))
        template = answer["templates"]["updated"][0]
        self.assertEqual(template["before"], COMPARE["templates"]["updated"][0]["before"])
        updated = template["items"]["updated"][0]
        self.assertEqual(updated["before"]["username"], "monitor")
        self.assertEqual(updated["before"]["key"], "orders.api")
        self.assertEqual(updated["before"]["headers"][1], {"name": "Accept", "value": "text/json"})
        # a value made of macros says where the secret is kept and is not one
        self.assertEqual(updated["after"], COMPARE["templates"]["updated"][0]["items"]["updated"][0]["after"])

    def test_the_tool_returns_the_comparison_without_the_credentials(self):
        res = self.z.tool("configuration_importcompare", {"params": dict(self.PARAMS)})
        self.assertFalse(res.is_error, _text(res))
        text = _text(res)
        for secret in ("stored-secret", "stored-key", "stored-header", "removed-secret", "lld-secret"):
            self.assertNotIn(secret, text)
        self.assertIn("Orders API", text)

    def test_a_comparison_without_differences_is_returned(self):
        z = _Zabbix(self, {"configuration.importcompare": []}, mask=True)
        self.assertEqual(z.mgr.call("t", "configuration.importcompare", dict(self.PARAMS)), [])

    def test_with_the_option_off_the_answer_is_what_zabbix_returned(self):
        z = _Zabbix(self, {"configuration.importcompare": COMPARE}, mask=False)
        self.assertEqual(z.mgr.call("t", "configuration.importcompare", dict(self.PARAMS)), COMPARE)


if __name__ == "__main__":
    unittest.main()
