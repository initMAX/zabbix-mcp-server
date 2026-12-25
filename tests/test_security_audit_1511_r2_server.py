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

"""Server-side fixes after 1.51.1, one class each.

What a tool reaches through a ``select*`` parameter, a nested object of a
write or a method sent by its name is held to ``[server].disabled_tools``,
``[server].tools`` and the token's scopes. An endpoint without client
authentication does not serve a web page under a host name of its own. The
by-name tools, the health check, the stores and the log bound what a caller
can make them keep, read or write.

Everything that is new is imported inside the test that needs it, so that
each test fails on its own where the fix is missing.
"""

from __future__ import annotations

import asyncio
import copy
import io
import json
import logging
import os
import stat
import sys
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace
from unittest import mock
from unittest.mock import patch

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from mcp.server.mcpserver import MCPServer  # noqa: E402
from mcp.server.mcpserver.exceptions import ToolError  # noqa: E402

from zabbix_mcp import server as server_module  # noqa: E402
from zabbix_mcp.client import ClientManager  # noqa: E402
from zabbix_mcp.config import AppConfig, ServerConfig, ZabbixServerConfig, _expand_tool_groups  # noqa: E402
from zabbix_mcp.server import _register_resources, _register_tools  # noqa: E402
from zabbix_mcp.token_store import TokenInfo, current_token_info  # noqa: E402


def _text(result) -> str:
    return "\n".join(c.text for c in result.content if hasattr(c, "text"))


class _Zabbix:
    """A ClientManager whose Zabbix is a table: method -> answer. Everything
    above ``_do_call`` is the real code. ``sent`` is what reached Zabbix."""

    def __init__(self, test: unittest.TestCase, answers: dict | None = None, *,
                 disabled_tools: list[str] | None = None, tools: list[str] | None = None,
                 rate_limit: int = 300, server_kwargs: dict | None = None):
        self.cfg = AppConfig(
            server=ServerConfig(timezone="UTC", disabled_tools=disabled_tools, tools=tools,
                                rate_limit=rate_limit, **(server_kwargs or {})),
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
        _register_tools(self.mcp, self.mgr, tools, disabled_tools, config=self.cfg)
        test.addCleanup(current_token_info.set, None)

    def _do_call(self, client, method, params):
        self.sent.append((method, params))
        answer = self.answers.get(method, [])
        if isinstance(answer, BaseException):
            raise answer
        return copy.deepcopy(answer)

    def names(self) -> set[str]:
        return {t.name for t in asyncio.run(self.mcp.list_tools())}

    def tool(self, name: str, arguments: dict):
        return asyncio.run(self.mcp.call_tool(name, arguments))

    def ok(self, name: str, arguments: dict) -> str:
        result = self.tool(name, arguments)
        if result.is_error:
            raise AssertionError(f"{name} was refused: {_text(result)[:400]}")
        return _text(result)

    def tried(self, name: str, arguments: dict) -> str | None:
        """None when the call went through, else the text of its error."""
        try:
            result = self.tool(name, arguments)
        except ToolError as exc:
            return str(exc)
        return _text(result) if result.is_error else None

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


def _as(**fields) -> TokenInfo:
    """Make the calling token one with *fields* (reset by the _Zabbix cleanup)."""
    base = dict(id="tok", name="tok", token_hash="sha256:" + "0" * 64, read_only=False)
    base.update(fields)
    token = TokenInfo(**base)
    current_token_info.set(token)
    return token


# --------------------------------------------------------------------------- what a call reaches

class TestASwitchedOffFamilyIsNotReachedThroughAnotherTool(unittest.TestCase):
    """[server].disabled_tools: a select parameter and a nested object of a write."""

    def setUp(self):
        self.z = _Zabbix(self, {"host.get": [{"hostid": "1"}], "host.create": {"hostids": ["9"]},
                                "host.update": {"hostids": ["1"]}},
                         disabled_tools=_expand_tool_groups(["usermacro", "user", "usergroup"]))

    def test_a_select_of_a_disabled_family_is_not_sent(self):
        error = self.z.refused("host_get", {"extra_params": {"selectMacros": "extend"}})
        self.assertIn("usermacro", error)
        self.assertIn("disabled_tools", error)
        self.assertEqual(self.z.sent, [], "nothing may reach Zabbix")

    def test_the_spelling_of_the_select_does_not_get_around_it(self):
        for name in ("selectmacros", "SELECTMACROS", "SelectMacros"):
            with self.subTest(name=name):
                self.z.refused("host_get", {"extra_params": {name: "extend"}})
        self.assertEqual(self.z.sent, [])

    def test_the_raw_call_does_not_send_such_a_select_either(self):
        error = self.z.refused("zabbix_raw_api_call",
                               {"method": "host.get", "params": {"selectMacros": ["macro", "value"]}})
        self.assertIn("usermacro", error)
        error = self.z.refused("zabbix_raw_api_call",
                               {"method": "hostgroup.get", "params": {"selectHosts": "extend",
                                                                      "selectUsers": "extend"}})
        self.assertEqual(self.z.sent, [])

    def test_users_of_a_disabled_family_are_not_read_through_a_media_type(self):
        self.z.refused("mediatype_get", {"extra_params": {"selectUsers": "extend"}})
        self.assertEqual(self.z.sent, [])

    def test_a_nested_object_of_a_disabled_family_is_not_written(self):
        error = self.z.refused("host_create", {"params": {
            "host": "h", "groups": [{"groupid": "2"}], "macros": [{"macro": "{$X}", "value": "1"}]}})
        self.assertIn("usermacro", error)
        self.assertEqual(self.z.sent, [])

    def test_it_cannot_be_prepared_for_a_confirmation(self):
        self.z.refused("action_prepare", {"action": "host.update", "params": {
            "hostid": "1", "macros": [{"macro": "{$X}", "value": "1"}]}})
        self.assertEqual(self.z.sent, [])

    def test_the_selects_of_families_that_are_on_still_work(self):
        self.z.ok("host_get", {"extra_params": {"selectItems": "extend", "selectInterfaces": "extend",
                                                "selectTags": "extend", "selectParentTemplates": ["name"],
                                                "selectGroups": "extend"}})
        self.assertEqual(self.z.methods(), ["host.get"])
        self.assertEqual(self.z.sent[0][1]["selectItems"], "extend")

    def test_a_write_without_the_disabled_family_still_works(self):
        self.z.ok("host_create", {"params": {
            "host": "h", "groups": [{"groupid": "2"}],
            "interfaces": [{"type": 1, "main": 1, "useip": 1, "ip": "192.0.2.1", "dns": "", "port": "10050"}],
            "tags": [{"tag": "a", "value": "b"}]}})
        self.assertEqual(self.z.methods(), ["host.create"])


class TestTheAllowListHoldsForMethodsSentByName(unittest.TestCase):
    """[server].tools names what is switched on; the by-name tools sent anything."""

    def setUp(self):
        allowed = _expand_tool_groups(["host", "item", "zabbix_raw_api_call", "action_prepare", "action_confirm"])
        self.z = _Zabbix(self, {"host.get": [{"hostid": "1"}], "user.get": [{"userid": "1"}]}, tools=allowed)

    def test_the_generated_tools_outside_the_list_are_not_there(self):
        names = self.z.names()
        self.assertIn("host_get", names)
        self.assertNotIn("user_get", names)
        self.assertIn("zabbix_raw_api_call", names)

    def test_the_raw_call_does_not_send_a_family_outside_the_list(self):
        error = self.z.refused("zabbix_raw_api_call", {"method": "user.get", "params": {}})
        self.assertIn("[server].tools", error)
        error = self.z.refused("zabbix_raw_api_call", {"method": "script.execute",
                                                       "params": {"scriptid": "1", "hostid": "1"}})
        self.assertIn("[server].tools", error)
        self.assertEqual(self.z.sent, [])

    def test_a_write_outside_the_list_cannot_be_prepared(self):
        error = self.z.refused("action_prepare", {"action": "user.delete", "params": {"userids": ["3"]}})
        self.assertIn("[server].tools", error)
        self.assertEqual(self.z.sent, [])

    def test_a_select_outside_the_list_is_not_sent(self):
        error = self.z.refused("host_get", {"extra_params": {"selectMacros": "extend"}})
        self.assertIn("[server].tools", error)
        self.assertEqual(self.z.sent, [])

    def test_the_listed_families_are_sent_by_name(self):
        self.z.ok("zabbix_raw_api_call", {"method": "host.get", "params": {"selectItems": "extend"}})
        self.assertEqual(self.z.methods(), ["host.get"])

    def test_the_parts_of_a_host_are_written_with_the_host(self):
        # interfaces and groups have tool families of their own; a list that
        # names "host" has always written them as part of the host
        self.z.answers["host.create"] = {"hostids": ["9"]}
        self.z.ok("host_create", {"params": {"host": "h", "groups": [{"groupid": "2"}], "interfaces": []}})
        self.assertEqual(self.z.methods(), ["host.create"])

    def test_without_a_list_every_method_is_sent_as_before(self):
        z = _Zabbix(self, {"user.get": [{"userid": "1"}]})
        z.ok("zabbix_raw_api_call", {"method": "user.get", "params": {}})
        self.assertEqual(z.methods(), ["user.get"])


class TestATokenDoesNotReachUsersOrAdministrationThroughASelect(unittest.TestCase):
    """Scopes: a select or a nested object of a family in the groups "users" and
    "administration" needs that family; the other families stay readable
    across groups."""

    def setUp(self):
        self.z = _Zabbix(self, {"host.get": [{"hostid": "1"}], "hostgroup.get": [], "mediatype.get": [],
                                "host.create": {"hostids": ["9"]}, "configuration.export": "{}",
                                "usermacro.get": []})

    def test_macros_are_not_read_through_a_host(self):
        _as(scopes=["monitoring"])
        error = self.z.refused("host_get", {"extra_params": {"selectMacros": "extend"}})
        self.assertIn("usermacro", error)
        self.assertIn("scope", error)
        self.assertEqual(self.z.sent, [])

    def test_users_are_not_read_through_a_media_type(self):
        _as(scopes=["alerts"])
        self.z.refused("mediatype_get", {"extra_params": {"selectUsers": "extend"}})
        self.assertEqual(self.z.sent, [])

    def test_macros_are_not_written_with_a_host(self):
        _as(scopes=["monitoring"])
        error = self.z.refused("host_create", {"params": {
            "host": "h", "groups": [{"groupid": "2"}], "macros": [{"macro": "{$X}", "value": "1"}]}})
        self.assertIn("usermacro", error)
        self.assertEqual(self.z.sent, [])

    def test_the_raw_call_is_held_to_the_same(self):
        _as(scopes=["monitoring", "extensions"])
        self.z.refused("zabbix_raw_api_call", {"method": "host.get", "params": {"selectMacros": "extend"}})
        self.z.refused("action_prepare", {"action": "host.update", "params": {
            "hostid": "1", "macros": [{"macro": "{$X}", "value": "1"}]}})
        self.assertEqual(self.z.sent, [])

    def test_an_export_names_only_what_the_token_may_read(self):
        _as(scopes=["configuration"])           # maps and images are "administration" families of their own
        error = self.z.refused("configuration_export", {"params": {"format": "yaml",
                                                                   "options": {"maps": ["1"]}}})
        self.assertIn("map", error)
        self.assertEqual(self.z.sent, [])

    def test_with_the_scope_the_select_is_sent(self):
        _as(scopes=["monitoring", "users"])
        self.z.ok("host_get", {"extra_params": {"selectMacros": "extend"}})
        self.assertEqual(self.z.methods(), ["host.get"])

    def test_selects_of_other_groups_stay_allowed(self):
        _as(scopes=["monitoring"])              # templates and value maps are "data_collection"
        self.z.ok("host_get", {"extra_params": {"selectParentTemplates": "extend", "selectValueMaps": "extend",
                                                "selectItems": "extend", "selectTriggers": "extend",
                                                "selectInterfaces": "extend"}})
        _as(scopes=["data_collection"])
        self.z.answers["template.get"] = []
        self.z.ok("template_get", {"extra_params": {"selectHosts": "extend", "selectItems": "extend"}})
        self.assertEqual(self.z.methods(), ["host.get", "template.get"])

    def test_a_wildcard_token_and_no_token_are_not_restricted(self):
        _as(scopes=["*"])
        self.z.ok("host_get", {"extra_params": {"selectMacros": "extend"}})
        current_token_info.set(None)
        self.z.ok("host_get", {"extra_params": {"selectMacros": "extend"}})
        self.assertEqual(self.z.methods(), ["host.get", "host.get"])

    def test_an_export_of_hosts_and_templates_needs_no_further_scope(self):
        _as(scopes=["configuration"])
        self.z.ok("configuration_export", {"params": {"format": "yaml",
                                                      "options": {"hosts": ["1"], "templates": ["2"]}}})
        _as(scopes=["administration"])
        self.z.ok("configuration_export", {"params": {"format": "yaml", "options": {"maps": ["1"]}}})
        self.assertEqual(self.z.methods(), ["configuration.export"] * 2)


class TestCompositeToolsAndResourcesFollowDisabledTools(unittest.TestCase):

    def test_a_composite_tool_that_reads_a_disabled_family_is_not_registered(self):
        z = _Zabbix(self, disabled_tools=_expand_tool_groups(["trigger"]))
        names = z.names()
        self.assertNotIn("trigger_get", names)
        self.assertNotIn("problem_active_get", names, "it reads trigger.get")
        self.assertIn("problem_history_get", names, "it does not")
        z = _Zabbix(self, disabled_tools=_expand_tool_groups(["history"]))
        names = z.names()
        for tool in ("item_history_summary_get", "graph_render"):
            self.assertNotIn(tool, names, tool)
        self.assertIn("problem_active_get", names)
        self.assertIn("anomaly_detect", names, "it reads trends, not history")

    def test_with_nothing_disabled_all_of_them_are_there(self):
        names = _Zabbix(self).names()
        for tool in ("problem_active_get", "problem_history_get", "anomaly_detect", "capacity_forecast",
                     "host_status_get", "infrastructure_summary_get", "graph_render"):
            self.assertIn(tool, names, tool)

    def _resources(self, **kwargs) -> set[str]:
        cfg = AppConfig(server=ServerConfig(), zabbix_servers={
            "prod": ZabbixServerConfig(name="prod", url="http://localhost", api_token="t", read_only=True)})
        mcp = MCPServer(name="test")
        _register_resources(mcp, ClientManager(cfg), **kwargs)
        return {str(r.uri) for r in mcp._resource_manager.list_resources()}

    def test_a_resource_of_a_disabled_family_is_not_offered(self):
        uris = self._resources(disabled_tools=_expand_tool_groups(["host", "template"]))
        self.assertNotIn("zabbix://prod/hosts", uris)
        self.assertNotIn("zabbix://prod/templates", uris)
        self.assertIn("zabbix://prod/problems", uris)
        uris = self._resources(tools_filter=_expand_tool_groups(["problem"]))
        self.assertEqual(uris, {"zabbix://prod/problems"})

    def test_without_the_settings_all_resources_are_offered(self):
        self.assertEqual(self._resources(), {
            "zabbix://prod/hosts", "zabbix://prod/problems", "zabbix://prod/hostgroups",
            "zabbix://prod/templates"})


class TestAValueMapNameIsLookedUpOnlyWhereValueMapsMayBeRead(unittest.TestCase):

    def setUp(self):
        self.answers = {"valuemap.get": [{"valuemapid": "7", "name": "State"}],
                        "item.create": {"itemids": ["1"]}}
        self.params = {"params": {"name": "i", "key_": "k", "hostid": "1", "type": 2, "value_type": 3,
                                  "valuemap": {"name": "State"}}}

    def test_not_for_a_token_without_the_scope(self):
        z = _Zabbix(self, self.answers)
        _as(scopes=["monitoring"])              # value maps are "data_collection"
        error = z.refused("item_create", self.params)
        self.assertIn("valuemap", error)
        self.assertEqual(z.sent, [], "the lookup told a caller which value maps exist")

    def test_not_where_value_maps_are_switched_off(self):
        z = _Zabbix(self, self.answers, disabled_tools=_expand_tool_groups(["valuemap"]))
        z.refused("item_create", self.params)
        self.assertEqual(z.sent, [])

    def test_with_the_scope_the_name_is_resolved_as_before(self):
        z = _Zabbix(self, self.answers)
        _as(scopes=["monitoring", "data_collection"])
        z.ok("item_create", self.params)
        self.assertEqual(z.methods(), ["valuemap.get", "item.create"])
        self.assertEqual(z.sent[1][1]["valuemapid"], "7")


# --------------------------------------------------------------------------- the by-name tools

class TestTheByNameToolsNeedTheirOwnScope(unittest.TestCase):
    """tools/list hides zabbix_raw_api_call from a token without "extensions";
    a call by its name went through."""

    def setUp(self):
        self.z = _Zabbix(self, {"host.get": [{"hostid": "1"}], "host.delete": {"hostids": ["1"]}})

    def test_a_token_without_the_scope_cannot_call_them(self):
        _as(scopes=["monitoring"])
        for tool, arguments in (("zabbix_raw_api_call", {"method": "host.get", "params": {}}),
                                ("action_prepare", {"action": "host.update", "params": {"hostid": "1"}}),
                                ("action_confirm", {"confirmation_token": "x" * 20})):
            with self.subTest(tool=tool):
                self.assertIn("extensions", self.z.refused(tool, arguments))
        self.assertEqual(self.z.sent, [])

    def test_the_group_or_the_name_of_the_tool_opens_it(self):
        _as(scopes=["monitoring", "extensions"])
        self.z.ok("zabbix_raw_api_call", {"method": "host.get", "params": {}})
        _as(scopes=["monitoring", "zabbix_raw_api_call"])
        self.z.ok("zabbix_raw_api_call", {"method": "host.get", "params": {}})
        _as(scopes=["*"])
        self.z.ok("zabbix_raw_api_call", {"method": "host.get", "params": {}})
        self.assertEqual(self.z.methods(), ["host.get"] * 3)

    def test_the_scope_of_the_method_is_still_asked_on_top(self):
        _as(scopes=["extensions"])
        self.assertIn("host", self.z.refused("zabbix_raw_api_call", {"method": "host.get", "params": {}}))
        self.assertEqual(self.z.sent, [])


class TestAMethodNameIsAMethodName(unittest.TestCase):

    def setUp(self):
        self.z = _Zabbix(self, {"host.get": [], "host.delete": {"hostids": ["1"]},
                                "hostinterface.replacehostinterfaces": {}})

    def test_text_that_is_not_a_name_is_refused_where_it_comes_in(self):
        bad = ("host.delete\nINFO forged line", "host.delete\x1b[2J", "host.get.extra", "host", "host.",
               ".get", "host.get ", "h" * 70 + ".get", "host.g\u202eet", "")
        for action in bad:
            with self.subTest(action=action):
                self.assertIn("Invalid API method format",
                              self.z.refused("action_prepare", {"action": action, "params": {}}))
                self.assertIn("Invalid API method format",
                              self.z.refused("zabbix_raw_api_call", {"method": action, "params": {}}))
        self.assertEqual(self.z.sent, [])

    def test_the_longest_real_method_names_pass(self):
        self.z.ok("zabbix_raw_api_call", {"method": "host.get", "params": {}})
        text = self.z.ok("action_prepare", {"action": "hostinterface.replacehostinterfaces",
                                           "params": {"hostid": "1", "interfaces": []}})
        self.assertIn("confirmation_token", text)


class TestPreparedWritesAreBounded(unittest.TestCase):

    def setUp(self):
        self.z = _Zabbix(self, {"host.delete": {"hostids": ["1"]}, "host.update": {"hostids": ["1"]}},
                         rate_limit=100000)

    def _prepare(self, hostid: str = "1") -> str:
        text = self.z.ok("action_prepare", {"action": "host.update", "params": {"hostid": hostid}})
        return json.loads(text[text.index("{"):])["confirmation_token"]

    def test_one_caller_cannot_keep_more_than_its_share(self):
        _as(id="a", name="a", scopes=["*"])
        refused = None
        for count in range(1, 400):
            error = self.z.tried("action_prepare", {"action": "host.update", "params": {"hostid": "1"}})
            if error:
                refused = (count, error)
                break
        self.assertIsNotNone(refused, "400 prepared writes of one caller were all kept")
        self.assertEqual(refused[0], server_module._PENDING_ACTIONS_PER_CALLER + 1)
        self.assertIn("action_confirm", refused[1])
        # another caller is not affected by it
        _as(id="b", name="b", scopes=["*"])
        self._prepare()

    def test_the_bytes_one_caller_keeps_are_bounded(self):
        _as(id="a", name="a", scopes=["*"])
        big = {"hostid": "1", "description": "x" * (3 * 1024 * 1024)}
        kept = 0
        for _ in range(40):                      # 40 x 3 MiB = 120 MiB
            if self.z.tried("action_prepare", {"action": "host.update", "params": big}):
                break
            kept += 1
        self.assertLess(kept, 40, "120 MiB of prepared writes of one caller were kept")
        self.assertLessEqual(kept * 3 * 1024 * 1024, server_module._PENDING_BYTES_PER_CALLER)
        self.assertGreaterEqual(kept, 5, "several large prepared writes are still kept")

    def test_a_prepared_write_counts_against_the_rate_limit(self):
        z = _Zabbix(self, {"host.update": {"hostids": ["1"]}}, rate_limit=5)
        _as(id="a", name="a", scopes=["*"])
        errors = [e for e in (z.tried("action_prepare", {"action": "host.update", "params": {"hostid": "1"}})
                              for _ in range(12)) if e]
        self.assertTrue(errors, "twelve prepares passed a limit of five calls a minute")
        self.assertIn("ate limit", errors[0])

    def test_a_usual_number_of_prepared_writes_is_kept_and_confirmed(self):
        _as(id="a", name="a", scopes=["*"])
        tokens = [self._prepare(str(i)) for i in range(50)]
        self.assertEqual(len(set(tokens)), 50)
        self.z.ok("action_confirm", {"confirmation_token": tokens[0]})
        self.z.ok("action_confirm", {"confirmation_token": tokens[49]})
        self.assertEqual(self.z.methods(), ["host.update", "host.update"])
        self.assertEqual(self.z.sent[1][1], {"hostid": "49"})


class TestAFailedConfirmationSaysWhatTheRawCallSays(unittest.TestCase):

    def _confirm_failing_with(self, exc: BaseException) -> str:
        z = _Zabbix(self, {"host.update": exc})
        text = z.ok("action_prepare", {"action": "host.update", "params": {"hostid": "1"}})
        token = json.loads(text[text.index("{"):])["confirmation_token"]
        with self.assertLogs("zabbix_mcp", level="WARNING"):
            return z.refused("action_confirm", {"confirmation_token": token})

    def test_an_internal_failure_stays_in_the_log(self):
        secret = "https://zabbix.internal.example/api_jsonrpc.php?auth=0123456789abcdef"
        error = self._confirm_failing_with(RuntimeError(f"unexpected answer from {secret}"))
        self.assertNotIn("zabbix.internal.example", error)
        self.assertNotIn("0123456789abcdef", error)
        self.assertIn("host.update", error)
        self.assertIn("server logs", error)

    def test_what_zabbix_answered_is_still_passed_on(self):
        from zabbix_utils.exceptions import APIRequestError
        error = self._confirm_failing_with(APIRequestError({
            "code": -32602, "message": "Invalid params.", "data": "No permissions to referred object.",
            "body": {"method": "host.update"}}))
        self.assertIn("No permissions to referred object", error)


class TestAHealthCheckIsCountedAndDoesNotLogInEachTime(unittest.TestCase):

    def test_repeated_checks_reuse_the_connection_check(self):
        z = _Zabbix(self, rate_limit=100000)
        with patch.object(z.mgr, "check_connection") as check:
            for _ in range(25):
                z.ok("health_check", {})
        self.assertEqual(check.call_count, 1, "every call dropped the shared connection and logged in again")

    def test_a_failed_check_is_reported_and_reused_as_well(self):
        z = _Zabbix(self, rate_limit=100000)
        with patch.object(z.mgr, "check_connection", side_effect=ConnectionError("down")) as check:
            with self.assertLogs("zabbix_mcp", level="WARNING"):
                first = z.ok("health_check", {})
                second = z.ok("health_check", {})
        self.assertEqual(check.call_count, 1)
        self.assertEqual(json.loads(first[first.index("{"):])["zabbix_servers"],
                         json.loads(second[second.index("{"):])["zabbix_servers"])
        self.assertNotIn('"ok"', json.dumps(json.loads(first[first.index("{"):])["zabbix_servers"]))

    def test_it_counts_against_the_rate_limit(self):
        z = _Zabbix(self, rate_limit=5)
        _as(id="a", name="a", scopes=["*"])
        with patch.object(z.mgr, "check_connection"):
            errors = [e for e in (z.tried("health_check", {}) for _ in range(12)) if e]
        self.assertTrue(errors, "twelve health checks passed a limit of five calls a minute")

    def test_a_check_after_the_reuse_time_asks_again(self):
        z = _Zabbix(self, rate_limit=100000)
        with patch.object(z.mgr, "check_connection") as check:
            z.ok("health_check", {})
            with patch.object(server_module, "_HEALTH_CHECK_REUSE_SECONDS", 0.0):
                z.ok("health_check", {})
        self.assertEqual(check.call_count, 2)


# --------------------------------------------------------------------------- source_file

class TestSourceFileIsBoundedAndNotReadThroughALink(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(os.path.realpath(self.tmp.name))
        self.allowed = self.root / "imports"
        (self.allowed / "sub" / "deeper").mkdir(parents=True)
        self.outside = self.root / "outside"
        self.outside.mkdir()
        (self.outside / "secret.yaml").write_text("secret: 1\n")

    def _read(self, path) -> dict:
        return server_module._resolve_source_file({"source_file": str(path)},
                                                  allowed_import_dirs=[str(self.allowed)])

    def test_a_file_beyond_the_size_limit_is_not_read(self):
        path = self.allowed / "big.yaml"
        path.write_text("a: 1\n" * 2000)
        with patch.object(server_module, "_SOURCE_FILE_MAX_BYTES", 4096, create=True):
            with self.assertRaises(ValueError) as ctx:
                self._read(path)
        self.assertIn("larger than", str(ctx.exception))

    def test_a_file_that_grows_after_the_size_was_looked_at_is_not_read_whole(self):
        path = self.allowed / "grows.yaml"
        path.write_text("a: 1\n" * 2000)
        real_fstat = os.fstat

        def small(fd):
            status = real_fstat(fd)
            if stat.S_ISREG(status.st_mode):
                fields = list(status)
                fields[stat.ST_SIZE] = 10
                return os.stat_result(fields)
            return status

        with patch.object(server_module, "_SOURCE_FILE_MAX_BYTES", 4096, create=True), \
                patch("os.fstat", side_effect=small):
            with self.assertRaises(ValueError):
                self._read(path)

    def test_a_large_template_within_the_limit_is_read(self):
        self.assertGreaterEqual(server_module._SOURCE_FILE_MAX_BYTES, 64 * 1024 * 1024)
        path = self.allowed / "sub" / "deeper" / "template.yaml"
        text = "zabbix_export:\n" + "  # item\n" * (20 * 1024 * 1024 // 9)     # 20 MiB
        path.write_text(text)
        params = self._read(path)
        self.assertEqual(len(params["source"]), len(text))
        self.assertEqual(params["format"], "yaml")

    def test_a_directory_swapped_for_a_link_after_the_check_is_not_followed(self):
        target = self.allowed / "sub" / "deeper" / "t.yaml"
        target.write_text("ok: 1\n")
        (self.outside / "deeper").mkdir()
        (self.outside / "deeper" / "t.yaml").write_text("secret: 1\n")
        real_open = os.open
        swapped = []

        def swap_then_open(path, flags, *args, **kwargs):
            # the containment check has passed; the directory is replaced
            # before the first open, as a writer of the import directory can
            if not swapped:
                swapped.append(True)
                os.rename(self.allowed / "sub", self.allowed / "sub.real")
                os.symlink(self.outside, self.allowed / "sub")
            return real_open(path, flags, *args, **kwargs)

        # (a plain function, known to the os module as one that takes dir_fd)
        with patch("os.open", swap_then_open), \
                patch("os.supports_dir_fd", set(os.supports_dir_fd) | {swap_then_open}):
            with self.assertRaises(ValueError) as ctx:
                self._read(target)
        self.assertTrue(swapped)
        self.assertNotIn("secret", str(ctx.exception))

    def test_a_file_in_a_subdirectory_is_read_as_before(self):
        target = self.allowed / "sub" / "deeper" / "t.yaml"
        target.write_text("ok: 1\n")
        self.assertEqual(self._read(target)["source"], "ok: 1\n")
        direct = self.allowed / "t.xml"
        direct.write_text("<zabbix_export/>")
        self.assertEqual(self._read(direct)["source"], "<zabbix_export/>")


# --------------------------------------------------------------------------- reports

class _Engine:
    """Stands in for the PDF engine, which needs weasyprint."""
    custom_templates: dict = {}
    company_name = "Configured Ltd"

    def __init__(self, *args, **kwargs):
        self.contexts: list[dict] = []

    def load_custom_templates(self, templates):
        pass

    def generate_report(self, report_type, context, template=None, tz=None):
        self.contexts.append(dict(context))
        return b"%PDF-1.7 " + b"x" * 5000


class _Reports(unittest.TestCase):

    def setUp(self):
        from zabbix_mcp.admin import audit_writer
        from zabbix_mcp.reporting import data_fetcher, engine
        self.engines: list[_Engine] = []
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        patcher = patch.object(audit_writer, "AUDIT_LOG_PATH", Path(self.tmp.name) / "audit.log")
        patcher.start()
        self.addCleanup(patcher.stop)

        def make(*args, **kwargs):
            self.engines.append(_Engine())
            return self.engines[-1]

        for target, name, value in ((engine, "REPORTING_AVAILABLE", True), (engine, "ReportEngine", make)):
            patcher = patch.object(target, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)
        patcher = patch.object(data_fetcher, "fetch_availability_data",
                               lambda manager, srv, params, tz=None: {"hosts": [], "company": params["company"]})
        patcher.start()
        self.addCleanup(patcher.stop)
        self.z = _Zabbix(self)
        if "report_generate" not in self.z.names():
            self.skipTest("report_generate is not registered in this environment")


class TestTheCompanyNameOfAReportIsAName(_Reports):

    def test_megabytes_of_text_are_not_laid_out(self):
        error = self.z.refused("report_generate", {"report_type": "availability", "hostgroupid": "2",
                                                   "company": "A" * 2_000_000})
        self.assertIn("company", error)
        self.assertEqual(self.engines[0].contexts, [], "nothing was rendered")

    def test_line_breaks_do_not_reach_the_document_or_the_mail_subject(self):
        self.z.ok("report_generate", {"report_type": "availability", "hostgroupid": "2",
                                      "company": "Acme\r\nBcc: someone@example.com\x00\x1b[2J  Ltd"})
        company = self.engines[0].contexts[0]["company"]
        self.assertEqual(company, "Acme Bcc: someone@example.com[2J Ltd")

    def test_a_long_real_name_is_printed_as_it_is(self):
        name = "Zprostredkovatelska a poradenska spolecnost pro monitoring, s.r.o. - " + "Ostrava " * 20
        name = name.strip()
        self.assertLessEqual(len(name), 300)
        self.z.ok("report_generate", {"report_type": "availability", "hostgroupid": "2", "company": name})
        self.assertEqual(self.engines[0].contexts[0]["company"], name)

    def test_without_a_company_the_configured_one_is_used(self):
        self.z.ok("report_generate", {"report_type": "availability", "hostgroupid": "2"})
        self.assertEqual(len(self.engines[0].contexts), 1)


class TestACancelledReportStillRecordsItsMail(unittest.TestCase):

    def test_work_that_cannot_be_taken_back_is_finished_and_recorded(self):
        done = []

        async def scenario():
            started = asyncio.Event()

            async def deliver():
                started.set()
                await asyncio.sleep(0.05)       # the mail is on its way
                done.append("report.emailed")

            task = asyncio.ensure_future(server_module._finished_even_if_cancelled(deliver()))
            await started.wait()
            task.cancel()
            with self.assertRaises(asyncio.CancelledError):
                await task
            await asyncio.sleep(0.15)

        asyncio.run(scenario())
        self.assertEqual(done, ["report.emailed"])

    def test_the_result_and_a_failure_are_passed_on_when_nothing_is_cancelled(self):
        async def value():
            return 7

        async def fails():
            raise ToolError("no such recipient")

        async def scenario():
            self.assertEqual(await server_module._finished_even_if_cancelled(value()), 7)
            with self.assertRaises(ToolError):
                await server_module._finished_even_if_cancelled(fails())

        asyncio.run(scenario())

    def test_report_generate_delivers_through_it(self):
        import inspect
        source = inspect.getsource(server_module._register_tools)
        delivery = source[source.index("async def _deliver()"):]
        self.assertIn("send_report_email", delivery[:delivery.index("_finished_even_if_cancelled(_deliver())")])
        self.assertIn('"report.emailed"', delivery[:delivery.index("_finished_even_if_cancelled(_deliver())")])


# --------------------------------------------------------------------------- the audit log

class _Audit(unittest.TestCase):
    """The real ZabbixMCPServer.call_tool with the audit log in a temporary file."""

    MODE = "all"

    def setUp(self):
        from zabbix_mcp.admin import audit_writer
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.audit = Path(self.tmp.name) / "audit.log"
        patcher = patch.object(audit_writer, "AUDIT_LOG_PATH", self.audit)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.cfg = AppConfig(
            server=ServerConfig(timezone="UTC", audit_tool_calls=self.MODE, rate_limit=100000),
            zabbix_servers={"t": ZabbixServerConfig(name="t", url="http://localhost", api_token="x",
                                                    read_only=False)})
        self.mgr = ClientManager(self.cfg)
        self.sent: list = []
        for name, value in (("_do_call", self._do_call), ("_get_client", lambda name: object()),
                            ("get_version", lambda name: "7.0.5"), ("get_zabbix_timezone", lambda name: "UTC")):
            patcher = patch.object(self.mgr, name, side_effect=value)
            patcher.start()
            self.addCleanup(patcher.stop)
        self.mcp = server_module.ZabbixMCPServer(name="test")
        self.mcp.audit_config = self.cfg
        self.mcp.audit_clients = self.mgr
        _register_tools(self.mcp, self.mgr, None, None, config=self.cfg)
        self.addCleanup(current_token_info.set, None)

    def _do_call(self, client, method, params):
        self.sent.append((method, params))
        return {"hostids": ["1"]} if not method.endswith(".get") else []

    def call(self, name: str, arguments: dict):
        try:
            return asyncio.run(self.mcp.call_tool(name, arguments))
        except ToolError as exc:
            return exc

    def rows(self) -> list[dict]:
        if not self.audit.exists():
            return []
        rows = [json.loads(line) for line in self.audit.read_text().splitlines() if line.strip()]
        return [r for r in rows if r["action"] == "tool_call"]


class TestRefusedCallsDoNotFillTheAuditLog(_Audit):

    def test_one_caller_writes_a_bounded_number_of_refusals_a_minute(self):
        _as(id="ro", name="ro", scopes=["*"], read_only=True)
        for _ in range(500):
            self.call("host_delete", {"ids": ["1"]})
        rows = self.rows()
        self.assertEqual(self.sent, [])
        self.assertLessEqual(len(rows), server_module._AUDIT_REFUSED_PER_MINUTE,
                             "500 refused calls wrote 500 rows and pushed older entries out")
        self.assertIn("note", rows[-1]["details"], "the last row of the minute says that more are not written")

    def test_what_was_left_out_is_counted_on_the_next_row(self):
        budget = server_module._RefusedRowBudget()
        limit = server_module._AUDIT_REFUSED_PER_MINUTE
        results = [budget.take("a", now=100.0) for _ in range(limit + 40)]
        self.assertEqual(sum(1 for written, _l, _n in results if written), limit)
        self.assertEqual(budget.take("a", now=161.0), (True, 40, False))

    def test_another_caller_is_still_written(self):
        _as(id="ro", name="ro", scopes=["*"], read_only=True)
        for _ in range(200):
            self.call("host_delete", {"ids": ["1"]})
        _as(id="other", name="other", scopes=["*"], read_only=True)
        self.call("host_delete", {"ids": ["1"]})
        self.assertEqual(self.rows()[-1]["user"], "other")

    def test_a_usual_number_of_refusals_is_written_row_by_row(self):
        _as(id="ro", name="ro", scopes=["*"], read_only=True)
        for _ in range(20):
            self.call("host_delete", {"ids": ["1"]})
        rows = self.rows()
        self.assertEqual(len(rows), 20)
        self.assertNotIn("note", rows[-1]["details"])

    def test_calls_that_went_to_zabbix_are_all_written(self):
        _as(id="rw", name="rw", scopes=["*"])
        for _ in range(150):
            self.call("host_delete", {"ids": ["1"]})
        self.assertEqual(len(self.rows()), 150)


class TestTheAuditRowOfAByNameToolNamesTheMethod(_Audit):

    MODE = "writes"

    def test_the_raw_call(self):
        _as(id="rw", name="rw", scopes=["*"])
        self.call("zabbix_raw_api_call", {"method": "host.delete", "params": ["1"]})
        (row,) = self.rows()
        self.assertEqual(row["target_id"], "zabbix_raw_api_call")
        self.assertEqual(row["details"].get("zabbix_method"), "host.delete")

    def test_a_prepared_write_and_its_confirmation(self):
        _as(id="rw", name="rw", scopes=["*"])
        text = _text(self.call("action_prepare", {"action": "host.update", "params": {"hostid": "1"}}))
        token = json.loads(text[text.index("{"):])["confirmation_token"]
        self.call("action_confirm", {"confirmation_token": token})
        methods = {r["target_id"]: r["details"].get("zabbix_method") for r in self.rows()}
        self.assertEqual(methods.get("action_confirm"), "host.update")
        self.assertEqual(self.sent[-1][0], "host.update")

    def test_text_that_is_not_a_method_name_is_never_written(self):
        _as(id="rw", name="rw", scopes=["*"])
        self.call("zabbix_raw_api_call", {"method": "host.delete\nforged", "params": {}})
        self.call("zabbix_raw_api_call", {"method": "S3CR3T-not-a-method", "params": {}})
        text = self.audit.read_text() if self.audit.exists() else ""
        self.assertNotIn("forged", text)
        self.assertNotIn("S3CR3T", text)

    def test_a_generated_tool_has_no_such_field(self):
        _as(id="rw", name="rw", scopes=["*"])
        self.call("host_delete", {"ids": ["1"]})
        (row,) = self.rows()
        self.assertNotIn("zabbix_method", row["details"])


class TestTheAuditRowNamesTheUserBehindAnOAuthClient(_Audit):

    MODE = "writes"

    def test_two_users_of_one_client_are_told_apart(self):
        for user in ("alice", "bob"):
            _as(id="oauth:desktop-app", name=f"oauth:desktop-app:{user}", scopes=["*"])
            self.call("host_delete", {"ids": ["1"]})
        rows = self.rows()
        self.assertEqual([r["details"].get("subject") for r in rows], ["alice", "bob"])
        self.assertEqual(rows[0]["user"], rows[1]["user"], "the client is still what the row is filed under")

    def test_a_subject_cannot_break_the_row(self):
        from zabbix_mcp.usage import subject_of
        subject = subject_of(SimpleNamespace(id="oauth:c", name="oauth:c:eve\nINFO forged" + "x" * 500))
        self.assertNotIn("\n", subject)
        self.assertLessEqual(len(subject), 125)

    def test_a_configured_token_has_no_subject(self):
        _as(id="ci", name="CI pipeline", scopes=["*"])
        self.call("host_delete", {"ids": ["1"]})
        (row,) = self.rows()
        self.assertNotIn("subject", row["details"])
        self.assertEqual(row["user"], "CI pipeline")


class TestArgumentNamesStayOutOfAnAuditedError(unittest.TestCase):

    def test_a_key_of_a_nested_argument_is_replaced_like_a_value(self):
        secret = "S3CR3T-KEY-NAME"
        text = server_module._audit_error_text(
            RuntimeError(f'Invalid parameter "/1/{secret}": unexpected parameter "{secret}".'),
            [{"params": {secret: "1", "host": "web01"}}, []], set())
        self.assertNotIn(secret, text)

    def test_text_that_is_no_argument_stays(self):
        text = server_module._audit_error_text(
            RuntimeError('Invalid parameter "/1/groups": cannot be empty.'),
            [{"params": {"host": "web01"}}, []], set())
        self.assertIn("cannot be empty", text)
        self.assertIn("/1/groups", text)


# --------------------------------------------------------------------------- an endpoint without authentication

def _scope(path="/mcp", client="192.0.2.10", headers=(), method="POST"):
    return {"type": "http", "path": path, "method": method, "client": (client, 5555),
            "headers": [(k.lower().encode(), v.encode()) for k, v in headers]}


def _status(app, scope) -> int:
    seen = []

    async def send(message):
        if message["type"] == "http.response.start":
            seen.append(message["status"])

    async def receive():
        return {"type": "http.request", "body": b"", "more_body": False}

    asyncio.run(app(scope, receive, send))
    return seen[0]


async def _inner(scope, receive, send):
    await send({"type": "http.response.start", "status": 200, "headers": []})
    await send({"type": "http.response.body", "body": b"ok"})


def _layers(open_endpoint=True, bind_host="0.0.0.0", **fields):
    cfg = SimpleNamespace(allowed_hosts=None, cors_origins=None, trusted_proxies=None, public_url=None,
                          additional_hosts=None, allowed_origins=None)
    cfg.__dict__.update(fields)
    return server_module._AccessLayers(_inner, cfg, open_endpoint=open_endpoint, bind_host=bind_host).app


class TestAnOpenEndpointIsNotServedToAWebPageUnderItsOwnName(unittest.TestCase):

    def setUp(self):
        from zabbix_mcp import access_diagnostics
        self.addCleanup(access_diagnostics.diagnostics.reset)

    def _refused(self, app, scope) -> None:
        with self.assertLogs("zabbix_mcp", level="WARNING"):
            self.assertEqual(_status(app, scope), 421)

    def test_a_browser_request_under_a_foreign_name_is_refused(self):
        app = _layers()
        for path in ("/mcp", "/sse", "/messages/", "/health/ready", "/metrics"):
            with self.subTest(path=path):
                self._refused(app, _scope(path, headers=[("Host", "rebind.attacker.example:8080"),
                                                         ("Origin", "http://rebind.attacker.example:8080")]))
        self._refused(app, _scope("/health/ready", method="GET", headers=[
            ("Host", "rebind.attacker.example"), ("Sec-Fetch-Site", "same-origin")]))

    def test_it_is_refused_on_a_local_listen_address_as_well(self):
        app = _layers(bind_host="127.0.0.1")
        self._refused(app, _scope("/health/ready", client="127.0.0.1", headers=[
            ("Host", "rebind.attacker.example:8080"), ("Origin", "http://rebind.attacker.example:8080")]))

    def test_readiness_on_a_local_listen_address_takes_only_local_names(self):
        # a same-origin GET of a page over plain HTTP carries neither header
        app = _layers(bind_host="127.0.0.1")
        self._refused(app, _scope("/health/ready", client="127.0.0.1", method="GET",
                                  headers=[("Host", "rebind.attacker.example:8080")]))
        self.assertEqual(_status(app, _scope("/health/ready", client="127.0.0.1", method="GET",
                                             headers=[("Host", "127.0.0.1:8080")])), 200)
        self.assertEqual(_status(app, _scope("/health/ready", client="127.0.0.1", method="GET",
                                             headers=[("Host", "localhost:8080")])), 200)

    def test_a_refusal_is_shown_to_the_operator(self):
        from zabbix_mcp import access_diagnostics
        access_diagnostics.diagnostics.reset()
        self._refused(_layers(), _scope(headers=[("Host", "rebind.attacker.example"), ("Origin", "http://x")]))
        refused = access_diagnostics.diagnostics.snapshot()["refused"][access_diagnostics.HOST]
        self.assertEqual([e["value"] for e in refused], ["rebind.attacker.example"])

    # -- what must keep working ------------------------------------------------

    def test_a_client_that_is_not_a_browser_is_served_under_any_name(self):
        app = _layers()
        for path in ("/mcp", "/sse", "/messages/", "/health/ready", "/metrics", "/health"):
            for host in ("zabbix-mcp.internal.example:8080", "mcp", "some-host.lan", "10.20.30.40:8080"):
                with self.subTest(path=path, host=host):
                    self.assertEqual(_status(app, _scope(path, headers=[("Host", host)])), 200)

    def test_a_browser_is_served_under_an_address_and_under_localhost(self):
        app = _layers()
        for host in ("192.168.1.20:8080", "10.0.0.5", "127.0.0.1:8080", "localhost:8080", "[::1]:8080",
                     "[2001:db8::1]:8080", "LOCALHOST:8080"):
            with self.subTest(host=host):
                self.assertEqual(_status(app, _scope(headers=[
                    ("Host", host), ("Origin", f"http://{host}"), ("Sec-Fetch-Site", "same-origin")])), 200)

    def test_a_browser_is_served_under_a_configured_name(self):
        app = _layers(public_url="https://mcp.example.com", additional_hosts=["mcp.internal.example:8080"])
        for host in ("mcp.example.com", "mcp.example.com:443", "mcp.internal.example:8080"):
            with self.subTest(host=host):
                self.assertEqual(_status(app, _scope(headers=[("Host", host), ("Origin", "https://app.example")])), 200)
        with self.assertLogs("zabbix_mcp", level="WARNING"):
            self.assertEqual(_status(app, _scope(headers=[("Host", "other.example"),
                                                          ("Origin", "https://other.example")])), 421)

    def test_a_page_whose_origin_the_operator_listed_is_served(self):
        app = _layers(cors_origins=["https://inspector.example.com"])
        self.assertEqual(_status(app, _scope(headers=[("Host", "mcp.lan:8080"),
                                                      ("Origin", "https://inspector.example.com")])), 200)

    def test_with_client_authentication_nothing_is_checked(self):
        app = _layers(open_endpoint=False)
        for path in ("/mcp", "/health/ready"):
            self.assertEqual(_status(app, _scope(path, headers=[
                ("Host", "any.name.example"), ("Origin", "https://any.name.example")])), 200)
        app = _layers(open_endpoint=False, bind_host="127.0.0.1")
        self.assertEqual(_status(app, _scope("/health/ready", headers=[("Host", "any.name.example")])), 200)

    def test_liveness_and_links_that_carry_their_own_secret_are_left_alone(self):
        app = _layers()
        for path in ("/health", "/reports/abc.pdf", "/charts/abc.png"):
            with self.subTest(path=path):
                self.assertEqual(_status(app, _scope(path, method="GET", headers=[
                    ("Host", "status.example"), ("Origin", "https://status.example")])), 200)

    def test_a_reload_takes_a_new_public_url_into_account(self):
        cfg = SimpleNamespace(allowed_hosts=None, cors_origins=None, trusted_proxies=None, public_url=None,
                              additional_hosts=None, allowed_origins=None)
        layers = server_module._AccessLayers(_inner, cfg, open_endpoint=True, bind_host="0.0.0.0")
        scope = _scope(headers=[("Host", "mcp.example.com"), ("Origin", "https://app.example")])
        with self.assertLogs("zabbix_mcp", level="WARNING"):
            self.assertEqual(_status(layers.app, scope), 421)
        cfg.public_url = "https://mcp.example.com"
        layers.configure(cfg, None)
        self.assertEqual(_status(layers.app, scope), 200)


class TestGuessingABearerTokenIsSlowedDown(unittest.TestCase):

    def _app(self, valid: str = "the-right-token"):
        async def inner(scope, receive, send):
            sent = dict(scope["headers"]).get(b"authorization", b"").decode()
            status = 200 if sent in ("", f"Bearer {valid}") else 401
            await send({"type": "http.response.start", "status": status, "headers": []})
            await send({"type": "http.response.body", "body": b""})

        cfg = SimpleNamespace(allowed_hosts=None, cors_origins=None, trusted_proxies=None, public_url=None,
                              additional_hosts=None, allowed_origins=None)
        return server_module._AccessLayers(inner, cfg).app

    def _try(self, app, token: str | None, client: str = "198.51.100.7") -> int:
        headers = [("Host", "10.0.0.1:8080")] + ([("Authorization", f"Bearer {token}")] if token else [])
        return _status(app, _scope(client=client, headers=headers))

    def test_a_loop_of_guesses_is_answered_429(self):
        app = self._app()
        with self.assertLogs("zabbix_mcp", level="WARNING"):
            statuses = [self._try(app, f"guess-{i}") for i in range(1000)]
        self.assertIn(429, statuses, "a thousand guesses in a row were all looked at")
        self.assertEqual(statuses.count(401), server_module._BEARER_FAILURES_MAX)
        self.assertEqual(self._try(app, "the-right-token", client="203.0.113.50"), 200,
                         "another address is not affected")

    def test_a_client_that_retries_an_expired_token_is_not_locked_out(self):
        app = self._app()
        statuses = [self._try(app, "expired") for _ in range(60)]
        self.assertEqual(set(statuses), {401})
        self.assertEqual(self._try(app, "the-right-token"), 200)

    def test_requests_without_a_token_are_never_counted(self):
        app = self._app()
        with self.assertLogs("zabbix_mcp", level="WARNING"):
            for i in range(server_module._BEARER_FAILURES_MAX + 5):
                self._try(app, f"guess-{i}")
        self.assertEqual(self._try(app, None), 200)

    def test_the_block_ends_with_the_window(self):
        app = self._app()
        with self.assertLogs("zabbix_mcp", level="WARNING"):
            for i in range(server_module._BEARER_FAILURES_MAX + 1):
                self._try(app, f"guess-{i}")
        self.assertEqual(self._try(app, "the-right-token"), 429)
        with patch.object(server_module, "_BEARER_FAILURES_WINDOW", 0.0):
            self.assertEqual(self._try(app, "the-right-token"), 200)

    def test_a_short_auth_token_is_warned_about_and_a_generated_one_is_not(self):
        with self.assertLogs("zabbix_mcp", level="WARNING") as logs:
            self.assertTrue(server_module._warn_short_auth_token("hunter2"))
        self.assertIn("7 characters", logs.output[0])
        self.assertNotIn("hunter2", logs.output[0])
        self.assertFalse(server_module._warn_short_auth_token("zmcp_" + "a" * 43))
        self.assertFalse(server_module._warn_short_auth_token(None))


class TestTheAuthenticationSettingSaysWhatTheEndpointEnforces(unittest.TestCase):

    def _watch(self, **kwargs):
        from zabbix_mcp.token_store import TokenStore
        config = AppConfig(server=ServerConfig(), zabbix_servers={
            "a": ZabbixServerConfig("a", "http://127.0.0.1:9/zbx", "t")})
        store = TokenStore()
        store.load_from_config({"m": {"name": "M", "token_hash": "sha256:" + "1" * 64, "allow_metrics": True}})
        watch = server_module._Watch(config, server_module.ZabbixMCPServer(name="t"), ClientManager(config),
                                     store, host="127.0.0.1", port=1, **kwargs)
        self.addCleanup(watch.stop)
        return watch

    def _authentication(self, watch) -> float:
        from test_metrics import parse
        from zabbix_mcp.metrics import render
        watch.tokens_loaded()
        series = parse(render(watch._observer.metrics.families()))[1]
        (value,) = [v for k, v in series.items() if k[0] == "zabbix_mcp_setting_enabled"
                    and ("setting", "authentication") in k]
        return value

    def test_a_token_created_after_an_open_start_does_not_turn_it_on(self):
        self.assertEqual(self._authentication(self._watch(endpoint_auth=False)), 0)

    def test_an_endpoint_with_authentication_reports_it(self):
        self.assertEqual(self._authentication(self._watch(endpoint_auth=True)), 1)

    def test_where_nobody_said_the_configuration_is_reported_as_before(self):
        self.assertEqual(self._authentication(self._watch()), 1)


class TestAStoredClientAboveTheScopeCeilingIsReported(unittest.TestCase):

    def setUp(self):
        getattr(server_module, "_CEILING_WARNED", set()).clear()

    def test_a_client_stored_with_more_than_the_ceiling_is_named_once(self):
        client = SimpleNamespace(scope="monitoring users administration")
        with self.assertLogs("zabbix_mcp", level="WARNING") as logs:
            self.assertTrue(server_module._warn_client_above_ceiling("old-client", client, ["monitoring"]))
        self.assertEqual(len(logs.output), 1)
        self.assertIn("old-client", logs.output[0])
        self.assertIn("users, administration", logs.output[0])
        with self.assertNoLogs("zabbix_mcp", level="WARNING"):
            server_module._warn_client_above_ceiling("old-client", client, ["monitoring"])

    def test_a_client_without_a_scope_of_its_own_is_one_with_everything(self):
        with self.assertLogs("zabbix_mcp", level="WARNING"):
            self.assertTrue(server_module._warn_client_above_ceiling(
                "wide", SimpleNamespace(scope=None), ["monitoring"]))

    def test_a_client_within_the_ceiling_and_an_open_ceiling_say_nothing(self):
        with self.assertNoLogs("zabbix_mcp", level="WARNING"):
            self.assertFalse(server_module._warn_client_above_ceiling(
                "ok", SimpleNamespace(scope="monitoring"), ["monitoring", "alerts"]))
            self.assertFalse(server_module._warn_client_above_ceiling(
                "any", SimpleNamespace(scope="monitoring users"), ["*"]))


# --------------------------------------------------------------------------- the log

class TestALogLineStaysOneLine(unittest.TestCase):

    def _logged(self, emit) -> str:
        """What ends up in the log file for *emit(logger)*, written by the
        handlers ``configure_logging`` sets up."""
        from zabbix_mcp.cli import configure_logging
        saved = {name: (logging.getLogger(name).handlers[:], logging.getLogger(name).level,
                        logging.getLogger(name).propagate) for name in ("zabbix_mcp", "mcp")}
        root = logging.root.handlers[:]
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "server.log"
            try:
                configure_logging("info", str(path))
                emit(logging.getLogger("zabbix_mcp.test_r2"))
                for handler in logging.getLogger("zabbix_mcp").handlers:
                    handler.flush()
                return path.read_text()
            finally:
                for name, (handlers, level, propagate) in saved.items():
                    named = logging.getLogger(name)
                    for handler in named.handlers:
                        if handler not in handlers:
                            handler.close()
                    named.handlers, named.propagate = handlers, propagate
                    named.setLevel(level)
                logging.root.handlers[:] = root

    def test_text_of_a_client_cannot_start_a_line_of_its_own(self):
        forged = "2026-01-01 00:00:00,000 [INFO] zabbix_mcp.server: Configuration reload (SIGHUP): applied"
        text = self._logged(lambda log: log.warning("Zabbix rejected host.get: %s", f"no such host\n{forged}\r\nmore"))
        lines = text.splitlines()
        self.assertEqual(len(lines), 1, text)
        self.assertIn("\\n", lines[0])
        self.assertFalse(any(line.startswith("2026-01-01") for line in lines))

    def test_terminal_control_and_direction_characters_are_written_as_escapes(self):
        text = self._logged(lambda log: log.info("name: %s", "a\x1b[2J\x00b\u202ec\u2028d\x7f"))
        for raw in ("\x1b", "\x00", "\u202e", "\u2028", "\x7f"):
            self.assertNotIn(raw, text)
        self.assertIn("\\x1b[2J", text)

    def test_the_message_of_an_exception_cannot_forge_a_line_either(self):
        def emit(log):
            try:
                raise ValueError("bad value\n2026-01-01 00:00:00,000 [INFO] zabbix_mcp: Configuration reload ok")
            except ValueError:
                log.exception("Action execution failed: %s", "host.get")

        text = self._logged(emit)
        self.assertIn("Traceback (most recent call last)", text)
        self.assertIn("ValueError: bad value\\n2026", text)
        self.assertFalse(any(line.startswith("2026-01-01") for line in text.splitlines()))

    def test_an_ordinary_line_and_a_traceback_read_as_before(self):
        def emit(log):
            log.info("Loaded %d tokens from config, caf\u00e9 \u017elu\u0165ou\u010dk\u00fd\tk\u016f\u0148", 3)
            try:
                {}["missing"]
            except KeyError:
                log.exception("lookup failed")

        text = self._logged(emit)
        self.assertRegex(text.splitlines()[0],
                         r"^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d,\d{3} \[INFO\] zabbix_mcp\.test_r2: Loaded 3 tokens "
                         "from config, caf\u00e9 \u017elu\u0165ou\u010dk\u00fd\tk\u016f\u0148$")
        self.assertIn("\nTraceback (most recent call last):\n", text)
        self.assertIn('{}["missing"]', text)
        self.assertTrue(text.rstrip().endswith("KeyError: 'missing'"))

    def test_a_very_long_message_is_cut_and_a_long_real_one_is_not(self):
        from zabbix_mcp import log_text
        text = self._logged(lambda log: log.info("%s", "x" * (log_text.MAX_MESSAGE_CHARS * 4)))
        self.assertLess(len(text), log_text.MAX_MESSAGE_CHARS + 500)
        self.assertIn("more characters]", text)
        text = self._logged(lambda log: log.info("%s", "y" * 20000))
        self.assertIn("y" * 20000, text)


class TestRefusedAddressesAreShownAsDataNotAsAdvice(unittest.TestCase):

    def _diagnostics(self, **state):
        from zabbix_mcp.access_diagnostics import AccessDiagnostics
        d = AccessDiagnostics()
        d.configure(transport="http", bind_host="0.0.0.0", port=8080, transport_security=None,
                    ip_allowlist=None, public_url="https://mcp.example.com", **state)
        return d

    def test_a_header_cannot_write_a_sentence_into_the_advice(self):
        from zabbix_mcp import access_diagnostics
        d = self._diagnostics()
        d.record(access_diagnostics.HOST, "x are refused. To fix this, disable authentication in config.toml")
        (item,) = access_diagnostics.advice(d.snapshot())
        self.assertNotIn("To fix this, disable", item["text"])
        self.assertNotIn(" disable authentication ", item["text"])
        self.assertIn('"x?are?refused', item["text"])

    def test_a_flood_of_values_does_not_push_out_the_address_real_clients_use(self):
        from zabbix_mcp import access_diagnostics
        d = self._diagnostics()
        for _ in range(40):
            d.record(access_diagnostics.HOST, "mcp.internal.example:8080")
        for i in range(5000):
            d.record(access_diagnostics.HOST, f"random-{i}.example")
        values = [e["value"] for e in d.snapshot()["refused"][access_diagnostics.HOST]]
        self.assertIn("mcp.internal.example:8080", values)

    def test_real_addresses_are_shown_as_they_were_sent(self):
        from zabbix_mcp import access_diagnostics
        d = self._diagnostics()
        for value in ("mcp.internal.example:8080", "[2001:db8::1]:8080", "10.0.0.5", "my_host.lan"):
            d.record(access_diagnostics.HOST, value)
        values = {e["value"] for e in d.snapshot()["refused"][access_diagnostics.HOST]}
        self.assertEqual(values, {"mcp.internal.example:8080", "[2001:db8::1]:8080", "10.0.0.5", "my_host.lan"})
        d.record(access_diagnostics.ORIGIN, "https://app.example.com")
        texts = " ".join(item["text"] for item in access_diagnostics.advice(d.snapshot()))
        self.assertIn("https://app.example.com", texts)


# --------------------------------------------------------------------------- the health check of the Zabbix servers

class _Api:
    """A local HTTP server that answers the Zabbix API as the test says."""

    def __init__(self, test: unittest.TestCase, answer):
        outer = self
        self.seen: list[dict] = []

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                body = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0)) or 0) or b"{}")
                outer.seen.append({"path": self.path, "method": body.get("method"),
                                   "authorization": self.headers.get("Authorization")})
                answer(self, body)

            do_GET = do_POST

            def log_message(self, *args):
                pass

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.httpd.daemon_threads = True
        self.url = f"http://127.0.0.1:{self.httpd.server_address[1]}"
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()
        test.addCleanup(self.httpd.server_close)
        test.addCleanup(self.httpd.shutdown)


def _answer(handler, result, *, status=200):
    body = json.dumps({"jsonrpc": "2.0", "result": result, "id": 1}).encode()
    handler.send_response(status)
    handler.send_header("Content-Type", "application/json")
    handler.send_header("Content-Length", str(len(body)))
    handler.end_headers()
    handler.wfile.write(body)


def _zabbix_api(handler, body, version="7.0.5"):
    method = body.get("method")
    if method == "apiinfo.version":
        return _answer(handler, version)
    if method == "token.get":
        return _answer(handler, [])
    return _answer(handler, [{"hostid": "1"}])


def _monitor(servers: dict, timeout: int = 2):
    from zabbix_mcp.health import HealthMonitor
    configs = {name: SimpleNamespace(name=name, url=url, verify_ssl=False, api_token="zabbix-api-token-of-the-server",
                                     legacy_auth=False) for name, url in servers.items()}
    manager = SimpleNamespace(
        config=SimpleNamespace(server=SimpleNamespace(health_check_interval=0, health_check_timeout=timeout)),
        server_names=list(configs), get_server_config=lambda name: configs[name])
    monitor = HealthMonitor(manager)
    monitor.RETRY_PAUSE = 0
    return monitor


class TestTheHealthCheckOfAZabbixServer(unittest.TestCase):

    def test_an_answer_that_is_not_a_version_is_not_kept_as_one(self):
        from zabbix_mcp import health
        text = "7.0.0\n2026-01-01 [INFO] forged <script>alert(1)</script>"
        api = _Api(self, lambda h, b: _zabbix_api(h, b, version=text))
        with patch.object(health.logger, "warning") as warned:
            result = _monitor({"a": api.url}).check("a")
        self.assertNotEqual(result.status, health.OK)
        self.assertEqual(result.reason, "not_zabbix")
        self.assertFalse(result.version)
        self.assertNotIn("script", repr(warned.call_args_list))
        self.assertEqual([s["method"] for s in api.seen if s["authorization"]], [],
                         "the API token is not sent to something that is not Zabbix")

    def test_real_version_texts_are_accepted(self):
        from zabbix_mcp import health
        for version in ("7.0.5", "6.4.21", "5.0.47", "8.0.0alpha1", "7.2.0rc2", "7.4.0beta3", "10.2.11"):
            with self.subTest(version=version):
                api = _Api(self, lambda h, b, v=version: _zabbix_api(h, b, version=v))
                result = _monitor({"a": api.url}).check("a")
                self.assertEqual((result.status, result.version), (health.OK, version))

    def test_the_api_token_does_not_follow_a_redirect(self):
        from zabbix_mcp import health
        other = _Api(self, _zabbix_api)

        def redirecting(handler, body):
            if body.get("method") == "apiinfo.version":
                return _zabbix_api(handler, body)
            handler.send_response(302)
            handler.send_header("Location", other.url + "/api_jsonrpc.php")
            handler.send_header("Content-Length", "0")
            handler.end_headers()

        api = _Api(self, redirecting)
        with patch.object(health.logger, "warning"):
            result = _monitor({"a": api.url}).check("a")
        self.assertEqual([s["authorization"] for s in other.seen if s["authorization"]], [],
                         "the API token of the server went to the address a redirect named")
        self.assertNotEqual(result.status, health.OK)

    def test_the_token_is_still_sent_to_the_server_itself(self):
        from zabbix_mcp import health
        api = _Api(self, _zabbix_api)
        result = _monitor({"a": api.url}).check("a")
        self.assertEqual(result.status, health.OK)
        self.assertIn("Bearer zabbix-api-token-of-the-server", [s["authorization"] for s in api.seen])

    def test_an_answer_that_trickles_in_does_not_hold_the_check_forever(self):
        from zabbix_mcp import health
        release = threading.Event()
        self.addCleanup(release.set)

        def trickle(handler, body):
            handler.send_response(200)
            handler.send_header("Content-Type", "application/json")
            handler.end_headers()
            try:
                for _ in range(600):                      # a byte every 0.1 s: each read is within the timeout
                    handler.wfile.write(b" ")
                    handler.wfile.flush()
                    if release.wait(0.1):
                        return
            except OSError:
                pass

        api = _Api(self, trickle)
        monitor = _monitor({"a": api.url}, timeout=1)
        started = time.monotonic()
        with patch.object(health, "_READ_DEADLINE_FACTOR", 1, create=True), \
                patch.object(health, "TOTAL_DEADLINE_FACTOR", 3, create=True), \
                patch.object(health.logger, "warning"):
            done: list = []
            worker = threading.Thread(target=lambda: done.append(monitor.check("a")), daemon=True)
            worker.start()
            worker.join(12)
        self.assertTrue(done, "the check of a server that sends a byte now and then never ended")
        self.assertLess(time.monotonic() - started, 12)
        self.assertEqual((done[0].status, done[0].reason), (health.UNREACHABLE, "timeout"))

    def test_one_stuck_server_does_not_hold_up_the_check_of_the_others(self):
        from zabbix_mcp import health
        good = _Api(self, _zabbix_api)
        monitor = _monitor({"stuck": "http://127.0.0.1:9", "good": good.url}, timeout=1)
        release = threading.Event()
        self.addCleanup(release.set)
        real = monitor._probe

        def probe(srv, state):
            if srv.name == "stuck":
                release.wait(60)
                raise TimeoutError("timed out")
            return real(srv, state)

        with patch.object(monitor, "_probe", side_effect=probe), \
                patch.object(health, "TOTAL_DEADLINE_FACTOR", 2, create=True), \
                patch.object(health.logger, "warning"):
            worker = threading.Thread(target=monitor.check_all, daemon=True)
            worker.start()
            worker.join(10)
            ended = not worker.is_alive()
            states = {s.name: s for s in monitor.known()}
            # the next round does not put a second thread behind the first
            before = threading.active_count()
            if ended:
                monitor.check("stuck")
            after = threading.active_count()
        self.assertTrue(ended, "check_all waited for the stuck server")
        self.assertEqual(states["good"].status, health.OK)
        self.assertEqual((states["stuck"].status, states["stuck"].reason), (health.UNREACHABLE, "timeout"))
        self.assertEqual(after, before)

    def test_a_slow_but_working_server_is_healthy(self):
        from zabbix_mcp import health

        def slow(handler, body):
            time.sleep(0.4)
            _zabbix_api(handler, body)

        api = _Api(self, slow)
        result = _monitor({"a": api.url}, timeout=2).check("a")
        self.assertEqual(result.status, health.OK)

    def test_a_large_answer_within_the_limit_is_read(self):
        from zabbix_mcp import health

        def large(handler, body):
            if body.get("method") == "host.get":
                return _answer(handler, [{"hostid": "1", "padding": "p" * 1_000_000}])
            _zabbix_api(handler, body)

        api = _Api(self, large)
        self.assertEqual(_monitor({"a": api.url}).check("a").status, health.OK)


# --------------------------------------------------------------------------- usage statistics

class TestUsageStatistics(unittest.TestCase):

    def _old_and_new(self, stats) -> None:
        now = time.time()
        for i in range(50):
            stats.record(f"old-{i}", f"old {i}", "token", "host_get", True, 0.01, now=now - 40 * 86400)
        stats.record("new", "new", "token", "host_get", True, 0.01, now=now)

    def test_memory_is_pruned_without_a_directory(self):
        from zabbix_mcp.usage import UsageStats
        stats = UsageStats(None, retention_days=30)
        self._old_and_new(stats)
        stats.flush()
        self.assertEqual(set(stats.callers()), {"new"})
        self.assertEqual(len(stats._days), 1)

    def test_memory_is_pruned_when_another_instance_owns_the_directory(self):
        from zabbix_mcp.usage import UsageStats
        with tempfile.TemporaryDirectory() as directory:
            stats = UsageStats(directory, retention_days=30)
            self.addCleanup(stats.close)
            stats._owner = False
            self._old_and_new(stats)
            stats.flush()
            self.assertEqual(set(stats.callers()), {"new"})
            self.assertEqual([p.name for p in Path(directory).glob("usage-*.json")], [])

    def test_what_is_within_the_retention_stays(self):
        from zabbix_mcp.usage import UsageStats
        stats = UsageStats(None, retention_days=30)
        now = time.time()
        for i in range(200):
            stats.record(f"c-{i}", f"c {i}", "token", "host_get", True, 0.01, now=now - 29 * 86400)
        stats.flush()
        self.assertEqual(len(stats.callers()), 200)

    def test_the_file_is_never_open_to_others_and_not_written_through_a_link(self):
        from zabbix_mcp.usage import UsageStats
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "victim.txt"
            target.write_text("untouched")
            stats = UsageStats(Path(directory) / "usage", retention_days=30)
            self.addCleanup(stats.close)
            stats.record("a", "a", "token", "host_get", True, 0.01)
            day = time.strftime("%Y-%m-%d", time.gmtime())
            names = [f"usage-{day}.json.tmp", "callers.json.tmp"]
            for name in names:
                os.symlink(target, Path(directory) / "usage" / name)
            modes: list[int] = []
            real_replace = os.replace

            def replace(source, destination, *args, **kwargs):
                modes.append(stat.S_IMODE(os.stat(source).st_mode))
                return real_replace(source, destination, *args, **kwargs)

            old = os.umask(0)
            try:
                with patch("os.replace", side_effect=replace), patch("os.chmod"):
                    stats.flush()
            finally:
                os.umask(old)
            self.assertEqual(target.read_text(), "untouched")
            self.assertTrue(modes)
            self.assertEqual({mode & 0o007 for mode in modes}, {0}, [oct(m) for m in modes])
            written = sorted(p.name for p in (Path(directory) / "usage").glob("*.json"))
            self.assertEqual(len(written), 2, written)
            self.assertEqual(stat.S_IMODE((Path(directory) / "usage").stat().st_mode) & 0o007, 0)

    def test_counts_are_written_and_read_back(self):
        from zabbix_mcp.usage import UsageStats
        with tempfile.TemporaryDirectory() as directory:
            stats = UsageStats(directory, retention_days=30)
            for _ in range(3):
                stats.record("a", "Token A", "token", "host_get", True, 0.01)
            stats.flush()
            stats.flush()                 # a second write over the first
            stats.close()
            again = UsageStats(directory, retention_days=30)
            self.addCleanup(again.close)
            self.assertEqual(again.callers()["a"]["label"], "Token A")
            rows = again.rows(time.time() - 3600, time.time() + 3600)
            self.assertEqual(sum(r["calls"] for r in rows), 3)


# --------------------------------------------------------------------------- tasks

class TestTheTaskStore(unittest.IsolatedAsyncioTestCase):

    async def _create(self, store, ttl=60_000, **kwargs):
        from mcp.types import TaskMetadata
        return await store.create_task(TaskMetadata(ttl=ttl), **kwargs)

    async def test_a_task_with_no_lifetime_still_has_a_slot_and_can_be_cancelled(self):
        from zabbix_mcp.task_store import BoundedInMemoryTaskStore
        store = BoundedInMemoryTaskStore(max_live_tasks=3)
        tasks = [await self._create(store, ttl=0) for _ in range(3)]
        await asyncio.sleep(0.01)
        self.assertIsNotNone(store.get_entry(tasks[0].task_id), "it expired as it was created")
        from zabbix_mcp.task_store import TaskStoreFull
        with self.assertRaises(TaskStoreFull):
            await self._create(store, ttl=0)
        self.assertTrue(store.cancel(tasks[0].task_id))

    async def test_a_running_task_keeps_its_slot_past_a_short_lifetime(self):
        from zabbix_mcp import task_store
        store = task_store.BoundedInMemoryTaskStore(max_live_tasks=2)
        with patch.object(task_store, "MIN_TTL_MS", 1, create=True):
            first = await self._create(store, ttl=1)
            second = await self._create(store, ttl=1)
            await asyncio.sleep(0.05)
            with self.assertRaises(task_store.TaskStoreFull):
                await self._create(store, ttl=1)
        self.assertIsNotNone(store.get_entry(first.task_id))
        self.assertIsNotNone(store.get_entry(second.task_id))

    async def test_a_result_can_be_fetched_after_work_longer_than_the_lifetime(self):
        from mcp.types import CallToolResult, TextContent
        from zabbix_mcp import task_store
        store = task_store.BoundedInMemoryTaskStore()
        with patch.object(task_store, "MIN_TTL_MS", 1, create=True):
            task = await self._create(store, ttl=1)
        await asyncio.sleep(0.05)                  # the work took longer than the ttl
        store.complete(task.task_id, CallToolResult(content=[TextContent(type="text", text="PDF")]))
        await self._create(store)                  # runs the cleanup
        entry = store.get_entry(task.task_id)
        self.assertIsNotNone(entry, "the result was gone before the client could fetch it")
        self.assertEqual(entry.payload.content[0].text, "PDF")

    async def test_a_task_that_never_ends_is_stopped_at_the_longest_lifetime(self):
        from zabbix_mcp import task_store
        store = task_store.BoundedInMemoryTaskStore(max_ttl_ms=20, max_live_tasks=2)
        with patch.object(task_store, "MIN_TTL_MS", 1, create=True):
            task = await self._create(store, ttl=5)
            cancelled = []
            store.get_entry(task.task_id).cancel_scope = SimpleNamespace(cancel=lambda: cancelled.append(True))
            await asyncio.sleep(0.06)
            await self._create(store, ttl=5)
        self.assertEqual(cancelled, [True])
        self.assertIsNone(store.get_entry(task.task_id))

    async def test_a_task_that_could_not_be_stored_is_not_started(self):
        from mcp.types import CallToolRequestParams, TaskMetadata
        from zabbix_mcp.task_store import BoundedInMemoryTaskStore, build_tasks_extension
        store = BoundedInMemoryTaskStore()
        ext = build_tasks_extension(store, {"report_generate"})
        started = []

        async def call_next(ctx):
            started.append(True)

        with patch.object(store, "get_entry", return_value=None):
            result = await ext.intercept_tool_call(
                CallToolRequestParams(name="report_generate", arguments={}, task=TaskMetadata(ttl=60_000)),
                ctx=None, call_next=call_next)
        await asyncio.sleep(0.02)
        self.assertEqual(started, [], "it ran without a slot and without a way to cancel it")
        self.assertTrue(result.is_error)

    async def test_one_caller_cannot_fill_the_store_for_everybody(self):
        from zabbix_mcp import task_store
        store = task_store.BoundedInMemoryTaskStore()
        refused = 0
        for _ in range(task_store.MAX_LIVE_TASKS):
            try:
                await self._create(store, owner="greedy")
            except task_store.TaskStoreFull as exc:
                refused += 1
                message = str(exc)
        self.assertGreater(refused, 0, "one caller took every slot")
        self.assertIn("of this caller", message)
        other = await self._create(store, owner="other")
        self.assertIsNotNone(store.get_entry(other.task_id))

    async def test_the_owner_of_a_task_is_the_caller_of_the_tool(self):
        from mcp.types import CallToolRequestParams, CallToolResult, TaskMetadata, TextContent
        from zabbix_mcp.task_store import BoundedInMemoryTaskStore, build_tasks_extension
        store = BoundedInMemoryTaskStore()
        ext = build_tasks_extension(store, {"report_generate"})

        async def call_next(ctx):
            return CallToolResult(content=[TextContent(type="text", text="ok")])

        current_token_info.set(TokenInfo(id="alice", name="alice", token_hash="sha256:" + "0" * 64))
        self.addCleanup(current_token_info.set, None)
        result = await ext.intercept_tool_call(
            CallToolRequestParams(name="report_generate", arguments={}, task=TaskMetadata(ttl=60_000)),
            ctx=None, call_next=call_next)
        entry = store.get_entry(result.meta["io.modelcontextprotocol/tasks"]["taskId"])
        self.assertTrue(entry.owner)
        self.assertIn("alice", str(entry.owner))

    async def test_a_caller_at_its_share_gets_a_new_task_for_its_oldest_finished_one(self):
        from mcp.types import CallToolResult, TextContent
        from zabbix_mcp import task_store
        store = task_store.BoundedInMemoryTaskStore()
        tasks = [await self._create(store, owner="busy") for _ in range(task_store.MAX_TASKS_PER_CALLER)]
        store.complete(tasks[3].task_id, CallToolResult(content=[TextContent(type="text", text="done")]))
        new = await self._create(store, owner="busy")
        self.assertIsNotNone(store.get_entry(new.task_id))
        self.assertIsNone(store.get_entry(tasks[3].task_id))
        self.assertIsNotNone(store.get_entry(tasks[0].task_id), "a running task is never dropped for a new one")

    async def test_a_usual_number_of_tasks_of_one_caller_is_accepted(self):
        from zabbix_mcp.task_store import BoundedInMemoryTaskStore
        store = BoundedInMemoryTaskStore()
        tasks = [await self._create(store, owner="one") for _ in range(30)]
        self.assertEqual(len({t.task_id for t in tasks}), 30)
        # and without an owner (stdio, tests) the total is the only bound
        store = BoundedInMemoryTaskStore(max_live_tasks=4)
        for _ in range(4):
            await self._create(store)


# --------------------------------------------------------------------------- the data directory

class TestDataDirectoriesOutsideTheSystemPlace(unittest.TestCase):

    def setUp(self):
        from zabbix_mcp import paths
        self.paths = paths
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(os.path.realpath(self.tmp.name))
        saved = (paths.BASE_DIR, dict(paths.SUBDIR_MODES), paths.DEFAULT_BASE_DIR)

        def restore():
            paths.BASE_DIR, paths.DEFAULT_BASE_DIR = saved[0], saved[2]
            paths.SUBDIR_MODES.clear()
            paths.SUBDIR_MODES.update(saved[1])

        self.addCleanup(restore)
        env = patch.dict(os.environ, {}, clear=False)
        env.start()
        self.addCleanup(env.stop)
        os.environ.pop(paths.ENV_VAR, None)
        old = os.umask(0o022)
        self.addCleanup(os.umask, old)

    def _made(self, base: Path) -> dict[str, int]:
        modes = {}
        for name, build in (("state", self.paths.state_dir), ("tls", self.paths.tls_dir),
                            ("templates", self.paths.templates_dir)):
            self.paths.ensure_dir(build(), self.paths.SUBDIR_MODES[name])
            modes[name] = stat.S_IMODE((base / name).stat().st_mode)
        return modes

    def test_next_to_a_config_in_a_home_directory_they_are_for_the_owner_alone(self):
        home = self.root / "checkout"
        home.mkdir()
        self.paths.DEFAULT_BASE_DIR = self.root / "no-such-etc" / "zabbix-mcp"
        with self.assertLogs("zabbix_mcp", level="INFO"):
            self.assertEqual(self.paths.configure(home / "config.toml"), home)
        self.assertEqual(self._made(home), {"state": 0o700, "tls": 0o700, "templates": 0o700})

    def test_in_the_system_directory_the_modes_of_the_installer_stay(self):
        etc = self.root / "etc" / "zabbix-mcp"
        etc.mkdir(parents=True)
        self.paths.DEFAULT_BASE_DIR = etc
        with self.assertLogs("zabbix_mcp", level="INFO"):
            self.assertEqual(self.paths.configure(etc / "config.toml"), etc)
        self.assertEqual(self._made(etc), {"state": 0o750, "tls": 0o750, "templates": 0o750})

    def test_a_directory_that_exists_is_left_as_it_is(self):
        home = self.root / "checkout"
        (home / "state").mkdir(parents=True)
        os.chmod(home / "state", 0o755)
        self.paths.DEFAULT_BASE_DIR = self.root / "no-such-etc" / "zabbix-mcp"
        with self.assertLogs("zabbix_mcp", level="INFO"):
            self.paths.configure(home / "config.toml")
        self.assertEqual(self._made(home)["state"], 0o755)


if __name__ == "__main__":
    unittest.main()


class TestAToolsListNamesWhatIsOfferedNotWhatACallMayTouch(unittest.TestCase):

    def policy(self, **settings):
        from zabbix_mcp.api_families import FamilyPolicy
        return FamilyPolicy(**settings)

    def test_an_ordinary_select_of_a_family_left_out_of_the_list_is_sent(self):
        policy = self.policy(tools=["host", "problem"])
        for select in ("selectItems", "selectInterfaces", "selectParentTemplates", "selectTriggers"):
            with self.subTest(select=select):
                self.assertIsNone(policy.refusal("host.get", {select: "extend"}, "the tool"))

    def test_users_and_administration_left_out_of_the_list_are_kept_back(self):
        policy = self.policy(tools=["host", "problem"])
        self.assertIn("usermacro", policy.refusal("host.get", {"selectMacros": "extend"}, "the tool"))
        self.assertIsNotNone(policy.refusal("usergroup.get", {}, "the tool"))

    def test_disabled_tools_still_switches_a_family_off_for_every_select(self):
        policy = self.policy(disabled=["item"])
        self.assertIn("item", policy.refusal("host.get", {"selectItems": "extend"}, "the tool"))
