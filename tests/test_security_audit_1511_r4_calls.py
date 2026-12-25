#
# Zabbix MCP Server
# Copyright (C) 2026 initMAX s.r.o.
#
# This program is free software: you can redistribute it and/or modify it under
# the terms of the GNU Affero General Public License as published by the Free
# Software Foundation, version 3.
#

"""What a call reaches, and what a report may take.

* ``[server].disabled_tools`` is held for what an export or an import carries
  without naming it: the user macros and the parts of a host or a template,
  and the hosts and templates a part rule writes to. A token scope and a
  ``tools`` list are not asked about those, and the documentation says so;
* a select written with an underscore, the selects of a discovery rule and
  the kinds Zabbix 8.0 exports are held to their family;
* a report takes one of a bounded number of places before any of its work
  goes to a thread, for the reading of its data and the render together, one
  caller has a share of them, a wait holds no thread, and a cancelled report
  keeps its place until its thread has ended;
* every report template is rendered in a process with a deadline, a custom
  one is refused where that process cannot be had, and a report is bounded
  in rows;
* a redirect of the Zabbix API or frontend is not followed, a saved report
  never replaces a file, an expression without end is not rebuilt, and a
  call with a caller's session is named in the audit record.
"""

from __future__ import annotations

import asyncio
import copy
import importlib
import importlib.util
import json
import os
import shutil
import sys
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from mcp.server.mcpserver import MCPServer  # noqa: E402
from mcp.server.mcpserver.exceptions import ToolError  # noqa: E402
from zabbix_utils.exceptions import APIRequestError  # noqa: E402

import zabbix_mcp.client as client_mod  # noqa: E402
import zabbix_mcp.reporting.engine as eng  # noqa: E402
from zabbix_mcp import api_families, limits  # noqa: E402
from zabbix_mcp.api import extensions, trigger_expressions  # noqa: E402
from zabbix_mcp.api_families import FamilyPolicy, reaches  # noqa: E402
from zabbix_mcp.client import ClientManager, RedirectedError, current_call_record  # noqa: E402
from zabbix_mcp.config import AppConfig, ServerConfig, ZabbixServerConfig  # noqa: E402
from zabbix_mcp.reporting import ReportLimitError, data_fetcher, delivery  # noqa: E402
from zabbix_mcp.server import _register_tools  # noqa: E402
from zabbix_mcp.token_store import TokenInfo, current_client_ip, current_token_info  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
API_TOKEN = "zbx-api-token-0123456789abcdef"
PNG_HEAD = b"\x89PNG\r\n\x1a\n"


def _live_modules() -> None:
    """The reporting modules as the server imports them now. Another test of
    the suite takes the engine out of sys.modules; the one imported at the
    top of this file would then be a module the server no longer uses."""
    global eng, data_fetcher
    eng = importlib.import_module("zabbix_mcp.reporting.engine")
    data_fetcher = importlib.import_module("zabbix_mcp.reporting.data_fetcher")


def _text(result) -> str:
    return "\n".join(c.text for c in result.content if hasattr(c, "text"))


class _Zabbix:
    """A ClientManager whose Zabbix is a table: method -> answer. Everything
    above ``_do_call`` is the real code. ``sent`` is what reached Zabbix."""

    def __init__(self, test: unittest.TestCase, answers: dict | None = None, *,
                 disabled_tools: list[str] | None = None, tools: list[str] | None = None):
        self.cfg = AppConfig(
            server=ServerConfig(timezone="UTC", disabled_tools=disabled_tools, tools=tools, rate_limit=10000),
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


def _oauth(client: str, user: str) -> TokenInfo:
    """An OAuth access token as oauth_provider publishes it."""
    return TokenInfo(id=f"oauth:{client}", name=f"oauth:{client}:{user}", token_hash="", scopes=["*"],
                     read_only=False)


_ON = {"createMissing": True, "updateExisting": True}
_EXPORT_HOSTS = {"params": {"format": "yaml", "options": {"hosts": ["10084"]}}}
_EXPORT_TEMPLATES = {"params": {"format": "yaml", "options": {"templates": ["10001"]}}}


def _import(rules: dict) -> dict:
    return {"params": {"format": "yaml", "source": "zabbix_export:\n  version: '7.0'\n", "rules": rules}}


# --------------------------------------------------------------------------- export and import

class TestDisabledToolsHoldsWhatAnExportCarries(unittest.TestCase):

    def test_an_export_of_hosts_is_refused_where_user_macros_are_switched_off(self):
        z = _Zabbix(self, {"configuration.export": "{}"}, disabled_tools=["usermacro"])
        for arguments, kind in ((_EXPORT_HOSTS, "options.hosts"), (_EXPORT_TEMPLATES, "options.templates")):
            error = z.refused("configuration_export", arguments)
            self.assertIn("[server].disabled_tools", error)
            self.assertIn("'usermacro'", error)
            self.assertIn("user macros", error)
            self.assertIn(kind, error)
        self.assertEqual(z.sent, [], "the export was sent")

    def test_an_export_of_hosts_is_refused_where_a_part_of_them_is_switched_off(self):
        for family in ("item", "trigger", "graph", "discoveryrule", "httptest", "valuemap", "itemprototype"):
            with self.subTest(family=family):
                z = _Zabbix(self, {"configuration.export": "{}"}, disabled_tools=[family])
                error = z.refused("configuration_export", _EXPORT_HOSTS)
                self.assertIn(f"'{family}'", error)
                self.assertIn("[server].disabled_tools", error)
                self.assertEqual(z.sent, [])

    def test_a_template_dashboard_comes_with_a_template_and_not_with_a_host(self):
        z = _Zabbix(self, {"configuration.export": "{}"}, disabled_tools=["templatedashboard"])
        self.assertIn("templatedashboard", z.refused("configuration_export", _EXPORT_TEMPLATES))
        z.ok("configuration_export", _EXPORT_HOSTS)

    def test_an_export_of_what_holds_no_macros_is_sent_as_before(self):
        z = _Zabbix(self, {"configuration.export": "{}"}, disabled_tools=["usermacro", "item", "trigger"])
        z.ok("configuration_export", {"params": {"format": "yaml", "options": {"mediaTypes": ["1"]}}})
        z.ok("configuration_export", {"params": {"format": "yaml", "options": {"host_groups": ["2"], "hosts": []}}})
        self.assertEqual(z.methods(), ["configuration.export"] * 2)

    def test_where_nothing_is_switched_off_an_export_is_sent_as_before(self):
        z = _Zabbix(self, {"configuration.export": "{}"})
        z.ok("configuration_export", _EXPORT_HOSTS)
        z.ok("configuration_export", _EXPORT_TEMPLATES)
        self.assertEqual(z.methods(), ["configuration.export"] * 2)


class TestDisabledToolsHoldsWhatAnImportWrites(unittest.TestCase):

    def test_an_import_of_hosts_is_refused_where_user_macros_are_switched_off(self):
        z = _Zabbix(self, {"configuration.import": True, "configuration.importcompare": {}},
                    disabled_tools=["usermacro"])
        for tool in ("configuration_import", "configuration_importcompare"):
            for kind in ("hosts", "templates"):
                error = z.refused(tool, _import({kind: _ON}))
                self.assertIn("'usermacro'", error)
                self.assertIn(f"rules.{kind}", error)
                self.assertIn("[server].disabled_tools", error)
        self.assertEqual(z.sent, [])

    def test_a_part_rule_alone_does_not_write_to_hosts_that_are_switched_off(self):
        for family in ("host", "template"):
            for rule in ("items", "triggers", "graphs", "discoveryRules", "discovery_rules", "httptests",
                         "valueMaps", "templateDashboards", "templateLinkage"):
                with self.subTest(family=family, rule=rule):
                    z = _Zabbix(self, {"configuration.import": True}, disabled_tools=[family])
                    error = z.refused("configuration_import", _import({rule: _ON}))
                    self.assertIn(f"'{family}'", error)
                    self.assertIn("existing", error)
                    self.assertIn("[server].disabled_tools", error)
                    self.assertEqual(z.sent, [], "the import was sent")

    def test_a_part_rule_does_not_write_a_family_that_is_switched_off(self):
        for rule, family in (("items", "item"), ("triggers", "trigger"), ("graphs", "graph"),
                             ("discoveryRules", "discoveryrule"), ("httptests", "httptest"),
                             ("valueMaps", "valuemap"), ("templateDashboards", "templatedashboard")):
            with self.subTest(rule=rule):
                z = _Zabbix(self, {"configuration.import": True, "configuration.importcompare": {}},
                            disabled_tools=[family])
                for tool in ("configuration_import", "configuration_importcompare"):
                    error = z.refused(tool, _import({"hosts": _ON, rule: _ON}))
                    self.assertIn(f"'{family}'", error)
                self.assertEqual(z.sent, [])

    def test_through_the_raw_call_it_is_the_same(self):
        z = _Zabbix(self, {"configuration.import": True}, disabled_tools=["host"])
        if "zabbix_raw_api_call" not in z.names():
            self.skipTest("zabbix_raw_api_call is not registered in this environment")
        error = z.refused("zabbix_raw_api_call", {"method": "configuration.import",
                                                  "params": _import({"items": _ON})["params"]})
        self.assertIn("'host'", error)
        self.assertEqual(z.sent, [])

    def test_a_rule_that_is_off_reaches_nothing(self):
        z = _Zabbix(self, {"configuration.import": True}, disabled_tools=["host", "template", "item", "usermacro"])
        off = {"createMissing": False, "updateExisting": False}
        z.ok("configuration_import", _import({"mediaTypes": _ON, "items": off, "hosts": off}))
        self.assertEqual(z.methods(), ["configuration.import"])


class TestATokenWithConfigurationExportsAndImportsWholeHosts(unittest.TestCase):
    """Unchanged on purpose: the scope of a token is not asked about what an
    export or an import carries."""

    def setUp(self):
        self.z = _Zabbix(self, {"configuration.export": "{}", "configuration.import": True})

    def test_the_scope_configuration_is_enough_for_hosts_templates_and_their_parts(self):
        _as(scopes=["configuration"])
        self.z.ok("configuration_export", _EXPORT_HOSTS)
        self.z.ok("configuration_export", _EXPORT_TEMPLATES)
        self.z.ok("configuration_import", _import({"templates": _ON, "items": _ON, "triggers": _ON,
                                                   "valueMaps": _ON, "templateLinkage": _ON}))
        self.assertEqual(self.z.methods(), ["configuration.export"] * 2 + ["configuration.import"])

    def test_maps_and_images_still_need_their_own_scope(self):
        _as(scopes=["configuration"])
        error = self.z.refused("configuration_export", {"params": {"format": "yaml", "options": {"maps": ["1"]}}})
        self.assertIn("scope does not include 'map'", error)

    def test_a_tools_list_is_not_asked_about_what_an_export_carries(self):
        z = _Zabbix(self, {"configuration.export": "{}", "configuration.import": True},
                    tools=["configuration", "host"])
        z.ok("configuration_export", _EXPORT_HOSTS)
        z.ok("configuration_import", _import({"hosts": _ON, "items": _ON}))

    def test_the_documentation_says_what_the_scope_covers(self):
        module = api_families.__doc__ or ""
        self.assertNotIn("it needs the scope of every kind of object", " ".join(module.split()))
        self.assertIn("``configuration`` is a scope of its own", module)
        oauth = " ".join((ROOT / "docs" / "OAUTH.md").read_text(encoding="utf-8").split())
        self.assertIn("`configuration` is a scope of its own", oauth)
        self.assertIn("text values of the user macros", oauth)
        example = " ".join((ROOT / "config.example.toml").read_text(encoding="utf-8").replace("#", " ").split())
        self.assertIn('"configuration" (in "administration") is a scope of its own', example)
        self.assertIn("text values of their user macros", example)


class TestExpandedTriggerTextIsNotPromisedToHideMacros(unittest.TestCase):

    def test_a_monitoring_token_still_reads_expanded_trigger_names(self):
        z = _Zabbix(self, {"trigger.get": [{"triggerid": "1", "description": "CPU above 90"}]})
        _as(scopes=["monitoring"])
        answer = z.ok("trigger_get", {"extra_params": {"expandDescription": True, "expandComment": True}})
        self.assertIn("CPU above 90", answer)
        self.assertEqual(z.methods(), ["trigger.get"])

    def test_the_documentation_does_not_say_more_than_holds(self):
        oauth = " ".join((ROOT / "docs" / "OAUTH.md").read_text(encoding="utf-8").split())
        self.assertNotIn("reads hosts but not their macros;", oauth)
        self.assertIn("expandDescription", oauth)
        self.assertIn("values of text macros", oauth)


class TestTheKindsOfZabbix80AreHeldToTheirFamily(unittest.TestCase):

    def test_global_regular_expressions_need_their_scope(self):
        z = _Zabbix(self, {"configuration.export": "{}"})
        _as(scopes=["configuration"])
        error = z.refused("configuration_export",
                          {"params": {"format": "yaml", "options": {"global_regexes": ["1"]}}})
        self.assertIn("scope does not include 'regexp'", error)
        self.assertEqual(z.sent, [])

    def test_dashboards_are_not_exported_where_they_are_switched_off(self):
        z = _Zabbix(self, {"configuration.export": "{}"}, disabled_tools=["dashboard"])
        error = z.refused("configuration_export", {"params": {"format": "yaml", "options": {"dashboards": ["1"]}}})
        self.assertIn("'dashboard'", error)
        self.assertEqual(z.sent, [])


class TestASelectIsHeldToItsFamilyHoweverItIsWritten(unittest.TestCase):

    def test_the_underscore_spelling_is_the_same_select(self):
        policy = FamilyPolicy(disabled=["alert"])
        self.assertIsNone(FamilyPolicy().refusal("event.get", {"select_alerts": "extend"}, "x"))
        error = policy.refusal("event.get", {"select_alerts": "extend"}, "x")
        self.assertIn("'alert'", error or "")
        self.assertEqual([(r.family, r.kind) for r in reaches("host.get", {"select_macros": "extend"})],
                         [("usermacro", "select")])

    def test_what_a_discovery_rule_holds_are_prototypes(self):
        found = {r.parameter: r.family for r in reaches(
            "discoveryrule.get", {"selectItems": "extend", "selectTriggers": "extend", "selectGraphs": "extend"})}
        self.assertEqual(found, {"selectItems": "itemprototype", "selectTriggers": "triggerprototype",
                                 "selectGraphs": "graphprototype"})
        self.assertIsNotNone(FamilyPolicy(disabled=["triggerprototype"]).refusal(
            "discoveryrule.get", {"selectTriggers": "extend"}, "x"))

    def test_the_dependencies_of_a_prototype_are_triggers(self):
        self.assertIsNotNone(FamilyPolicy(disabled=["trigger"]).refusal(
            "triggerprototype.get", {"selectDependencies": "extend"}, "x"))
        self.assertEqual(reaches("trigger.get", {"selectDependencies": "extend"}), [])

    def test_the_rebuild_does_not_send_the_get_of_a_family_that_is_switched_off(self):
        sent: list[str] = []

        def call(method, params):
            sent.append(method)
            return []

        rows = [{"triggerid": "1", "expression": "plain",
                 "dependencies": [{"triggerid": "7", "expression": "{13}>0"}]}]
        allowed = trigger_expressions.switched_on(ServerConfig(disabled_tools=["trigger"]))
        self.assertEqual(trigger_expressions.rewrite(rows, "triggerprototype.get", call, allowed), ["7"])
        self.assertEqual(sent, ["triggerprototype.get"])
        trigger_expressions.rewrite(copy.deepcopy(rows), "triggerprototype.get", call)
        self.assertEqual(sent, ["triggerprototype.get"] * 2 + ["trigger.get"], "without a switch it is sent as before")


# --------------------------------------------------------------------------- places of a report

class _Places(unittest.TestCase):
    """The places are module state: each test starts and ends with all of them free."""

    def setUp(self):
        _live_modules()
        self.assertEqual(eng._rendering, 0)
        self.addCleanup(self.all_free)

    def all_free(self):
        deadline = time.monotonic() + 5
        while eng._rendering and time.monotonic() < deadline:
            time.sleep(0.01)
        self.assertEqual((eng._rendering, getattr(eng, "_rendering_of", {}), getattr(eng, "_waiting", [])),
                         (0, {}, []))

    def bounds(self, places: int, per_caller: int, wait: float):
        for name, value in (("RENDER_SLOTS", places), ("RENDER_SLOTS_PER_CALLER", per_caller),
                            ("RENDER_SLOT_WAIT_S", wait)):
            patcher = patch.object(eng, name, value, create=True)
            patcher.start()
            self.addCleanup(patcher.stop)


class TestAReportTakesAPlaceBeforeItsWorkGoesToAThread(_Places):

    def setUp(self):
        super().setUp()
        self.assertTrue(hasattr(eng, "report_place"), "there is no place for the whole of a report")

    def test_one_caller_has_a_share_of_the_places_and_another_caller_is_not_kept_out(self):
        self.bounds(8, 2, 0.3)

        async def scenario():
            async with eng.report_place("mallory"), eng.report_place("mallory"):
                started = time.monotonic()
                with self.assertRaises(ReportLimitError) as caught:
                    async with eng.report_place("mallory"):
                        self.fail("a third report of one caller got a place")
                waited = time.monotonic() - started
                async with eng.report_place("alice"):
                    pass
                return str(caught.exception), waited

        message, waited = asyncio.run(scenario())
        self.assertIn("2 reports of this caller", message)
        self.assertGreaterEqual(waited, 0.25, "it was refused without the wait")
        self.assertLess(waited, 3)

    def test_a_report_that_waits_gets_the_place_that_comes_free(self):
        self.bounds(1, 1, 30)

        async def scenario():
            order: list[str] = []

            async def one(name: str, hold: float):
                async with eng.report_place(name):
                    order.append(name)
                    await asyncio.sleep(hold)

            started = time.monotonic()
            await asyncio.gather(one("first", 0.2), one("second", 0.0), one("third", 0.0))
            return order, time.monotonic() - started

        order, took = asyncio.run(scenario())
        self.assertEqual(sorted(order), ["first", "second", "third"])
        self.assertEqual(order[0], "first")
        self.assertLess(took, 5, "a waiting report did not see the place come free")

    def test_all_places_taken_is_said_after_the_wait_on_the_event_loop(self):
        self.bounds(1, 1, 0.3)

        async def scenario():
            ticks = 0

            async def clock():
                nonlocal ticks
                while True:
                    await asyncio.sleep(0.01)
                    ticks += 1

            ticking = asyncio.ensure_future(clock())
            try:
                async with eng.report_place("a"):
                    with self.assertRaises(ReportLimitError) as caught:
                        async with eng.report_place("b"):
                            pass
            finally:
                ticking.cancel()
            return str(caught.exception), ticks

        message, ticks = asyncio.run(scenario())
        self.assertIn("1 reports are being generated", message)
        self.assertGreater(ticks, 10, "the event loop stood still while the report waited")

    def test_too_many_waiting_calls_are_refused_at_once(self):
        self.bounds(1, 1, 30)

        async def scenario():
            with patch.object(eng, "_MAX_WAITING_PER_CALLER", 2):
                async with eng.report_place("a"):
                    async def wait():
                        async with eng.report_place("a"):
                            pass
                    waiting = [asyncio.ensure_future(wait()) for _ in range(2)]
                    await asyncio.sleep(0.1)
                    started = time.monotonic()
                    with self.assertRaises(ReportLimitError) as caught:
                        await wait()
                    took = time.monotonic() - started
                    for task in waiting:
                        task.cancel()
                    await asyncio.gather(*waiting, return_exceptions=True)
            return str(caught.exception), took

        message, took = asyncio.run(scenario())
        self.assertIn("waiting for a place already", message)
        self.assertLess(took, 1)

    def test_a_render_outside_a_place_is_refused_at_once_and_never_waits_in_its_thread(self):
        self.bounds(1, 1, 3)
        with eng._render_slot():
            started = time.monotonic()
            with self.assertRaises(ReportLimitError) as caught:
                with eng._render_slot():
                    self.fail("a second render got a place")
            self.assertLess(time.monotonic() - started, 1, "the thread waited for a place")
        self.assertIn("1 reports are being generated", str(caught.exception))

    def test_a_cancelled_report_keeps_its_place_until_its_thread_has_ended(self):
        self.bounds(1, 1, 0.2)
        release = threading.Event()
        seen: dict = {}

        def work():
            budget = data_fetcher._Budget()
            release.wait(10)
            try:
                budget.check()
            except ReportLimitError as exc:
                seen["given_up"] = str(exc)
            return "done"

        async def scenario():
            async def report():
                async with eng.report_place("a") as place:
                    await place.run(work)

            task = asyncio.ensure_future(report())
            await asyncio.sleep(0.1)
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)
            seen["held_after_cancel"] = eng._rendering
            with self.assertRaises(ReportLimitError):
                async with eng.report_place("b"):
                    self.fail("the place of a thread that still runs was given away")
            release.set()
            for _ in range(200):
                if not eng._rendering:
                    break
                await asyncio.sleep(0.01)
            async with eng.report_place("b"):
                seen["free_again"] = True

        asyncio.run(scenario())
        self.assertEqual(seen.get("held_after_cancel"), 1)
        self.assertIn("cancelled", seen.get("given_up", ""), "the thread was not told to stop reading")
        self.assertTrue(seen.get("free_again"))

    def test_the_share_is_of_the_portal_user_behind_an_oauth_client(self):
        token = current_token_info.set(_oauth("client-1", "mallory"))
        try:
            one = eng.report_caller()
            current_token_info.set(_oauth("client-2", "mallory"))
            two = eng.report_caller()
            current_token_info.set(_oauth("client-1", "alice"))
            other = eng.report_caller()
            current_token_info.set(TokenInfo(id="ci", name="CI", token_hash="sha256:x"))
            configured = eng.report_caller()
        finally:
            current_token_info.reset(token)
        self.assertEqual(one, two)
        self.assertNotEqual(one, other)
        self.assertEqual(configured, "ci")
        address = current_client_ip.set("192.0.2.7")
        try:
            self.assertEqual(eng.report_caller(), "address:192.0.2.7")
        finally:
            current_client_ip.reset(address)


class _Engine:
    """Stands in for the PDF engine, which needs weasyprint."""
    custom_templates: dict = {}
    company_name = "Configured Ltd"

    def __init__(self, *args, **kwargs):
        self.threads: list[str] = []

    def load_custom_templates(self, templates):
        pass

    def generate_report(self, report_type, context, template=None, tz=None):
        self.threads.append(threading.current_thread().name)
        return b"%PDF-1.7 " + b"x" * 5000


class TestReportGenerateHoldsOnePlaceForTheDataAndTheRender(_Places):

    def setUp(self):
        super().setUp()
        from zabbix_mcp.admin import audit_writer
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.engine = _Engine()
        self.lock = threading.Lock()
        self.reading = 0
        self.most = 0
        self.threads: list[str] = []
        for target, name, value in (
                (audit_writer, "AUDIT_LOG_PATH", Path(self.tmp.name) / "audit.log"),
                (eng, "REPORTING_AVAILABLE", True), (eng, "ReportEngine", lambda *a, **k: self.engine),
                (data_fetcher, "fetch_availability_data", self.fetch)):
            patcher = patch.object(target, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)
        self.z = _Zabbix(self)
        if "report_generate" not in self.z.names():
            self.skipTest("report_generate is not registered in this environment")

    def fetch(self, manager, srv, params, tz=None):
        with self.lock:
            self.reading += 1
            self.most = max(self.most, self.reading)
            self.threads.append(threading.current_thread().name)
        time.sleep(0.15)
        with self.lock:
            self.reading -= 1
        return {"hosts": [], "company": params["company"]}

    def generate(self, count: int) -> list:
        async def scenario():
            return await asyncio.gather(*(
                self.z.mcp.call_tool("report_generate", {"report_type": "availability", "hostgroupid": "2"})
                for _ in range(count)), return_exceptions=True)
        return asyncio.run(scenario())

    def test_the_reading_of_the_data_is_inside_the_place(self):
        self.bounds(1, 1, 30)
        results = self.generate(4)
        for result in results:
            self.assertFalse(isinstance(result, BaseException) or result.is_error, result)
        self.assertEqual(self.most, 1, "the data of several reports was read at once past the one place")

    def test_one_caller_reads_the_data_of_only_its_share_at_once(self):
        self.bounds(8, 2, 30)
        results = self.generate(6)
        self.assertTrue(all(not isinstance(r, BaseException) and not r.is_error for r in results), results)
        self.assertEqual(self.most, 2)

    def test_a_report_runs_in_no_thread_of_the_other_tools(self):
        self.bounds(8, 4, 30)
        self.generate(2)
        names = self.threads + self.engine.threads
        self.assertEqual(len(names), 4)
        self.assertTrue(all(name.startswith("report") for name in names), names)

    def test_past_the_wait_the_caller_is_told_to_try_again(self):
        self.bounds(1, 1, 0.05)
        results = self.generate(3)
        refused = [r for r in results if isinstance(r, BaseException) or r.is_error]
        self.assertEqual(len(refused), 2)
        text = str(refused[0]) if isinstance(refused[0], BaseException) else _text(refused[0])
        self.assertIn("being generated", text)
        self.assertEqual(self.most, 1)


# --------------------------------------------------------------------------- the render and the data of a report

_STUB_WEASYPRINT = '''
import os
import time


class _Document:
    def __init__(self, text):
        self.text = text
        self.pages = [1, 2]

    def write_pdf(self):
        return b"%PDF-stub pid=" + str(os.getpid()).encode() + b" " + self.text.encode("utf-8")


class HTML:
    def __init__(self, string=None, url_fetcher=None):
        self.string = string

    def render(self):
        if "a-pdf-that-takes-long" in self.string:
            time.sleep(5)
        return _Document(self.string)


def default_url_fetcher(url, *args, **kwargs):
    raise ValueError(url)
'''

_AVAILABILITY = {"hosts": [{"name": "web01", "event_count": 1, "availability_pct": 99.5}], "total_events": 1,
                 "availability_pct": 99.5, "period_from": "a", "period_to": "b", "service_hours": "24x7",
                 "operational_hours": "24x7"}


class TestEveryTemplateIsRenderedInAProcessWithADeadline(_Places):
    """WeasyPrint is not installed where the tests run: a stand-in module is
    put where the server and the render process find it."""

    def setUp(self):
        super().setUp()
        self.dir = Path(tempfile.mkdtemp())
        self.stub = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.dir, True)
        self.addCleanup(shutil.rmtree, self.stub, True)
        (self.stub / "weasyprint.py").write_text(_STUB_WEASYPRINT, encoding="utf-8")
        spec = importlib.util.spec_from_file_location("weasyprint_stand_in", self.stub / "weasyprint.py")
        stand_in = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(stand_in)
        for patcher in (patch.object(eng, "CUSTOM_TEMPLATE_DIR", self.dir),
                        patch.object(eng, "REPORTING_AVAILABLE", True),
                        patch.object(eng, "weasyprint", stand_in, create=True),
                        patch.object(sys, "path", [str(self.stub), *sys.path])):
            patcher.start()
            self.addCleanup(patcher.stop)

    def engine(self, **templates: str):
        for name, text in templates.items():
            (self.dir / f"{name}.html").write_text(text, encoding="utf-8")
        engine = eng.ReportEngine()
        engine.load_custom_templates({n: {"template_file": str(self.dir / f"{n}.html")} for n in templates})
        return engine

    def test_a_template_this_server_ships_is_not_turned_into_a_pdf_in_the_server_process(self):
        pdf = self.engine().generate_report("availability", dict(_AVAILABILITY))
        self.assertTrue(pdf.startswith(b"%PDF-stub pid="), pdf[:40])
        self.assertIn(b"web01", pdf)
        self.assertEqual(pdf.pages, 2)
        self.assertNotEqual(int(pdf.split(b" ")[1][4:]), os.getpid(), "the PDF was made in the server process")

    def test_the_pdf_step_of_a_shipped_template_is_stopped_at_the_deadline(self):
        started = time.monotonic()
        with patch.object(eng, "RENDER_DEADLINE_S", 1.5):
            with self.assertRaises(ReportLimitError) as caught:
                self.engine().generate_report(
                    "availability", dict(_AVAILABILITY, hosts=[{"name": "a-pdf-that-takes-long",
                                                                "event_count": 0, "availability_pct": 100.0}]))
        self.assertLess(time.monotonic() - started, 4.5, "the PDF step ran to its end")
        self.assertIn("took more than", str(caught.exception))
        self.assertIn("smaller host group", str(caught.exception))

    def test_a_custom_template_is_not_rendered_where_no_process_can_be_had(self):
        engine = self.engine(mine="<p>{{ company }}</p>")
        with patch.object(eng, "_render_apart", return_value=None):
            with self.assertRaises(ReportLimitError) as caught:
                engine.generate_report("availability", dict(_AVAILABILITY), template="mine")
            self.assertIn("custom template", str(caught.exception))
            # a template this server ships is rendered by the server, as before
            pdf = engine.generate_report("availability", dict(_AVAILABILITY))
        self.assertEqual(int(pdf.split(b" ")[1][4:]), os.getpid())


class _Manager:
    """A ClientManager for a data fetcher: method -> answer or function of the parameters."""

    def __init__(self, answers: dict):
        self.answers = answers
        self.calls: list[str] = []

    def call(self, server, method, params):
        self.calls.append(method)
        answer = self.answers.get(method, [])
        return answer(params) if callable(answer) else copy.deepcopy(answer)


_PERIOD = {"hostgroupid": "2", "period_from": 1_700_000_000, "period_to": 1_700_086_400}


def _interfaces(count: int) -> list[dict]:
    return [{"itemid": str(1000 + n), "key_": f"net.if.in[eth{n}]", "name": "in", "units": "bps"}
            for n in range(count)]


class TestAReportIsBoundedInRowsAndLooksAtItsBudgetBeforeEveryCall(unittest.TestCase):

    def setUp(self):
        _live_modules()

    def test_a_network_report_is_given_up_at_the_rows_before_the_trends_are_read(self):
        manager = _Manager({
            "host.get": [{"hostid": str(n), "host": f"sw{n}", "name": f"sw{n}"} for n in range(1, 4)],
            "item.get": lambda p: _interfaces(50) if p.get("search") == {"key_": "net.if"} else [],
            "trend.get": [{"value_avg": "1", "value_min": "1", "value_max": "1"}]})
        with patch.object(data_fetcher, "MAX_REPORT_ROWS", 120, create=True):
            with self.assertRaises(ReportLimitError) as caught:
                data_fetcher.fetch_capacity_network_data(manager, "t", dict(_PERIOD))
        self.assertIn("more than 120 rows", str(caught.exception))
        self.assertEqual(manager.calls.count("trend.get"), 100, "the trends of the host past the bound were read")

    def test_a_report_within_the_rows_is_what_it_was(self):
        manager = _Manager({
            "host.get": [{"hostid": "1", "host": "sw1", "name": "sw1"}],
            "item.get": lambda p: _interfaces(3) if p.get("search") == {"key_": "net.if"} else [],
            "trend.get": [{"value_avg": "1000000", "value_min": "1", "value_max": "2000000"}]})
        data = data_fetcher.fetch_capacity_network_data(manager, "t", dict(_PERIOD))
        self.assertEqual([i["name"] for i in data["hosts"][0]["interfaces"]], ["eth0", "eth1", "eth2"])
        self.assertEqual(data["hosts"][0]["interfaces"][0]["bandwidth_mbps"], 2.0)

    def test_the_deadline_is_looked_at_before_every_call_not_once_per_host(self):
        def slow_items(params):
            if params.get("search") == {"key_": "net.if"}:
                time.sleep(0.3)
                return _interfaces(20)
            return []

        manager = _Manager({"host.get": [{"hostid": "1", "host": "sw1", "name": "sw1"}],
                            "item.get": slow_items,
                            "trend.get": [{"value_avg": "1", "value_min": "1", "value_max": "1"}]})
        with patch.object(data_fetcher, "REPORT_FETCH_DEADLINE_S", 0.2):
            with self.assertRaises(ReportLimitError) as caught:
                data_fetcher.fetch_capacity_network_data(manager, "t", dict(_PERIOD))
        self.assertIn("reading its data from Zabbix took more than", str(caught.exception))
        self.assertEqual(manager.calls.count("trend.get"), 0, "Zabbix was asked on after the deadline")

    def test_the_two_bounds_are_options_of_the_limits_section(self):
        self.assertEqual(limits.BY_NAME["report_concurrent_per_caller"].default, 8)
        self.assertEqual(limits.BY_NAME["report_max_rows"].default, 200000)
        self.assertEqual((limits.current()["report_concurrent_per_caller"], limits.current()["report_max_rows"]),
                         (eng.RENDER_SLOTS_PER_CALLER, data_fetcher.MAX_REPORT_ROWS))


# --------------------------------------------------------------------------- a redirect is not followed

class _Site:
    """A Zabbix over a real socket: the API on POST, the frontend on GET.
    ``redirect`` is method (or "chart", "login") -> Location."""

    def __init__(self, test: unittest.TestCase) -> None:
        self.redirect: dict[str, str] = {}
        self.requests: list[str] = []
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def send(self, body: bytes, ctype: str = "application/json", cookie: str = "") -> None:
                self.send_response(200)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(body)))
                if cookie:
                    self.send_header("Set-Cookie", cookie)
                self.end_headers()
                self.wfile.write(body)

            def moved(self, location: str, cookie: str = "") -> None:
                self.send_response(302)
                self.send_header("Location", location)
                self.send_header("Content-Length", "0")
                if cookie:
                    self.send_header("Set-Cookie", cookie)
                self.end_headers()

            def do_GET(self):  # noqa: N802
                outer.requests.append(f"GET {self.path.split('?')[0]}")
                if "chart" in outer.redirect and "chart2.php" in self.path:
                    return self.moved(outer.redirect["chart"])
                self.send(PNG_HEAD + b"\x00" * 2000, "image/png")

            def do_POST(self):  # noqa: N802
                body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
                if "index.php" in self.path:
                    outer.requests.append("POST /index.php")
                    return self.moved(outer.redirect.get("login", "/zabbix.php?action=dashboard.view"),
                                      cookie="zbx_session=SIGNED; Path=/")
                request = json.loads(body or b"{}")
                method = request.get("method", "")
                outer.requests.append(method)
                if method in outer.redirect:
                    return self.moved(outer.redirect[method])
                result = "7.0.5" if method == "apiinfo.version" else []
                self.send(json.dumps({"jsonrpc": "2.0", "result": result, "id": request.get("id", 1)}).encode())

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.httpd.daemon_threads = True
        self.url = f"http://127.0.0.1:{self.httpd.server_address[1]}"
        threading.Thread(target=self.httpd.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()
        test.addCleanup(self.stop)

    def stop(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()

    def manager(self) -> ClientManager:
        cfg = AppConfig(server=ServerConfig(timezone="UTC"),
                        zabbix_servers={"t": ZabbixServerConfig(name="t", url=self.url, api_token=API_TOKEN,
                                                                read_only=False)})
        return ClientManager(cfg)


class TestARedirectIsNotFollowed(unittest.TestCase):
    def setUp(self):
        self.site = _Site(self)
        self.other = _Site(self)
        self.mgr = self.site.manager()
        extensions._GRAPH_SESSION_CACHE.pop("t", None)

    def test_the_shared_connection_sends_nothing_to_where_a_redirect_points(self):
        self.mgr.call("t", "host.get", {})
        self.site.redirect["host.get"] = self.other.url + "/latest/meta-data/"
        with self.assertRaises(RedirectedError) as caught:
            self.mgr.call("t", "host.get", {})
        self.assertIn(self.other.url, str(caught.exception))
        self.assertEqual(self.other.requests, [], "a request went to the address the redirect named")

    def test_a_call_with_a_session_sends_nothing_there_either(self):
        self.site.redirect["user.checkAuthentication"] = self.other.url + "/admin"
        with self.assertRaises(RedirectedError) as caught:
            self.mgr.call_with_session("t", "user.checkAuthentication", {}, "0123456789abcdef0123456789abcdef")
        self.assertIn(self.other.url, str(caught.exception))
        self.assertEqual(self.other.requests, [])

    def test_a_chart_request_sends_nothing_there_either(self):
        self.site.redirect["chart"] = self.other.url + "/internal"
        with patch.object(self.mgr, "_call_shared", return_value=[{"graphid": "42"}]):
            answer = json.loads(extensions.graph_render(self.mgr, "t", graphid="42"))
        self.assertIn("redirect", answer["error"])
        self.assertIn(self.other.url, answer["error"])
        self.assertEqual(self.other.requests, [])

    def test_a_redirect_to_the_asked_address_itself_is_a_readable_error(self):
        # a 302 whose Location is the API address again: nothing to follow, and
        # no answer to hand on either
        self.mgr.call("t", "host.get", {})
        self.site.redirect["host.get"] = "/api_jsonrpc.php"
        with self.assertRaises(RedirectedError) as caught:
            self.mgr.call("t", "host.get", {})
        self.assertIn("redirect", str(caught.exception))

    def test_a_chart_redirected_to_its_own_address_is_a_readable_error(self):
        self.site.redirect["chart"] = ""
        with patch.object(self.mgr, "_call_shared", return_value=[{"graphid": "42"}]):
            answer = json.loads(extensions.graph_render(self.mgr, "t", graphid="42"))
        self.assertIn("redirect", answer["error"])

    def test_a_chart_is_rendered_as_before(self):
        with patch.object(self.mgr, "_call_shared", return_value=[{"graphid": "42"}]):
            answer = json.loads(extensions.graph_render(self.mgr, "t", graphid="42"))
        self.assertIn("image", answer)

    def test_a_chart_is_not_fetched_with_the_session_of_a_definition_that_replaced_the_entry(self):
        earlier = self.mgr.get_server_config("t")
        later = ZabbixServerConfig(name="t", url=self.other.url, api_token="the-token-of-the-new-definition",
                                   read_only=False)
        answers = iter([earlier, later, later])
        with patch.object(self.mgr, "_call_shared", return_value=[{"graphid": "42"}]), \
                patch.object(self.mgr, "get_server_config", side_effect=lambda name: next(answers)), \
                patch.object(self.mgr, "_get_client", return_value=object()):
            answer = json.loads(extensions.graph_render(self.mgr, "t", graphid="42"))
        self.assertIn("was changed", answer.get("error", ""))
        self.assertNotIn("GET /chart2.php", self.site.requests + self.other.requests)


# --------------------------------------------------------------------------- smaller things

class TestASavedReportNeverReplacesAFile(unittest.TestCase):

    def test_two_reports_of_one_second_have_two_names(self):
        names = {delivery.build_filename("availability", "42") for _ in range(50)}
        self.assertEqual(len(names), 50)
        self.assertTrue(all(n.startswith("zabbix-availability-42-") and n.endswith(".pdf") for n in names))

    def test_a_file_that_is_there_is_not_written_over(self):
        with tempfile.TemporaryDirectory() as tmp:
            first = delivery.save_report(b"%PDF first", tmp, "zabbix-availability-42-20260101-000000.pdf")
            with self.assertRaises(delivery.DeliveryError):
                delivery.save_report(b"%PDF second", tmp, "zabbix-availability-42-20260101-000000.pdf")
            self.assertEqual(Path(first).read_bytes(), b"%PDF first")


class TestAnExpressionWithoutEndIsNotRebuilt(unittest.TestCase):

    def test_sixty_thousand_characters_of_open_quotes_are_left_alone_at_once(self):
        raw = ('\\"' * 30000)[:-3] + "{1}"
        started = time.monotonic()
        with self.assertRaises(trigger_expressions.NotRebuilt):
            trigger_expressions.editable_expression(raw, {}, {}, {})
        self.assertLess(time.monotonic() - started, 1.0)

    def test_the_longest_expression_zabbix_stores_is_rebuilt(self):
        raw = " or ".join(["{1}>0"] * 300)
        self.assertGreater(len(raw), 2048)
        functions = {"1": {"itemid": "5", "function": "last", "parameter": "$"}}
        text = trigger_expressions.editable_expression(raw, functions, {"5": {"hostid": "9", "key_": "k"}},
                                                       {"9": "web01"})
        self.assertEqual(text.count("last(/web01/k)>0"), 300)
        started = time.monotonic()
        try:
            trigger_expressions.editable_expression('\\"' * 4096, {}, {}, {})
        except trigger_expressions.NotRebuilt:
            pass
        self.assertLess(time.monotonic() - started, 2.0, "the longest text that is looked at takes too long")


def _api_error(message: str, data: str, method: str) -> APIRequestError:
    return APIRequestError({"code": -32602, "message": message, "data": data,
                            "body": {"jsonrpc": "2.0", "method": method, "params": {}, "id": 1}})


class TestTheCallsOfOneCaller(unittest.TestCase):

    def manager(self, **server) -> ClientManager:
        return ClientManager(AppConfig(
            server=ServerConfig(timezone="UTC", **server),
            zabbix_servers={"t": ZabbixServerConfig(name="t", url="http://localhost", api_token="x",
                                                    read_only=False)}))

    def test_a_user_with_several_oauth_clients_has_one_rate_limit(self):
        mgr = self.manager(rate_limit=2)

        def call_as(info):
            token = current_token_info.set(info)
            try:
                mgr.call("t", "host.get", {})
            finally:
                current_token_info.reset(token)

        with patch.object(mgr, "_call_shared", return_value=[]):
            call_as(_oauth("client-1", "mallory"))
            call_as(_oauth("client-2", "mallory"))
            with self.assertRaises(client_mod.RateLimitError):
                call_as(_oauth("client-3", "mallory"))
            call_as(_oauth("client-3", "alice"))

    def test_a_script_whose_output_ends_like_an_expired_session_is_not_run_twice(self):
        mgr = self.manager()
        with patch("zabbix_mcp.client.ZabbixAPI") as cls:
            api = cls.return_value
            api.api_version.return_value = "7.0.0"
            api.script.execute.side_effect = _api_error(
                "Application error.", "the job said: Session terminated, re-login, please.", "script.execute")
            with self.assertRaises(APIRequestError):
                mgr.call("t", "script.execute", {"scriptid": "1", "hostid": "2"})
            self.assertEqual(api.script.execute.call_count, 1, "the script was run a second time")
            self.assertEqual(cls.call_count, 1)

    def test_an_expired_session_is_still_signed_in_again(self):
        mgr = self.manager()
        with patch("zabbix_mcp.client.ZabbixAPI") as cls:
            api = cls.return_value
            api.api_version.return_value = "5.0.47"
            api.host.get.side_effect = [
                _api_error("Invalid params.", "Session terminated, re-login, please.", "host.get"), []]
            self.assertEqual(mgr.call("t", "host.get", {}), [])
            api.host.get.side_effect = [
                APIRequestError("Invalid params. Session terminated, re-login, please."), []]
            self.assertEqual(mgr.call("t", "host.get", {}), [])

    def test_a_call_with_a_callers_session_is_named_in_the_audit_record(self):
        mgr = self.manager()
        record: dict = {}
        token = current_call_record.set(record)
        try:
            with patch.object(mgr, "_send_with_session", return_value=True):
                mgr.call_with_session("t", "user.logout", [], "0123456789abcdef0123456789abcdef")
        finally:
            current_call_record.reset(token)
        self.assertEqual(record, {"server": "t", "identity": "caller's session"})


if __name__ == "__main__":
    unittest.main()
