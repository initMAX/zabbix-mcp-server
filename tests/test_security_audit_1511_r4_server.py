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

"""Server-side fixes of the last round before 1.51.1, one class each.

Text a caller, a template author or Zabbix writes is looked at in time that
grows with its length and no faster: the error text of a refused call (audit
log, telemetry), the meta-refresh check of a report template, the marker scan
of an import and the credential scan of an export. One caller holds a share of
the MCP sessions, not all of them. The OAuth endpoints take a body of the size
they can use. Then the smaller ones: the health check, the count of refused
tokens, the audit row of a tool call, the task store.

The timing tests use an input that takes seconds before the fix and
milliseconds with it; the bound they assert is far from both.

Everything that is new is imported inside the test that needs it, so that
each test fails on its own where the fix is missing.
"""

from __future__ import annotations

import asyncio
import copy
import inspect
import json
import os
import sys
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from mcp.server.mcpserver import MCPServer  # noqa: E402
from mcp.server.mcpserver.exceptions import ToolError  # noqa: E402

from zabbix_mcp import health, secret_mask, task_store  # noqa: E402
from zabbix_mcp import server as server_module  # noqa: E402
from zabbix_mcp.admin import template_markup  # noqa: E402
from zabbix_mcp.client import ClientManager  # noqa: E402
from zabbix_mcp.config import AppConfig, ServerConfig, ZabbixServerConfig  # noqa: E402
from zabbix_mcp.server import _register_tools  # noqa: E402
from zabbix_mcp.token_store import TokenInfo, current_client_ip, current_token_info  # noqa: E402

#: what a timing test allows; the inputs take 1.4 s and more without the fix
QUICK = 0.5
MASK = secret_mask.MASK


def _timed(function, *args):
    started = time.perf_counter()
    result = function(*args)
    return result, time.perf_counter() - started


def _as(**fields) -> TokenInfo:
    base = dict(id="tok", name="tok", token_hash="sha256:" + "0" * 64, read_only=False)
    base.update(fields)
    token = TokenInfo(**base)
    current_token_info.set(token)
    return token


class _Calls(unittest.TestCase):
    """The real ZabbixMCPServer.call_tool with the audit log in a temporary file."""

    DISABLED: list[str] | None = None

    def setUp(self):
        from zabbix_mcp.admin import audit_writer
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.audit = Path(self.tmp.name) / "audit.log"
        patcher = patch.object(audit_writer, "AUDIT_LOG_PATH", self.audit)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.cfg = AppConfig(
            server=ServerConfig(timezone="UTC", audit_tool_calls="all", rate_limit=100000,
                                disabled_tools=self.DISABLED),
            zabbix_servers={"t": ZabbixServerConfig(name="t", url="http://localhost", api_token="x",
                                                    read_only=False)})
        self.mgr = ClientManager(self.cfg)
        self.sent: list = []
        self.answers: dict = {}
        for name, value in (("_do_call", self._do_call), ("_get_client", lambda name: object()),
                            ("get_version", lambda name: "7.0.5"), ("get_zabbix_timezone", lambda name: "UTC")):
            patcher = patch.object(self.mgr, name, side_effect=value)
            patcher.start()
            self.addCleanup(patcher.stop)
        self.mcp = server_module.ZabbixMCPServer(name="test")
        self.mcp.audit_config = self.cfg
        self.mcp.audit_clients = self.mgr
        _register_tools(self.mcp, self.mgr, None, self.DISABLED, config=self.cfg)
        self.addCleanup(current_token_info.set, None)

    def _do_call(self, client, method, params):
        self.sent.append((method, params))
        if method in self.answers:
            return copy.deepcopy(self.answers[method])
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


# --------------------------------------------------------------------------- #1 the error text

class TestTheErrorTextOfARefusedCallIsCleanedInBoundedTime(_Calls):

    def test_a_call_with_an_argument_name_of_spaces_is_refused_and_audited_at_once(self):
        _as(id="ci", name="CI pipeline", scopes=["*"])
        answer, seconds = _timed(self.call, "host_delete", {" " * 20000: 1})
        self.assertIsInstance(answer, ToolError)
        self.assertLess(seconds, QUICK)
        (row,) = self.rows()
        self.assertLessEqual(len(row["details"]["error"]), 300)
        self.assertEqual(self.sent, [])

    def test_the_cleaner_does_not_slow_down_on_a_run_of_spaces(self):
        text = "host_delete has no parameter '" + " " * 20000 + "'."
        cleaned, seconds = _timed(server_module._without_arguments, text, [], True, set())
        self.assertLess(seconds, QUICK)
        self.assertLessEqual(len(cleaned), 300)

    def test_an_unknown_argument_name_is_shown_by_its_start(self):
        schema = {"properties": {"hostids": {}, "server": {}}}
        message = server_module._unknown_arguments_message("host_get", schema, {"q" * 1_000_000: 1})
        self.assertLess(len(message), 1000)
        self.assertIn("q" * 64 + "...", message)
        self.assertIn("1000000 characters", message)
        self.assertIn("Parameters of host_get: hostids, server.", message)

    def test_many_unknown_arguments_are_counted_and_not_compared_one_by_one(self):
        schema = {"properties": {name: {} for name in ("server", "hostids", "groupids", "filter", "search",
                                                       "extra_params", "output", "limit")}}
        arguments = {f"zz{i:06d}q": 1 for i in range(20000)}
        message, seconds = _timed(server_module._unknown_arguments_message, "host_get", schema, arguments)
        self.assertLess(seconds, QUICK)
        self.assertLess(len(message), 4000)
        self.assertIn("'zz000000q'", message)
        self.assertIn("19980 more unknown arguments are not named.", message)

    def test_a_near_miss_still_gets_its_hint(self):
        schema = {"properties": {"hostids": {}, "server": {}}}
        message = server_module._unknown_arguments_message("host_get", schema, {"hostid": "10084"})
        self.assertIn("did you mean 'hostids'?", message)

    def test_an_ordinary_error_reads_as_before(self):
        validation = ("1 validation error for host_get\nlimit\n  Input should be a valid integer "
                      "[type=int_parsing, input_value='abc', input_type=str]\n    For further information "
                      "visit https://errors.pydantic.dev/2.11/v/int_parsing")
        for text, values, expected in (
            (validation, ["abc"],
             "1 validation error for host_get limit Input should be a valid integer For further "
             "information visit https://errors.pydantic.dev/2.11/v/int_parsing"),
            ("Unknown Zabbix server 'prod-eu'. Configured: 't'.", ["prod-eu"],
             "Unknown Zabbix server '[argument]'. Configured: 't'."),
            ('Invalid parameter "/1/groups": cannot be empty.', ["web01"],
             'Invalid parameter "/1/groups": cannot be empty.'),
        ):
            with self.subTest(text=text[:30]):
                self.assertEqual(server_module._without_arguments(text, values, True, {"t"}), expected)

    def test_an_argument_the_cut_would_split_is_taken_out_whole(self):
        secret = "S3CR3T-" + "v" * 40
        text = "Zabbix said: " + " " * (server_module._ERROR_TEXT_MAX_CHARS - 30) + secret + " is not a host"
        cleaned = server_module._without_arguments(text, [secret], True, set())
        self.assertNotIn("S3CR3T", cleaned)
        self.assertTrue(cleaned.startswith("Zabbix said:"), cleaned)

    def test_a_word_or_a_quoted_piece_the_cut_would_split_does_not_stay_as_a_half(self):
        limit = server_module._ERROR_TEXT_MAX_CHARS
        word = "Zabbix said: " + " " * (limit - 30) + "https://user:" + "p" * 60 + "@host/ and more"
        self.assertNotIn("ppp", server_module._without_arguments(word, [], True, set()))
        quoted = "Zabbix said: " + " " * (limit - 60) + "no host 'alpha beta " + "gamma " * 40 + "' here"
        cleaned = server_module._without_arguments(quoted, ["Alpha Beta Gamma"], True, set())
        self.assertNotIn("alpha", cleaned)
        self.assertNotIn("gamma", cleaned)


class TestTheTelemetryCleanerIsBoundedTheSameWay(unittest.TestCase):

    def cleaner(self, secrets=()):
        from zabbix_mcp.telemetry import _Cleaner
        return _Cleaner(lambda: ["t"], lambda: list(secrets))

    def test_a_run_of_spaces_is_cleaned_at_once(self):
        text = "host_delete has no parameter '" + " " * 20000 + "'."
        cleaned, seconds = _timed(self.cleaner().text, text, [], True)
        self.assertLess(seconds, QUICK)
        self.assertLessEqual(len(cleaned), 300)

    def test_megabytes_of_error_text_are_not_searched(self):
        text = ("password=hunter2hunter2 key " * 40000) + "end"
        cleaned, seconds = _timed(self.cleaner().text, text, [], True)
        self.assertLess(seconds, QUICK)
        self.assertNotIn("hunter2", cleaned)

    def test_a_credential_the_cut_would_split_does_not_leave_as_a_half(self):
        secret = "Zx9-configured-credential-0123456789"
        text = "Zabbix said: " + " " * (server_module._ERROR_TEXT_MAX_CHARS - 30) + "it was " + secret + " again"
        cleaned = self.cleaner([secret]).text(text, [], True)
        self.assertNotIn("Zx9-conf", cleaned)

    def test_a_short_text_is_cleaned_as_before(self):
        cleaned = self.cleaner(["Zx9-configured"]).text(
            "Unknown Zabbix server 'prod-eu' (token Zx9-configured)", ["prod-eu"], True)
        self.assertEqual(cleaned, f"Unknown Zabbix server '[argument]' (token {MASK})")


# --------------------------------------------------------------------------- #10, #55 report templates

class TestTheMetaRefreshCheckOfATemplate(unittest.TestCase):

    def test_spaces_after_http_equiv_do_not_slow_it_down(self):
        found, seconds = _timed(template_markup.unsafe_markup, "<meta http-equiv=" + " " * 20000 + "x")
        self.assertLess(seconds, QUICK)
        self.assertEqual(found, [])

    def test_every_spelling_of_the_tag_is_still_found(self):
        for markup in ('<meta http-equiv="refresh" content="0;url=https://example.com">',
                       "<meta http-equiv=refresh content=0>",
                       "<META  HTTP-EQUIV = ' Refresh' content='1'>",
                       '<meta content="0;url=//example.com" http-equiv="refresh">',
                       "<meta/http-equiv=refresh>",
                       '<meta http-equiv="&#114;efresh" content="0">',
                       "&lt;meta http-equiv=refresh&gt;"):
            with self.subTest(markup=markup):
                self.assertEqual(template_markup.unsafe_markup(markup), ["<meta http-equiv=refresh>"])
                self.assertIn("<meta http-equiv=refresh>", template_markup.refusal(markup))

    def test_a_greater_than_sign_in_a_quoted_value_does_not_hide_it(self):
        markup = '<meta content="0;url=https://example.com/?a>b" http-equiv="refresh">'
        self.assertEqual(template_markup.unsafe_markup(markup), ["<meta http-equiv=refresh>"])

    def test_the_meta_tags_of_an_ordinary_page_stay(self):
        page = ('<!DOCTYPE html><html><head><meta charset="utf-8">'
                '<meta name="viewport" content="width=device-width, initial-scale=1">'
                '<meta http-equiv="Content-Type" content="text/html; charset=utf-8">'
                '<meta http-equiv="X-UA-Compatible" content="IE=edge"></head>'
                "<body><p>refresh the page, a > b</p></body></html>")
        self.assertEqual(template_markup.unsafe_markup(page), [])
        self.assertIsNone(template_markup.refusal(page))
        self.assertEqual(template_markup.unsafe_markup("<p>http-equiv=refresh is an attribute</p>"), [])

    def test_the_shipped_templates_pass(self):
        shipped = Path(server_module.__file__).parent / "reporting" / "templates"
        for path in sorted(shipped.glob("*.html")):
            with self.subTest(template=path.name):
                self.assertEqual(template_markup.unsafe_markup(path.read_text(encoding="utf-8")), [])

    def test_a_template_longer_than_the_portal_renders_is_refused_unread(self):
        from zabbix_mcp.admin import template_render
        self.assertEqual(template_markup.MAX_CHECKED_CHARS, template_render.MAX_TEMPLATE_CHARS)
        text = "a" * (template_markup.MAX_CHECKED_CHARS + 1)
        self.assertTrue(template_markup.unsafe_markup(text))
        self.assertIn("too large", template_markup.refusal(text))
        self.assertEqual(template_markup.unsafe_markup(text[:-1]), [])


# --------------------------------------------------------------------------- #18 the marker in an import

class TestTheMarkerScanOfAnImport(unittest.TestCase):

    def refused(self, source: str) -> str:
        with self.assertRaises(secret_mask.MaskedSecretError) as raised:
            secret_mask.refuse_marker("configuration.import", {"source": source})
        return str(raised.exception)

    def test_a_long_run_of_letters_does_not_slow_it_down(self):
        _, seconds = _timed(secret_mask.refuse_marker, "configuration.import",
                            {"source": "a" * 20000 + " " + MASK})
        self.assertLess(seconds, QUICK)

    def test_megabytes_with_many_markers_are_read_once(self):
        source = ("name: web\n" + " " * 200 + f"note {MASK} {MASK}\n") * 20000
        _, seconds = _timed(secret_mask.refuse_marker, "configuration.importcompare", {"source": source})
        self.assertLess(seconds, 5.0)

    def test_the_marker_as_a_value_is_refused_in_all_three_formats(self):
        for source, key in ((f"hosts:\n  - host: web\n    ipmi_password: '{MASK}'\n", "ipmi_password"),
                            (f"    ipmi_password: {MASK}", "ipmi_password"),
                            (f"    ipmi_password:\n      {MASK}\n", "ipmi_password"),
                            (f'{{"hosts": [{{"tls_psk": "{MASK}", "host": "web"}}]}}', "tls_psk"),
                            (f'{{"a": [{{"password" : "{MASK}"}}]}}', "password"),
                            (f"<host><ipmi_password>{MASK}</ipmi_password></host>", "ipmi_password"),
                            (f"<host><ipmi_password>\n  {MASK}\n</ipmi_password></host>", "ipmi_password"),
                            (f"9lives: {MASK}\n", "lives")):
            with self.subTest(source=source):
                message = self.refused(source)
                self.assertIn(f"the value of {key} in the source", message)

    def test_the_marker_inside_other_text_is_not_a_value(self):
        for source in (f"description: the password is {MASK} here\n",
                       f"description: {MASK} and more\n",
                       f"<description>see {MASK}</description>",
                       f"<a b='1'>{MASK}</a>",
                       f"- {MASK}\n",
                       f'"note": "x {MASK}"'):
            with self.subTest(source=source):
                secret_mask.refuse_marker("configuration.import", {"source": source})

    def test_the_message_names_a_bounded_number_of_keys_by_their_start(self):
        many = "".join(f"key{i:04d}: {MASK}\n" for i in range(500))
        message = self.refused(many)
        self.assertIn("key0000, key0001", message)
        self.assertIn("and 480 more", message)
        self.assertLess(len(message), 1200)
        long_key = self.refused("k" * 100000 + f": {MASK}\n")
        self.assertIn("k" * 64 + " in the source", long_key)
        self.assertLess(len(long_key), 600)


# --------------------------------------------------------------------------- #19 credentials in an export

class TestTheCredentialScanOfAnExport(unittest.TestCase):

    def test_spaces_inside_a_value_do_not_slow_it_down(self):
        for export in ("ipmi_password: x" + " " * 40000 + "y\n",
                       "name: x" + " " * 40000 + "y\nvalue: 1\n",
                       "name: x\nvalue: 1" + " " * 40000 + "y\n"):
            with self.subTest(export=export[:12]):
                _, seconds = _timed(secret_mask.credentials_in_export, export)
                self.assertLess(seconds, QUICK)

    def test_a_credential_is_found_whatever_ends_its_line(self):
        for export in ("    ipmi_password: ipmi-secret\n",
                       "    ipmi_password: ipmi-secret   \t\n",
                       "    ipmi_password: ipmi-secret\r\n",
                       "    ipmi_password:   'ipmi secret with spaces'  \n",
                       "  - ipmi_password: ipmi-secret"):
            with self.subTest(export=export):
                self.assertEqual(secret_mask.credentials_in_export(export), ["ipmi_password"])

    def test_a_header_pair_is_found_whatever_ends_its_lines(self):
        for export in ("  - name: X-Api-Key\n    value: 0123456789abcdefSECRET\n",
                       "  - name: X-Api-Key  \n    value: 0123456789abcdefSECRET \t\n",
                       "  - name: X-Api-Key\r\n    value: 0123456789abcdefSECRET\r\n"):
            with self.subTest(export=export):
                self.assertEqual(secret_mask.credentials_in_export(export), ["X-Api-Key"])

    def test_values_that_are_no_credentials_stay(self):
        export = ("zabbix_export:\n  hosts:\n    - host: web\n      ipmi_password: ''\n"
                  "      ipmi_username: '{$IPMI.USER}'\n      description: a   long    text   \n")
        self.assertEqual(secret_mask.credentials_in_export(export), [])


# --------------------------------------------------------------------------- #20 MCP sessions

class _FakeSessions:
    """What the session manager of the MCP library does with a request that
    opens a session: a new id in its table and in the answer."""

    def __init__(self) -> None:
        self.open: dict[str, object] = {}
        self.opened = 0
        self.passed = 0

    async def handler(self, scope, receive, send):
        self.passed += 1
        headers = dict(scope.get("headers", []))
        if b"mcp-session-id" in headers:
            await send({"type": "http.response.start", "status": 200, "headers": []})
            await send({"type": "http.response.body", "body": b"{}"})
            return
        self.opened += 1
        session = f"s{self.opened}"
        self.open[session] = object()
        await send({"type": "http.response.start", "status": 200,
                    "headers": [(b"mcp-session-id", session.encode())]})
        await send({"type": "http.response.body", "body": b"{}"})


class TestOneCallerHoldsAShareOfTheSessions(unittest.TestCase):

    def setUp(self):
        self.sessions = _FakeSessions()
        self.share = server_module._SessionShare(self.sessions.handler, self.sessions.open)
        patcher = patch.object(server_module, "_SESSIONS_PER_CALLER", 3)
        patcher.start()
        self.addCleanup(patcher.stop)
        # every test here ends in a refusal, and a refusal is logged
        logs = self.assertLogs("zabbix_mcp.server", level="WARNING")
        self.logged = logs.__enter__().output
        self.addCleanup(logs.__exit__, None, None, None)
        self.addCleanup(current_token_info.set, None)
        self.addCleanup(current_client_ip.set, None)

    def request(self, session: str | None = None) -> tuple[int, dict]:
        sent: list[dict] = []

        async def send(message):
            sent.append(message)

        async def receive():
            return {"type": "http.request", "body": b"{}", "more_body": False}

        headers = [(b"mcp-session-id", session.encode())] if session else []
        asyncio.run(self.share({"type": "http", "method": "POST", "path": "/mcp", "headers": headers},
                               receive, send))
        return sent[0]["status"], dict(sent[0]["headers"])

    def open(self) -> str | None:
        status, headers = self.request()
        return headers[b"mcp-session-id"].decode() if status == 200 else None

    def test_past_its_share_a_caller_is_answered_429_and_nothing_is_opened(self):
        _as(id="ci", name="CI")
        opened = [self.open() for _ in range(10)]
        self.assertEqual(opened[:3], ["s1", "s2", "s3"])
        self.assertEqual(opened[3:], [None] * 7)
        self.assertEqual(len(self.sessions.open), 3)
        status, headers = self.request()
        self.assertEqual(status, 429)
        self.assertIn(b"retry-after", headers)
        self.assertEqual(len(self.logged), 1, "one line for a burst of refusals, not one each")

    def test_the_other_callers_still_get_a_session(self):
        _as(id="ci", name="CI")
        for _ in range(5):
            self.open()
        _as(id="desk", name="Desk")
        self.assertIsNotNone(self.open())

    def test_the_sessions_a_caller_has_keep_working(self):
        _as(id="ci", name="CI")
        first = self.open()
        for _ in range(5):
            self.open()
        self.assertEqual(self.request(first)[0], 200)

    def test_a_closed_or_expired_session_frees_its_place(self):
        _as(id="ci", name="CI")
        first = self.open()
        for _ in range(5):
            self.open()
        self.assertIsNone(self.open())
        del self.sessions.open[first]              # DELETE, or the idle timeout of the library
        self.assertIsNotNone(self.open())
        self.assertIsNone(self.open())

    def test_an_oauth_user_has_one_share_for_all_of_its_clients(self):
        for client in ("c1", "c2", "c3", "c4"):
            _as(id=f"oauth:{client}", name=f"oauth:{client}:alice")
            self.open()
        self.assertEqual(len(self.sessions.open), 3)
        _as(id="oauth:c1", name="oauth:c1:bob")
        self.assertIsNotNone(self.open())
        self.assertIn("oauth-user:alice", self.logged[0])

    def test_without_authentication_the_share_is_per_address(self):
        current_token_info.set(None)
        current_client_ip.set("192.0.2.1")
        for _ in range(5):
            self.open()
        self.assertEqual(len(self.sessions.open), 3)
        current_client_ip.set("192.0.2.2")
        self.assertIsNotNone(self.open())

    def test_requests_that_open_a_session_at_the_same_moment_are_counted_together(self):
        _as(id="ci", name="CI")
        gate = asyncio.Event()
        inner = self.sessions.handler

        async def slow(scope, receive, send):
            await gate.wait()
            await inner(scope, receive, send)

        share = server_module._SessionShare(slow, self.sessions.open)
        statuses: list[int] = []

        async def one():
            async def send(message):
                if message["type"] == "http.response.start":
                    statuses.append(message["status"])
            await share({"type": "http", "method": "POST", "path": "/mcp", "headers": []}, None, send)

        async def burst():
            tasks = [asyncio.ensure_future(one()) for _ in range(8)]
            await asyncio.sleep(0)
            gate.set()
            await asyncio.gather(*tasks)

        asyncio.run(burst())
        self.assertEqual(sorted(statuses), [200] * 3 + [429] * 5)

    def test_it_stands_where_the_library_admits_a_session(self):
        self.open(), self.open(), self.open(), self.open()
        mcp = MCPServer(name="t")
        mcp.streamable_http_app()
        share = server_module._share_sessions(mcp)
        manager = mcp._lowlevel_server._session_manager
        self.assertIsInstance(share, server_module._SessionShare)
        self.assertIs(manager._handle_stateful_request, share)
        self.assertIs(share._open, manager._server_instances)
        self.assertIn("_share_sessions(mcp)", inspect.getsource(server_module.run_server))

    def test_the_share_is_a_limit_an_operator_can_set(self):
        self.open(), self.open(), self.open(), self.open()
        from zabbix_mcp import limits
        entry = limits.BY_NAME["sessions_per_caller"]
        self.assertEqual((entry.default, entry.module, entry.attribute),
                         (5000, "zabbix_mcp.server", "_SESSIONS_PER_CALLER"))


class TestTheShareOfSessionsOnARunningServer(unittest.TestCase):
    """The server as it is started, with two tokens and a share of two sessions."""

    @classmethod
    def setUpClass(cls):
        from fake_zabbix import FakeZabbix
        from test_reload_e2e import TOKEN_ALL, TOKEN_ONE, _Server, _token_section, _zabbix_section
        cls.first, cls.second = TOKEN_ALL, TOKEN_ONE
        cls.zabbix = FakeZabbix({})
        try:
            cls.server = _Server(_zabbix_section("main", cls.zabbix.url) + _token_section("all", TOKEN_ALL)
                                 + _token_section("one", TOKEN_ONE) + "\n[limits]\nsessions_per_caller = 2\n")
        except Exception:
            cls.zabbix.stop()
            raise

    @classmethod
    def tearDownClass(cls):
        cls.server.stop()
        cls.zabbix.stop()

    def test_one_token_cannot_take_the_sessions_of_the_other(self):
        opened = [self.server.mcp(token=self.first) for _ in range(4)]
        self.assertEqual([status for status, _, _ in opened], [200, 200, 429, 429])
        self.assertIn(b"Too many open MCP sessions", opened[2][2])
        # the other token is not affected, and an open session keeps working
        self.assertEqual(self.server.mcp(token=self.second)[0], 200)
        session = opened[0][1]["mcp-session-id"]
        listing = {"jsonrpc": "2.0", "id": 2, "method": "tools/list"}
        self.server.mcp({"jsonrpc": "2.0", "method": "notifications/initialized"}, token=self.first,
                        session=session)
        self.assertEqual(self.server.mcp(listing, token=self.first, session=session)[0], 200)
        # closing one frees its place
        self.assertLess(self.server.mcp(token=self.first, session=session, method="DELETE")[0], 300)
        self.assertEqual(self.server.mcp(token=self.first)[0], 200)
        self.assertEqual(self.server.mcp(token=self.first)[0], 429)


# --------------------------------------------------------------------------- #21 the OAuth endpoints

KIB = 1024


def _post(app, path: str, chunks: list[bytes], declared: int | None = None) -> tuple[int, int]:
    """(status, bytes the app was given) of a POST of *chunks* to *path*."""
    sent: list[dict] = []
    queue = [{"type": "http.request", "body": c, "more_body": i < len(chunks) - 1} for i, c in enumerate(chunks)]
    read = 0

    async def receive():
        return queue.pop(0) if queue else {"type": "http.disconnect"}

    async def send(message):
        sent.append(message)

    async def reads_all(scope, receive, send):
        nonlocal read
        while True:
            message = await receive()
            if message["type"] != "http.request":
                raise RuntimeError("client disconnected")
            read += len(message.get("body", b""))
            if not message.get("more_body"):
                break
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"ok"})

    headers = [(b"host", b"127.0.0.1:8080")]
    if declared is not None:
        headers.append((b"content-length", str(declared).encode()))
    scope = {"type": "http", "method": "POST", "path": path, "headers": headers, "client": ("192.0.2.9", 4000)}
    config = SimpleNamespace(allowed_hosts=None, cors_origins=None, trusted_proxies=None, public_url=None,
                             additional_hosts=None, allowed_origins=None)
    layers = server_module._AccessLayers(app or reads_all, config, open_endpoint=False, bind_host="127.0.0.1")
    asyncio.run(asyncio.wait_for(layers.app(scope, receive, send), timeout=5))
    return sent[0]["status"], read


class TestTheOAuthEndpointsTakeABodyOfTheirSize(unittest.TestCase):

    PATHS = ("/register", "/token", "/revoke", "/authorize")

    def test_a_declared_body_past_the_limit_is_refused_unread(self):
        for path in self.PATHS + ("/register/",):
            with self.subTest(path=path):
                self.assertEqual(_post(None, path, [b"x" * 1024], declared=300 * KIB), (413, 0))

    def test_a_body_that_grows_past_the_limit_ends_at_the_limit(self):
        for path in self.PATHS:
            with self.subTest(path=path):
                status, read = _post(None, path, [b"x" * (64 * KIB)] * 64)
                self.assertEqual(status, 413)
                self.assertLessEqual(read, 256 * KIB)

    def test_a_registration_with_many_redirect_uris_passes(self):
        body = json.dumps({"client_name": "many",
                           "redirect_uris": [f"https://app{i}.example.com/callback" for i in range(2000)]}).encode()
        self.assertGreater(len(body), 64 * KIB)
        self.assertEqual(_post(None, "/register", [body], declared=len(body)), (200, len(body)))

    def test_the_mcp_endpoint_keeps_its_four_mebibytes(self):
        self.assertEqual(_post(None, "/mcp", [b"x" * (1024 * KIB)] * 3), (200, 3 * 1024 * KIB))
        self.assertEqual(_post(None, "/mcp", [b"x"], declared=5 * 1024 * KIB)[0], 413)


# --------------------------------------------------------------------------- the smaller ones: health

class _Answers(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _serve(self):
        self.server.seen.append((self.command, self.path))
        self.server.answer(self)

    do_GET = do_POST = _serve


def _http(test: unittest.TestCase, answer) -> ThreadingHTTPServer:
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), _Answers)
    httpd.seen, httpd.answer = [], answer
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    test.addCleanup(httpd.server_close)
    test.addCleanup(httpd.shutdown)
    return httpd


class TestTheHealthCheckDoesNotFollowARedirect(unittest.TestCase):

    def test_the_address_a_redirect_names_is_never_requested(self):
        def elsewhere(handler):
            handler.send_response(200)
            handler.send_header("Content-Type", "application/json")
            handler.end_headers()
            handler.wfile.write(b'{"jsonrpc": "2.0", "result": "7.0.0", "id": 1}')

        target = _http(self, elsewhere)

        def redirects(handler):
            handler.send_response(302)
            handler.send_header("Location", f"http://127.0.0.1:{target.server_port}/internal")
            handler.send_header("Content-Length", "0")
            handler.end_headers()

        zabbix = _http(self, redirects)
        rpc = health._Rpc(f"http://127.0.0.1:{zabbix.server_port}", True, 3)
        with self.assertRaises(ValueError) as raised:
            rpc.call("apiinfo.version", {})
        self.assertIn("redirect", str(raised.exception))
        self.assertEqual(len(zabbix.seen), 1)
        self.assertEqual(target.seen, [], "the redirect target was requested")

    def test_an_answer_of_the_api_is_read_as_before(self):
        def api(handler):
            body = b'{"jsonrpc": "2.0", "result": "7.0.5", "id": 1}'
            handler.send_response(200)
            handler.send_header("Content-Type", "application/json")
            handler.send_header("Content-Length", str(len(body)))
            handler.end_headers()
            handler.wfile.write(body)

        zabbix = _http(self, api)
        rpc = health._Rpc(f"http://127.0.0.1:{zabbix.server_port}", True, 3)
        self.assertEqual(rpc.call("apiinfo.version", {}), "7.0.5")


class TestATokenExpiryThatIsNoTime(unittest.TestCase):

    def monitor(self):
        config = SimpleNamespace(server=SimpleNamespace(health_check_timeout=1))
        manager = SimpleNamespace(config=config, server_names=["main"], _clients={})
        return health.HealthMonitor(manager), manager

    def test_it_is_not_taken_over_from_zabbix(self):
        monitor, _ = self.monitor()
        for value in (1e30, 2 ** 40, -5):
            with self.subTest(value=value):
                state = health.ServerHealth(name="main", version="7.0.5")
                rpc = SimpleNamespace(call=lambda method, params, **kwargs: (
                    {"userid": "1"} if method == "user.checkAuthentication" else
                    [{"tokenid": "3", "name": "mcp", "expires_at": value, "status": "0", "lastaccess": 5,
                      "userid": "1"}]))
                monitor._token_expiry(rpc, SimpleNamespace(name="main", api_token="x"), state, False)
                self.assertIsNone(state.token_expires_at)
                json.dumps(state.as_dict())

    def test_a_real_expiry_is_reported_as_before(self):
        monitor, _ = self.monitor()
        state = health.ServerHealth(name="main", version="7.0.5")
        rpc = SimpleNamespace(call=lambda method, params, **kwargs: (
            {"userid": "1"} if method == "user.checkAuthentication" else
            [{"tokenid": "3", "name": "mcp", "expires_at": "4102444800", "status": "0", "lastaccess": 5,
              "userid": "1"}]))
        monitor._token_expiry(rpc, SimpleNamespace(name="main", api_token="x"), state, False)
        self.assertEqual(state.token_expires_at, 4102444800)
        self.assertEqual(state.as_dict()["api_token_expires_at"], "2100-01-01T00:00:00Z")

    def test_the_report_does_not_fail_on_one_that_is_stored(self):
        state = health.ServerHealth(name="main", version="7.0.5")
        state.token_expires_at = 10 ** 30
        self.assertIsNone(state.as_dict().get("api_token_expires_at"))


class TestAPasswordLoginCheckThatDoesNotEnd(unittest.TestCase):

    def test_a_second_check_does_not_start_a_second_thread(self):
        release = threading.Event()
        self.addCleanup(release.set)
        started: list[int] = []

        def stalls(name):
            started.append(1)
            release.wait(20)
            raise RuntimeError("no answer")

        config = SimpleNamespace(server=SimpleNamespace(health_check_timeout=1))
        manager = SimpleNamespace(config=config, server_names=["old"], _clients={}, _get_client=stalls)
        monitor = health.HealthMonitor(manager)
        with patch.object(health.HealthMonitor, "timeout", 0.2):
            for _ in range(3):
                with self.assertRaises(TimeoutError):
                    monitor._legacy_probe("old")
        self.assertEqual(len(started), 1)
        # once the first one is gone, the next check asks again
        release.set()
        monitor._legacy_waiting["old"].join(5)
        with patch.object(health.HealthMonitor, "timeout", 0.2):
            with self.assertRaises(Exception):
                monitor._legacy_probe("old")
        self.assertEqual(len(started), 2)


# --------------------------------------------------------------------------- the smaller ones: the endpoint

class TestRefusedTokensAreCountedForAnIPv6Network(unittest.TestCase):

    def setUp(self):
        patcher = patch.object(server_module, "_BEARER_FAILURES_MAX", 3)
        patcher.start()
        self.addCleanup(patcher.stop)

        async def refuses(scope, receive, send):
            await send({"type": "http.response.start", "status": 401, "headers": []})
            await send({"type": "http.response.body", "body": b""})

        self.limit = server_module._BearerAttemptLimit(refuses)

    def status(self, address: str) -> int:
        seen: list[int] = []

        async def send(message):
            if message["type"] == "http.response.start":
                seen.append(message["status"])

        scope = {"type": "http", "path": "/mcp", "method": "POST", "client": (address, 4000),
                 "headers": [(b"authorization", b"Bearer guess")]}
        asyncio.run(self.limit(scope, None, send))
        return seen[0]

    def test_another_address_of_the_same_64_does_not_start_at_zero(self):
        with self.assertLogs("zabbix_mcp.server", level="WARNING"):
            first = [self.status(f"2001:db8:1:2::{n:x}") for n in range(1, 4)]
        self.assertEqual(first, [401, 401, 401])
        self.assertEqual(self.status("2001:db8:1:2:aaaa:bbbb:cccc:dddd"), 429)
        self.assertEqual(self.status("2001:db8:1:3::1"), 401, "another network is not affected")

    def test_an_ipv4_address_is_counted_by_itself(self):
        with self.assertLogs("zabbix_mcp.server", level="WARNING"):
            for _ in range(3):
                self.status("192.0.2.1")
        self.assertEqual(self.status("192.0.2.1"), 429)
        self.assertEqual(self.status("192.0.2.2"), 401)

    def test_a_full_table_gives_up_the_addresses_that_are_not_blocked_first(self):
        with patch.object(server_module, "_BEARER_FAILURES_ADDRESSES_MAX", 4), \
                self.assertLogs("zabbix_mcp.server", level="WARNING"):
            for _ in range(3):
                self.status("192.0.2.1")                      # blocked, and the oldest entry
            for n in range(10, 20):
                self.status(f"198.51.100.{n}")
        self.assertEqual(self.status("192.0.2.1"), 429)


class TestTheAuditRowOfAToolCall(_Calls):

    def test_refused_calls_of_one_oauth_user_share_a_budget_over_all_of_its_clients(self):
        with patch.object(server_module, "_AUDIT_REFUSED_PER_MINUTE", 2):
            for client in ("c1", "c2", "c3", "c4"):
                _as(id=f"oauth:{client}", name=f"oauth:{client}:alice", scopes=["*"], read_only=True)
                for _ in range(3):
                    self.call("host_delete", {"ids": ["1"]})
            self.assertEqual(len(self.rows()), 2)
            _as(id="oauth:c1", name="oauth:c1:bob", scopes=["*"], read_only=True)
            self.call("host_delete", {"ids": ["1"]})
            self.assertEqual(len(self.rows()), 3)
        self.assertEqual(self.sent, [])


class TestTheMonitoredFilterFollowsTheOperatorsSwitch(_Calls):

    DISABLED = ["trigger"]

    def test_problem_get_with_monitored_sends_no_trigger_get_where_triggers_are_off(self):
        self.answers = {"problem.get": [{"eventid": "1", "objectid": "5", "name": "down"}],
                        "trigger.get": [{"triggerid": "5", "status": "0", "hosts": [{"hostid": "1", "status": "0"}]}]}
        answer = self.call("problem_get", {"server": "t", "monitored": True})
        text = str(answer) if isinstance(answer, ToolError) else "\n".join(
            c.text for c in answer.content if hasattr(c, "text"))
        self.assertIn("disabled_tools", text)
        self.assertNotIn("trigger.get", [method for method, _ in self.sent])

    def test_without_monitored_the_tool_works_as_before(self):
        self.answers = {"problem.get": [{"eventid": "1", "objectid": "5", "name": "down"}]}
        answer = self.call("problem_get", {"server": "t"})
        self.assertNotIsInstance(answer, ToolError)
        self.assertEqual([method for method, _ in self.sent], ["problem.get"])


class TestTheMonitoredFilterWhereNothingIsOff(_Calls):

    def test_it_still_asks_for_the_triggers(self):
        self.answers = {"problem.get": [{"eventid": "1", "objectid": "5", "name": "down"}],
                        "trigger.get": [{"triggerid": "5", "status": "0", "hosts": [{"hostid": "1", "status": "0"}]}]}
        answer = self.call("problem_get", {"server": "t", "monitored": True})
        self.assertNotIsInstance(answer, ToolError)
        self.assertIn("trigger.get", [method for method, _ in self.sent])


class TestWhatTheSourceOfTheServerSays(unittest.TestCase):
    """Two fixes sit in functions that only exist while the server runs
    (the report resource needs WeasyPrint, the client table an OAuth setup):
    what is checked here is that the code is there."""

    def test_a_stored_report_is_read_within_the_rate_limit_of_the_caller(self):
        source = inspect.getsource(server_module._register_tools)
        handler = source[source.index("async def resource_report("):]
        handler = handler[:handler.index("return item[0]")]
        self.assertIn("_limiter.check(_calling_client())", handler)
        self.assertLess(handler.index("_limiter.check("), handler.index("report_store.get("))

    def test_the_in_use_mark_of_a_client_is_saved_in_one_step(self):
        source = inspect.getsource(server_module.run_server)
        handler = source[source.index("def _client_in_use("):]
        handler = handler[:handler.index("oauth_provider = ZmcpOAuthProvider(")]
        self.assertIn("with config_transaction(cfg_path_for_oauth) as doc:", handler)
        self.assertNotIn("save_config_document", handler)


# --------------------------------------------------------------------------- the smaller ones: tasks

class TestFinishedTasksDoNotHoldTheStoreForADay(unittest.TestCase):

    def fill(self, store, owners) -> list[str]:
        from mcp.types import TaskMetadata
        ids: list[str] = []

        async def run():
            for owner in owners:
                task = await store.create_task(TaskMetadata(ttl=task_store.MAX_TTL_MS), owner=owner)
                store.fail(task.task_id, "invalid arguments")
                ids.append(task.task_id)

        asyncio.run(run())
        return ids

    def create(self, store, owner):
        from mcp.types import TaskMetadata
        return asyncio.run(store.create_task(TaskMetadata(ttl=60000), owner=owner))

    def test_a_task_that_ended_long_ago_makes_room_for_another_caller(self):
        store = task_store.BoundedInMemoryTaskStore(max_live_tasks=4, max_tasks_per_caller=2)
        ids = self.fill(store, ["a", "a", "b", "b"])
        for entry in store._tasks.values():
            entry.finished_monotonic -= task_store.RESULT_GRACE_S + 1
        task = self.create(store, "c")
        self.assertIsNotNone(store.get_entry(task.task_id))
        self.assertIsNone(store.get_entry(ids[0]), "the one that ended first went")
        self.assertIsNotNone(store.get_entry(ids[1]))

    def test_a_result_that_was_just_written_is_kept(self):
        store = task_store.BoundedInMemoryTaskStore(max_live_tasks=4, max_tasks_per_caller=2)
        self.fill(store, ["a", "a", "b", "b"])
        with self.assertRaises(task_store.TaskStoreFull):
            self.create(store, "c")

    def test_a_running_task_is_never_dropped(self):
        from mcp.types import TaskMetadata
        store = task_store.BoundedInMemoryTaskStore(max_live_tasks=2, max_tasks_per_caller=1)

        async def run():
            for owner in ("a", "b"):
                await store.create_task(TaskMetadata(ttl=task_store.MAX_TTL_MS), owner=owner)

        asyncio.run(run())
        with self.assertRaises(task_store.TaskStoreFull):
            self.create(store, "c")
        self.assertEqual(len(store._tasks), 2)


if __name__ == "__main__":
    unittest.main()
