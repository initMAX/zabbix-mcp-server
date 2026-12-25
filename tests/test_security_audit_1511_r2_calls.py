#
# Zabbix MCP Server
# Copyright (C) 2026 initMAX s.r.o.
#
# This program is free software: you can redistribute it and/or modify it under
# the terms of the GNU Affero General Public License as published by the Free
# Software Foundation, version 3.
#

"""Bounds and checks on the calls this server makes: to the Zabbix API, to
the Zabbix frontend, and for a report.

* an answer of Zabbix (API or chart) is read up to a size and a time, on the
  shared connection, with a caller's own session and for a chart;
* a call with a caller's session is counted against the rate limit, the count
  of an OAuth caller is per portal user, and a chart is not rendered when the
  lookup before it was refused;
* the shared API token does not follow a redirect, a method name does not
  reach an attribute of the client, a connection made from a definition a
  reload has replaced is not kept, and neither is a frontend session;
* a report is bounded in hosts, period, time and size, its link store has a
  share per caller, its id stays out of the log, the reply of the mail server
  stays out of the answer, and a custom template is rendered in a process
  that is ended at a deadline;
* the masking of credentials covers a name-keyed object with a key called
  "value", a key kept as a media address and a proxy written with a password;
* the tools that set up what Zabbix sends or runs elsewhere are announced as
  open world, a refused sort field is quoted, a comparison that reads a file
  of the MCP server takes a token that may write, and the expression rebuild
  does not send trigger.get where the trigger tools are switched off.
"""

from __future__ import annotations

import asyncio
import copy
import json
import logging
import os
import shutil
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

from mcp.server.mcpserver import MCPServer  # noqa: E402
from mcp.server.mcpserver.exceptions import ToolError  # noqa: E402
from zabbix_utils.exceptions import APIRequestError  # noqa: E402

import zabbix_mcp.client as client_mod  # noqa: E402
import zabbix_mcp.reporting.engine as eng  # noqa: E402
from zabbix_mcp import charts as charts_mod  # noqa: E402
from zabbix_mcp import secret_mask  # noqa: E402
from zabbix_mcp.api import annotations, extensions, trigger_expressions  # noqa: E402
from zabbix_mcp.api.contracts import GetParamError, validate_get_params  # noqa: E402
from zabbix_mcp.client import ClientManager, RateLimitError, RedirectedError, UnknownOutcomeError  # noqa: E402
from zabbix_mcp.config import AppConfig, ServerConfig, ZabbixServerConfig  # noqa: E402
from zabbix_mcp.reporting import data_fetcher, delivery  # noqa: E402
from zabbix_mcp.reporting import store as store_mod  # noqa: E402
from zabbix_mcp.secret_mask import MASK, MaskedSecretError  # noqa: E402
from zabbix_mcp.server import _audit_error_text, _register_tools  # noqa: E402
from zabbix_mcp.token_store import TokenInfo, current_token_info, current_zabbix_tokens  # noqa: E402

MIB = 1024 * 1024
API_TOKEN = "zbx-api-token-0123456789abcdef"
PNG_HEAD = b"\x89PNG\r\n\x1a\n"


def _text(result) -> str:
    return "\n".join(c.text for c in result.content if hasattr(c, "text"))


class _Site:
    """A Zabbix small enough for a test, over a real socket: the JSON-RPC API
    on POST and chart2.php on GET. ``answers`` is method -> result; ``raw`` is
    method (or "chart") -> a function that writes the HTTP answer itself."""

    def __init__(self, test: unittest.TestCase) -> None:
        self.answers: dict[str, object] = {}
        self.raw: dict[str, object] = {}
        self.chart: bytes = PNG_HEAD + b"\x00" * 2000
        #: (method or "GET <path>", Authorization header, Cookie header)
        self.requests: list[tuple[str, str, str]] = []
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def send(self, body: bytes, ctype: str = "application/json", length: bool = True) -> None:
                self.send_response(200)
                self.send_header("Content-Type", ctype)
                if length:
                    self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                try:
                    self.wfile.write(body)
                except OSError:
                    pass        # the reader gave up, which is the point

            def trickle(self, pieces, ctype: str, pause: float) -> None:
                """A body without a length, one piece every *pause* seconds."""
                self.send_response(200)
                self.send_header("Content-Type", ctype)
                self.end_headers()
                try:
                    for piece in pieces:
                        self.wfile.write(piece)
                        self.wfile.flush()
                        time.sleep(pause)
                except OSError:
                    pass        # the reader gave up, which is the point

            def redirect(self, location: str) -> None:
                self.send_response(302)
                self.send_header("Location", location)
                self.send_header("Content-Length", "0")
                self.end_headers()

            def do_GET(self):  # noqa: N802
                outer.requests.append((f"GET {self.path.split('?')[0]}", self.headers.get("Authorization", ""),
                                       self.headers.get("Cookie", "")))
                if "chart" in outer.raw:
                    return outer.raw["chart"](self)
                self.send(outer.chart, "image/png")

            def do_POST(self):  # noqa: N802
                request = json.loads(self.rfile.read(int(self.headers.get("Content-Length") or 0)) or b"{}")
                method = request.get("method", "")
                outer.requests.append((method, self.headers.get("Authorization", ""), self.headers.get("Cookie", "")))
                if method in outer.raw:
                    return outer.raw[method](self)
                result = "7.0.5" if method == "apiinfo.version" else outer.answers.get(method, [])
                self.send(json.dumps({"jsonrpc": "2.0", "result": result, "id": request.get("id", 1)}).encode())

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.httpd.daemon_threads = True
        self.url = f"http://127.0.0.1:{self.httpd.server_address[1]}"
        threading.Thread(target=self.httpd.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()
        test.addCleanup(self.stop)

    def stop(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()

    def methods(self) -> list[str]:
        return [m for m, _a, _c in self.requests]

    def manager(self, **server) -> ClientManager:
        cfg = AppConfig(server=ServerConfig(timezone="UTC", **server),
                        zabbix_servers={"t": ZabbixServerConfig(name="t", url=self.url, api_token=API_TOKEN,
                                                                read_only=False)})
        return ClientManager(cfg)


def _rows(size: int) -> list[dict]:
    """Host rows that come to about *size* bytes of JSON."""
    row = {"hostid": "10084", "host": "web01.example.com", "name": "x" * 200}
    return [row] * (size // len(json.dumps(row)) + 1)


def _reply(result) -> bytes:
    return json.dumps({"jsonrpc": "2.0", "result": result, "id": 1}).encode()


# --------------------------------------------------------------------------- answers of the Zabbix API

class TestAnAnswerOfTheZabbixApiIsReadUpToASizeAndATime(unittest.TestCase):
    def setUp(self):
        self.site = _Site(self)
        self.mgr = self.site.manager()

    def test_an_answer_above_the_size_is_given_up_on_the_shared_connection(self):
        self.site.answers["host.get"] = _rows(MIB)
        with patch.object(client_mod, "ZABBIX_REPLY_MAX_BYTES", 256 * 1024, create=True):
            with self.assertRaises(ValueError) as caught:
                self.mgr.call("t", "host.get", {})
        self.assertIn("was not read to the end", str(caught.exception))
        self.assertIn("Narrow the call", str(caught.exception))
        self.assertEqual(self.site.methods().count("host.get"), 1, "a call that was given up is not sent again")

    def test_an_answer_without_a_length_is_given_up_at_the_size_too(self):
        body = _reply(_rows(MIB))
        self.site.raw["host.get"] = lambda handler: handler.send(body, length=False)
        with patch.object(client_mod, "ZABBIX_REPLY_MAX_BYTES", 256 * 1024, create=True):
            with self.assertRaises(ValueError) as caught:
                self.mgr.call("t", "host.get", {})
        self.assertIn("was not read to the end", str(caught.exception))

    def test_a_large_answer_under_the_size_is_returned_in_full(self):
        # 20 MiB: a history or event read of a large Zabbix, far under the size that is read
        rows = _rows(20 * MIB)
        self.site.answers["host.get"] = rows
        self.assertEqual(len(self.mgr.call("t", "host.get", {})), len(rows))

    def test_the_bounds_as_shipped_are_far_above_an_answer_of_a_working_zabbix(self):
        self.assertGreaterEqual(client_mod.ZABBIX_REPLY_MAX_BYTES, 1024 * MIB)
        # ten minutes at the least, four times the request timeout otherwise
        self.assertEqual(client_mod.reply_deadline_s(300), 1200)
        self.assertEqual(client_mod.reply_deadline_s(10), 600)

    def test_an_answer_that_trickles_is_given_up_at_the_deadline(self):
        pieces = [b'{"jsonrpc":"2.0","result":["a"'] + [b',"a"'] * 30 + [b'],"id":1}']
        self.site.raw["host.get"] = lambda handler: handler.trickle(pieces, "application/json", 0.1)
        started = time.monotonic()
        with patch.object(client_mod, "reply_deadline_s", lambda timeout: 0.5, create=True):
            with self.assertRaises(ValueError) as caught:
                self.mgr.call("t", "host.get", {})
        self.assertLess(time.monotonic() - started, 2.5, "the whole body was waited for")
        self.assertIn("did not arrive in full", str(caught.exception))

    def test_a_slow_answer_inside_the_deadline_is_returned(self):
        pieces = [b'{"jsonrpc":"2.0","result":["a"'] + [b',"a"'] * 5 + [b'],"id":1}']
        self.site.raw["host.get"] = lambda handler: handler.trickle(pieces, "application/json", 0.05)
        self.assertEqual(self.mgr.call("t", "host.get", {}), ["a"] * 6)

    def test_a_write_whose_answer_is_given_up_is_an_unknown_outcome(self):
        self.site.answers["host.update"] = _rows(MIB)
        with patch.object(client_mod, "ZABBIX_REPLY_MAX_BYTES", 256 * 1024, create=True):
            with self.assertRaises(UnknownOutcomeError) as caught:
                self.mgr.call("t", "host.update", {"hostid": "1"})
        self.assertIn("may or may not have applied", str(caught.exception))
        self.assertEqual(self.site.methods().count("host.update"), 1)

    def test_an_answer_above_the_size_is_given_up_with_a_callers_session(self):
        body = _reply(_rows(MIB))
        self.site.raw["user.checkAuthentication"] = lambda handler: handler.send(body, length=False)
        with patch.object(client_mod, "ZABBIX_REPLY_MAX_BYTES", 256 * 1024, create=True):
            with self.assertRaises(ValueError) as caught:
                self.mgr.call_with_session("t", "user.checkAuthentication", {}, "session-id")
        self.assertIn("was not read to the end", str(caught.exception))

    def test_a_trickled_answer_is_given_up_with_a_callers_session(self):
        pieces = [b'{"jsonrpc":"2.0","result":["a"'] + [b',"a"'] * 30 + [b'],"id":1}']
        self.site.raw["user.checkAuthentication"] = lambda handler: handler.trickle(pieces, "application/json", 0.1)
        started = time.monotonic()
        with patch.object(client_mod, "reply_deadline_s", lambda timeout: 0.5, create=True):
            with self.assertRaises(ValueError):
                self.mgr.call_with_session("t", "user.checkAuthentication", {}, "session-id")
        self.assertLess(time.monotonic() - started, 2.5)

    def test_a_large_answer_with_a_callers_session_is_returned_in_full(self):
        rows = _rows(5 * MIB)
        self.site.answers["user.checkAuthentication"] = rows
        self.assertEqual(len(self.mgr.call_with_session("t", "user.checkAuthentication", {}, "session-id")), len(rows))


# --------------------------------------------------------------------------- the picture of a graph

class _Client:
    _ZabbixAPI__session_id = None


class TestTheAnswerOfTheFrontendIsReadUpToASizeAndATime(unittest.TestCase):
    def setUp(self):
        self.site = _Site(self)
        self.mgr = self.site.manager()
        extensions._GRAPH_SESSION_CACHE.pop("t", None)
        self.addCleanup(extensions._GRAPH_SESSION_CACHE.pop, "t", None)

    def render(self, **kwargs) -> dict:
        with patch.object(self.mgr, "call", return_value=[{"graphid": "42"}]), \
                patch.object(self.mgr, "_get_client", return_value=_Client()):
            return json.loads(extensions.graph_render(self.mgr, "t", graphid="42", **kwargs))

    def test_a_picture_above_the_size_is_not_returned(self):
        self.site.chart = PNG_HEAD + b"\x00" * MIB
        with patch.object(extensions, "GRAPH_REPLY_MAX_BYTES", 64 * 1024, create=True):
            answer = self.render()
        self.assertNotIn("image", answer)
        self.assertIn("was not read to the end", answer["error"])

    def test_a_body_without_end_is_given_up_at_the_size(self):
        def endless(handler):
            handler.trickle([b"\x00" * 65536] * 64, "image/png", 0.0)
        self.site.raw["chart"] = endless
        with patch.object(extensions, "GRAPH_REPLY_MAX_BYTES", 256 * 1024, create=True):
            answer = self.render()
        self.assertNotIn("image", answer)
        self.assertIn("error", answer)

    def test_a_picture_that_trickles_is_given_up_at_the_deadline(self):
        self.site.raw["chart"] = lambda handler: handler.trickle([PNG_HEAD] + [b"\x00"] * 30, "image/png", 0.1)
        started = time.monotonic()
        with patch.object(extensions, "GRAPH_REPLY_DEADLINE_S", 0.5, create=True):
            answer = self.render()
        self.assertLess(time.monotonic() - started, 2.5, "the whole body was waited for")
        self.assertNotIn("image", answer)
        self.assertIn("did not arrive in full", answer["error"])

    def test_the_largest_picture_the_tool_asks_for_is_returned(self):
        # 4096 x 2048 of a busy graph: a few MiB as a PNG
        self.site.chart = PNG_HEAD + os.urandom(4 * MIB)
        answer = self.render(width=4096, height=2048)
        self.assertTrue(answer["image"].startswith("data:image/png;base64,"))
        self.assertGreater(len(answer["image"]), 5 * MIB)


# --------------------------------------------------------------------------- the rate limit

class TestACallWithACallersSessionIsCounted(unittest.TestCase):
    def setUp(self):
        cfg = AppConfig(server=ServerConfig(timezone="UTC", rate_limit=2, allow_user_token=True),
                        zabbix_servers={"t": ZabbixServerConfig(name="t", url="http://localhost", api_token="x",
                                                                read_only=False, user_token="optional")})
        self.mgr = ClientManager(cfg)
        self.mgr._versions["t"] = "7.0.5"
        self.sent: list[str] = []
        patcher = patch.object(self.mgr, "_send_with_session",
                               side_effect=lambda server, method, params, sid: self.sent.append(method) or True)
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_a_direct_call_over_the_limit_is_refused(self):
        self.mgr.call_with_session("t", "user.checkAuthentication", {}, "sid")
        self.mgr.call_with_session("t", "userdirectory.test", {}, "sid")
        with self.assertRaises(RateLimitError):
            self.mgr.call_with_session("t", "user.checkAuthentication", {}, "sid")
        self.assertEqual(len(self.sent), 2, "the refused call was sent to Zabbix")

    def test_a_call_under_the_callers_own_token_is_counted_once(self):
        token = current_zabbix_tokens.set({"t": "callers-own-token"})
        self.addCleanup(current_zabbix_tokens.reset, token)
        self.mgr.call("t", "host.get", {})
        self.mgr.call("t", "host.get", {})          # the second of two: not refused as a third
        with self.assertRaises(RateLimitError):
            self.mgr.call("t", "host.get", {})
        self.assertEqual(self.sent, ["host.get", "host.get"])

    def test_with_masking_on_a_direct_call_is_counted_once(self):
        object.__setattr__(self.mgr._config.server, "mask_secrets", True)
        self.mgr.call_with_session("t", "user.checkAuthentication", {}, "sid")
        self.mgr.call_with_session("t", "user.checkAuthentication", {}, "sid")
        with self.assertRaises(RateLimitError):
            self.mgr.call_with_session("t", "user.checkAuthentication", {}, "sid")


def _oauth(client: str, user: str) -> TokenInfo:
    """An OAuth access token as oauth_provider publishes it."""
    return TokenInfo(id=f"oauth:{client}", name=f"oauth:{client}:{user}", token_hash="", scopes=["*"],
                     read_only=False)


class TestTheRateLimitOfAnOAuthCallerIsPerUser(unittest.TestCase):
    def setUp(self):
        cfg = AppConfig(server=ServerConfig(timezone="UTC", rate_limit=2),
                        zabbix_servers={"t": ZabbixServerConfig(name="t", url="http://localhost", api_token="x")})
        self.mgr = ClientManager(cfg)
        patcher = patch.object(self.mgr, "_call_shared", return_value=[])
        patcher.start()
        self.addCleanup(patcher.stop)

    def call_as(self, info) -> None:
        token = current_token_info.set(info)
        try:
            self.mgr.call("t", "host.get", {})
        finally:
            current_token_info.reset(token)

    def test_one_user_of_a_client_does_not_use_up_the_limit_of_another(self):
        self.call_as(_oauth("shared-client", "alice"))
        self.call_as(_oauth("shared-client", "alice"))
        with self.assertRaises(RateLimitError):
            self.call_as(_oauth("shared-client", "alice"))
        self.call_as(_oauth("shared-client", "bob"))         # refused before: the count was the client's

    def test_a_token_from_the_configuration_is_counted_as_before(self):
        ci = TokenInfo(id="ci", name="CI pipeline", token_hash="sha256:x")
        self.call_as(ci)
        self.call_as(ci)
        with self.assertRaises(RateLimitError):
            self.call_as(ci)
        self.call_as(TokenInfo(id="other", name="CI pipeline", token_hash="sha256:y"))


class TestAChartIsNotRenderedWhenItsLookupWasRefused(unittest.TestCase):
    def setUp(self):
        self.site = _Site(self)
        self.mgr = self.site.manager(rate_limit=1)
        extensions._GRAPH_SESSION_CACHE.pop("t", None)
        patcher = patch.object(self.mgr, "_get_client", return_value=_Client())
        patcher.start()
        self.addCleanup(patcher.stop)

    def render(self, lookup) -> dict:
        with patch.object(self.mgr, "_call_shared", side_effect=lookup):
            return json.loads(extensions.graph_render(self.mgr, "t", graphid="42"))

    def fetched(self) -> int:
        return self.site.methods().count("GET /chart2.php")

    def test_a_caller_over_its_rate_limit_gets_no_picture(self):
        found = lambda server, method, params: [{"graphid": "42"}]  # noqa: E731
        self.assertIn("image", self.render(found))
        answer = self.render(found)
        self.assertNotIn("image", answer)
        self.assertIn("Rate limit", answer["error"])
        self.assertEqual(self.fetched(), 1, "the frontend drew a chart for a call over the limit")

    def test_a_lookup_zabbix_refused_gets_no_picture(self):
        def refused(server, method, params):
            raise APIRequestError({"code": -32500, "message": "Application error.",
                                   "data": "No permissions to call \"graph.get\".", "body": {}})
        answer = self.render(refused)
        self.assertNotIn("image", answer)
        self.assertIn("refused the lookup", answer["error"])
        self.assertEqual(self.fetched(), 0)

    def test_a_zabbix_api_that_does_not_answer_does_not_stand_in_the_way(self):
        def down(server, method, params):
            raise ConnectionRefusedError("nothing listens there")
        self.assertIn("image", self.render(down))
        self.assertEqual(self.fetched(), 1)


# --------------------------------------------------------------------------- the frontend session

class TestAFrontendSessionIsForTheDefinitionItWasOpenedWith(unittest.TestCase):
    def setUp(self):
        self.site = _Site(self)
        self.mgr = self.site.manager()
        extensions._GRAPH_SESSION_CACHE.pop("t", None)
        self.addCleanup(extensions._GRAPH_SESSION_CACHE.pop, "t", None)

    def test_a_kept_session_is_not_sent_to_a_definition_without_frontend_credentials(self):
        # the entry lost its frontend credentials, or points at plain http now
        extensions._GRAPH_SESSION_CACHE["t"] = "zbx_session=SESSION-OF-THE-EARLIER-DEFINITION"
        with patch.object(self.mgr, "call", return_value=[{"graphid": "42"}]), \
                patch.object(self.mgr, "_get_client", return_value=_Client()):
            json.loads(extensions.graph_render(self.mgr, "t", graphid="42"))
        cookies = [cookie for _m, _a, cookie in self.site.requests]
        self.assertTrue(cookies)
        self.assertFalse(any("SESSION-OF-THE-EARLIER-DEFINITION" in c for c in cookies), cookies)

    def test_a_reload_that_changes_the_entry_drops_the_session(self):
        extensions._GRAPH_SESSION_CACHE["t"] = "zbx_session=SESSION-OF-THE-EARLIER-DEFINITION"
        self.mgr.forget(["t"])
        self.assertNotIn("t", extensions._GRAPH_SESSION_CACHE)

    def test_a_session_is_used_again_for_the_same_address_and_credentials_only(self):
        url = "https://zabbix.example.com"
        extensions._GRAPH_SESSION_CACHE["t"] = (
            extensions._frontend_session_for(url, "report", "secret"), "zbx_session=KEPT")
        self.assertEqual(extensions._cached_frontend_session("t", url, "report", "secret"), "zbx_session=KEPT")
        self.assertIsNone(extensions._cached_frontend_session("t", "https://other.example.com", "report", "secret"))
        self.assertNotIn("t", extensions._GRAPH_SESSION_CACHE, "a session of another address is dropped")
        extensions._GRAPH_SESSION_CACHE["t"] = (
            extensions._frontend_session_for(url, "report", "secret"), "zbx_session=KEPT")
        self.assertIsNone(extensions._cached_frontend_session("t", url, "report", "a new password"))
        self.assertIsNone(extensions._cached_frontend_session("t", url, "", ""))


# --------------------------------------------------------------------------- the shared connection

class TestTheSharedApiTokenDoesNotFollowARedirect(unittest.TestCase):
    def setUp(self):
        self.site = _Site(self)
        self.other = _Site(self)
        self.mgr = self.site.manager()

    def test_a_redirect_to_another_host_does_not_get_the_token(self):
        self.mgr.call("t", "host.get", {})                   # connected, the token is in use
        self.site.raw["host.get"] = lambda handler: handler.redirect(self.other.url + "/login")
        with self.assertRaises(RedirectedError) as caught:
            self.mgr.call("t", "host.get", {})
        self.assertTrue(any(API_TOKEN in auth for _m, auth, _c in self.site.requests),
                        "Zabbix itself is still sent the token")
        self.assertFalse(any(API_TOKEN in auth for _m, auth, _c in self.other.requests), self.other.requests)
        self.assertIn(self.other.url, str(caught.exception))
        self.assertEqual(self.site.methods().count("host.get"), 2, "the redirected call was sent again")

    def test_a_redirected_write_is_not_an_unknown_outcome(self):
        self.mgr.call("t", "host.get", {})
        self.site.raw["host.update"] = lambda handler: handler.redirect(self.other.url + "/login")
        with self.assertRaises(RedirectedError):
            self.mgr.call("t", "host.update", {"hostid": "1"})
        self.assertFalse(any(API_TOKEN in auth for _m, auth, _c in self.other.requests))

    def test_other_requests_of_the_process_are_left_alone(self):
        import urllib.request
        request = urllib.request.Request(self.site.url + "/chart2.php", headers={"Authorization": "Bearer mine"})
        with urllib.request.urlopen(request, timeout=5) as response:
            self.assertEqual(response.read()[:8], PNG_HEAD)
        self.assertNotIsInstance(response, getattr(client_mod, "_BoundedReply", type(None)))
        self.assertIn("Bearer mine", [auth for _m, auth, _c in self.site.requests])


class TestAMethodNameDoesNotReachAnAttributeOfTheClient(unittest.TestCase):
    def setUp(self):
        self.site = _Site(self)
        self.mgr = self.site.manager()

    def test_the_address_of_the_server_cannot_be_read_through_a_method_name(self):
        for method in ("url.strip", "timeout.conjugate", "version.major", "host.parent", "login.bit"):
            with self.subTest(method=method):
                try:
                    answer = self.mgr.call("t", method, {})
                except (ValueError, TypeError, AttributeError) as exc:
                    self.assertNotIn(self.site.url, str(exc))
                else:
                    self.assertNotIn("127.0.0.1", json.dumps(answer, default=str))
                    self.assertIn(method, self.site.methods(), "answered without a request to Zabbix")
        with self.assertRaises(ValueError) as caught:
            self.mgr.call("t", "url.strip", {})
        self.assertIn("not an object or a method of the Zabbix API", str(caught.exception))
        self.assertNotIn("url.strip", self.site.methods())

    def test_every_api_object_is_reached_as_before(self):
        self.site.answers["host.get"] = [{"hostid": "1"}]
        self.site.answers["user.get"] = [{"userid": "1"}]
        self.assertEqual(self.mgr.call("t", "host.get", {"output": ["hostid"]}), [{"hostid": "1"}])
        self.assertEqual(self.mgr.call("t", "user.get", {}), [{"userid": "1"}])
        self.assertEqual(self.mgr.call("t", "history.clear", ["1", "2"]), [])


class _Connection:
    def __init__(self, definition):
        self.definition = definition

    def api_version(self):
        return "7.0.5"


class TestAConnectionOfAReplacedDefinitionIsNotKept(unittest.TestCase):
    def setUp(self):
        self.old = ZabbixServerConfig(name="t", url="http://old.example", api_token="old-token")
        self.new = ZabbixServerConfig(name="t", url="http://new.example", api_token="new-token")
        self.cfg = AppConfig(server=ServerConfig(timezone="UTC"), zabbix_servers={"t": self.old})
        self.mgr = ClientManager(self.cfg)
        self.connected = threading.Event()

        def connect(name):
            made = _Connection(self.cfg.zabbix_servers[name])
            self.connected.set()
            return made
        patcher = patch.object(self.mgr, "_connect", side_effect=connect)
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_a_warm_up_that_waited_for_the_lock_does_not_put_the_old_connection_back(self):
        # another thread holds the manager lock for a whole connect; the reload falls into that wait
        self.mgr._lock.acquire()
        try:
            warm_up = self.mgr.warm_versions()
            self.assertTrue(self.connected.wait(5))
            time.sleep(0.1)                                   # the warm-up now waits for the lock
            object.__setattr__(self.cfg, "zabbix_servers", {"t": self.new})
            self.mgr.forget(["t"])
        finally:
            self.mgr._lock.release()
        warm_up.join(5)
        kept = self.mgr._clients.get("t")
        self.assertFalse(kept is not None and kept.definition is self.old,
                         "calls would go on with the replaced token to the replaced address")
        self.assertIs(self.mgr._get_client("t").definition, self.new)

    def test_a_warm_up_keeps_its_connection_while_nothing_changes(self):
        self.mgr.warm_versions().join(5)
        self.assertIs(self.mgr._clients["t"].definition, self.old)
        self.assertEqual(self.mgr.cached_versions(), {"t": "7.0.5"})

    def test_a_first_call_and_a_reconnect_keep_the_connection(self):
        first = self.mgr._get_client("t")
        self.assertIs(self.mgr._get_client("t"), first)
        again = self.mgr._reconnect("t")
        self.assertIsNot(again, first)
        self.assertIs(self.mgr._clients["t"], again)


# --------------------------------------------------------------------------- report data

class _Reports:
    """client_manager double for the report fetchers; *problems* per host are
    (eventid, clock, recovery clock or None)."""

    def __init__(self, hosts: int = 1, problems=()):
        self.hosts = [{"hostid": str(n), "host": f"h{n}", "name": f"h{n}"} for n in range(hosts)]
        self.problems = list(problems)
        self.calls: list[tuple[str, dict]] = []

    def call(self, server, method, params):
        self.calls.append((method, params))
        if method == "host.get":
            return self.hosts
        if method == "event.get" and "eventids" in params:
            wanted = {str(e) for e in params["eventids"]}
            return [{"eventid": f"r{eid}", "clock": str(rclock)} for eid, _c, rclock in self.problems
                    if rclock is not None and f"r{eid}" in wanted]
        if method == "event.get":
            return [{"eventid": str(eid), "clock": str(clock), "r_eventid": f"r{eid}" if rclock is not None else "0"}
                    for eid, clock, rclock in self.problems]
        return []

    def count(self, method: str) -> int:
        return sum(1 for m, _p in self.calls if m == method)


DAY = 86400
NOW = 1_800_000_000


def _period(days: int) -> dict:
    return {"hostgroupid": "5", "period_from": NOW - days * DAY, "period_to": NOW}


class TestAReportIsBounded(unittest.TestCase):
    def test_the_recovery_events_of_a_host_are_read_in_a_few_calls(self):
        # 2500 problems of ten seconds each, one after another
        start = NOW - 30 * DAY
        zabbix = _Reports(problems=[(n, start + n * 60, start + n * 60 + 10) for n in range(2500)])
        data = data_fetcher.fetch_availability_data(zabbix, "t", _period(30))
        self.assertLessEqual(zabbix.count("event.get"), 5, "one Zabbix call for every problem")
        self.assertEqual(data["total_events"], 2500)
        self.assertAlmostEqual(data["hosts"][0]["availability_pct"], 100.0 * (1 - 25000 / (30 * DAY)), places=6)

    def test_an_open_problem_and_a_recovery_that_is_gone_count_as_before(self):
        start = NOW - 10 * DAY
        zabbix = _Reports(problems=[(1, start, None), (2, start + DAY, start + 2 * DAY)])
        data = data_fetcher.fetch_availability_data(zabbix, "t", _period(10))
        self.assertEqual(data["hosts"][0]["event_count"], 2)
        self.assertAlmostEqual(data["hosts"][0]["availability_pct"], 0.0)

    def test_a_host_group_above_what_one_report_covers_is_refused(self):
        with self.assertRaises(ValueError) as caught:
            data_fetcher.fetch_availability_data(_Reports(hosts=20001), "t", _period(30))
        self.assertIn("20001 hosts", str(caught.exception))

    def test_a_very_large_host_group_is_still_reported(self):
        zabbix = _Reports(hosts=20000)
        data = data_fetcher.fetch_availability_data(zabbix, "t", _period(30))
        self.assertEqual(len(data["hosts"]), 20000)

    def test_a_period_longer_than_ten_years_is_refused_for_every_report(self):
        for fetch in (data_fetcher.fetch_availability_data, data_fetcher.fetch_capacity_host_data,
                      data_fetcher.fetch_capacity_network_data, data_fetcher.fetch_backup_data):
            with self.subTest(fetch=fetch.__name__):
                zabbix = _Reports(hosts=0)
                with self.assertRaises(ValueError) as caught:
                    fetch(zabbix, "t", _period(4000))
                self.assertIn("3660 days at most", str(caught.exception))

    def test_a_backup_report_over_years_is_made_and_made_quickly(self):
        started = time.monotonic()
        data = data_fetcher.fetch_backup_data(_Reports(hosts=3), "t", _period(3660))
        self.assertLess(time.monotonic() - started, 5)
        self.assertEqual(len(data["days"]), 366)
        self.assertEqual(len(data["backup_matrix"]), 3)

    def test_reading_the_data_has_a_deadline(self):
        with patch.object(data_fetcher, "REPORT_FETCH_DEADLINE_S", -1, create=True):
            with self.assertRaises(ValueError) as caught:
                data_fetcher.fetch_availability_data(_Reports(hosts=3), "t", _period(30))
        self.assertIn("was given up", str(caught.exception))
        # an hour as shipped: a report that takes minutes is not touched
        self.assertGreaterEqual(data_fetcher.REPORT_FETCH_DEADLINE_S, 3600)


# --------------------------------------------------------------------------- report delivery and links

class TestTheReplyOfTheMailServerStaysInTheLog(unittest.TestCase):
    def test_the_caller_is_told_that_it_failed_and_not_what_the_server_said(self):
        import smtplib
        config = SimpleNamespace(enabled=True, allowed_recipients=["*@example.com"], from_address="zabbix@corp.example",
                                 smtp_host="relay.internal.corp.example", smtp_port=25, use_ssl=False,
                                 use_starttls=False, smtp_user="", smtp_password="", timeout=5, verify_tls=True)
        refusal = smtplib.SMTPSenderRefused(550, b"5.7.1 <zabbix@corp.example> not allowed from 10.20.30.40",
                                            "zabbix@corp.example")
        with patch("smtplib.SMTP", side_effect=refusal), \
                self.assertLogs("zabbix_mcp.reporting", level="ERROR") as logged:
            with self.assertRaises(delivery.DeliveryError) as caught:
                delivery.send_report_email(b"%PDF-1.7", "r.pdf", ["ops@example.com"], email_config=config,
                                           subject="s", body="b")
        text = str(caught.exception)
        self.assertIn("SMTP delivery failed", text)
        self.assertIn("SMTPSenderRefused", text)
        for detail in ("10.20.30.40", "5.7.1", "corp.example", "not allowed"):
            self.assertNotIn(detail, text)
        self.assertIn("10.20.30.40", "\n".join(logged.output), "the operator still finds the reply in the log")


PDF = b"%PDF-1.7 " + b"x" * 2000


class TestTheReportLinkStore(unittest.TestCase):
    def test_the_log_does_not_hold_the_id_of_a_report(self):
        store = store_mod.ReportStore()
        with self.assertLogs("zabbix_mcp.reporting.store", level="INFO") as logged:
            rid = store.put(PDF, "availability.pdf")
        text = "\n".join(logged.output)
        self.assertNotIn(rid, text, "the id is all it takes to download the report")
        self.assertIn(rid[:8], text)
        self.assertIsNotNone(store.get(rid))

    def test_a_caller_that_fills_the_store_loses_its_own_reports_not_another_callers(self):
        store = store_mod.ReportStore(max_reports=6)
        victim = [store.put(PDF, f"v{n}.pdf", owner="ci") for n in range(2)]
        mine = [store.put(PDF, f"a{n}.pdf", owner="oauth-user:mallory") for n in range(20)]
        for rid in victim:
            self.assertIsNotNone(store.get(rid), "another caller's report link stopped working")
        self.assertIsNotNone(store.get(mine[-1]))
        self.assertIsNone(store.get(mine[0]))
        self.assertLessEqual(len(store), 6)

    def test_a_caller_that_is_alone_has_the_whole_store(self):
        store = store_mod.ReportStore(max_reports=6)
        mine = [store.put(PDF, f"{n}.pdf", owner="ci") for n in range(6)]
        self.assertTrue(all(store.get(rid) is not None for rid in mine))
        newest = store.put(PDF, "7.pdf", owner="ci")
        self.assertIsNone(store.get(mine[0]))
        self.assertIsNotNone(store.get(newest))

    def test_without_callers_the_oldest_makes_room_as_before(self):
        store = store_mod.ReportStore(max_reports=2)
        first, second, third = (store.put(PDF, f"{n}.pdf") for n in range(3))
        self.assertIsNone(store.get(first))
        self.assertIsNotNone(store.get(second))
        self.assertIsNotNone(store.get(third))

    def test_a_pdf_above_the_size_of_a_report_is_not_stored(self):
        store = store_mod.ReportStore()
        import zabbix_mcp.reporting as reporting
        with patch.object(reporting, "MAX_PDF_BYTES", 1000, create=True):
            with self.assertRaises(ValueError):
                store.put(PDF, "big.pdf")
        self.assertEqual(len(store), 0)

    def test_a_large_report_is_stored(self):
        store = store_mod.ReportStore()
        big = b"%PDF-1.7 " + b"x" * (20 * MIB)
        self.assertEqual(store.get(store.put(big, "year.pdf", owner="ci"))[0], big)


class TestTheShareOfAStoreIsThePortalUsersNotTheClients(unittest.TestCase):
    def test_every_client_of_one_user_counts_to_that_user(self):
        one = charts_mod.store_owner(_oauth("client-1", "mallory"), "oauth:client-1")
        two = charts_mod.store_owner(_oauth("client-2", "mallory"), "oauth:client-2")
        self.assertEqual(one, two)
        self.assertNotEqual(one, charts_mod.store_owner(_oauth("client-1", "alice"), "oauth:client-1"))

    def test_a_token_and_an_unknown_user_keep_the_id_they_had(self):
        self.assertEqual(charts_mod.store_owner(TokenInfo(id="ci", name="CI", token_hash="sha256:x"), "ci"), "ci")
        self.assertEqual(charts_mod.store_owner(None, "anonymous"), "anonymous")
        self.assertEqual(charts_mod.store_owner(_oauth("client-1", "anonymous"), "oauth:client-1"), "oauth:client-1")

    def test_a_user_with_many_clients_does_not_evict_the_charts_of_another_caller(self):
        folder = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, folder, True)
        store = charts_mod.ChartStore(folder)
        png = PNG_HEAD + b"\x00" * 100
        victim = [store.put(png, ttl_s=600, max_charts=8, owner="ci") for _ in range(4)]
        for n in range(40):
            client = f"client-{n % 10}"
            store.put(png, ttl_s=600, max_charts=8,
                      owner=charts_mod.store_owner(_oauth(client, "mallory"), f"oauth:{client}"))
        kept = {e.id for e in store.entries()}
        self.assertTrue(all(v.id in kept for v in victim), "the links of another caller stopped working")


# --------------------------------------------------------------------------- rendering a report

_STUB_WEASYPRINT = '''
class _Document:
    def __init__(self, text):
        self.text = text
        self.pages = [1, 2]

    def write_pdf(self):
        return b"%PDF-stub " + self.text.encode("utf-8")


class HTML:
    def __init__(self, string=None, url_fetcher=None):
        self.string = string

    def render(self):
        return _Document(self.string)


def default_url_fetcher(url, *args, **kwargs):
    raise ValueError(url)
'''


class _EngineCase(unittest.TestCase):
    def setUp(self):
        self.dir = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.dir, True)
        for patcher in (patch.object(eng, "CUSTOM_TEMPLATE_DIR", self.dir),
                        patch.object(eng, "REPORTING_AVAILABLE", True)):
            patcher.start()
            self.addCleanup(patcher.stop)

    def engine(self, **templates: str):
        for name, text in templates.items():
            (self.dir / f"{name}.html").write_text(text, encoding="utf-8")
        engine = eng.ReportEngine()
        engine.load_custom_templates({n: {"template_file": str(self.dir / f"{n}.html")} for n in templates})
        return engine


class TestTheHtmlOfAReportIsBounded(_EngineCase):
    def test_a_template_file_above_the_size_is_not_rendered(self):
        engine = self.engine(huge="<p>" + "x" * 5000 + "</p>")
        with patch.object(eng, "MAX_TEMPLATE_BYTES", 1000, create=True):
            with self.assertRaises(ValueError) as caught:
                engine.render_html("custom/huge.html", {})
        self.assertIn("huge.html", str(caught.exception))

    def test_a_template_with_embedded_pictures_is_rendered(self):
        # 3 MiB of a data: URI, as a template with a few pictures in it has
        picture = "data:image/png;base64," + "A" * (3 * MIB)
        engine = self.engine(pictures='<img src="' + picture + '"><p>{{ company }}</p>')
        html = engine.render_html("custom/pictures.html", {"company": "ACME"})
        self.assertIn("<p>ACME</p>", html)
        self.assertGreater(len(html), 3 * MIB)

    def test_output_without_end_is_given_up_at_the_size(self):
        engine = self.engine(endless="{% for a in range(100000) %}{% for b in range(1000) %}"
                                     + "x" * 100 + "{% endfor %}{% endfor %}")
        started = time.monotonic()
        with patch.object(eng, "MAX_HTML_CHARS", MIB, create=True):
            with self.assertRaises(ValueError) as caught:
                engine.render_html("custom/endless.html", {})
        self.assertLess(time.monotonic() - started, 5)
        self.assertIn("HTML is larger", str(caught.exception))

    def test_a_report_of_five_thousand_hosts_is_rendered(self):
        engine = self.engine()
        hosts = [{"name": f"host-{n:04d}.example.com", "event_count": n, "availability_pct": 99.5}
                 for n in range(5000)]
        html = engine.render_html("availability.html", {
            "hosts": hosts, "total_events": 5, "availability_pct": 99.5, "gauge_arc_path": "M 0 0",
            "period_from": "a", "period_to": "b", "service_hours": "24x7", "operational_hours": "24x7"})
        self.assertIn("host-4999.example.com", html)


class TestACustomTemplateIsRenderedInAProcessWithADeadline(_EngineCase):
    def setUp(self):
        super().setUp()
        # no weasyprint in the unit run: the process finds this stand-in for the PDF step
        self.stub = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.stub, True)
        (self.stub / "weasyprint.py").write_text(_STUB_WEASYPRINT, encoding="utf-8")
        patcher = patch.object(sys, "path", [str(self.stub), *sys.path])
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_the_bounds_set_on_the_server_hold_in_the_process_too(self):
        engine = self.engine(wide="{% for a in range(3000) %}" + "x" * 1000 + "{% endfor %}")
        with patch.object(eng, "MAX_HTML_CHARS", MIB, create=True):
            with self.assertRaises(ValueError) as caught:
                engine.generate_report("availability", {"availability_pct": 99.0}, template="wide")
        self.assertIn("HTML is larger", str(caught.exception))

    def test_a_template_that_does_not_end_is_stopped(self):
        # some ten seconds of a loop that puts out nothing: nothing in the render can look at a clock
        engine = self.engine(spin="{% for a in range(20000) %}{% for b in range(20000) %}{% endfor %}{% endfor %}done")
        started = time.monotonic()
        with patch.object(eng, "RENDER_DEADLINE_S", 1.5, create=True):
            with self.assertRaises(ValueError) as caught:
                engine.generate_report("availability", {"availability_pct": 99.0}, template="spin")
        self.assertLess(time.monotonic() - started, 6, "the render ran to its end")
        self.assertIn("took more than", str(caught.exception))

    def test_a_custom_template_comes_back_as_the_pdf_with_its_pages(self):
        engine = self.engine(mine="<h1>{{ company }}</h1>{% for h in hosts %}<p>{{ h.name }}</p>{% endfor %}")
        pdf = engine.generate_report(
            "availability", {"availability_pct": 99.0, "company": "ACME <Ltd>",
                             "hosts": [{"name": f"web{n}"} for n in range(2000)]}, template="mine")
        self.assertTrue(pdf.startswith(b"%PDF-stub "))
        self.assertIn(b"<h1>ACME &lt;Ltd&gt;</h1>", pdf)
        self.assertIn(b"<p>web1999</p>", pdf)
        self.assertEqual(pdf.pages, 2)

    def test_an_error_of_the_template_is_an_error_of_the_report(self):
        engine = self.engine(broken="{{ hosts.missing.deeper }}")
        with self.assertRaises(Exception) as caught:
            engine.generate_report("availability", {"availability_pct": 99.0, "hosts": []}, template="broken")
        self.assertIn("missing", str(caught.exception))
        self.assertNotIsInstance(caught.exception, AssertionError)

    def test_only_so_many_reports_are_rendered_at_once(self):
        engine = self.engine(mine="<p>ok</p>")
        with patch.object(eng, "RENDER_SLOTS", 1, create=True), \
                patch.object(eng, "RENDER_SLOT_WAIT_S", 0.2, create=True):
            with eng._render_slot():                          # the one place is taken by another report
                with self.assertRaises(ValueError) as caught:
                    engine.generate_report("availability", {"availability_pct": 99.0}, template="mine")
                self.assertIn("being generated", str(caught.exception))
            self.assertTrue(engine.generate_report(
                "availability", {"availability_pct": 99.0}, template="mine").startswith(b"%PDF-stub"))


# --------------------------------------------------------------------------- masking

class TestMaskingOfANameKeyedObjectWithAKeyCalledValue(unittest.TestCase):
    def test_the_other_keys_are_judged_by_their_names(self):
        sent = json.dumps({"token": "xoxb-1234567890", "value": "42", "channel": "#ops"})
        rows = secret_mask.mask_answer("alert.get", [{"alertid": "1", "sendto": "ops@example.com", "parameters": sent}])
        self.assertEqual(json.loads(rows[0]["parameters"]), {"token": MASK, "value": "42", "channel": "#ops"})

    def test_headers_as_one_object_with_a_header_called_value(self):
        rows = secret_mask.mask_answer("item.get", [{"itemid": "1", "headers": {
            "Authorization": "Bearer abc", "value": "1", "name": "probe"}}])
        self.assertEqual(rows[0]["headers"], {"Authorization": MASK, "value": "1", "name": "probe"})

    def test_a_record_is_judged_by_its_name_as_before(self):
        rows = secret_mask.mask_answer("mediatype.get", [{"mediatypeid": "1", "parameters": [
            {"name": "token", "value": "abc", "sortorder": "0", "mediatypeid": "1"},
            {"name": "channel", "value": "#ops"},
            {"sortorder": "1", "value": "unnamed-secret"}]}])
        self.assertEqual([p["value"] for p in rows[0]["parameters"]], [MASK, "#ops", MASK])


class TestAKeyKeptAsAMediaAddressIsMasked(unittest.TestCase):
    KEY = "a1b2c3d4e5f60718293a4b5c6d7e8f90"                    # the integration key of a paging service

    def test_a_key_in_the_place_of_an_address_is_masked(self):
        rows = secret_mask.mask_answer("user.get", [{"userid": "1", "medias": [
            {"mediaid": "1", "sendto": self.KEY}, {"mediaid": "2", "sendto": ["ops@example.com"]}]}])
        self.assertEqual(rows[0]["medias"][0]["sendto"], MASK)
        self.assertEqual(rows[0]["medias"][1]["sendto"], ["ops@example.com"])

    def test_an_alert_row_does_not_quote_the_key_either(self):
        rows = secret_mask.mask_answer("alert.get", [{
            "alertid": "1", "sendto": self.KEY, "error": f"Sending to {self.KEY} failed: 403"}])
        self.assertEqual(rows[0]["sendto"], MASK)
        self.assertNotIn(self.KEY, rows[0]["error"])

    def test_addresses_names_and_numbers_are_returned_as_before(self):
        for address in ("ops@example.com", "+420 123 456 789", "#monitoring-alerts", "-1001234567890",
                        "C024BE91L", "{ALERT.SENDTO}", "ops-team-emea", "123456789012345678901234567890",
                        "first.last-with-a-long-name@example.com"):
            with self.subTest(address=address):
                rows = secret_mask.mask_answer("user.get", [{"userid": "1", "medias": [{"sendto": address}]}])
                self.assertEqual(rows[0]["medias"][0]["sendto"], address)

    def test_a_write_that_sends_the_marker_back_is_refused(self):
        with self.assertRaises(MaskedSecretError):
            secret_mask.refuse_marker("user.update", {"userid": "1", "medias": [{"sendto": MASK}]})


class TestAProxyWrittenWithAPasswordIsMasked(unittest.TestCase):
    PROXY = "http://monitor:s3cr3t-pw@proxy.example.com:3128"

    def test_the_proxy_of_an_item_a_scenario_and_a_connector(self):
        for method in ("item.get", "itemprototype.get", "discoveryrule.get", "httptest.get", "connector.get"):
            with self.subTest(method=method):
                rows = secret_mask.mask_answer(method, [{"http_proxy": self.PROXY, "name": "n"}])
                self.assertEqual(rows[0]["http_proxy"], MASK)
        rows = secret_mask.mask_answer("host.get", [{"hostid": "1", "items": [{"http_proxy": "user:pw@proxy:8080"}]}])
        self.assertEqual(rows[0]["items"][0]["http_proxy"], MASK)

    def test_a_proxy_without_a_password_is_returned_as_before(self):
        for proxy in ("", "http://proxy.example.com:3128", "proxy.example.com", "socks5://user@proxy:1080",
                      "http://monitor:{$PROXY.PASSWORD}@proxy.example.com:3128", "{$HTTP.PROXY}",
                      "http://[2001:db8::1]:3128"):
            with self.subTest(proxy=proxy):
                rows = secret_mask.mask_answer("item.get", [{"http_proxy": proxy}])
                self.assertEqual(rows[0]["http_proxy"], proxy)

    def test_an_export_that_holds_such_a_proxy_is_refused(self):
        export = "zabbix_export:\n  templates:\n    - items:\n        - name: api\n          http_proxy: '" \
            + self.PROXY + "'\n"
        with self.assertRaises(MaskedSecretError) as caught:
            secret_mask.mask_answer("configuration.export", export)
        self.assertIn("http_proxy", str(caught.exception))
        self.assertNotIn("s3cr3t-pw", str(caught.exception))

    def test_an_export_with_a_plain_proxy_is_returned_unchanged(self):
        export = "zabbix_export:\n  templates:\n    - items:\n        - http_proxy: 'http://proxy.example.com:3128'\n"
        self.assertEqual(secret_mask.mask_answer("configuration.export", export), export)

    def test_a_write_that_sends_the_marker_back_is_refused(self):
        with self.assertRaises(MaskedSecretError):
            secret_mask.refuse_marker("item.update", {"itemid": "1", "http_proxy": MASK})


# --------------------------------------------------------------------------- what a client is told

class TestWhatSetsUpAnOutboundFlowIsAnnouncedAsOpenWorld(unittest.TestCase):
    def test_the_tools_that_make_zabbix_send_or_run_elsewhere(self):
        for tool in ("connector_create", "connector_update", "mediatype_create", "mediatype_update",
                     "script_create", "script_update", "action_create", "action_update"):
            with self.subTest(tool=tool):
                self.assertIs(annotations.annotations_for(tool, False)["openWorldHint"], True)

    def test_a_verb_nobody_classified_is_the_worst_case_in_every_hint(self):
        self.assertEqual(annotations.annotations_for("host_frobnicate", False), {
            "readOnlyHint": False, "destructiveHint": True, "idempotentHint": False, "openWorldHint": True})

    def test_the_other_tools_are_announced_as_before(self):
        self.assertEqual(annotations.annotations_for("host_create", False), {
            "readOnlyHint": False, "destructiveHint": False, "idempotentHint": False, "openWorldHint": False})
        self.assertEqual(annotations.annotations_for("host_update", False), {
            "readOnlyHint": False, "destructiveHint": True, "idempotentHint": True, "openWorldHint": False})
        self.assertEqual(annotations.annotations_for("connector_get", True),
                         {"readOnlyHint": True, "openWorldHint": False})
        self.assertEqual(annotations.annotations_for("connector_create", False)["destructiveHint"], False)


class TestARefusedSortFieldDoesNotReachTheAuditLog(unittest.TestCase):
    PLANTED = "status=ok user=admin approved this change"

    def refusal(self) -> GetParamError:
        with self.assertRaises(GetParamError) as caught:
            # "name,<text>" as the tool splits it
            validate_get_params("host.get", {"sortfield": ["name", self.PLANTED]}, "7.0.0")
        return caught.exception

    def test_a_piece_of_the_argument_is_cut_out_of_the_audit_text(self):
        text = _audit_error_text(self.refusal(), {"sortfield": f"name, {self.PLANTED}"}, set())
        self.assertNotIn("approved", text)
        self.assertNotIn("admin", text)
        self.assertIn("cannot sort by", text)

    def test_the_caller_still_reads_what_was_refused_and_what_is_allowed(self):
        text = str(self.refusal())
        self.assertIn(repr(self.PLANTED), text)
        self.assertIn("Sortable: ", text)
        self.assertIn("hostid", text)


# --------------------------------------------------------------------------- through the tools

class _Tools:
    """The tools of a server whose Zabbix is a table: method -> answer.
    Everything above ``_do_call`` is the real code."""

    def __init__(self, test: unittest.TestCase, answers: dict | None = None, *,
                 disabled_tools: list[str] | None = None, import_dir: str | None = None, read_only: bool = False):
        self.cfg = AppConfig(
            server=ServerConfig(timezone="UTC", disabled_tools=disabled_tools,
                                allowed_import_dirs=[import_dir] if import_dir else None),
            zabbix_servers={"t": ZabbixServerConfig(name="t", url="http://localhost", api_token="x",
                                                    read_only=read_only)})
        self.mgr = ClientManager(self.cfg)
        self.answers = answers or {}
        self.sent: list[tuple[str, object]] = []
        for name, value in (("_do_call", self._do_call), ("_get_client", lambda name: object()),
                            ("get_version", lambda name: "7.0.5"), ("get_zabbix_timezone", lambda name: "UTC")):
            patcher = patch.object(self.mgr, name, side_effect=value)
            patcher.start()
            test.addCleanup(patcher.stop)
        self.mcp = MCPServer(name="test")
        _register_tools(self.mcp, self.mgr, None, disabled_tools, config=self.cfg,
                        allowed_import_dirs=[import_dir] if import_dir else None)

    def _do_call(self, client, method, params):
        self.sent.append((method, copy.deepcopy(params)))
        return copy.deepcopy(self.answers.get(method, []))

    def tool(self, name: str, arguments: dict, token: TokenInfo | None = None):
        mark = current_token_info.set(token)
        try:
            return asyncio.run(self.mcp.call_tool(name, arguments))
        finally:
            current_token_info.reset(mark)

    def refused(self, name: str, arguments: dict, token: TokenInfo | None = None) -> str:
        try:
            result = self.tool(name, arguments, token)
        except ToolError as exc:
            return str(exc)
        if not result.is_error:
            raise AssertionError(f"{name} was not refused: {_text(result)[:300]}")
        return _text(result)

    def methods(self) -> list[str]:
        return [m for m, _ in self.sent]


TEMPLATE_YAML = "zabbix_export:\n  version: '7.0'\n  templates:\n    - name: Not imported yet\n"


class TestAComparisonThatReadsAFileTakesATokenThatMayWrite(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.dir, True)
        self.file = os.path.join(os.path.realpath(self.dir), "template.yaml")
        Path(self.file).write_text(TEMPLATE_YAML, encoding="utf-8")
        self.reader = TokenInfo(id="viewer", name="Viewer", token_hash="sha256:x", read_only=True)
        self.writer = TokenInfo(id="ci", name="CI", token_hash="sha256:y", read_only=False)
        self.rules = {"templates": {"createMissing": True}}

    def compare(self, z: _Tools, token, **source):
        return z.tool("configuration_importcompare",
                      {"params": {"format": "yaml", "rules": self.rules, **source}}, token)

    def test_a_read_only_token_cannot_have_a_file_of_the_server_read(self):
        z = _Tools(self, {"configuration.importcompare": {"templates": {"added": [{"name": "Not imported yet"}]}}},
                   import_dir=self.dir)
        text = z.refused("configuration_importcompare",
                         {"params": {"format": "yaml", "rules": self.rules, "source_file": self.file}}, self.reader)
        self.assertIn("read-only", text)
        self.assertIn("'source'", text)
        self.assertEqual(z.methods(), [], "the file was read and sent to Zabbix")

    def test_a_read_only_server_does_not_have_a_file_read_either(self):
        z = _Tools(self, import_dir=self.dir, read_only=True)
        text = z.refused("configuration_importcompare",
                         {"params": {"format": "yaml", "rules": self.rules, "source_file": self.file}}, self.writer)
        self.assertIn("read-only", text)
        self.assertEqual(z.methods(), [])

    def test_a_read_only_token_still_compares_a_document_it_sends(self):
        z = _Tools(self, import_dir=self.dir)
        result = self.compare(z, self.reader, source=TEMPLATE_YAML)
        self.assertFalse(result.is_error, _text(result))
        self.assertEqual(z.sent[0][1]["source"], TEMPLATE_YAML)

    def test_a_token_that_may_write_compares_a_file_as_before(self):
        z = _Tools(self, import_dir=self.dir)
        result = self.compare(z, self.writer, source_file=self.file)
        self.assertFalse(result.is_error, _text(result))
        self.assertEqual(z.sent[0][0], "configuration.importcompare")
        self.assertEqual(z.sent[0][1]["source"], TEMPLATE_YAML)


HOST_WITH_TRIGGER = [{"hostid": "1", "host": "web01",
                      "triggers": [{"triggerid": "7", "description": "load", "expression": "{13093}>5"}]}]
TRIGGER_PIECES = [{"triggerid": "7",
                   "functions": [{"functionid": "13093", "itemid": "3", "function": "last", "parameter": "$"}],
                   "items": [{"itemid": "3", "hostid": "1", "key_": "system.cpu.load"}],
                   "hosts": [{"hostid": "1", "host": "web01"}]}]


class TestTheExpressionRebuildHonoursTheSwitchedOffTriggerTools(unittest.TestCase):
    def test_no_trigger_get_of_the_servers_own_where_the_trigger_tools_are_off(self):
        z = _Tools(self, {"host.get": HOST_WITH_TRIGGER, "trigger.get": TRIGGER_PIECES},
                   disabled_tools=["trigger", "triggerprototype"])
        try:
            result = z.tool("host_get", {"extra_params": {"selectTriggers": ["triggerid", "expression"]}})
        except ToolError:
            result = None                   # a select of a switched-off family may be refused outright
        self.assertNotIn("trigger.get", z.methods())
        self.assertNotIn("triggerprototype.get", z.methods())
        if result is not None and not result.is_error:
            self.assertIn("{13093}>5", _text(result))
            self.assertNotIn("system.cpu.load", _text(result))

    def test_the_predicate_of_the_two_settings(self):
        allowed = trigger_expressions.switched_on(SimpleNamespace(tools=["host", "trigger"], disabled_tools=None))
        self.assertTrue(allowed("trigger.get"))
        self.assertFalse(allowed("triggerprototype.get"))
        allowed = trigger_expressions.switched_on(SimpleNamespace(tools=None, disabled_tools=["trigger"]))
        self.assertFalse(allowed("trigger.get"))
        self.assertTrue(allowed("triggerprototype.get"))
        self.assertTrue(trigger_expressions.switched_on(None)("trigger.get"))

    def test_with_the_trigger_tools_on_the_expression_is_rebuilt_as_before(self):
        z = _Tools(self, {"host.get": HOST_WITH_TRIGGER, "trigger.get": TRIGGER_PIECES})
        result = z.tool("host_get", {"extra_params": {"selectTriggers": ["triggerid", "expression"]}})
        self.assertFalse(result.is_error, _text(result))
        self.assertIn("trigger.get", z.methods())
        self.assertIn("last(/web01/system.cpu.load)>5", _text(result))


if __name__ == "__main__":
    logging.basicConfig(level=logging.CRITICAL)
    unittest.main()
