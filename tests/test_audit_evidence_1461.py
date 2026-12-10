"""More evidence in the audit row of a tool call (issue #49, v1.46.1).

The row now also says which MCP session the call belonged to (the start of
its id only), which scopes the calling token has, which arguments were passed
(their declared NAMES, never a value) and how many items came back. Nothing
of what v1.46 wrote changes, and no argument value reaches the log.
"""

from __future__ import annotations

import asyncio
import hashlib
import io
import json
import os
import sys
import tempfile
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
import unittest.mock

sys.path.insert(0, os.path.dirname(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from test_reload_e2e import TOKEN_ALL, _Server, _token_section, _zabbix_section  # noqa: E402
from test_user_token_e2e import ALICE, SHARED, _fake, _post, _session, _tool  # noqa: E402

TOKEN_WRITER = "e2e-evidence-writer-token-0123456789abcd"
TOKEN_SCOPED = "e2e-evidence-scoped-token-0123456789abcd"
V146_KEYS = {"result", "ms", "kind", "caller", "zabbix_server", "zabbix_identity", "error"}
NEW_KEYS = {"session", "scopes", "arguments", "result_count"}


def _section(key: str, token: str, scopes: str) -> str:
    digest = hashlib.sha256(token.encode()).hexdigest()
    return (f'\n[tokens.{key}]\nname = "{key}"\ntoken_hash = "sha256:{digest}"\n'
            f'scopes = {scopes}\nread_only = false\nallowed_servers = ["*"]\n')


def _answer_deletes_with_ids(zabbix) -> None:
    """host.delete answers {"hostids": [...]} as a real Zabbix does."""
    base = zabbix._httpd.RequestHandlerClass

    class Handler(base):
        def do_POST(self):  # noqa: N802
            raw = self.rfile.read(int(self.headers.get("Content-Length") or 0))
            request = json.loads(raw or b"{}")
            if request.get("method") == "host.delete":
                zabbix.calls.append("host.delete")
                body = {"jsonrpc": "2.0", "id": request.get("id", 1), "result": {"hostids": request.get("params")}}
                return self._send(200, json.dumps(body).encode())
            self.rfile = io.BytesIO(raw)
            return super().do_POST()

    zabbix._httpd.RequestHandlerClass = Handler


class TestTheRowOfARealCall(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.dir = Path(tempfile.mkdtemp(prefix="zmcp-evidence-"))
        cls.audit = cls.dir / "audit.log"
        cls._env = os.environ.get("ZABBIX_MCP_AUDIT_LOG")
        os.environ["ZABBIX_MCP_AUDIT_LOG"] = str(cls.audit)
        cls.zabbix = _fake()
        cls.zabbix.hosts[ALICE] = [{"hostid": "1", "host": "alice-1"}, {"hostid": "2", "host": "alice-2"},
                                   {"hostid": "3", "host": "alice-3"}]
        _answer_deletes_with_ids(cls.zabbix)
        cls.server = _Server(
            _zabbix_section("main", cls.zabbix.url) + 'read_only = false\nuser_token = "allowed"\n'
            + _token_section("all", TOKEN_ALL) + _section("writer", TOKEN_WRITER, '["*"]')
            + _section("scoped", TOKEN_SCOPED, '["monitoring", "data_collection"]'),
            server='allow_user_token = true\naudit_tool_calls = "all"')

    @classmethod
    def tearDownClass(cls):
        cls.server.stop()
        cls.zabbix.stop()
        if cls._env is None:
            os.environ.pop("ZABBIX_MCP_AUDIT_LOG", None)
        else:
            os.environ["ZABBIX_MCP_AUDIT_LOG"] = cls._env
        import shutil
        shutil.rmtree(cls.dir, ignore_errors=True)

    def _rows(self) -> list[dict]:
        if not self.audit.exists():
            return []
        lines = [line for line in self.audit.read_text().splitlines() if line.strip()]
        rows = [json.loads(line) for line in lines]          # every row is one JSON line
        return [r for r in rows if r["action"] == "tool_call"]

    def _clear(self):
        self.audit.write_text("")

    def test_1_a_read(self):
        self._clear()
        session = _session(self.server, token=TOKEN_WRITER)
        error, text = _tool(self.server, session, "host_get", {"server": "main", "limit": 10}, ALICE,
                            token=TOKEN_WRITER)
        self.assertFalse(error, text)
        self.assertIn("alice-3", text)
        (row,) = self._rows()
        details = row["details"]
        self.assertEqual((row["user"], row["target_id"]), ("writer", "host_get"))
        # what v1.46 wrote, unchanged
        self.assertEqual((details["result"], details["kind"], details["caller"]), ("ok", "read", "token"))
        self.assertEqual((details["zabbix_server"], details["zabbix_identity"]), ("main", "caller's token"))
        self.assertIsInstance(details["ms"], int)
        self.assertNotIn("error", details)
        # the new evidence
        self.assertEqual(details["session"], session[:8])
        self.assertEqual(details["scopes"], ["*"])
        self.assertEqual(details["arguments"], ["limit", "server"])
        self.assertEqual(details["result_count"], 3)
        self.assertLessEqual(set(details), V146_KEYS | NEW_KEYS)

    def test_2_a_write(self):
        self._clear()
        session = _session(self.server, token=TOKEN_WRITER)
        error, text = _tool(self.server, session, "host_delete", {"server": "main", "ids": ["10001", "10002"]},
                            token=TOKEN_WRITER)
        self.assertFalse(error, text)
        (row,) = self._rows()
        details = row["details"]
        self.assertEqual((details["result"], details["kind"], details["zabbix_identity"]),
                         ("ok", "write", "shared token"))
        self.assertEqual(details["session"], session[:8])
        self.assertEqual(details["scopes"], ["*"])
        self.assertEqual(details["arguments"], ["ids", "server"])
        self.assertEqual(details["result_count"], 2)
        self.assertNotIn("10001", self.audit.read_text())

    def test_3_the_session_id_is_shortened_and_never_whole(self):
        self._clear()
        first = _session(self.server, token=TOKEN_WRITER)
        second = _session(self.server, token=TOKEN_WRITER)
        self.assertGreater(len(first), 16)
        _tool(self.server, first, "host_get", {"server": "main"}, token=TOKEN_WRITER)
        _tool(self.server, second, "host_get", {"server": "main"}, token=TOKEN_WRITER)
        _tool(self.server, first, "host_get", {}, token=TOKEN_WRITER)
        rows = self._rows()
        self.assertEqual([r["details"]["session"] for r in rows], [first[:8], second[:8], first[:8]])
        self.assertTrue(all(len(r["details"]["session"]) == 8 for r in rows))
        text = self.audit.read_text()
        for session in (first, second):
            self.assertNotIn(session, text)
            self.assertNotIn(session[:9], text)
        # no arguments: the list is there and empty
        self.assertEqual(rows[2]["details"]["arguments"], [])

    def test_4_the_scopes_are_those_of_the_calling_token(self):
        self._clear()
        session = _session(self.server, token=TOKEN_SCOPED)
        _tool(self.server, session, "host_get", {"server": "main"}, token=TOKEN_SCOPED)
        (row,) = self._rows()
        self.assertEqual(row["user"], "scoped")
        self.assertEqual(row["details"]["scopes"], ["monitoring", "data_collection"])

    def test_5_no_count_when_the_answer_is_not_a_list(self):
        self._clear()
        session = _session(self.server, token=TOKEN_WRITER)
        error, text = _tool(self.server, session, "health_check", {}, token=TOKEN_WRITER)
        self.assertFalse(error, text)
        (row,) = self._rows()
        self.assertEqual((row["target_id"], row["details"]["result"]), ("health_check", "ok"))
        self.assertNotIn("result_count", row["details"])
        self.assertEqual(row["details"]["arguments"], [])
        self.assertEqual(row["details"]["session"], session[:8])

    def test_6_no_argument_value_reaches_the_log_in_the_new_fields_either(self):
        """The cases of test_audit_146.test_2b, and the same values in calls that work."""
        secret = "S3CR3T-PASSWORD-VALUE"
        session = _session(self.server, token=TOKEN_WRITER)
        failing = [
            ("user_create", {"server": "main", "params": secret}, ["params", "server"]),
            ("host_delete", {"server": "main", "ids": {"passwd": secret}}, ["ids", "server"]),
            ("host_delete", {"server": secret, "ids": ["1"]}, ["ids", "server"]),
            ("host_delete", {"server": "main", "ids": ["1"], secret: "x"}, ["ids", "server"]),   # an unknown NAME
            ("zabbix_raw_api_call", {"server": "main", "method": secret, "params": {}}, ["method", "params", "server"]),
        ]
        for tool, arguments, names in failing:
            self._clear()
            _tool(self.server, session, tool, arguments, token=TOKEN_WRITER)
            text = self.audit.read_text()
            self.assertNotIn(secret, text, f"{tool} {list(arguments)}")
            rows = self._rows()
            self.assertEqual(len(rows), 1, tool)
            details = rows[0]["details"]
            self.assertEqual(details["result"], "failed", tool)
            self.assertTrue(details.get("error"), tool)
            self.assertEqual(details["arguments"], names, tool)
            self.assertNotIn("result_count", details, tool)
            self.assertEqual(details["session"], session[:8], tool)
            self.assertEqual(details["scopes"], ["*"], tool)
        working = [
            ("host_get", {"server": "main", "search": {"name": secret}}, ["search", "server"]),
            ("host_delete", {"server": "main", "ids": [secret, secret + "-2"]}, ["ids", "server"]),
        ]
        for tool, arguments, names in working:
            self._clear()
            error, answer = _tool(self.server, session, tool, arguments, token=TOKEN_WRITER)
            self.assertFalse(error, answer)
            self.assertNotIn(secret, self.audit.read_text(), tool)
            (row,) = self._rows()
            self.assertEqual(row["details"]["arguments"], names, tool)
        self.assertEqual(self._rows()[0]["details"]["result_count"], 2)       # how many, not which
        # the caller's own Zabbix token and the MCP token are not in it either
        self._clear()
        _tool(self.server, session, "host_get", {"server": "main"}, ALICE, token=TOKEN_WRITER)
        text = self.audit.read_text()
        for value in (ALICE, SHARED, TOKEN_WRITER, session):
            self.assertNotIn(value, text)

    def test_7_a_refused_call_has_the_evidence_and_no_count(self):
        self._clear()
        session = _session(self.server)                      # the read-only MCP token
        error, _text = _tool(self.server, session, "host_delete", {"server": "main", "ids": ["5"]})
        self.assertTrue(error)
        (row,) = self._rows()
        self.assertEqual((row["user"], row["details"]["result"]), ("all", "failed"))
        self.assertEqual(row["details"]["arguments"], ["ids", "server"])
        self.assertEqual(row["details"]["session"], session[:8])
        self.assertNotIn("result_count", row["details"])

    def test_8_a_call_without_a_session_header_has_no_session(self):
        self._clear()
        status, _headers, body = _post(self.server, {
            "jsonrpc": "2.0", "id": 7, "method": "tools/call",
            "params": {"name": "host_get", "arguments": {"server": "main"}}}, token=TOKEN_WRITER)
        # the server keeps sessions: it refuses, and so writes nothing; if a
        # future one answers, the row has no session
        for row in self._rows():
            self.assertNotIn("session", row["details"], (status, body[:200]))


class _InProcess(unittest.TestCase):
    """A ZabbixMCPServer with tools of its own, called as the SDK calls it."""

    def setUp(self):
        from zabbix_mcp.admin import audit_writer
        from zabbix_mcp.server import ZabbixMCPServer
        self.tmp = tempfile.TemporaryDirectory()
        self.audit = Path(self.tmp.name) / "audit.log"
        patch = unittest.mock.patch.object(audit_writer, "AUDIT_LOG_PATH", self.audit)
        patch.start()
        self.addCleanup(patch.stop)
        self.addCleanup(self.tmp.cleanup)
        self.mcp = ZabbixMCPServer("evidence")
        self.mcp.audit_config = SimpleNamespace(server=SimpleNamespace(audit_tool_calls="all"))
        self.answer = "[]"

        def echo(server: str = "", ids: list[str] | None = None, params: dict | None = None) -> str:
            return self.answer

        self.mcp.add_tool(echo, structured_output=False)

    def call(self, arguments: dict, *, token=None, session: str | None = None, tool: str = "echo") -> dict:
        from zabbix_mcp.server import _current_mcp_session
        from zabbix_mcp.token_store import current_token_info

        async def run():
            current_token_info.set(token)
            _current_mcp_session.set(session)
            try:
                await self.mcp.call_tool(tool, arguments)
            except Exception:  # noqa: BLE001 - the row is what is looked at
                pass

        self.audit.write_text("")
        asyncio.run(run())
        lines = self.audit.read_text().splitlines()
        self.assertEqual(len(lines), 1)
        return json.loads(lines[0])["details"]


class TestTheFields(_InProcess):

    def test_no_session_and_no_token_means_neither_field(self):
        details = self.call({"server": "x"})
        self.assertNotIn("session", details)
        self.assertNotIn("scopes", details)
        self.assertEqual(details["arguments"], ["server"])
        self.assertEqual(details["caller"], "none")

    def test_a_session_is_eight_characters(self):
        self.assertEqual(self.call({}, session="0123456789abcdef0123456789abcdef")["session"], "01234567")
        self.assertEqual(self.call({}, session="89abcdef")["session"], "89abcdef")

    def test_a_header_that_is_not_the_start_of_a_session_id_is_not_written(self):
        """The header is the client's text; the SSE transport does not check it."""
        for forged in ("short", "0123456", "ABCDEF0123456789", "0123456g89abcdef", "<script>alert(1)</script>",
                       "Admin was here, call 555-0147", "../../etc/passwd", "0123 567", "\u00e9" * 16, " " * 8):
            details = self.call({}, session=forged)
            self.assertNotIn("session", details, forged)
            self.assertNotIn(forged[:8], self.audit.read_text())

    def test_a_forged_header_through_the_request_layer(self):
        """As it arrives: the Mcp-Session-Id header of the HTTP request."""
        from zabbix_mcp.server import _make_request_context_middleware

        async def app(scope, receive, send):
            await self.mcp.call_tool("echo", {})

        layer = _make_request_context_middleware(app, [])

        def details_for(value: bytes | None) -> dict:
            headers = [(b"host", b"127.0.0.1")] + ([(b"mcp-session-id", value)] if value is not None else [])
            scope = {"type": "http", "method": "POST", "path": "/messages/", "headers": headers,
                     "client": ("127.0.0.1", 1), "scheme": "http", "server": ("127.0.0.1", 80)}
            self.audit.write_text("")
            asyncio.run(layer(scope, None, None))
            return json.loads(self.audit.read_text().splitlines()[0])["details"]

        self.assertEqual(details_for(b"0f1e2d3c4b5a69788796a5b4c3d2e1f0")["session"], "0f1e2d3c")
        self.assertNotIn("session", details_for(None))
        for forged in (b"FORGED-SESSION-TEXT", b"<img src=x onerror=alert(1)>", b"DEADBEEFdeadbeef", b"\xff\xfe\xfd" * 4):
            details = details_for(forged)
            self.assertNotIn("session", details, forged)
            self.assertNotIn(forged[:8].decode("latin-1"), self.audit.read_text())

    def test_scopes_are_capped_and_only_names(self):
        token = SimpleNamespace(id="t", name="t", scopes=[f"scope{i}" for i in range(50)])
        self.assertEqual(self.call({}, token=token)["scopes"], [f"scope{i}" for i in range(20)])
        token = SimpleNamespace(id="t", name="t", scopes=["monitoring", 5, "x" * 200, "a b\nc", "*"])
        self.assertEqual(self.call({}, token=token)["scopes"], ["monitoring", "*"])
        token = SimpleNamespace(id="t", name="t", scopes="monitoring")       # not a list: not written
        self.assertNotIn("scopes", self.call({}, token=token))

    def test_arguments_are_declared_names_sorted_and_capped(self):
        details = self.call({"server": "s3cret", "params": {"password": "s3cret"}, "ids": ["s3cret"]})
        self.assertEqual(details["arguments"], ["ids", "params", "server"])
        self.mcp.reject_unknown_arguments = False
        details = self.call({"server": "x", "not-declared": 1, "S3CRET-NAME": 2, 5: 3})
        self.assertEqual(details["arguments"], ["server"])
        self.assertNotIn("S3CRET", self.audit.read_text())

        names = [f"p{i:02d}" for i in range(40)]
        namespace: dict = {}
        exec("def many(" + ", ".join(f"{n}: str = ''" for n in names) + ") -> str:\n    return '[]'", namespace)
        self.mcp.add_tool(namespace["many"], structured_output=False)
        details = self.call({n: "v" for n in reversed(names)}, tool="many")
        self.assertEqual(details["arguments"], names[:30])

    def test_the_count(self):
        from zabbix_mcp.server import _UNTRUSTED_PREAMBLE
        cases = [
            ("[]", 0),
            ('[{"hostid": "1"}, {"hostid": "2"}]', 2),
            (_UNTRUSTED_PREAMBLE + '[\n  {"hostid": "1"}\n]', 1),
            ("Note: showing local times.\n[1, 2, 3]", 3),
            ('{"hostids": ["1", "2", "3"]}', 3),
            (_UNTRUSTED_PREAMBLE + '{\n  "itemids": [\n    "5"\n  ]\n}', 1),
            ('{"groupids": []}', 0),
            ('{"triggerids": ["1"], "other": [1, 2]}', 1),
            ('[{"a": 1}, {"a": 2}, {"_truncated": true, "_total_count": 9, "_returned": 2}]', 2),
            ('[1, 2] and then some words', 2),
            # not plainly a list or a list of ids: no number
            ('{"status": "ok", "servers": [1, 2]}', None),
            ('{"hostids": "1"}', None),
            ('{"ids": {"a": 1}}', None),
            ("plain words", None),
            ("", None),
            ("[not json", None),
            ('"just a string"', None),
            ("42", None),
        ]
        for text, expected in cases:
            self.answer = text
            details = self.call({})
            self.assertEqual(details["result"], "ok", text)
            self.assertEqual(details.get("result_count"), expected, text)

    def test_no_count_for_a_failure(self):
        def broken() -> str:
            raise RuntimeError("[1, 2, 3]")
        self.mcp.add_tool(broken, structured_output=False)
        details = self.call({}, tool="broken")
        self.assertEqual(details["result"], "failed")
        self.assertNotIn("result_count", details)


class TestCountingIsCheapAndSafe(unittest.TestCase):

    @staticmethod
    def _result(text):
        return SimpleNamespace(content=[SimpleNamespace(text=text)])

    def test_a_large_answer_is_not_parsed(self):
        from zabbix_mcp import server
        text = json.dumps([{"hostid": str(i)} for i in range(40000)])
        self.assertGreater(len(text), 200 * 1024)
        with unittest.mock.patch.object(server.json, "JSONDecoder", side_effect=AssertionError("parsed")):
            self.assertIsNone(server._audit_result_count(self._result(text)))
            self.assertIsNone(server._audit_result_count(self._result("x" * (200 * 1024))))

    def test_under_five_milliseconds_for_the_largest_answer_it_reads(self):
        from zabbix_mcp.server import _UNTRUSTED_PREAMBLE, _audit_result_count
        items = [{"hostid": str(i), "host": f"host-{i}", "name": "n" * 40} for i in range(3000)]
        while len(_UNTRUSTED_PREAMBLE) + len(json.dumps(items, indent=2)) >= 200 * 1024:
            items.pop()
        result = self._result(_UNTRUSTED_PREAMBLE + json.dumps(items, indent=2))
        self.assertGreater(len(result.content[0].text), 195 * 1024)
        best = None
        for _ in range(9):
            started = time.perf_counter()
            count = _audit_result_count(result)
            elapsed = time.perf_counter() - started
            best = elapsed if best is None else min(best, elapsed)
        self.assertEqual(count, len(items))
        self.assertLess(best, 0.005)

    def test_it_never_raises(self):
        from zabbix_mcp.server import _audit_result_count

        class Hostile:
            @property
            def content(self):
                raise RuntimeError("no")

        deep = "[" * 100000
        for result in (None, 5, "text", Hostile(), SimpleNamespace(content=None), SimpleNamespace(content=[]),
                       SimpleNamespace(content=[object()]), SimpleNamespace(content=[SimpleNamespace(text=None)]),
                       SimpleNamespace(content=[SimpleNamespace(text=b"[1]")]), self._result(deep),
                       self._result('{"hostids": [1, 2'), self._result("[" + "1," * 1000)):
            self.assertIsNone(_audit_result_count(result))


if __name__ == "__main__":
    unittest.main()
