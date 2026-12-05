"""The audit log of v1.46: tool calls are in it, rotated files are read, the
file has a place where /var/log is not writable, filters have history."""

from __future__ import annotations

import gzip
import hashlib
import json
import os
import sys
import tempfile
import unittest
import urllib.request
from pathlib import Path

sys.path.insert(0, os.path.dirname(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from fake_zabbix import FakeZabbix  # noqa: E402
from test_reload_e2e import TOKEN_ALL, _Portal, _Server, _token_section, _zabbix_section  # noqa: E402
from test_user_token_e2e import ALICE, SHARED, _fake, _session, _tool  # noqa: E402

TOKEN_WRITER = "e2e-audit-writer-token-0123456789abcdef"


def _writer_section() -> str:
    digest = hashlib.sha256(TOKEN_WRITER.encode()).hexdigest()
    return (f'\n[tokens.writer]\nname = "writer"\ntoken_hash = "sha256:{digest}"\n'
            'scopes = ["*"]\nread_only = false\nallowed_servers = ["*"]\n')


class TestToolCallsInTheAuditLog(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.dir = Path(tempfile.mkdtemp(prefix="zmcp-audit-"))
        cls.audit = cls.dir / "audit.log"
        cls._env = os.environ.get("ZABBIX_MCP_AUDIT_LOG")
        os.environ["ZABBIX_MCP_AUDIT_LOG"] = str(cls.audit)
        cls.zabbix = _fake()
        cls.server = _Server(
            _zabbix_section("main", cls.zabbix.url) + 'read_only = false\nuser_token = "allowed"\n'
            + _token_section("all", TOKEN_ALL) + _writer_section(),
            server="allow_user_token = true", admin=True)
        cls.portal = _Portal(cls.server)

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

    def _rows(self, action: str = "tool_call") -> list[dict]:
        if not self.audit.exists():
            return []
        rows = [json.loads(line) for line in self.audit.read_text().splitlines() if line.strip()]
        return [r for r in rows if r["action"] == action]

    def _clear(self):
        self.audit.write_text("")

    def test_1_a_read_is_not_written_by_default_a_write_is(self):
        self._clear()
        session = _session(self.server, token=TOKEN_WRITER)
        error, text = _tool(self.server, session, "host_get", {"server": "main"}, token=TOKEN_WRITER)
        self.assertFalse(error, text)
        self.assertEqual(self._rows(), [])
        error, text = _tool(self.server, session, "host_delete", {"server": "main", "ids": ["10001"]}, token=TOKEN_WRITER)
        self.assertFalse(error, text)
        (row,) = self._rows()
        self.assertEqual((row["user"], row["target_type"], row["target_id"]), ("writer", "tool", "host_delete"))
        self.assertEqual(row["details"]["result"], "ok")
        self.assertEqual(row["details"]["kind"], "write")
        self.assertEqual(row["details"]["zabbix_server"], "main")
        self.assertEqual(row["details"]["zabbix_identity"], "shared token")
        self.assertEqual(row["ip"], "127.0.0.1")
        self.assertIsInstance(row["details"]["ms"], int)

    def test_2_a_refused_write_is_written_with_the_reason_and_never_the_arguments(self):
        self._clear()
        session = _session(self.server)                      # the read-only MCP token
        secret = "s3cr3t-value-that-must-not-be-logged"
        error, _text = _tool(self.server, session, "host_delete", {"server": "main", "ids": [secret]})
        self.assertTrue(error)
        (row,) = self._rows()
        self.assertEqual(row["user"], "all")
        self.assertEqual(row["details"]["result"], "failed")
        self.assertIn("read-only", row["details"]["error"])
        self.assertNotIn(secret, self.audit.read_text())

    def test_2b_no_argument_value_reaches_the_log_whatever_the_failure(self):
        """The log is read by every portal role; a failure message quotes input."""
        secret = "S3CR3T-PASSWORD-VALUE"
        session = _session(self.server, token=TOKEN_WRITER)
        cases = [
            ("user_create", {"server": "main", "params": secret}),                 # wrong type: pydantic quotes it
            ("host_delete", {"server": "main", "ids": {"passwd": secret}}),        # nested, wrong type
            ("host_delete", {"server": secret, "ids": ["1"]}),                     # an unknown server is an argument too
            ("host_delete", {"server": "main", "ids": ["1"], secret: "x"}),        # an unknown argument NAME
            ("zabbix_raw_api_call", {"server": "main", "method": secret, "params": {}}),
        ]
        for tool, arguments in cases:
            self._clear()
            _tool(self.server, session, tool, arguments, token=TOKEN_WRITER)
            text = self.audit.read_text()
            self.assertNotIn(secret, text, f"{tool} {list(arguments)}")
            rows = self._rows()
            self.assertEqual(len(rows), 1, tool)
            self.assertEqual(rows[0]["details"]["result"], "failed", tool)
            self.assertTrue(rows[0]["details"].get("error"), tool)
        # a server that is not configured is not named, a configured one is
        self._clear()
        _tool(self.server, session, "host_delete", {"server": "nowhere-else", "ids": ["1"]}, token=TOKEN_WRITER)
        self.assertNotIn("zabbix_server", self._rows()[0]["details"])

    def test_2c_the_row_names_the_server_and_identity_the_call_really_used(self):
        self._clear()
        session = _session(self.server, token=TOKEN_WRITER)
        # health_check talks to Zabbix with the shared token whatever the caller sent:
        # the row must not claim the caller's token (and with "writes" a read is not written at all)
        self.server.edit('log_level = "info"', 'log_level = "info"\naudit_tool_calls = "all"')
        self.server.reload()
        try:
            _tool(self.server, session, "health_check", {}, ALICE, token=TOKEN_WRITER)
            row = [r for r in self._rows() if r["target_id"] == "health_check"][0]
            self.assertNotEqual(row["details"].get("zabbix_identity"), "caller's token")
            self._clear()
            _tool(self.server, session, "host_get", {}, ALICE, token=TOKEN_WRITER)       # no server argument
            row = self._rows()[0]
            self.assertEqual((row["details"]["zabbix_server"], row["details"]["zabbix_identity"]), ("main", "caller's token"))
        finally:
            self.server.edit('\naudit_tool_calls = "all"', "")
            self.server.reload()

    def test_3_a_call_under_the_callers_zabbix_token_says_so_without_the_token(self):
        self._clear()
        session = _session(self.server, token=TOKEN_WRITER)
        _tool(self.server, session, "host_delete", {"server": "main", "ids": ["10001"]}, ALICE, token=TOKEN_WRITER)
        (row,) = self._rows()
        self.assertEqual(row["details"]["zabbix_identity"], "caller's token")
        text = self.audit.read_text()
        self.assertNotIn(ALICE, text)
        self.assertNotIn(SHARED, text)

    def test_4_all_and_off_apply_with_a_reload(self):
        session = _session(self.server, token=TOKEN_WRITER)
        self.server.edit('log_level = "info"', 'log_level = "info"\naudit_tool_calls = "all"')
        self.server.reload()
        self._clear()
        _tool(self.server, session, "host_get", {"server": "main"}, token=TOKEN_WRITER)
        (row,) = self._rows()
        self.assertEqual((row["target_id"], row["details"]["kind"]), ("host_get", "read"))
        self.server.edit('audit_tool_calls = "all"', 'audit_tool_calls = "off"')
        self.server.reload()
        self._clear()
        _tool(self.server, session, "host_delete", {"server": "main", "ids": ["1"]}, token=TOKEN_WRITER)
        self.assertEqual(self._rows(), [])
        self.server.edit('\naudit_tool_calls = "off"', "")
        self.server.reload()

    def test_5_the_portal_shows_the_row_and_filters_on_it(self):
        self._clear()
        session = _session(self.server, token=TOKEN_WRITER)
        _tool(self.server, session, "host_delete", {"server": "main", "ids": ["10001"]}, token=TOKEN_WRITER)
        page = self.portal.get("/audit?action=tool_call")
        self.assertIn("host_delete", page)
        self.assertIn("writer", page)
        self.assertIn('value="tool_call"', page)
        self.assertIn("host_delete", self.portal.get("/"))          # Recent Activity on the dashboard

    def test_6_rotated_files_are_read_too(self):
        self._clear()
        def entry(stamp, target):
            return json.dumps({"timestamp": stamp, "action": "token_create", "user": "admin", "target_type": "token",
                               "target_id": target, "details": {}, "ip": "10.0.0.1"}) + "\n"
        Path(str(self.audit) + ".1").write_text(entry("2026-11-01 10:00:00", "from-rotated-one"))
        with gzip.open(str(self.audit) + ".2.gz", "wt") as f:
            f.write(entry("2026-10-01 10:00:00", "from-rotated-gz"))
        Path(str(self.audit) + ".bak").write_text(entry("2026-09-01 10:00:00", "not-a-rotation"))
        try:
            page = self.portal.get("/audit")
            self.assertIn("from-rotated-one", page)
            self.assertIn("from-rotated-gz", page)
            self.assertNotIn("not-a-rotation", page)
            self.assertLess(page.index("from-rotated-one"), page.index("from-rotated-gz"), "newest first")
            self.assertIn("from-rotated-one", self.portal.get("/"))
        finally:
            for suffix in (".1", ".2.gz", ".bak"):
                os.unlink(str(self.audit) + suffix)

    def test_6b_a_long_log_shows_its_newest_rows_not_its_oldest(self):
        """The reader stopped after 50,000 lines from the START of the file: on a long
        log the page showed the oldest entries and stood still."""
        def entry(i, target):
            return json.dumps({"timestamp": "2026-12-%02d %02d:%02d:%02d" % (1 + i // 86400, i // 3600 % 24, i // 60 % 60, i % 60),
                               "action": "tool_call", "user": "w", "target_type": "tool", "target_id": target,
                               "details": {}, "ip": ""}) + "\n"
        with open(self.audit, "w") as f:
            f.write(entry(0, "the-very-first"))
            for i in range(1, 60000):
                f.write(entry(i, "filler"))
            f.write(entry(60000, "the-very-newest"))
        try:
            page = self.portal.get("/audit")
            self.assertIn("the-very-newest", page)
            self.assertIn("the-very-newest", self.portal.get("/"))                      # Recent Activity
            export = self.portal.get("/audit/export?search=the-very")
            self.assertIn("the-very-newest", export)
            self.assertNotIn("the-very-first", export, "beyond the newest 50,000")
        finally:
            self._clear()

    def test_6c_a_dated_rotation_is_read_a_link_and_an_endless_line_are_not(self):
        self._clear()
        row = json.dumps({"timestamp": "2026-11-20 10:00:00", "action": "token_create", "user": "admin",
                          "target_type": "token", "target_id": "from-dateext", "details": {}, "ip": ""}) + "\n"
        dated = Path(str(self.audit) + "-20261120.gz")
        with gzip.open(dated, "wt") as f:
            f.write(row)
        outside = self.dir / "elsewhere.txt"
        outside.write_text(row.replace("from-dateext", "through-a-link"))
        link = Path(str(self.audit) + ".7")
        os.symlink(outside, link)
        endless = Path(str(self.audit) + ".8")
        endless.write_text("x" * (3 * 1024 * 1024) + "\n" + row.replace("from-dateext", "after-the-endless-line"))
        try:
            page = self.portal.get("/audit")
            self.assertIn("from-dateext", page)
            self.assertNotIn("through-a-link", page)
            self.assertIn("after-the-endless-line", page)
        finally:
            for path in (dated, link, endless, outside):
                os.unlink(path)

    def test_7_a_history_restore_gets_the_page_a_filter_change_the_table(self):
        def get(headers):
            request = urllib.request.Request(self.portal.base + "/audit?action=tool_call", headers=headers)
            with self.portal.opener.open(request, timeout=20) as r:
                return r.read().decode()
        self.assertNotIn("<html", get({"HX-Request": "true"}))
        self.assertIn("<html", get({"HX-Request": "true", "HX-History-Restore-Request": "true"}))
        self.assertIn("<html", get({}))

    def test_8_the_setting_is_saved_in_the_portal_and_a_wrong_value_is_not(self):
        page = self.portal.get("/settings")
        self.assertIn('name="audit_tool_calls"', page)
        self.assertRegex(page, r'<option value="writes"\s+selected')
        base = {"host": "127.0.0.1", "port": str(self.server.port), "transport": "http", "log_level": "info",
                "usage_stats": "true", "usage_retention_days": "30", "health_check_interval": "10",
                "health_check_timeout": "2"}
        self.portal.post("/settings/server", {**base, "audit_tool_calls": "all"})
        self.assertIn('audit_tool_calls = "all"', self.server.cfg.read_text())
        before = self.server.cfg.read_text()
        flash = self.portal.post("/settings/server", {**base, "audit_tool_calls": "everything"})
        self.assertEqual(self.server.cfg.read_text(), before, flash)
        self.portal.post("/settings/server", {**base, "audit_tool_calls": "writes"})


class TestWhereTheAuditLogLives(unittest.TestCase):

    def setUp(self):
        from zabbix_mcp.admin import audit_writer
        self.aw = audit_writer
        self._path, self._default = audit_writer.AUDIT_LOG_PATH, audit_writer._DEFAULT_AUDIT_LOG_PATH
        self._env = os.environ.pop("ZABBIX_MCP_AUDIT_LOG", None)
        self.tmp = Path(tempfile.mkdtemp(prefix="zmcp-auditpath-"))

    def tearDown(self):
        self.aw.AUDIT_LOG_PATH, self.aw._DEFAULT_AUDIT_LOG_PATH = self._path, self._default
        os.environ.pop("ZABBIX_MCP_AUDIT_LOG", None)
        if self._env is not None:
            os.environ["ZABBIX_MCP_AUDIT_LOG"] = self._env
        import shutil
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_the_usual_place_when_it_can_be_written(self):
        self.aw._DEFAULT_AUDIT_LOG_PATH = self.tmp / "var" / "audit.log"
        (self.tmp / "var").mkdir()
        self.assertEqual(self.aw.configure(str(self.tmp / "elsewhere" / "server.log")), self.tmp / "var" / "audit.log")

    def test_next_to_the_server_log_when_it_cannot(self):
        locked = self.tmp / "locked"
        locked.mkdir()
        os.chmod(locked, 0o500)
        try:
            if os.access(locked, os.W_OK):
                self.skipTest("running as a user no directory is read-only for")
            self.aw._DEFAULT_AUDIT_LOG_PATH = locked / "zabbix-mcp" / "audit.log"
            log = self.tmp / "logs" / "server.log"
            self.assertEqual(self.aw.configure(str(log)), log.parent / "audit.log")
            self.assertEqual(self.aw.configure(None), locked / "zabbix-mcp" / "audit.log", "nowhere else to go")
        finally:
            os.chmod(locked, 0o700)

    def test_the_environment_names_it_outright(self):
        os.environ["ZABBIX_MCP_AUDIT_LOG"] = str(self.tmp / "x" / "a.log")
        self.assertEqual(self.aw.configure("/somewhere/server.log"), self.tmp / "x" / "a.log")

    def test_a_write_goes_where_configure_said(self):
        os.environ["ZABBIX_MCP_AUDIT_LOG"] = str(self.tmp / "made" / "audit.log")
        self.aw.configure(None)
        self.aw.write_audit("login_success", user="admin")
        self.assertIn("login_success", (self.tmp / "made" / "audit.log").read_text())


class TestConfig(unittest.TestCase):

    def _load(self, extra: str):
        from zabbix_mcp.config import load_config
        with tempfile.NamedTemporaryFile("w", suffix=".toml", delete=False) as f:
            f.write(f'[server]\ntransport = "stdio"\n{extra}\n[zabbix.a]\nurl = "http://z"\napi_token = "t"\n')
        try:
            return load_config(f.name)
        finally:
            os.unlink(f.name)

    def test_writes_is_the_default_and_the_three_modes_load(self):
        self.assertEqual(self._load("").server.audit_tool_calls, "writes")
        for written, mode in (('"all"', "all"), ('"Off"', "off"), ("false", "off"), ("true", "writes")):
            self.assertEqual(self._load(f"audit_tool_calls = {written}").server.audit_tool_calls, mode)

    def test_anything_else_is_refused(self):
        from zabbix_mcp.config import ConfigError
        with self.assertRaises(ConfigError) as caught:
            self._load('audit_tool_calls = "sometimes"')
        self.assertIn("audit_tool_calls", str(caught.exception))


if __name__ == "__main__":
    unittest.main()
