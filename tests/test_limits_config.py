"""The [limits] section: config.toml, the reload and the Settings page.

1. The registry (zabbix_mcp.limits): every default is the value of the
   constant it sets, and a changed value reaches the constant at start and
   at a reload.
2. What the loader refuses: an unknown key, a value that is not a whole
   number, a value outside the range.
3. The changed value changes what the server does, not only the attribute:
   at least one limit of every group, and the task store, whose total was a
   copy taken when the store was built.
4. The Settings page: every option is shown, a changed value is written, the
   default removes the key, only an administrator saves, a refused value
   writes nothing.
5. config.example.toml and the README list every option with its default.

Every test puts the constants back: the suite runs in one process.
"""

from __future__ import annotations

import asyncio
import importlib
import json
import os
import re
import sys
import tempfile
import time
import unittest
from collections import deque
from pathlib import Path
from unittest import mock

sys.path.insert(0, os.path.dirname(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from test_portal_forms_1461 import _Case as _PortalCase, _Form  # noqa: E402

from zabbix_mcp import limits  # noqa: E402
from zabbix_mcp import reload as reload_mod  # noqa: E402
from zabbix_mcp.config import ConfigError, LimitsConfig, load_config  # noqa: E402
from zabbix_mcp.reload import LIVE, RESTART, SETTINGS, ConfigReloader  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent

_BASE = '''[server]
transport = "stdio"
[zabbix.a]
url = "https://zabbix.example.com"
api_token = "stored-zabbix-token"
'''


def _constant(entry) -> int:
    return getattr(importlib.import_module(entry.module), entry.attribute)


def _other(entry) -> int:
    """A valid value of *entry* that is not its default."""
    return entry.default + 1 if entry.default < entry.maximum else entry.default - 1


def _toml(values: dict) -> str:
    if not values:
        return _BASE
    return _BASE + "[limits]\n" + "".join(f"{key} = {value}\n" for key, value in values.items())


class _PutBack:
    """Mixin: every constant of the registry is as it was when the test ends."""

    def keep_constants(self) -> None:
        before = [(importlib.import_module(e.module), e.attribute, _constant(e)) for e in limits.LIMITS]

        def restore():
            for module, attribute, value in before:
                setattr(module, attribute, value)
        self.addCleanup(restore)


class _FileCase(_PutBack, unittest.TestCase):
    """A config.toml on disk and the reloader of a server that started from it."""

    def setUp(self):
        self.keep_constants()
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / "config.toml"
        self.path.write_text(_toml({}))
        self.reloader = ConfigReloader(load_config(self.path), str(self.path))

    def set_limits(self, **values):
        """Write [limits] and reload, as a SIGHUP does."""
        self.path.write_text(_toml(values))
        result = self.reloader.apply(source="test")
        self.assertTrue(result.ok, result.error)
        return result


# 1 ---------------------------------------------------------------------------

class TestTheRegistry(_PutBack, unittest.TestCase):

    def setUp(self):
        self.keep_constants()

    def test_every_default_is_the_value_the_constant_has(self):
        for entry in limits.LIMITS:
            with self.subTest(option=entry.name):
                self.assertEqual(_constant(entry), entry.default * entry.factor)
        self.assertEqual(limits.current(), limits.defaults())

    def test_applying_the_defaults_leaves_every_constant_as_it_is(self):
        before = {entry.name: _constant(entry) for entry in limits.LIMITS}
        limits.apply(limits.defaults())
        for entry in limits.LIMITS:
            with self.subTest(option=entry.name):
                self.assertEqual(_constant(entry), before[entry.name])
                self.assertIs(type(_constant(entry)), type(before[entry.name]))

    def test_every_entry_is_complete_and_consistent(self):
        names = [entry.name for entry in limits.LIMITS]
        self.assertEqual(len(names), len(set(names)))
        targets = [(entry.module, entry.attribute) for entry in limits.LIMITS]
        self.assertEqual(len(targets), len(set(targets)), "two options for one constant")
        for entry in limits.LIMITS:
            with self.subTest(option=entry.name):
                self.assertRegex(entry.name, r"^[a-z][a-z0-9_]*$")
                self.assertLessEqual(entry.minimum, entry.default)
                self.assertLessEqual(entry.default, entry.maximum)
                self.assertGreaterEqual(entry.minimum, 1, "0 is not 'no limit' for any option")
                self.assertGreaterEqual(entry.factor, 1)
                # the unit a person types is part of the name where the value is not a count
                for unit, suffix in (("MiB", "_mib"), ("seconds", "_seconds"), ("days", "_days")):
                    if entry.unit == unit:
                        self.assertTrue(entry.name.endswith(suffix), entry.name)
                self.assertTrue(entry.label and entry.group)
                self.assertTrue(entry.help.endswith("."), entry.help)
                self.assertTrue((entry.name + entry.label + entry.help + entry.unit).isascii())
                if entry.restart:
                    self.assertTrue(entry.restart_why, "a limit that waits for a restart says why")
        self.assertEqual({f.name for f in LimitsConfig.__dataclass_fields__.values()}, set(names))

    def test_every_option_says_whether_it_applies_at_once(self):
        for entry in limits.LIMITS:
            with self.subTest(option=entry.name):
                mode, label, why = SETTINGS[f"limits.{entry.name}"]
                self.assertEqual(mode, RESTART if entry.restart else LIVE)
                self.assertIn(entry.label, label)

    def test_the_options_the_owner_asked_for_are_there_with_their_defaults(self):
        wanted = {
            "zabbix_reply_max_mib": 1024, "graph_image_max_mib": 32,
            "report_max_hosts": 20000, "report_max_period_days": 3660, "report_fetch_deadline_seconds": 3600,
            "report_render_deadline_seconds": 1800, "report_pdf_max_mib": 128, "report_concurrent_renders": 16,
            "template_render_deadline_seconds": 30, "template_render_memory_mib": 1024,
            "template_concurrent_renders": 4, "ai_reply_max_mib": 32, "ai_concurrent_generations": 16,
            "ai_concurrent_generations_per_user": 4,
            "oauth_pending_signins_per_client": 5000, "oauth_max_clients": 200,
            "oauth_registrations_per_address_per_hour": 200, "oauth_token_pairs_per_user": 20000,
            "oauth_password_check_threads": 2, "oauth_password_checks_waiting": 500,
            "login_failures_per_account": 500,
            "bearer_failures_per_address_per_minute": 600, "prepared_writes_per_caller": 100,
            "tasks_per_caller": 50, "source_file_max_mib": 64, "refused_call_audit_rows_per_minute": 60,
        }
        self.assertEqual({name: limits.defaults().get(name) for name in wanted}, wanted)

    def test_a_value_of_the_file_reaches_every_constant_at_start(self):
        values = {entry.name: _other(entry) for entry in limits.LIMITS}
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "config.toml"
            path.write_text(_toml(values))
            config = load_config(path)
        for entry in limits.LIMITS:
            self.assertEqual(_constant(entry), entry.default * entry.factor, "loading a file sets nothing")
        limits.apply_config(config.limits)
        for entry in limits.LIMITS:
            with self.subTest(option=entry.name):
                self.assertEqual(getattr(config.limits, entry.name), values[entry.name])
                self.assertEqual(_constant(entry), values[entry.name] * entry.factor)
        self.assertEqual(limits.current(), values)

    def test_a_file_without_the_section_has_the_defaults(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "config.toml"
            for body in (_BASE, _BASE + "[limits]\n"):
                path.write_text(body)
                self.assertEqual(load_config(path).limits, LimitsConfig())

    def test_the_start_of_the_server_sets_the_limits(self):
        from zabbix_mcp import _signals, cli
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "config.toml"
            path.write_text(_toml({"report_max_hosts": 31000, "source_file_max_mib": 70}))
            with mock.patch.object(cli, "run_server") as run, mock.patch.object(cli, "configure_logging"), \
                    mock.patch.object(_signals, "hold"), mock.patch.object(_signals, "release"), \
                    mock.patch.object(sys, "argv", ["zabbix-mcp-server", "--config", str(path)]):
                cli.main()
        run.assert_called_once()
        from zabbix_mcp import server
        from zabbix_mcp.reporting import data_fetcher
        self.assertEqual(data_fetcher.MAX_REPORT_HOSTS, 31000)
        self.assertEqual(server._SOURCE_FILE_MAX_BYTES, 70 * 1024 * 1024)


class TestAReload(_FileCase):

    def test_a_changed_value_reaches_every_constant(self):
        values = {entry.name: _other(entry) for entry in limits.LIMITS}
        result = self.set_limits(**values)
        applied = {change.key: change for change in result.applied}
        for entry in limits.LIMITS:
            with self.subTest(option=entry.name):
                self.assertEqual(_constant(entry), values[entry.name] * entry.factor)
                self.assertEqual(getattr(self.reloader.config.limits, entry.name), values[entry.name])
                if not entry.restart:
                    change = applied[f"limits.{entry.name}"]
                    self.assertEqual((change.old, change.new), (str(entry.default), str(values[entry.name])))
        self.assertEqual([c.key for c in result.pending if c.key.startswith("limits.")],
                         [f"limits.{e.name}" for e in limits.LIMITS if e.restart])

    def test_taking_the_option_out_of_the_file_puts_the_default_back(self):
        self.set_limits(report_max_hosts=5, zabbix_reply_max_mib=2)
        from zabbix_mcp import client
        from zabbix_mcp.reporting import data_fetcher
        self.assertEqual((data_fetcher.MAX_REPORT_HOSTS, client.ZABBIX_REPLY_MAX_BYTES), (5, 2 * 1024 * 1024))
        self.set_limits(report_max_hosts=5)
        self.assertEqual((data_fetcher.MAX_REPORT_HOSTS, client.ZABBIX_REPLY_MAX_BYTES), (5, 1024 * 1024 * 1024))
        self.set_limits()
        self.assertEqual(limits.current(), limits.defaults())

    def test_a_reload_sets_only_what_changed(self):
        from zabbix_mcp.reporting import engine
        with mock.patch.object(engine, "RENDER_SLOTS", 3):       # as another test of the suite holds it
            result = self.set_limits(report_max_hosts=7)
            self.assertEqual(engine.RENDER_SLOTS, 3)
        self.assertEqual([c.key for c in result.applied], ["limits.report_max_hosts"])
        self.assertEqual(self.set_limits(report_max_hosts=7).applied, [], "the same file again applies nothing")

    def test_a_file_that_does_not_load_changes_no_limit(self):
        self.set_limits(report_max_hosts=7)
        self.path.write_text(_toml({"report_max_hosts": 9, "tasks_total": 0}))
        with self.assertLogs("zabbix_mcp.reload", level="ERROR"):
            result = self.reloader.apply(source="test")
        self.assertFalse(result.ok)
        self.assertIn("[limits].tasks_total", result.error)
        from zabbix_mcp.reporting import data_fetcher
        self.assertEqual(data_fetcher.MAX_REPORT_HOSTS, 7)

    def test_a_limit_marked_as_waiting_is_listed_and_not_set(self):
        from zabbix_mcp import task_store
        marked = {"limits.tasks_total": (RESTART, "Limit: Tasks, All Callers", "the store is built at start")}
        with mock.patch.dict(reload_mod.SETTINGS, marked):
            result = self.set_limits(tasks_total=7, tasks_per_caller=3)
            self.assertEqual(task_store.MAX_LIVE_TASKS, 100)
            self.assertEqual(task_store.MAX_TASKS_PER_CALLER, 3)
            waiting = [c for c in result.pending if c.key == "limits.tasks_total"]
            self.assertEqual([(c.old, c.new, c.why) for c in waiting], [("100", "7", "the store is built at start")])
            self.assertEqual(self.set_limits(tasks_per_caller=3).pending, [], "the old value back: nothing waits")


# 2 ---------------------------------------------------------------------------

class TestWhatTheLoaderRefuses(unittest.TestCase):

    def refused(self, section: str) -> str:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "config.toml"
            path.write_text(_BASE + section)
            with self.assertRaises(ConfigError) as caught:
                load_config(path)
        return str(caught.exception)

    def test_an_unknown_key(self):
        message = self.refused("[limits]\nreport_max_host = 5\n")
        self.assertIn("'[limits].report_max_host' is not a limit of this server", message)
        self.assertIn("Did you mean report_max_hosts?", message)
        self.assertIn("is not a limit", self.refused("[limits]\nnothing_like_it = 5\n"))

    def test_a_value_that_is_not_a_whole_number(self):
        for written in ('"5000"', "5000.0", "true", "[5000]", '"many"'):
            with self.subTest(value=written):
                message = self.refused(f"[limits]\nreport_max_hosts = {written}\n")
                self.assertIn("'[limits].report_max_hosts' must be a whole number from 1 to 1000000 (hosts)", message)

    def test_a_value_outside_the_range(self):
        for entry in limits.LIMITS:
            for value in (entry.minimum - 1, entry.maximum + 1, 0, -1):
                with self.subTest(option=entry.name, value=value):
                    message = self.refused(f"[limits]\n{entry.name} = {value}\n")
                    self.assertIn(f"'[limits].{entry.name}' must be a whole number from "
                                  f"{entry.minimum} to {entry.maximum} ({entry.unit}), got {value}", message)

    def test_the_ends_of_the_range_are_accepted(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "config.toml"
            for pick in ("minimum", "maximum"):
                values = {entry.name: getattr(entry, pick) for entry in limits.LIMITS}
                path.write_text(_toml(values))
                loaded = load_config(path).limits
                self.assertEqual({e.name: getattr(loaded, e.name) for e in limits.LIMITS}, values)

    def test_the_section_has_to_be_a_table(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "config.toml"
            path.write_text("limits = 5\n" + _BASE)
            with self.assertRaises(ConfigError) as caught:
                load_config(path)
        self.assertIn("'[limits]' must be a table", str(caught.exception))

    def test_validate_returns_the_good_values_and_every_problem(self):
        clean, problems = limits.validate({"report_max_hosts": 9, "tasks_total": 0, "x": 1})
        self.assertEqual(clean, {"report_max_hosts": 9})
        self.assertEqual(len(problems), 2)


# 3 ---------------------------------------------------------------------------

class TestTheValueChangesWhatTheServerDoes(_FileCase):

    # -- answers of Zabbix
    def test_zabbix_reply_max_mib(self):
        from test_security_audit_1511_r2_calls import _Site, _rows
        site = _Site(self)
        manager = site.manager()
        site.answers["host.get"] = _rows(2 * 1024 * 1024)
        self.assertGreater(len(manager.call("t", "host.get", {})), 1000)
        self.set_limits(zabbix_reply_max_mib=1)
        with self.assertRaises(ValueError) as caught:
            manager.call("t", "host.get", {})
        self.assertIn("larger than 1 MiB", str(caught.exception))
        self.set_limits(zabbix_reply_max_mib=4)
        self.assertGreater(len(manager.call("t", "host.get", {})), 1000)

    # -- reports
    def test_report_max_period_days_and_report_max_hosts(self):
        from zabbix_mcp.reporting import ReportLimitError, data_fetcher
        week = {"period_from": 0, "period_to": 7 * 86400}
        self.assertEqual(data_fetcher._period(week), (0, 7 * 86400))
        self.set_limits(report_max_period_days=6, report_max_hosts=3)
        with self.assertRaises(ReportLimitError) as caught:
            data_fetcher._period(week)
        self.assertIn("6 days at most", str(caught.exception))
        self.assertEqual(data_fetcher._period({"period_from": 0, "period_to": 6 * 86400}), (0, 6 * 86400))

        hosts = [{"hostid": str(n), "host": f"h{n}", "name": f"h{n}"} for n in range(4)]
        manager = mock.Mock()
        manager.call.return_value = hosts
        with self.assertRaises(ReportLimitError) as caught:
            data_fetcher._get_hosts(manager, "a", {"hostgroupid": "2"})
        self.assertIn("one report covers 3 at most", str(caught.exception))
        self.set_limits(report_max_period_days=6, report_max_hosts=4)
        self.assertEqual(data_fetcher._get_hosts(manager, "a", {"hostgroupid": "2"}), hosts)

    def test_report_fetch_deadline_seconds(self):
        from zabbix_mcp.reporting import ReportLimitError, data_fetcher
        budget = data_fetcher._Budget()
        budget._started = time.monotonic() - 200
        budget.check()
        self.set_limits(report_fetch_deadline_seconds=120)
        with self.assertRaises(ReportLimitError) as caught:
            budget.check()
        self.assertIn("more than 2 minutes", str(caught.exception))

    def test_report_pdf_max_mib_and_report_concurrent_renders(self):
        from zabbix_mcp.reporting import ReportLimitError, engine
        self.set_limits(report_pdf_max_mib=1, report_concurrent_renders=1, report_render_wait_seconds=1)
        from zabbix_mcp.reporting.store import ReportStore
        store = ReportStore()
        with self.assertRaises(ReportLimitError) as caught:
            store.put(b"x" * (1024 * 1024 + 1), "report.pdf")
        self.assertIn("above the 1 MiB a report may be", str(caught.exception))
        # one render holds the only place: the next one is told to try again
        with engine._render_slot():
            with self.assertRaises(ReportLimitError) as caught:
                with engine._render_slot():
                    self.fail("a second render got a place")
        self.assertIn("1 reports are being generated", str(caught.exception))
        self.set_limits(report_pdf_max_mib=2, report_concurrent_renders=2, report_render_wait_seconds=1)
        with engine._render_slot(), engine._render_slot():
            pass
        self.assertTrue(store.put(b"x" * (1024 * 1024 + 1), "report.pdf"))

    def test_report_concurrent_per_caller_and_report_max_rows(self):
        from zabbix_mcp.reporting import ReportLimitError, data_fetcher, engine
        self.set_limits(report_concurrent_per_caller=1, report_max_rows=5)
        self.assertIsNone(engine._take_place("ann"))
        try:
            self.assertIn("1 reports of this caller", engine._take_place("ann") or "")
            self.assertIsNone(engine._take_place("bob"), "another caller has a place of its own")
            engine._give_place("bob")
        finally:
            engine._give_place("ann")
        budget = data_fetcher._Budget()
        budget.rows(5)
        with self.assertRaises(ReportLimitError) as caught:
            budget.rows(1)
        self.assertIn("more than 5 rows", str(caught.exception))

    # -- template editor
    def test_ai_concurrent_generations(self):
        from zabbix_mcp.admin.views import templates as view
        with mock.patch.object(view, "_generations", {}):
            self.set_limits(ai_concurrent_generations_per_user=1, ai_concurrent_generations=2)
            self.assertTrue(view._generation_slot("ann"))
            self.assertFalse(view._generation_slot("ann"), "one user, one generation")
            self.assertTrue(view._generation_slot("bob"))
            self.assertFalse(view._generation_slot("cyd"), "two in all")
            self.set_limits(ai_concurrent_generations_per_user=2, ai_concurrent_generations=3)
            self.assertTrue(view._generation_slot("ann"))
            self.assertFalse(view._generation_slot("cyd"))
            self.assertEqual(view._generation_executor()._max_workers, 3)
            # the threads follow the number back, so no later test meets three of them
            self.set_limits()
            self.assertEqual(view._generation_executor()._max_workers, 16)

    def test_template_concurrent_renders(self):
        from zabbix_mcp.admin import template_render
        self.set_limits(template_concurrent_renders=1)
        with mock.patch.object(template_render, "_running", 1), \
                mock.patch.object(template_render, "RENDER_QUEUE_SECONDS", 0.05), \
                mock.patch.object(template_render, "_run_child", return_value="page"):
            with self.assertRaises(template_render.TemplateRenderError):
                template_render.render_bounded("<p>x</p>", {}, Path("."), True)
            self.set_limits(template_concurrent_renders=2)
            self.assertEqual(template_render.render_bounded("<p>x</p>", {}, Path("."), True), "page")

    # -- OAuth
    def test_oauth_password_check_threads_and_waiting(self):
        from zabbix_mcp import oauth_login
        self.set_limits(oauth_password_check_threads=3, oauth_password_checks_waiting=1)
        self.assertEqual(oauth_login._verify_threads()._max_workers, 3)
        seen = []

        def verify(config, username, password, verified):
            seen.append(username)
            return True, "admin", None

        async def attempt():
            return await oauth_login._verify_off_the_loop(None, "ann", "pw")

        with mock.patch.object(oauth_login, "_verify_admin_user", verify):
            # three run and one waits: the next one is turned away at once
            with mock.patch.object(oauth_login, "_verify_in_flight", 4):
                self.assertIsNone(asyncio.run(attempt()))
            with mock.patch.object(oauth_login, "_verify_in_flight", 3):
                self.assertEqual(asyncio.run(attempt())[:2], (True, "admin"))
        self.assertEqual(seen, ["ann"])
        # the threads follow the number back, so no later test meets three of them
        self.set_limits()
        self.assertEqual(oauth_login._verify_threads()._max_workers, 2)

    def test_oauth_registrations_per_address_per_hour(self):
        import threading
        from zabbix_mcp import oauth_provider
        provider = oauth_provider.ZmcpOAuthProvider.__new__(oauth_provider.ZmcpOAuthProvider)
        provider._lock = threading.RLock()
        provider._registration_times = {}
        self.set_limits(oauth_registrations_per_address_per_hour=2)
        self.assertEqual([provider._registration_allowed("10.0.0.1") for _ in range(3)], [True, True, False])
        self.assertTrue(provider._registration_allowed("10.0.0.2"))
        self.set_limits(oauth_registrations_per_address_per_hour=3)
        self.assertEqual([provider._registration_allowed("10.0.0.1") for _ in range(2)], [True, False])

    # -- sign-in
    def test_login_failures_per_account(self):
        from zabbix_mcp.admin.auth import LoginRateLimiter
        limiter = LoginRateLimiter()
        for n in range(6):
            limiter.record_attempt(f"10.0.0.{n}", "boss")
        self.assertTrue(limiter.check("10.0.1.1", "boss"))
        self.set_limits(login_failures_per_account=6)
        self.assertFalse(limiter.check("10.0.1.1", "boss"))
        self.assertTrue(limiter.check("10.0.1.1", "other"))
        self.set_limits(login_failures_per_account=7)
        self.assertTrue(limiter.check("10.0.1.1", "boss"))

    def test_audit_rows_before_login(self):
        from zabbix_mcp.admin import audit_writer
        budget = audit_writer._BeforeLoginBudget()
        self.set_limits(audit_rows_before_login_per_address_per_hour=2, audit_rows_before_login_per_hour=3)
        self.assertEqual([budget.take("10.0.0.1", "log", now=1.0)[0] for _ in range(3)], [True, True, False])
        self.assertTrue(budget.take("10.0.0.2", "log", now=1.0)[0])
        self.assertFalse(budget.take("10.0.0.3", "log", now=1.0)[0], "three rows for all addresses together")
        self.set_limits(audit_rows_before_login_per_address_per_hour=2, audit_rows_before_login_per_hour=4)
        self.assertTrue(budget.take("10.0.0.3", "log", now=1.0)[0])

    # -- MCP endpoint
    def test_bearer_failures_per_address_per_minute(self):
        from zabbix_mcp import server
        self.set_limits(bearer_failures_per_address_per_minute=10)
        limit = server._BearerAttemptLimit(None)
        with self.assertLogs("zabbix_mcp.server", level="WARNING"):
            for _ in range(10):
                limit._failed("10.0.0.1")
        self.assertGreater(limit._blocked_for("10.0.0.1"), 0)
        self.set_limits(bearer_failures_per_address_per_minute=11)
        self.assertEqual(limit._blocked_for("10.0.0.1"), 0.0)

    def test_refused_call_audit_rows_per_minute(self):
        from zabbix_mcp import server
        self.set_limits(refused_call_audit_rows_per_minute=2)
        budget = server._RefusedRowBudget()
        self.assertEqual([budget.take("ci", now=1.0)[0] for _ in range(3)], [True, True, False])
        self.set_limits(refused_call_audit_rows_per_minute=5)
        self.assertTrue(budget.take("ci", now=1.0)[0])

    def test_sessions_per_caller(self):
        from zabbix_mcp import server
        opened: dict = {"s1": object(), "s2": object()}
        share = server._SessionShare(None, opened, owner=lambda: "ci")
        share._held["ci"] = {"s1", "s2"}
        self.set_limits(sessions_per_caller=2)
        self.assertGreaterEqual(share.held("ci"), server._SESSIONS_PER_CALLER)
        self.set_limits(sessions_per_caller=3)
        self.assertLess(share.held("ci"), server._SESSIONS_PER_CALLER)

    def test_source_file_max_mib(self):
        from zabbix_mcp import server
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp) / "export.yaml"
            source.write_bytes(b"#" * (1024 * 1024 + 10))
            params = {"source_file": str(source), "format": "yaml"}
            read = server._resolve_source_file(dict(params), allowed_import_dirs=[tmp])
            self.assertEqual(len(read["source"]), 1024 * 1024 + 10)
            self.set_limits(source_file_max_mib=1)
            with self.assertRaises(ValueError) as caught:
                server._resolve_source_file(dict(params), allowed_import_dirs=[tmp])
            self.assertIn("source_file is larger than 1 MiB", str(caught.exception))
            self.set_limits(source_file_max_mib=2)
            self.assertIn("source", server._resolve_source_file(dict(params), allowed_import_dirs=[tmp]))

    def test_tasks_total_of_a_store_that_already_exists(self):
        # the store took a copy of the total when it was built, and the
        # server builds it once: the option then did nothing until a restart
        from mcp.types import TaskMetadata
        from zabbix_mcp.task_store import BoundedInMemoryTaskStore, TaskStoreFull
        store = BoundedInMemoryTaskStore()
        self.assertEqual(store._max_live_tasks, 100)

        async def create(owner):
            return await store.create_task(TaskMetadata(ttl=60_000), owner=owner)

        self.set_limits(tasks_total=3, tasks_per_caller=2)
        self.assertEqual(store._max_live_tasks, 3)
        asyncio.run(create("ann"))
        asyncio.run(create("ann"))
        with self.assertRaises(TaskStoreFull) as caught:
            asyncio.run(create("ann"))
        self.assertIn("at most 2 at a time", str(caught.exception))
        asyncio.run(create("bob"))
        with self.assertRaises(TaskStoreFull) as caught:
            asyncio.run(create("cyd"))
        self.assertIn("3 live tasks", str(caught.exception))
        self.set_limits(tasks_total=4, tasks_per_caller=2)
        asyncio.run(create("cyd"))
        # a store built with a number of its own keeps it
        self.assertEqual(BoundedInMemoryTaskStore(max_live_tasks=9)._max_live_tasks, 9)


# 4 ---------------------------------------------------------------------------

class TestTheSettingsPage(_PutBack, _PortalCase):

    def setUp(self):
        super().setUp()
        self.keep_constants()

    def post(self, client=None, **fields):
        data = {"_cfg_mtime": self.mtime()}
        data.update(fields)
        return (client or self.client()).post("/settings/limits", data=data)

    def audit_rows(self) -> list[dict]:
        if not self.audit.exists():
            return []
        return [json.loads(line) for line in self.audit.read_text().splitlines() if line.strip()]

    def test_the_page_shows_every_option(self):
        text = self.client().get("/settings").text
        page = _Form(text)
        self.assertIn('action="/settings/limits"', text)
        for group in limits.GROUPS:
            self.assertIn(f">{group}</h3>", text)
        for entry in limits.LIMITS:
            with self.subTest(option=entry.name):
                field = page.inputs[entry.name][0]
                self.assertEqual(field.get("type"), "number")
                self.assertEqual(field.get("value"), "", "not set in the file: the field is empty")
                self.assertEqual(field.get("placeholder"), str(entry.default))
                self.assertEqual((field.get("min"), field.get("max")), (str(entry.minimum), str(entry.maximum)))
                self.assertIn(f'<label for="set-limit-{entry.name}">{entry.label}</label>', text)
                # numbers with separators, and the unit kept on the line of its number
                self.assertIn(f"Default&nbsp;{entry.default:,}; {entry.minimum:,} to {entry.maximum:,}&nbsp;{entry.unit}.",
                              text)
                self.assertEqual(field.get("aria-describedby"), f"set-limit-{entry.name}-hint")
                self.assertIn(f"[limits] {entry.name}.", text, "the tooltip names the option of config.toml")
                self.assertRegex(text, rf'id="set-limit-{entry.name}"[^>]*>\s*<span class="text-muted">'
                                       + re.escape(entry.unit) + "</span>")

    def test_every_option_is_a_field_of_the_form(self):
        from zabbix_mcp.admin.views.settings import SECTION_CONFIG
        section = SECTION_CONFIG["limits"]
        self.assertEqual(section["toml_section"], "limits")
        self.assertEqual(section["allowed_keys"], {entry.name for entry in limits.LIMITS})
        self.assertEqual(section["min_role"], "admin")

    def test_a_changed_value_is_written_applied_and_audited(self):
        from zabbix_mcp.reporting import data_fetcher
        response = self.post(report_max_hosts="50000", oauth_password_check_threads="4")
        self.assertEqual(response.status_code, 303, response.text[:300])
        self.assertIn("Settings saved. In effect now, no restart needed.", self.flash(response))
        self.assertEqual(dict(self.doc()["limits"]), {"report_max_hosts": 50000, "oauth_password_check_threads": 4})
        self.assertEqual(data_fetcher.MAX_REPORT_HOSTS, 50000)
        self.assertEqual(self.admin.config.limits.report_max_hosts, 50000)
        rows = [row for row in self.audit_rows() if row.get("action") == "settings_update"]
        self.assertEqual([(row.get("user"), row.get("target_id")) for row in rows], [("boss", "limits")])
        page = _Form(self.client().get("/settings").text)
        self.assertEqual(page.value("report_max_hosts"), "50000")
        self.assertEqual(page.value("report_max_period_days"), "")

    def test_the_default_or_an_empty_field_takes_the_key_out(self):
        self.post(report_max_hosts="50000", tasks_total="200", source_file_max_mib="128")
        self.assertEqual(set(self.doc()["limits"]), {"report_max_hosts", "tasks_total", "source_file_max_mib"})
        response = self.post(report_max_hosts="20000", tasks_total="", source_file_max_mib="128")
        self.assertEqual(response.status_code, 303)
        self.assertEqual(dict(self.doc()["limits"]), {"source_file_max_mib": 128})
        from zabbix_mcp import task_store
        from zabbix_mcp.reporting import data_fetcher
        self.assertEqual((data_fetcher.MAX_REPORT_HOSTS, task_store.MAX_LIVE_TASKS), (20000, 100))
        # the last one gone: no empty header stays in the file
        self.post(source_file_max_mib="64")
        self.assertNotIn("limits", self.doc())
        self.assertNotIn("[limits]", self.path.read_text())

    def test_saving_the_defaults_on_a_file_without_the_section_writes_nothing(self):
        before = self.path.read_text()
        response = self.post(**{entry.name: str(entry.default) for entry in limits.LIMITS})
        self.assertEqual(response.status_code, 303)
        self.assertIn("Nothing was changed", self.flash(response))
        self.assertEqual(self.path.read_text(), before)
        self.assertEqual(self.audit_rows(), [])

    def test_a_field_that_was_not_sent_keeps_what_the_file_has(self):
        self.post(report_max_hosts="50000")
        self.post(tasks_total="200")
        self.assertEqual(dict(self.doc()["limits"]), {"report_max_hosts": 50000, "tasks_total": 200})

    def test_only_an_administrator_saves(self):
        before = self.path.read_text()
        with self.assertLogs("zabbix_mcp.admin", level="WARNING") as logs:
            response = self.post(client=self.client("oper", "operator"), report_max_hosts="50000")
        self.assertIn("denied access to settings/limits", "\n".join(logs.output))
        self.assertEqual(response.status_code, 303)
        self.assertIn("this needs an admin account", self.flash(response))
        self.assertEqual(self.path.read_text(), before)
        # a viewer (the session is checked against the role in the file)
        self.path.write_text(before.replace('role = "operator"', 'role = "viewer"'))
        as_viewer = self.path.read_text()
        response = self.post(client=self.client("oper", "viewer"), report_max_hosts="50000")
        self.assertEqual(response.status_code, 303)
        self.assertIn("Nothing was changed", self.flash(response))
        self.assertEqual(self.path.read_text(), as_viewer)
        self.assertNotIn("Save Limits", self.client("oper", "viewer").get("/settings").text)
        self.path.write_text(before)
        from zabbix_mcp.reporting import data_fetcher
        self.assertEqual(data_fetcher.MAX_REPORT_HOSTS, 20000)
        # and the page says so in place of a Save button
        text = self.client("oper", "operator").get("/settings").text
        self.assertNotIn("Save Limits", text)
        self.assertIn("Save Limits", self.client().get("/settings").text)

    def test_a_request_without_the_csrf_token_changes_nothing(self):
        before = self.path.read_text()
        client = self.client()
        del client.headers["X-CSRF-Token"]
        response = client.post("/settings/limits", data={"_cfg_mtime": self.mtime(), "report_max_hosts": "50000"})
        self.assertEqual(response.status_code, 403)
        self.assertEqual(self.path.read_text(), before)

    def test_a_value_outside_the_range_is_refused_and_nothing_is_written(self):
        self.post(tasks_total="200")
        before = self.path.read_text()
        for typed, said in (("0", "Hosts in One Report must be a whole number from 1 to 1000000 (hosts), not 0."),
                            ("1000001", "from 1 to 1000000 (hosts), not 1000001."),
                            ("-5", "from 1 to 1000000 (hosts), not -5."),
                            ("many", "Hosts in One Report must be a whole number from 1 to 1000000 (hosts)."),
                            ("5.5", "Hosts in One Report must be a whole number"),
                            ("--5", "Hosts in One Report must be a whole number"),
                            ("9" * 5000, "Hosts in One Report must be a whole number")):
            with self.subTest(typed=typed[:20]):
                page = self.refused(self.post(report_max_hosts=typed, report_max_period_days="30"), said)
                self.assertEqual(self.path.read_text(), before)
                # what was typed is still in the form, the valid field too
                self.assertEqual(page.value("report_max_period_days"), "30")
                if len(typed) < 100:
                    self.assertEqual(page.value("report_max_hosts"), typed)
        from zabbix_mcp.reporting import data_fetcher
        self.assertEqual(data_fetcher.MAX_REPORT_HOSTS, 20000)
        self.assertEqual([row.get("target_id") for row in self.audit_rows()], ["limits"])    # the first save only

    def test_the_ends_of_the_range_are_saved(self):
        entry = limits.BY_NAME["report_concurrent_renders"]
        for value in (entry.minimum, entry.maximum):
            self.assertEqual(self.post(report_concurrent_renders=str(value)).status_code, 303)
            self.assertEqual(self.doc()["limits"]["report_concurrent_renders"], value)

    def test_a_value_of_the_file_the_page_cannot_read_is_not_overwritten(self):
        self.path.write_text(self.path.read_text() + '[limits]\nreport_max_hosts = "many"\n')
        before = self.path.read_text()
        self.refused(self.post(report_max_hosts="50000"), "cannot read [limits].report_max_hosts")
        self.assertEqual(self.path.read_text(), before)


# 5 ---------------------------------------------------------------------------

class TestTheExampleAndTheDocumentation(unittest.TestCase):

    def example_section(self) -> list[str]:
        lines = (ROOT / "config.example.toml").read_text().splitlines()
        start = lines.index("# [limits]")
        end = next(n for n in range(start + 1, len(lines)) if re.match(r"^(# )?\[[a-z_.]+\]\s*$", lines[n]))
        return lines[start:end]

    def test_the_example_lists_every_option_with_its_default(self):
        section = self.example_section()
        listed = dict(re.match(r"^# ([a-z0-9_]+) = (\d+)$", line).groups()
                      for line in section if re.match(r"^# [a-z0-9_]+ = ", line))
        self.assertEqual({name: int(value) for name, value in listed.items()}, limits.defaults())
        text = " ".join(line[2:] for line in section if line.startswith("# "))
        for entry in limits.LIMITS:
            with self.subTest(option=entry.name):
                self.assertIn(entry.help, text)
                self.assertIn(f"({entry.unit}, {entry.minimum} - {entry.maximum})", text)

    def test_the_example_section_loads_when_it_is_switched_on(self):
        switched_on = "\n".join(line[2:] for line in self.example_section()
                                if re.match(r"^# (\[limits\]|[a-z0-9_]+ = )", line))
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "config.toml"
            path.write_text(_BASE + switched_on + "\n")
            self.assertEqual(load_config(path).limits, LimitsConfig())

    def test_the_readme_has_a_row_for_every_option(self):
        readme = (ROOT / "README.md").read_text()
        section = readme[readme.index("\n## Limits\n"):readme.index("\n## Changing the configuration without a restart\n")]
        rows = re.findall(r"^\| `([a-z0-9_]+)` \| (\d+)[^|]*\| (.+) \|$", section, flags=re.MULTILINE)
        self.assertEqual({name: int(default) for name, default, _ in rows}, limits.defaults())
        for name, _default, text in rows:
            self.assertIn(limits.BY_NAME[name].help, text)
        self.assertIn('href="#limits"', readme)


if __name__ == "__main__":
    unittest.main()
