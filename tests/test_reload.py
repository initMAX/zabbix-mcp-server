#
# Zabbix MCP Server
# Copyright (C) 2026 initMAX s.r.o.
#
# This program is free software: you can redistribute it and/or modify it under
# the terms of the GNU Affero General Public License as published by the Free
# Software Foundation, version 3.
#

"""Taking a changed config.toml over into the running configuration (issue #115).

The reloader alone, without a server around it: what is applied, what waits
for a restart, what an invalid file does, and that every setting there is
has been said to be one or the other.
"""

from __future__ import annotations

import dataclasses
import tempfile
import unittest
from pathlib import Path

from zabbix_mcp import config as config_mod
from zabbix_mcp import reload as reload_mod
from zabbix_mcp.config import load_config
from zabbix_mcp.reload import LIVE, MIXED, RESTART, SETTINGS, Change, ConfigReloader

BASE = '''
[server]
transport = "http"
host = "127.0.0.1"
port = 8080
log_level = "info"
rate_limit = 300

[admin]
enabled = true
port = 9090

[zabbix.prod]
url = "https://zabbix.example.com"
api_token = "token-prod"

[zabbix.test]
url = "https://test.example.com"
api_token = "token-test"
'''


class _Case(unittest.TestCase):

    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        self.path = Path(self.dir.name) / "config.toml"
        self.path.write_text(BASE)
        self.config = load_config(self.path)
        self.reloader = ConfigReloader(self.config, str(self.path))

    def edit(self, old: str, new: str) -> None:
        text = self.path.read_text()
        self.assertIn(old, text)
        self.path.write_text(text.replace(old, new))

    def append(self, text: str) -> None:
        self.path.write_text(self.path.read_text() + text)


class TestEverySettingIsClassified(unittest.TestCase):
    """A new option has to say whether it applies at once or at restart."""

    SECTIONS = {
        "server": config_mod.ServerConfig,
        "reporting": config_mod.ReportingConfig,
        "reporting.email": config_mod.ReportEmailConfig,
        "charts": config_mod.ChartsConfig,
        "telemetry": config_mod.TelemetryConfig,
        "admin.ai": config_mod.AdminAIConfig,
        "oauth": config_mod.OAuthConfig,
        "limits": config_mod.LimitsConfig,
    }

    def _fields(self) -> set[str]:
        keys = set()
        for section, cls in self.SECTIONS.items():
            for f in dataclasses.fields(cls):
                if dataclasses.is_dataclass(f.type) or f.name == "email":
                    continue
                keys.add(f"{section}.{f.name}")
        return keys

    def test_every_field_of_every_section_has_a_mode(self):
        missing = sorted(self._fields() - set(SETTINGS))
        self.assertEqual(missing, [], "say in zabbix_mcp/reload.py SETTINGS whether these apply at once")

    def test_no_entry_for_a_setting_that_does_not_exist(self):
        known = self._fields() | {"admin.enabled", "admin.port", "admin.update_check_enabled",
                                  "admin.sessions_over_restart"}
        self.assertEqual(sorted(set(SETTINGS) - known), [])

    def test_modes_labels_and_reasons(self):
        for key, (mode, label, why) in SETTINGS.items():
            with self.subTest(key=key):
                self.assertIn(mode, (LIVE, RESTART, MIXED))
                self.assertTrue(label)
                if mode != LIVE:
                    self.assertTrue(why, "a setting that waits says why")

    def test_what_cannot_change_in_a_running_process_waits(self):
        for key in ("server.host", "server.port", "server.transport", "server.tools", "server.disabled_tools",
                    "server.register_write_tools", "oauth.enabled", "admin.port", "admin.enabled"):
            self.assertEqual(SETTINGS[key][0], RESTART, key)

    def test_what_a_running_process_can_take_is_live(self):
        for key in ("server.log_level", "server.log_file", "server.rate_limit", "server.allowed_hosts",
                    "server.cors_origins", "server.allowed_origins", "server.additional_hosts",
                    "server.trusted_proxies", "server.response_max_chars", "server.allowed_import_dirs",
                    "server.timezone", "server.health_check_interval", "reporting.download_urls",
                    "reporting.email.smtp_host", "admin.ai.model", "oauth.access_token_ttl_seconds"):
            self.assertEqual(SETTINGS[key][0], LIVE, key)

    def test_the_portal_marks_come_from_the_same_table(self):
        from zabbix_mcp.admin.views import settings as view
        marks = view._restart_marks()
        self.assertEqual(marks["server"]["port"]["mode"], RESTART)
        self.assertEqual(marks["admin"]["port"]["mode"], RESTART)
        self.assertEqual(marks["tls_access"]["tls_cert_file"]["mode"], MIXED)
        self.assertNotIn("rate_limit", marks["tls_access"])
        self.assertNotIn("report_email", marks, "nothing in the SMTP form waits for a restart")
        self.assertNotIn("enabled", marks.get("admin_ai", {}))
        self.assertIn("port", view.RESTART_REQUIRED)
        self.assertNotIn("enabled", view.RESTART_REQUIRED, "only [server] names, no clash with other sections")


class TestApply(_Case):

    def test_nothing_changed(self):
        result = self.reloader.apply("test")
        self.assertTrue(result.ok)
        self.assertEqual((result.applied, result.pending), ([], []))
        self.assertEqual(result.summary(), "Nothing to apply.")

    def test_a_live_setting_is_written_into_the_running_configuration(self):
        self.edit("rate_limit = 300", "rate_limit = 50")
        result = self.reloader.apply("test")
        self.assertEqual(self.config.server.rate_limit, 50)
        self.assertEqual([(c.key, c.old, c.new) for c in result.applied], [("server.rate_limit", "300", "50")])
        self.assertEqual(result.pending, [])

    def test_a_restart_setting_keeps_its_running_value_and_is_listed(self):
        self.edit("port = 8080", "port = 8443")
        result = self.reloader.apply("test")
        self.assertEqual(self.config.server.port, 8080, "the running value is what the server listens on")
        self.assertEqual([(c.key, c.old, c.new) for c in result.pending], [("server.port", "8080", "8443")])
        self.assertIn("socket", result.pending[0].why)
        self.assertEqual(self.reloader.pending, result.pending)

    def test_putting_the_old_value_back_clears_what_waits(self):
        self.edit("port = 8080", "port = 8443")
        self.reloader.apply("test")
        self.edit("port = 8443", "port = 8080")
        self.assertEqual(self.reloader.apply("test").pending, [])
        self.assertEqual(self.reloader.pending, [])

    def test_what_waits_is_compared_with_the_start_not_with_the_last_reload(self):
        self.edit("port = 8080", "port = 8443")
        self.reloader.apply("test")
        self.edit("port = 8443", "port = 9000")
        pending = self.reloader.apply("test").pending
        self.assertEqual([(c.old, c.new) for c in pending], [("8080", "9000")])

    def test_live_and_waiting_in_one_file(self):
        self.edit("rate_limit = 300", "rate_limit = 10\nregister_write_tools = false")
        result = self.reloader.apply("test")
        self.assertEqual([c.key for c in result.applied], ["server.rate_limit"])
        self.assertEqual([c.key for c in result.pending], ["server.register_write_tools"])
        self.assertTrue(self.config.server.register_write_tools)
        self.assertIn("Applied: Rate limit (300 -> 10).", result.summary())
        self.assertIn("Waiting for a restart: Register write tools (on -> off).", result.summary())

    def test_the_admin_port_waits_and_the_update_check_does_not(self):
        self.edit("port = 9090", "port = 9443\nupdate_check_enabled = false")
        result = self.reloader.apply("test")
        self.assertEqual([c.key for c in result.pending], ["admin.port"])
        self.assertEqual([c.key for c in result.applied], ["admin.update_check_enabled"])

    def test_sections_read_from_the_file_are_reported_once(self):
        self.append('\n[tokens.t1]\nname = "t1"\ntoken_hash = "sha256:aa"\nscopes = ["*"]\n')
        seen = {}
        self.reloader.on_apply("probe", lambda result, info: seen.update(changed=set(info["changed"])))
        result = self.reloader.apply("test")
        self.assertEqual([c.label for c in result.applied], ["MCP tokens"])
        self.assertIn("tokens", seen["changed"])
        self.assertEqual(self.reloader.apply("test").applied, [])

    def test_a_secret_is_never_printed(self):
        self.append('\n[reporting.email]\nenabled = true\nsmtp_host = "mail.example.com"\n'
                    'smtp_password = "hunter2-secret"\nfrom_address = "a@example.com"\n'
                    'allowed_recipients = ["a@example.com"]\n')
        result = self.reloader.apply("test")
        text = result.summary() + repr(result.applied)
        self.assertNotIn("hunter2-secret", text)
        self.assertIn("SMTP password ((not set) -> (set))", text)
        self.assertEqual(self.config.reporting.email.smtp_password, "hunter2-secret")

    def test_the_command_line_wins_over_the_file(self):
        reloader = ConfigReloader(self.config, str(self.path), overridden={"server.port": "--port"})
        self.edit("port = 8080", "port = 8443")
        result = reloader.apply("test")
        self.assertEqual(result.pending, [], "a restart would not change the port either")
        self.assertEqual([c.label for c in result.ignored], ["Port (--port)"])
        self.assertIn("No effect, set on the command line", result.summary())


class TestInvalidFile(_Case):

    def test_a_file_that_does_not_load_changes_nothing(self):
        self.edit("rate_limit = 300", "rate_limit = 50")
        self.edit("port = 8080", "port = 99999")
        result = self.reloader.apply("test")
        self.assertFalse(result.ok)
        self.assertIn("port", result.error.lower())
        self.assertEqual(self.config.server.rate_limit, 300, "not even the valid part is applied")
        self.assertEqual(self.reloader.pending, [])
        self.assertIn("keeps the configuration it runs with", result.summary())

    def test_a_file_that_is_not_toml(self):
        self.path.write_text("[server\nthis is not toml")
        result = self.reloader.apply("test")
        self.assertFalse(result.ok)
        self.assertEqual(list(self.config.zabbix_servers), ["prod", "test"])

    def test_the_reason_is_kept_for_the_portal_until_the_file_changes(self):
        self.edit("port = 8080", "port = 99999")
        self.reloader.apply("test")
        self.assertIn("port", self.reloader.file_broken().lower())
        self.assertFalse(self.reloader.apply("again").ok, "the same broken file fails the same way")
        self.edit("port = 99999", "port = 8081")
        self.assertEqual(self.reloader.file_broken(), "", "it is another file now")
        self.assertTrue(self.reloader.file_changed())
        self.assertTrue(self.reloader.apply("test").ok)
        self.assertFalse(self.reloader.file_changed())

    def test_restoring_the_applied_content_is_not_a_change(self):
        self.edit("port = 8080", "port = 99999")
        self.reloader.apply("test")
        self.edit("port = 99999", "port = 8080")
        self.assertEqual(self.reloader.file_broken(), "")
        self.assertFalse(self.reloader.file_changed())

    def test_a_good_reload_after_a_bad_one_applies(self):
        self.edit("rate_limit = 300", "rate_limit = \"many\"")
        self.assertFalse(self.reloader.apply("test").ok)
        self.edit('rate_limit = "many"', "rate_limit = 20")
        self.assertTrue(self.reloader.apply("test").ok)
        self.assertEqual(self.config.server.rate_limit, 20)

    def test_a_file_that_was_still_being_written_is_read_once_more(self):
        good = self.path.read_text().replace("rate_limit = 300", "rate_limit = 42")
        self.path.write_text(good[:len(good) // 2])          # the first half has arrived
        real_sleep = reload_mod.time.sleep
        self.addCleanup(setattr, reload_mod.time, "sleep", real_sleep)
        reload_mod.time.sleep = lambda seconds: self.path.write_text(good)   # ... the rest while we wait
        result = self.reloader.apply("test")
        self.assertTrue(result.ok, result.error)
        self.assertEqual(self.config.server.rate_limit, 42)

    def test_a_broken_file_that_stays_broken_is_reported_without_a_second_read(self):
        self.path.write_text("[server\n")
        loads = []
        real = reload_mod.ConfigReloader._apply
        self.addCleanup(setattr, reload_mod.ConfigReloader, "_apply", real)
        reload_mod.ConfigReloader._apply = lambda me, source, user: (loads.append(1), real(me, source, user))[1]
        self.assertFalse(self.reloader.apply("test").ok)
        self.assertEqual(len(loads), 1)

    def test_a_missing_file(self):
        self.path.unlink()
        self.assertFalse(self.reloader.apply("test").ok)
        self.assertEqual(self.config.server.port, 8080)


class TestZabbixServers(_Case):

    def test_a_server_is_added(self):
        self.append('\n[zabbix.third]\nurl = "https://third.example.com"\napi_token = "t3"\n')
        seen = {}
        self.reloader.on_apply("probe", lambda result, info: seen.update(info["servers"]))
        result = self.reloader.apply("test")
        self.assertEqual(list(self.config.zabbix_servers), ["prod", "test", "third"])
        self.assertEqual([c.label for c in result.applied], ["Zabbix server 'third' added"])
        self.assertEqual(seen, {"added": ["third"], "removed": [], "changed": []})

    def test_a_server_is_removed(self):
        text = self.path.read_text()
        self.path.write_text(text[:text.index("[zabbix.test]")])
        seen = {}
        self.reloader.on_apply("probe", lambda result, info: seen.update(info["servers"]))
        self.reloader.apply("test")
        self.assertEqual(list(self.config.zabbix_servers), ["prod"])
        self.assertEqual(seen["removed"], ["test"])

    def test_a_server_is_changed(self):
        self.edit('api_token = "token-test"', 'api_token = "rotated"\nread_only = false')
        seen = {}
        self.reloader.on_apply("probe", lambda result, info: seen.update(info["servers"]))
        result = self.reloader.apply("test")
        self.assertEqual(self.config.zabbix_servers["test"].api_token, "rotated")
        self.assertFalse(self.config.zabbix_servers["test"].read_only)
        self.assertEqual(seen["changed"], ["test"])
        self.assertNotIn("rotated", result.summary())

    def test_the_default_server_follows_the_order_in_the_file(self):
        text = self.path.read_text()
        prod = text[text.index("[zabbix.prod]"):text.index("[zabbix.test]")]
        self.path.write_text(text.replace(prod, "") + "\n" + prod)
        self.reloader.apply("test")
        self.assertEqual(self.config.default_server, "test")

    def test_the_table_is_replaced_in_one_step(self):
        before = self.config.zabbix_servers
        self.append('\n[zabbix.third]\nurl = "https://third.example.com"\napi_token = "t3"\n')
        self.reloader.apply("test")
        self.assertIsNot(self.config.zabbix_servers, before, "a reader never sees a half-built table")
        self.assertEqual(list(before), ["prod", "test"])

    def test_a_section_that_stopped_validating_keeps_running_as_it_was(self):
        self.edit('url = "https://test.example.com"', 'url = "not a url"')
        result = self.reloader.apply("test")
        self.assertTrue(result.ok)
        self.assertEqual(self.config.zabbix_servers["test"].url, "https://test.example.com")
        self.assertEqual([name for name, _reason in result.kept], ["test"])
        self.assertIn("test", self.config.skipped_zabbix_servers, "the portal shows the error on the card")
        self.assertIn("Kept as running", result.summary())

    def test_a_new_section_that_is_not_valid_is_not_added(self):
        self.append('\n[zabbix.broken]\nurl = "nope"\napi_token = "x"\n')
        result = self.reloader.apply("test")
        self.assertNotIn("broken", self.config.zabbix_servers)
        self.assertEqual(result.kept, [])
        self.assertIn("broken", self.config.skipped_zabbix_servers)


class TestHooksAndFileState(_Case):

    def test_a_hook_that_fails_is_a_warning_and_the_others_run(self):
        ran = []
        self.reloader.on_apply("The first part", lambda result, info: 1 / 0)
        self.reloader.on_apply("The second part", lambda result, info: ran.append(True))
        self.edit("rate_limit = 300", "rate_limit = 5")
        with self.assertLogs("zabbix_mcp.reload", level="ERROR"):
            result = self.reloader.apply("test")
        self.assertTrue(result.ok)
        self.assertEqual(ran, [True])
        self.assertEqual(len(result.warnings), 1)
        self.assertIn("The first part could not take the change over", result.warnings[0])

    def test_a_pending_check_adds_what_no_setting_shows(self):
        self.reloader.add_pending_check(lambda: [Change("auth", "Authentication", "off", "on", "built at start")])
        self.assertEqual([c.key for c in self.reloader.apply("test").pending], ["auth"])

    def test_a_mixed_setting_waits_unless_the_server_takes_it(self):
        self.edit('host = "127.0.0.1"', 'host = "127.0.0.1"\npublic_url = "https://mcp.example.com"')
        result = self.reloader.apply("test")
        self.assertEqual([c.key for c in result.pending], ["server.public_url"])

    def test_took_over_completely_moves_it_to_applied(self):
        def hook(result, info):
            value = info["new"].server.public_url
            object.__setattr__(self.config.server, "public_url", value)
            self.reloader.took_over(result, "server.public_url", complete=True, value=value)
        self.reloader.on_apply("access", hook)
        self.edit('host = "127.0.0.1"', 'host = "127.0.0.1"\npublic_url = "https://mcp.example.com"')
        result = self.reloader.apply("test")
        self.assertEqual(result.pending, [])
        self.assertEqual([c.key for c in result.applied], ["server.public_url"])
        self.assertEqual(self.reloader.apply("test").pending, [], "it is the baseline now")

    def test_took_over_in_part_keeps_it_waiting_with_the_reason(self):
        self.reloader.on_apply("access", lambda result, info: self.reloader.took_over(
            result, "server.public_url", complete=False, note="discovery keeps the old address"))
        self.edit('host = "127.0.0.1"', 'host = "127.0.0.1"\npublic_url = "https://mcp.example.com"')
        change = self.reloader.apply("test").pending[0]
        self.assertTrue(change.partial)
        self.assertEqual(change.why, "discovery keeps the old address")

    def test_a_file_edited_outside_is_noticed_by_its_content(self):
        self.assertFalse(self.reloader.file_changed())
        import os
        before = os.stat(self.path)
        self.edit("rate_limit = 300", "rate_limit = 301")
        os.utime(self.path, ns=(before.st_atime_ns, before.st_mtime_ns))    # same timestamp (#80)
        self.assertTrue(self.reloader.file_changed())
        self.reloader.apply("test")
        self.assertFalse(self.reloader.file_changed())

    def test_mark_applied_is_for_what_the_process_wrote_itself(self):
        self.append('\n[oauth_clients.abc]\nclient_id = "abc"\nredirect_uris = ["https://c.example/cb"]\n')
        self.assertTrue(self.reloader.file_changed())
        self.reloader.mark_applied()
        self.assertFalse(self.reloader.file_changed())

    def test_the_last_reload_is_kept(self):
        self.edit("rate_limit = 300", "rate_limit = 5")
        self.reloader.apply("SIGHUP", user="")
        self.assertEqual(self.reloader.last.source, "SIGHUP")
        self.assertTrue(self.reloader.last.ok)

    def test_the_frozen_configuration_is_only_changed_by_the_reloader(self):
        with self.assertRaises(dataclasses.FrozenInstanceError):
            self.config.server.rate_limit = 1


class TestSummaryText(unittest.TestCase):

    def test_values_are_shown_readably(self):
        show = reload_mod._show
        self.assertEqual(show("server.cors_origins", ["https://a", "https://b"]), "https://a, https://b")
        self.assertEqual(show("server.cors_origins", None), "(not set)")
        self.assertEqual(show("server.compact_output", True), "on")
        self.assertEqual(show("zabbix.x.api_token", "abc"), "(set)")
        self.assertEqual(show("admin.ai.api_key", ""), "(not set)")
        self.assertLessEqual(len(show("server.allowed_hosts", ["10.0.0.%d" % i for i in range(60)])), 80)


if __name__ == "__main__":
    unittest.main()
