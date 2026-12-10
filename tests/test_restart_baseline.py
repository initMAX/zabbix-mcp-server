#
# Zabbix MCP Server
# Copyright (C) 2026 initMAX s.r.o.
# Licensed under the GNU Affero General Public License v3.
# See LICENSE for details.
#

"""Issue #69: a runtime config write that the process already absorbed
must not raise the "restart needed" banner.

Dynamic OAuth client registration appends an ``[oauth_clients.<id>]``
section to config.toml so the client survives the next boot. The
provider already holds it in memory, so demanding a restart is a false
alarm - and it recurs after every restart as soon as a client
reconnects (reported in #67).
"""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock

_CONFIG = """
[server]
transport = "http"
auth_token = "test-token-0123456789abcdef0123456789abcdef"

[zabbix.main]
url = "https://zabbix.example.com"
api_token = "dummy"

[admin]
enabled = true
"""


def _admin_app(config_path: str):
    """Build an AdminApp with collaborators stubbed out.

    Only the config-snapshot / drift machinery is under test here.
    """
    from zabbix_mcp.admin.app import AdminApp
    from zabbix_mcp.config import load_config
    return AdminApp(
        config=load_config(config_path),
        config_path=config_path,
        client_manager=MagicMock(),
        token_store=MagicMock(),
        oauth_provider=None,
    )


class TestRestartBaseline(unittest.TestCase):

    def setUp(self):
        tmp = tempfile.NamedTemporaryFile("w", suffix=".toml", delete=False)
        tmp.write(_CONFIG)
        tmp.close()
        self.path = tmp.name
        self.app = _admin_app(self.path)

    def tearDown(self):
        Path(self.path).unlink(missing_ok=True)

    def _append_oauth_client(self) -> None:
        with open(self.path, "a") as fh:
            fh.write(
                '\n[oauth_clients.11111111-2222-3333-4444-555555555555]\n'
                'client_id = "11111111-2222-3333-4444-555555555555"\n'
                'redirect_uris = ["https://claude.ai/api/mcp/auth_callback"]\n'
            )

    def test_edit_in_the_same_timestamp_tick_is_still_detected(self):
        # #80 (ccurtis-kepler): the detector used to short-circuit on
        # st_mtime equality. On ext4 mtime moves in scheduler ticks, so an
        # edit in the same tick as the snapshot was invisible. Force the
        # worst case: write, then give the file the exact mtime the
        # snapshot saw.
        import os
        before = os.stat(self.path)
        with open(self.path, "a") as fh:
            fh.write('\n[zabbix.extra]\nurl = "https://extra.example.com"\napi_token = "x"\n')
        os.utime(self.path, ns=(before.st_atime_ns, before.st_mtime_ns))
        self.assertEqual(os.stat(self.path).st_mtime_ns, before.st_mtime_ns, "test precondition")
        self.assertTrue(self.app.config_state()["file_changed"])

    def test_clean_start_has_no_pending_changes(self):
        self.assertFalse(self.app._compute_restart_needed())

    def test_runtime_write_alone_is_seen_as_a_changed_file(self):
        # Guard rail: a write the process is not told about shows up as
        # "changed on disk" - never as a restart (v1.45; it was the
        # restart banner that kept reappearing, #67).
        self._append_oauth_client()
        self.assertTrue(self.app.config_state()["file_changed"])
        self.assertFalse(self.app._compute_restart_needed())

    def test_refresh_baseline_clears_the_false_alarm(self):
        self._append_oauth_client()
        self.assertTrue(self.app.config_state()["file_changed"])
        from zabbix_mcp.admin.app import refresh_config_baseline
        refresh_config_baseline()
        state = self.app.config_state()
        self.assertFalse(state["file_changed"], "the process already holds the client it registered")
        self.assertFalse(
            self.app._compute_restart_needed(),
            "registering an OAuth client must not demand a restart",
        )

    def test_real_operator_edit_is_still_noticed_and_applies_without_a_restart(self):
        # The detector must stay honest about changes the running
        # process has NOT absorbed: the file is reported as changed until
        # it is applied, and a new Zabbix server needs no restart.
        from zabbix_mcp.admin.app import refresh_config_baseline
        self._append_oauth_client()
        refresh_config_baseline()
        with open(self.path, "a") as fh:
            fh.write('\n[zabbix.second]\nurl = "https://other.example.com"\napi_token = "x"\n')
        self.assertTrue(self.app.config_state()["file_changed"])
        result = self.app.apply_config(user="op")
        self.assertTrue(result.ok)
        self.assertIn("second", self.app.config.zabbix_servers)
        self.assertFalse(self.app.config_state()["file_changed"])
        self.assertFalse(self.app._compute_restart_needed())

    def test_a_setting_that_cannot_change_while_running_waits_for_a_restart(self):
        text = Path(self.path).read_text().replace('transport = "http"', 'transport = "http"\nport = 8099')
        Path(self.path).write_text(text)
        result = self.app.apply_config(user="op")
        self.assertTrue(result.ok)
        self.assertTrue(self.app._compute_restart_needed())
        self.assertEqual([c.key for c in self.app.config_state()["pending"]], ["server.port"])
        self.assertEqual(self.app.config.server.port, 8080, "the running value is untouched")
        # putting the old value back clears it without a restart
        Path(self.path).write_text(text.replace("\nport = 8099", ""))
        self.app.apply_config(user="op")
        self.assertFalse(self.app._compute_restart_needed())

    def test_refresh_is_a_noop_without_a_running_portal(self):
        from zabbix_mcp.admin import app as app_mod
        saved = app_mod._LIVE_ADMIN_APP
        app_mod._LIVE_ADMIN_APP = None
        try:
            app_mod.refresh_config_baseline()  # must not raise
        finally:
            app_mod._LIVE_ADMIN_APP = saved


if __name__ == "__main__":
    unittest.main()
