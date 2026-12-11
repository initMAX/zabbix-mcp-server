#
# Zabbix MCP Server
# Copyright (C) 2026 initMAX s.r.o.
# Licensed under the GNU Affero General Public License v3.
# See LICENSE for details.
#

"""Renaming a Zabbix server in the portal keeps its place in config.toml.

The first ``[zabbix.*]`` table is the default server: the one every tool call
without ``server`` goes to. A rename that moved the table behind the others
sent those calls, writes included, to a different Zabbix.
"""

from __future__ import annotations

import asyncio
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

from zabbix_mcp.admin.views import servers as server_views
from zabbix_mcp.config import load_config

_HEAD = '[server]\ntransport = "http"\nhost = "127.0.0.1"\nport = 8080\n\n'


def _zabbix(name: str) -> str:
    return (f'[zabbix.{name}]\n# note about {name}\nurl = "https://{name}.example.com"\n'
            f'api_token = "dummy"\n\n')


_TOKEN = ('[tokens.t1]\nname = "Client"\ntoken_hash = "sha256:' + "0" * 64 + '"\n'
          'scopes = ["*"]\nallowed_servers = ["prod", "test"]\n\n')


class TestServerRename(unittest.TestCase):
    def _rename(self, text: str, old: str, new: str) -> tuple[str, object]:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "config.toml"
            path.write_text(text, encoding="utf-8")
            app = MagicMock()
            app.config_path = str(path)
            app.require_auth = lambda request: SimpleNamespace(role="admin", user="tester")
            app.saved_message = lambda msg, user: (msg, "success")
            form = {"name": new, "url": f"https://{old}.example.com", "verify_ssl": "1"}

            async def _form():
                return form
            request = SimpleNamespace(
                app=SimpleNamespace(state=SimpleNamespace(admin_app=app)), method="POST",
                path_params={"server_name": old}, client=None, form=_form)
            with patch.object(server_views, "write_audit"):
                asyncio.run(server_views.server_edit(request))
            app.flash_redirect.assert_called_once()
            self.assertEqual(app.flash_redirect.call_args[0][1],
                             f"Server renamed '{old}' -> '{new}'.")
            return path.read_text(encoding="utf-8"), load_config(str(path))

    def test_first_server_stays_the_default(self):
        _, cfg = self._rename(_HEAD + _zabbix("prod") + _zabbix("test") + _TOKEN, "prod", "production")
        self.assertEqual(cfg.default_server, "production")
        self.assertEqual(list(cfg.zabbix_servers), ["production", "test"])

    def test_middle_server_keeps_its_place(self):
        _, cfg = self._rename(_HEAD + _zabbix("a") + _zabbix("test") + _zabbix("c"), "test", "staging")
        self.assertEqual(list(cfg.zabbix_servers), ["a", "staging", "c"])

    def test_tables_that_are_not_adjacent(self):
        text = _HEAD + _zabbix("prod") + _TOKEN + _zabbix("test") + _zabbix("c")
        _, cfg = self._rename(text, "prod", "production")
        self.assertEqual(list(cfg.zabbix_servers), ["production", "test", "c"])

    def test_comments_and_token_references(self):
        text, _ = self._rename(_HEAD + _zabbix("prod") + _zabbix("test") + _TOKEN, "prod", "production")
        self.assertIn("# note about prod", text)
        self.assertIn('allowed_servers = ["production", "test"]', text)

    def test_quoted_header(self):
        text = (_HEAD + _zabbix("prod") + _zabbix("test")).replace("[zabbix.prod]", '[zabbix."prod"]')
        _, cfg = self._rename(text, "prod", "production")
        self.assertEqual(list(cfg.zabbix_servers), ["production", "test"])

    def test_header_text_inside_a_string_is_left_alone(self):
        text = (_HEAD + _zabbix("prod") + _zabbix("test")
                + '[report_templates.x]\ndescription = """\n[zabbix.prod]\n"""\n')
        out, _ = self._rename(text, "prod", "production")
        self.assertIn('"""\n[zabbix.prod]\n"""', out)


if __name__ == "__main__":
    unittest.main()
