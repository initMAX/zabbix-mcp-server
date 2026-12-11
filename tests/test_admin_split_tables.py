#
# Zabbix MCP Server
# Copyright (C) 2026 initMAX s.r.o.
# Licensed under the GNU Affero General Public License v3.
# See LICENSE for details.
#

"""The portal saves into tables that are not next to each other in config.toml.

``install.sh generate-token`` appends ``[tokens.<id>]`` at the end of the
file; with another token above ``[zabbix.*]`` (where config.example.toml has
its example) the ``[tokens.*]`` tables are split, and tomlkit returns such a
section as a proxy without ``add()``.
"""

from __future__ import annotations

import asyncio
import tempfile
try:
    import tomllib
except ModuleNotFoundError:  # Python 3.10
    import tomli as tomllib
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

from zabbix_mcp.admin.config_writer import add_config_table
from zabbix_mcp.admin.views import settings as settings_views

_HASH = 'token_hash = "sha256:' + "0" * 64 + '"\n'
_SPLIT_TOKENS = ('[tokens.example]\nname = "One"\n' + _HASH
                 + '\n[zabbix.main]\nurl = "https://zabbix.example.com"\napi_token = "x"\n'
                 + '\n[tokens.claude]\nname = "Two"\n' + _HASH)
_SPLIT_ZABBIX = ('[zabbix.main]\nurl = "https://zabbix.example.com"\napi_token = "x"\n'
                 + '\n[tokens.claude]\nname = "Two"\n' + _HASH
                 + '\n[zabbix.second]\nurl = "https://zabbix2.example.com"\napi_token = "x"\n')
_SPLIT_ADMIN = ('[server]\nport = 8080\n\n[admin]\nenabled = true\nport = 9090\n'
                + '\n[zabbix.main]\nurl = "https://zabbix.example.com"\napi_token = "x"\n'
                + '\n[admin.users.admin]\npassword_hash = "x"\nrole = "admin"\n')


class TestSplitTables(unittest.TestCase):
    def setUp(self):
        self._dir = tempfile.TemporaryDirectory()
        self.addCleanup(self._dir.cleanup)
        self.path = Path(self._dir.name) / "config.toml"

    def _read(self) -> dict:
        return tomllib.loads(self.path.read_text(encoding="utf-8"))

    def test_add_token(self):
        self.path.write_text(_SPLIT_TOKENS, encoding="utf-8")
        add_config_table(self.path, "tokens", "new", {"name": "Three", "scopes": ["*"]})
        tokens = self._read()["tokens"]
        self.assertEqual(set(tokens), {"example", "claude", "new"})
        self.assertEqual(tokens["new"], {"name": "Three", "scopes": ["*"]})

    def test_add_server_keeps_the_default(self):
        self.path.write_text(_SPLIT_ZABBIX, encoding="utf-8")
        add_config_table(self.path, "zabbix", "new", {"url": "https://n", "api_token": "x"})
        servers = list(self._read()["zabbix"])
        self.assertEqual(servers[0], "main")
        self.assertEqual(set(servers), {"main", "second", "new"})

    def test_existing_name_is_still_refused(self):
        self.path.write_text(_SPLIT_TOKENS, encoding="utf-8")
        with self.assertRaises(ValueError):
            add_config_table(self.path, "tokens", "claude", {"name": "again"})

    def test_ai_settings(self):
        self.path.write_text(_SPLIT_ADMIN, encoding="utf-8")
        app = MagicMock()
        app.config_path = str(self.path)
        app.require_auth = lambda request: SimpleNamespace(role="admin", user="tester")
        app.saved_message = lambda msg, user: (msg, "success")

        async def _form():
            return {"provider": "openai", "model": "m"}
        request = SimpleNamespace(app=SimpleNamespace(state=SimpleNamespace(admin_app=app)), method="POST",
                                  path_params={"section": "admin_ai"}, client=None, form=_form)
        with patch("zabbix_mcp.admin.audit_writer.write_audit"):
            asyncio.run(settings_views.settings_update(request))
        self.assertEqual(self._read()["admin"].get("ai", {}).get("provider"), "openai")
        self.assertEqual(list(self._read()["admin"]["users"]), ["admin"])


if __name__ == "__main__":
    unittest.main()
