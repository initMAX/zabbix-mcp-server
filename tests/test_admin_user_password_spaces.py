#
# Zabbix MCP Server
# Copyright (C) 2026 initMAX s.r.o.
# Licensed under the GNU Affero General Public License v3.
# See LICENSE for details.
#

"""A password saved on the user page is the one the login accepts.

The page cut the spaces at both ends before hashing; create and login do not.
"""

from __future__ import annotations

import asyncio
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

from zabbix_mcp.admin.auth import hash_password, verify_password
from zabbix_mcp.admin.config_writer import load_config_document
from zabbix_mcp.admin.views import users as user_views

_OLD = " Old secret 1 "


class TestUserPasswordSpaces(unittest.TestCase):
    def _save(self, user: str, form: dict) -> str:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "config.toml"
            path.write_text(f'[admin]\nenabled = true\n\n[admin.users.bob]\npassword_hash = "{hash_password(_OLD)}"\n'
                            'role = "admin"\n', encoding="utf-8")
            app = MagicMock()
            app.config_path = str(path)
            app.require_auth = lambda request: SimpleNamespace(role="admin", user=user)
            app.saved_message = lambda msg, who: (msg, "success")

            async def _form():
                return {"role": "admin", **form}
            request = SimpleNamespace(app=SimpleNamespace(state=SimpleNamespace(admin_app=app)), method="POST",
                                      path_params={"username": "bob"}, client=None, cookies={}, form=_form)
            with patch.object(user_views, "write_audit"):
                asyncio.run(user_views.user_detail(request))
            return load_config_document(path)["admin"]["users"]["bob"]["password_hash"]

    def test_new_password_is_stored_as_typed(self):
        stored = self._save("alice", {"password": "New secret 2 ", "confirm_password": "New secret 2 "})
        self.assertTrue(verify_password("New secret 2 ", stored))

    def test_own_current_password_with_spaces(self):
        stored = self._save("bob", {"password": "New secret 2", "confirm_password": "New secret 2",
                                    "current_password": _OLD})
        self.assertTrue(verify_password("New secret 2", stored))

    def test_empty_field_keeps_the_password(self):
        self.assertTrue(verify_password(_OLD, self._save("alice", {"password": "", "confirm_password": ""})))


if __name__ == "__main__":
    unittest.main()
