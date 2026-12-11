#
# Zabbix MCP Server
# Copyright (C) 2026 initMAX s.r.o.
# Licensed under the GNU Affero General Public License v3.
# See LICENSE for details.
#

"""Editing a Zabbix server in the portal stores only what the loader takes.

The create form refuses a URL the server cannot use; the edit form stored it,
answered "updated", and the configuration reload that follows a save dropped
the Zabbix server from the running MCP server.
"""

from __future__ import annotations

import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from test_portal_forms_1461 import _Case  # noqa: E402

BAD_URLS = ("HTTPS://X.EXAMPLE.COM", "https://exa mple.com", "https://", "https://[::1", "http://${HOME}",
            "ftp://zabbix.example.com", "https://0.0.0.0.0.0.0")


class TestServerEditUrl(_Case):

    def _post(self, **over):
        data = {"_cfg_mtime": self.mtime(), "name": "a", "url": "https://zabbix.example.com", "api_token": "",
                "read_only": "on", "verify_ssl": "on", "request_timeout": "120", "user_token": "off",
                "timezone": "", "frontend_username": ""}
        data.update(over)
        return self.client().post("/servers/a/edit", data=data)

    def _loaded(self) -> list[str]:
        from zabbix_mcp.config import load_config
        return sorted(load_config(str(self.path)).zabbix_servers)

    def test_a_url_the_loader_refuses_is_not_stored(self):
        for url in BAD_URLS:
            with self.subTest(url=url):
                before = self.path.read_text()
                response = self._post(url=url)
                self.assertEqual(response.status_code, 200, self.flash(response))
                self.assertEqual(self.path.read_text(), before)
                self.assertEqual(self._loaded(), ["a", "b"])

    def test_the_page_says_why_and_keeps_what_was_typed(self):
        page = self.refused(self._post(url="https://exa mple.com"), "invalid hostname")
        self.assertEqual(page.value("url"), "https://exa mple.com")

    def test_a_good_url_is_stored_as_before(self):
        for url in ("https://zabbix.example.com/zabbix", "http://10.0.0.5:8080", "https://[::1]/zabbix",
                    "http://zabbix"):
            with self.subTest(url=url):
                response = self._post(url=url)
                self.assertEqual(response.status_code, 303, response.text[:300])
                self.assertEqual(str(self.doc()["zabbix"]["a"]["url"]), url)
                self.assertEqual(self._loaded(), ["a", "b"])

    def test_a_rename_with_a_good_url_still_works(self):
        response = self._post(name="renamed")
        self.assertEqual(response.status_code, 303, response.text[:300])
        self.assertEqual(self._loaded(), ["b", "renamed"])

    def test_legacy_auth_is_stored_as_before(self):
        response = self._post(legacy_auth="on", username="zbx", password="pw-for-the-test")
        self.assertEqual(response.status_code, 303, response.text[:300])
        self.assertEqual(self._loaded(), ["a", "b"])


if __name__ == "__main__":
    unittest.main()
