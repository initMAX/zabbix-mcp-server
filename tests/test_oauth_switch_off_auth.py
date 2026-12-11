"""'Switch OAuth off' is refused while OAuth is the only authentication - decided
the way the server decides at start (v1.47).

The server counts the tokens its token store loads from [tokens.*] and the
RESOLVED [server].auth_token. The portal looked at whether a [tokens] table
exists and at the raw text of auth_token, so a [tokens.x] that holds no usable
token_hash, or auth_token = "${VAR}" with an empty variable, let the switch-off
through and the next start served the MCP endpoint without authentication.
"""

from __future__ import annotations

import os
import re
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from test_portal_forms_1461 import _Case as _PortalCase  # noqa: E402

from zabbix_mcp.config import load_config  # noqa: E402
from zabbix_mcp.token_store import TokenStore  # noqa: E402

_VAR = "ZMCP_TEST_SWITCH_OFF_TOKEN"


class TestSwitchOffLooksAtWhatTheServerWouldLoad(_PortalCase):

    def setUp(self):
        super().setUp()
        self.path.write_text(self.path.read_text().replace(
            "[admin]\nenabled = true", '[oauth]\nenabled = true\n[admin]\nenabled = true'))
        object.__setattr__(self.admin.config.oauth, "enabled", True)
        object.__setattr__(self.admin.config.server, "public_url", "https://mcp.example.com")
        os.environ.pop(_VAR, None)
        self.addCleanup(os.environ.pop, _VAR, None)

    def edit(self, change) -> None:
        self.path.write_text(change(self.path.read_text()))

    def without_tokens(self, text: str) -> str:
        return re.sub(r"\[tokens\.ci\].*?\n\[oauth_clients", "[oauth_clients", text, flags=re.S)

    def authenticated_at_the_next_start(self) -> bool:
        """has_auth of server.py: the token store's count, the resolved auth_token, [oauth].enabled."""
        config = load_config(str(self.path))
        store = TokenStore()
        try:
            store.load_from_config(self.doc().get("tokens", {}))
        except Exception:
            pass  # as the server at start: it goes on with the tokens it has
        return bool(store.token_count > 0 or config.server.auth_token or config.oauth.enabled)

    def switch_off(self):
        return self.flash(self.client().post("/oauth-clients/disable", data={}))

    def assert_refused(self):
        flash = self.switch_off()
        self.assertIn("only authentication", flash)
        self.assertIs(self.doc()["oauth"]["enabled"], True)
        self.assertNotIn('"oauth.disable"', self.audit.read_text() if self.audit.exists() else "")

    def assert_switched_off(self):
        self.assertIn("stop when the server restarts", self.switch_off())
        self.assertIs(self.doc()["oauth"]["enabled"], False)
        self.assertTrue(self.authenticated_at_the_next_start())

    # refused: nothing the server would authenticate with -------------------

    def test_a_token_section_without_a_token_hash_is_no_token(self):
        self.edit(lambda t: re.sub(r'token_hash = "[^"]+"\n', "", t))
        self.assert_refused()

    def test_an_empty_token_hash_is_no_token(self):
        self.edit(lambda t: re.sub(r'token_hash = "[^"]+"', 'token_hash = ""', t))
        self.assert_refused()

    def test_a_token_hash_that_is_no_string_is_refused_without_a_crash(self):
        # the loader drops every token of such a file (it raises, the server
        # goes on with none)
        self.edit(lambda t: re.sub(r'token_hash = "[^"]+"', "token_hash = 12345", t))
        response = self.client().post("/oauth-clients/disable", data={})
        self.assertEqual(response.status_code, 303)
        self.assertIn("only authentication", self.flash(response))
        self.assertIs(self.doc()["oauth"]["enabled"], True)

    def test_one_bad_token_hash_no_longer_drops_the_good_token_beside_it(self):
        # the loader skips only the token it cannot read (it used to drop all
        # of them), so the good one still authenticates and OAuth may go
        self.edit(lambda t: t.replace("[oauth_clients.c1]", "[tokens.bad]\ntoken_hash = 12345\n[oauth_clients.c1]"))
        self.assert_switched_off()

    def test_an_auth_token_from_an_empty_variable_is_no_token(self):
        os.environ[_VAR] = ""
        self.edit(lambda t: self.without_tokens(t).replace("[server]", '[server]\nauth_token = "${%s}"' % _VAR, 1))
        with mock.patch("sys.stderr"):
            self.assert_refused()

    def test_an_auth_token_from_an_unset_variable_is_refused_without_a_crash(self):
        self.edit(lambda t: self.without_tokens(t).replace("[server]", '[server]\nauth_token = "${%s}"' % _VAR, 1))
        response = self.client().post("/oauth-clients/disable", data={})
        self.assertEqual(response.status_code, 303)
        self.assertIn("only authentication", self.flash(response))
        self.assertIs(self.doc()["oauth"]["enabled"], True)

    def test_no_token_at_all_is_refused_as_before(self):
        self.edit(self.without_tokens)
        self.assert_refused()

    # accepted: what the server takes for authentication ---------------------

    def test_a_good_token_lets_it_through_as_before(self):
        self.assert_switched_off()

    def test_a_good_token_beside_one_without_a_hash(self):
        self.edit(lambda t: t.replace("[oauth_clients.c1]", '[tokens.empty]\nname = "x"\n[oauth_clients.c1]'))
        self.assert_switched_off()

    def test_a_revoked_or_expired_token_still_counts_as_the_server_counts_it(self):
        for label, line in (("revoked", "is_active = false"), ("expired", 'expires_at = "2020-01-01T00:00:00Z"')):
            with self.subTest(label):
                self.edit(lambda t: t.replace("read_only = true", "read_only = true\n" + line)
                          .replace("[oauth]\nenabled = false", "[oauth]\nenabled = true"))
                self.assert_switched_off()

    def test_an_auth_token_from_a_set_variable(self):
        os.environ[_VAR] = "s3cret-s3cret-s3cret"
        self.edit(lambda t: self.without_tokens(t).replace("[server]", '[server]\nauth_token = "${%s}"' % _VAR, 1))
        self.assert_switched_off()

    def test_a_literal_auth_token(self):
        self.edit(lambda t: self.without_tokens(t).replace("[server]", '[server]\nauth_token = "s3cret-s3cret-s3cret"', 1))
        self.assert_switched_off()


if __name__ == "__main__":
    unittest.main()
