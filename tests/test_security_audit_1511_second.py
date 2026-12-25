"""What the second audit run found in the 1.51.1 fixes themselves.

A. The OAuth sign-in passed the role as config.toml spells it, and the
   read-only decision folded its case: "Operator" was a viewer in the portal
   and in the scope cap, and a writing role on the token.
B. A refresh request stored the scope names as sent, repeats included, and
   the next refresh scanned that list once per name.
C. The check of the portal user behind a token answered "valid" when it
   raised, and was skipped for a portal user named "anonymous".
D. The method name pattern accepted a trailing line break, which the guards
   that compare the whole name did not see.
E. The token taken from [server].auth_token was "_legacy" in memory and
   [tokens.legacy] in the file until the next reload: a delete in the portal
   found no table, removed nothing and reported success.
"""

from __future__ import annotations

import asyncio
import hashlib
import os
import sys
import tempfile
import unittest
import unittest.mock
from pathlib import Path
from types import SimpleNamespace

sys.path.insert(0, os.path.dirname(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from test_oauth_role_readonly import _load, _mint, _provider  # noqa: E402
from test_portal_forms_1461 import _Case  # noqa: E402
from test_reload_e2e import _password_hash  # noqa: E402

from zabbix_mcp.oauth_provider import ZmcpOAuthProvider, _read_only_for_role  # noqa: E402
from zabbix_mcp.token_store import current_token_info  # noqa: E402

_PASSWORD = "Second-audit-151!"


# A ---------------------------------------------------------------------------

class TestTheRoleOnAnOAuthTokenIsThePortalRole(unittest.TestCase):

    def tearDown(self):
        current_token_info.set(None)

    def test_a_role_spelled_otherwise_does_not_write(self):
        for role in ("Operator", "ADMIN", " operator ", "admin ", "readonly", "", None):
            with self.subTest(role=role):
                self.assertTrue(_read_only_for_role(role))
        self.assertFalse(_read_only_for_role("operator"))
        self.assertFalse(_read_only_for_role("admin"))

    def test_a_token_minted_with_it_is_read_only(self):
        provider = _provider()
        self.assertTrue(_load(provider, _mint(provider, "Operator").access_token).read_only)

    def test_the_sign_in_hands_over_the_role_the_portal_uses(self):
        from zabbix_mcp import oauth_login
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "config.toml"
            users = "".join(
                f'[admin.users.{name}]\npassword_hash = "{_password_hash(_PASSWORD)}"\nrole = "{role}"\n'
                for name, role in (("op", "Operator"), ("boss", "ADMIN"), ("real", "operator")))
            path.write_text("[admin]\nenabled = true\n" + users)
            config = SimpleNamespace(_config_path=str(path))
            for name, expected in (("op", "viewer"), ("boss", "viewer"), ("real", "operator")):
                with self.subTest(user=name):
                    ok, role, _zone = oauth_login._verify_admin_user(config, name, _PASSWORD)
                    self.assertTrue(ok)
                    self.assertEqual(role, expected)


# B ---------------------------------------------------------------------------

class TestARefreshKeepsEachScopeNameOnce(unittest.TestCase):

    def test_repeated_names_are_not_stored(self):
        provider = _provider()
        pair = _mint(provider, "operator", scopes=("monitoring", "extensions"))
        client = SimpleNamespace(client_id="c")
        asked = ["extensions"] * 5000 + ["monitoring"]

        async def refresh():
            token = await provider.load_refresh_token(client, pair.refresh_token)
            self.assertIsNotNone(token)
            new = await provider.exchange_refresh_token(client, token, asked)
            return await provider.load_refresh_token(client, new.refresh_token), new

        stored, new = asyncio.run(refresh())
        self.assertEqual(stored.scopes, ["extensions", "monitoring"])
        self.assertEqual(new.scope.split(), ["extensions", "monitoring"])


# C ---------------------------------------------------------------------------

class TestTheCheckOfTheUserBehindAToken(unittest.TestCase):

    def provider(self, check) -> ZmcpOAuthProvider:
        return ZmcpOAuthProvider(public_url="http://127.0.0.1:1", token_store=None, subject_check=check)

    def test_a_check_that_raises_refuses(self):
        def broken(subject, role, fingerprint):
            raise RuntimeError("users table unreadable")
        with self.assertLogs("zabbix_mcp.oauth", level="ERROR"):
            self.assertFalse(self.provider(broken).subject_still_valid("alice", "operator", None))

    def test_a_portal_user_named_anonymous_is_checked(self):
        seen = []

        def gone(subject, role, fingerprint):
            seen.append(subject)
            return False
        self.assertFalse(self.provider(gone).subject_still_valid("anonymous", "viewer", None))
        self.assertEqual(seen, ["anonymous"])

    def test_a_token_with_no_user_behind_it_is_left_alone(self):
        def never(subject, role, fingerprint):
            raise AssertionError("checked")
        provider = self.provider(never)
        self.assertTrue(provider.subject_still_valid("anonymous", "", None))
        self.assertTrue(provider.subject_still_valid("", None, None))


# D ---------------------------------------------------------------------------

class TestAMethodNameEndsWhereItEnds(unittest.TestCase):

    def test_a_trailing_line_break_is_refused(self):
        from zabbix_mcp.client import ClientManager
        for method in ("configuration.export\n", "user.logout\n", "host.get\r\n"):
            with self.subTest(method=method):
                self.assertIsNone(ClientManager._METHOD_RE.fullmatch(method))
                with self.assertRaises(ValueError):
                    ClientManager._do_call(SimpleNamespace(_METHOD_RE=ClientManager._METHOD_RE), object(), method, {})
        self.assertIsNotNone(ClientManager._METHOD_RE.fullmatch("host.get"))


# E ---------------------------------------------------------------------------

class TestTheLegacyTokenHasOneId(_Case):

    SECRET = "legacy-secret-fedcba9876543210fedcba9876543210"

    def setUp(self):
        super().setUp()
        from zabbix_mcp.config import load_config
        from zabbix_mcp.server import _adopt_legacy_token
        from zabbix_mcp.token_store import TokenStore
        text = self.path.read_text().replace("[server]\n", f'[server]\nauth_token = "{self.SECRET}"\n', 1)
        # The first start with auth_token only: no [tokens] section yet
        head, _sep, _tokens = text.partition("[tokens.")
        self.path.write_text(head)
        config = load_config(str(self.path))
        object.__setattr__(config, "_config_path", str(self.path))  # as cli.main does
        store = TokenStore()
        _adopt_legacy_token(config, store)
        self.admin.token_store = store

    def test_the_start_gives_it_the_id_of_the_file(self):
        store = self.admin.token_store
        self.assertIn("legacy", self.doc()["tokens"])
        self.assertIsNone(store.get_token("_legacy"))
        token = store.get_token("legacy")
        self.assertIsNotNone(token)
        self.assertTrue(token.is_legacy)
        self.assertIsNotNone(store.verify(self.SECRET))

    def test_a_delete_in_that_first_run_ends_it(self):
        r = self.client().post("/tokens/legacy/delete")
        self.assertEqual(r.status_code, 303, r.text[:300])
        self.assertIsNone(self.admin.token_store.verify(self.SECRET))
        self.assertNotIn("legacy", self.doc().get("tokens", {}))
        self.assertNotIn("auth_token", self.doc()["server"])
        digest = hashlib.sha256(self.SECRET.encode()).hexdigest()
        self.assertNotIn(digest, self.path.read_text())


class TestAClosedSessionOfAnOlderLibraryHoldsNoPlace(unittest.TestCase):
    """MCP SDK 2.0 keeps a session closed with DELETE in ``_server_instances``,
    marked ``is_terminated``; counted, it held a place until the restart."""

    def test_a_terminated_session_is_not_counted(self):
        from types import SimpleNamespace
        from zabbix_mcp.server import _SessionShare
        table = {"a": SimpleNamespace(is_terminated=False), "b": SimpleNamespace(is_terminated=True),
                 "c": object()}
        share = _SessionShare(lambda *a: None, table, owner=lambda: "x")
        share._held["x"] = {"a", "b", "c", "gone"}
        self.assertEqual(share.held("x"), 2)
        self.assertEqual(share._held["x"], {"a", "c"})


class TestASessionIsNotCountedTwiceWhileItsRequestEnds(unittest.TestCase):
    """Between the answer of ``initialize`` and the return of its handler the
    session was held and still "opening": with a share of 2 the second
    session of a caller was refused (seen in CI as 200, 429, 200, 429)."""

    def test_the_second_session_is_admitted_while_the_first_request_still_ends(self):
        import asyncio
        from zabbix_mcp import server as srv
        table: dict = {}
        statuses: list[int] = []

        async def run() -> None:
            hold = asyncio.Event()
            n = 0

            async def handler(scope, receive, send):
                nonlocal n
                n += 1
                sid = f"s{n}"
                table[sid] = object()
                await send({"type": "http.response.start", "status": 200,
                            "headers": [(b"mcp-session-id", sid.encode())]})
                await send({"type": "http.response.body", "body": b""})
                await hold.wait()               # the handler has answered and not returned

            share = srv._SessionShare(handler, table, owner=lambda: "x")

            async def send(message):
                if message["type"] == "http.response.start":
                    statuses.append(message["status"])

            scope = {"type": "http", "headers": []}
            tasks = []
            for _ in range(3):
                tasks.append(asyncio.ensure_future(share(scope, None, send)))
                await asyncio.sleep(0.01)
            hold.set()
            await asyncio.gather(*tasks)

        with unittest.mock.patch.object(srv, "_SESSIONS_PER_CALLER", 2):
            asyncio.run(run())
        self.assertEqual(statuses, [200, 200, 429])


if __name__ == "__main__":
    unittest.main()


class TestReviewOfTheLastRound(unittest.TestCase):
    """What the review of the last round of fixes found in the fixes themselves."""

    def test_the_session_share_of_an_open_endpoint_is_per_ipv6_network(self):
        from zabbix_mcp import server
        from zabbix_mcp.token_store import current_client_ip, current_token_info
        owners = set()
        token_reset = current_token_info.set(None)
        try:
            for address in ("2001:db8:1:2::1", "2001:db8:1:2::2", "2001:db8:1:2:ffff::9"):
                reset = current_client_ip.set(address)
                try:
                    owners.add(server._session_owner())
                finally:
                    current_client_ip.reset(reset)
            self.assertEqual(len(owners), 1, owners)
            reset = current_client_ip.set("2001:db8:1:3::1")
            try:
                self.assertNotIn(server._session_owner(), owners)
            finally:
                current_client_ip.reset(reset)
        finally:
            current_token_info.reset(token_reset)

    def test_client_registrations_do_not_use_up_the_rows_of_failed_sign_ins(self):
        import tempfile
        from pathlib import Path
        from unittest import mock
        from zabbix_mcp.admin import audit_writer
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "audit.log"
            with mock.patch.object(audit_writer, "AUDIT_LOG_PATH", path), \
                    mock.patch.object(audit_writer, "BEFORE_LOGIN_ROWS_TOTAL", 5), \
                    mock.patch.object(audit_writer, "_before_login_budget", audit_writer._BeforeLoginBudget()), \
                    mock.patch.object(audit_writer, "_registration_budget", audit_writer._BeforeLoginBudget()):
                with self.assertLogs("zabbix_mcp.admin", level="WARNING") as logs:
                    for number in range(20):
                        audit_writer.write_audit("oauth.client_register", ip=f"198.51.100.{number}")
                self.assertIn("client registrations", "\n".join(logs.output))
                for number in range(3):
                    audit_writer.write_audit("oauth.login_failed", ip=f"203.0.113.{number}")
                rows = path.read_text().splitlines()
        self.assertEqual(sum('"oauth.client_register"' in row for row in rows), 5)
        self.assertEqual(sum('"oauth.login_failed"' in row for row in rows), 3)

    def test_password_checks_that_run_at_the_same_moment_are_bounded_per_address(self):
        # sign-ins sent at the same moment all passed a count of the answered
        # ones: one burst was any number of guesses
        from zabbix_mcp.admin.auth import LoginRateLimiter
        limiter = LoginRateLimiter()
        admitted = 0
        stack = []
        for _request in range(500):
            if limiter.check("203.0.113.7", "admin"):
                admitted += 1
                running = limiter.checking("203.0.113.7")
                running.__enter__()
                stack.append(running)
        self.assertEqual(admitted, LoginRateLimiter.MAX_IN_FLIGHT)
        self.assertTrue(limiter.check("203.0.113.8", "admin"), "another address is not held up")
        for running in stack:
            running.__exit__(None, None, None)
        self.assertEqual(limiter._in_flight, {})
        self.assertTrue(limiter.check("203.0.113.7", "admin"), "checks that ended without a failure cost nothing")

    def test_both_sign_in_doors_hold_the_check_open_while_the_password_is_checked(self):
        import inspect
        from zabbix_mcp import oauth_login
        from zabbix_mcp.admin import app
        self.assertIn("with _oauth_login_limiter.checking(client_ip):", inspect.getsource(oauth_login))
        self.assertIn("with self.rate_limiter.checking(client_ip):", inspect.getsource(app))
