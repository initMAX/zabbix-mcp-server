"""OAuth hardening for v1.51.1, second part.

 1. A scope narrowed on the client's page (or by hand, or by a narrower
    ``[oauth].default_scopes``) takes away what the client was given beyond
    it: access and refresh tokens, codes not yet exchanged and sign-ins in
    progress. A token pair is minted for the scope the client has now.
 2. A change or a revoke of an OAuth client that does not exist is answered
    with "not found" and leaves no audit row.
 3. Failed sign-ins are counted per account as well as per address, a
    successful sign-in forgets only the failures against its own account, and
    the portal login and the OAuth sign-in count in one place.
 4. A client that registered while hand edits waited is a client of the file;
    a file whose remaining sections do not validate still removes the client
    that was taken out of it.
 5. The tables beside the token tables do not grow with every refresh, and one
    portal user cannot push the tokens of the others out.
 6. The scope and the address list stored from the portal are bounded and hold
    each entry once; the address list is parsed once.
 7. The consent page shows the host the code goes to, the password is checked
    off the event loop, and "Allow" is accepted from the consent page only.
 8. A flood of /authorize or /register from one address gives up its own
    entries, not the sign-in of somebody else and not a client in use.
 9. A resource with a line break is refused and never reaches the log as one;
    a token whose client is gone is refused; an action one user of a shared
    OAuth client prepared cannot be confirmed by another.

In process: the SDK's auth routes with the server's own login and consent
handler, the portal through its whole middleware chain, and the provider.
"""

from __future__ import annotations

import asyncio
import inspect
import json
import logging
import os
import re
import sys
import time
import unittest
from unittest import mock
from urllib.parse import parse_qs, urlparse

sys.path.insert(0, os.path.dirname(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from test_oauth_scope_ceiling import _CB, _Flow, _URL  # noqa: E402
from test_security_audit_1511_tools import _Zabbix, _text  # noqa: E402

from mcp.server.auth.provider import (  # noqa: E402
    AccessToken, AuthorizationParams, AuthorizeError, RegistrationError, TokenError,
)
from mcp.shared.auth import OAuthClientInformationFull  # noqa: E402
from pydantic import AnyUrl  # noqa: E402

from zabbix_mcp import oauth_login, oauth_provider, server  # noqa: E402
from zabbix_mcp.admin import auth as portal_auth  # noqa: E402
from zabbix_mcp.admin import config_writer  # noqa: E402
from zabbix_mcp.admin.auth import LoginRateLimiter  # noqa: E402
from zabbix_mcp.config import TOOL_GROUPS, tomllib  # noqa: E402
from zabbix_mcp.oauth_provider import ZmcpOAuthProvider, _PendingAuthorization  # noqa: E402
from zabbix_mcp.token_store import current_client_ip, current_token_info  # noqa: E402

_PASSWORD = "Portal-forms-147!"


def _client(client_id: str, scope: str | None = None, **more) -> OAuthClientInformationFull:
    return OAuthClientInformationFull.model_validate({
        "client_id": client_id, "client_name": client_id, "redirect_uris": [_CB],
        "token_endpoint_auth_method": "none", **({} if scope is None else {"scope": scope}), **more})


def _params(scopes: list[str] | None = None, resource: str | None = None) -> AuthorizationParams:
    return AuthorizationParams(state="s", scopes=scopes, code_challenge="x" * 43, redirect_uri=AnyUrl(_CB),
                               redirect_uri_provided_explicitly=True, resource=resource)


def _provider(**more) -> ZmcpOAuthProvider:
    return ZmcpOAuthProvider(public_url=_URL, token_store=None, **more)


def _pair(provider, client_id: str, scopes: list[str], subject: str = "boss"):
    return provider._mint_token_pair(client_id=client_id, scopes=list(scopes), subject=subject,
                                     role="admin", resource=None)


def _accepted(provider, access_token: str) -> bool:
    return asyncio.run(provider.load_access_token(access_token)) is not None


class _Site(_Flow):
    """The OAuth endpoints and the portal over one config.toml and one
    provider, wired as the running server wires them: the clients are read
    from the file, and every save of the file reloads them."""

    default_scopes = None

    def setUp(self):
        super().setUp()
        self.path.write_text(self.path.read_text() + (
            f'\n[oauth_clients.desk]\nclient_name = "Desk"\nredirect_uris = ["{_CB}"]\n'
            'scope = "monitoring alerts users"\ntoken_endpoint_auth_method = "none"\n'))
        self.provider.reload_clients()
        self.admin.oauth_provider = self.provider
        config_writer.on_config_written(self.path, lambda: self.provider.reload_clients())
        self.addCleanup(config_writer.on_config_written, self.path, None)
        # every test starts with nobody counted
        original = oauth_login._oauth_login_limiter
        oauth_login._oauth_login_limiter = LoginRateLimiter()
        self.addCleanup(setattr, oauth_login, "_oauth_login_limiter", original)

    def make_provider(self, **more):
        def load():
            with open(self.path, "rb") as f:
                section = tomllib.load(f).get("oauth_clients", {})
            return {cid: server._oauth_client_from_config(cid, dict(body), list(self.config.oauth.default_scopes))
                    for cid, body in section.items()}
        return ZmcpOAuthProvider(public_url=_URL, token_store=None, registered_clients_loader=load,
                                 registration_scope_ceiling=list(self.config.oauth.default_scopes), **more)

    def stored(self, client_id: str) -> dict:
        with open(self.path, "rb") as f:
            return tomllib.load(f).get("oauth_clients", {}).get(client_id)

    def audit_rows(self, action: str) -> list[dict]:
        if not self.audit.exists():
            return []
        rows = [json.loads(line) for line in self.audit.read_text().splitlines()]
        return [row for row in rows if row["action"] == action]

    def sign_in(self, client_id: str, scope: str | None, user: str = "boss"):
        """Up to the consent page: (request id, the value of its hidden field or None)."""
        location = self.authorize(client_id, scope).headers["location"]
        request_id = parse_qs(urlparse(location).query)["request_id"][0]
        page = self.browser.post("/oauth/login", data={
            "request_id": request_id, "username": user, "password": _PASSWORD})
        self.assertEqual(page.status_code, 200, page.text[-300:])
        field = re.search(r'name="consent_token" value="([^"]+)"', page.text)
        self.page = page.text
        return request_id, field.group(1) if field else None

    def press_allow(self, request_id: str, field: str | None, ticked: list[str], browser=None):
        data = {"request_id": request_id, "step": "consent", "action": "allow", "scope": ticked}
        if field is not None:
            data["consent_token"] = field
        return (browser or self.browser).post("/oauth/login", data=data)

    def code(self, request_id: str, field: str | None, ticked: list[str]) -> str:
        done = self.press_allow(request_id, field, ticked)
        self.assertEqual(done.status_code, 302, done.text[-300:])
        return parse_qs(urlparse(done.headers["location"]).query)["code"][0]

    def exchange(self, client_id: str, code: str):
        return self.browser.post("/token", data={
            "grant_type": "authorization_code", "code": code, "redirect_uri": _CB,
            "client_id": client_id, "code_verifier": self.verifier})

    def narrow(self, client_id: str, scopes: list[str], user: str = "boss", role: str = "admin"):
        return self.client(user, role).post(f"/oauth-clients/{client_id}/scope", data={"scope": scopes})


# 1 ---------------------------------------------------------------------------

class TestANarrowedScopeTakesBackWhatWasGrantedBeyondIt(_Site):

    def test_tokens_beyond_the_new_scope_stop_working(self):
        wide = _pair(self.provider, "desk", ["users"])
        mixed = _pair(self.provider, "desk", ["monitoring", "alerts"])
        self.assertTrue(_accepted(self.provider, wide.access_token))
        answer = self.narrow("desk", ["monitoring"])
        self.assertEqual(answer.status_code, 303)
        self.assertEqual(self.stored("desk")["scope"], "monitoring")
        for pair in (wide, mixed):
            self.assertFalse(_accepted(self.provider, pair.access_token), "an access token of the old scope")
            self.assertNotIn(pair.refresh_token, self.provider._refresh_tokens, "a refresh token of the old scope")

    def test_a_refresh_token_of_the_old_scope_is_not_renewed(self):
        wide = _pair(self.provider, "desk", ["users"])
        self.narrow("desk", ["monitoring"])
        answer = self.http().post("/token", data={
            "grant_type": "refresh_token", "refresh_token": wide.refresh_token, "client_id": "desk"})
        self.assertEqual(answer.status_code, 400, answer.text)

    def test_tokens_within_the_new_scope_are_kept(self):
        kept = _pair(self.provider, "desk", ["monitoring"])
        self.narrow("desk", ["monitoring", "alerts"])
        self.assertTrue(_accepted(self.provider, kept.access_token))
        answer = self.http().post("/token", data={
            "grant_type": "refresh_token", "refresh_token": kept.refresh_token, "client_id": "desk"})
        self.assertEqual(answer.status_code, 200, answer.text)
        self.assertEqual(answer.json()["scope"], "monitoring")

    def test_a_wider_scope_takes_nothing_away(self):
        pair = _pair(self.provider, "desk", ["users"])
        self.narrow("desk", ["*"])
        self.assertTrue(_accepted(self.provider, pair.access_token))

    def test_the_message_and_the_audit_row_say_what_was_removed(self):
        _pair(self.provider, "desk", ["users"])
        answer = self.narrow("desk", ["monitoring"])
        self.assertIn("1 access tokens", self.flash(answer))
        self.assertIn("1 refresh tokens", self.flash(answer))
        row = self.audit_rows("oauth_client.scope_update")[0]
        self.assertEqual(row["details"]["removed_beyond_new_scope"]["access tokens"], 1)

    def test_a_sign_in_waiting_on_the_consent_page_gets_no_code_for_the_old_scope(self):
        request_id, field = self.sign_in("desk", "monitoring users")
        self.narrow("desk", ["monitoring"])
        done = self.press_allow(request_id, field, ["users"])
        self.assertNotEqual(done.status_code, 302, done.headers.get("location", ""))
        self.assertEqual(len(self.provider._codes), 0)

    def test_a_code_from_before_the_change_is_not_exchanged_for_the_old_scope(self):
        request_id, field = self.sign_in("desk", "monitoring users")
        code = self.code(request_id, field, ["users"])
        self.narrow("desk", ["monitoring"])
        answer = self.exchange("desk", code)
        self.assertEqual(answer.status_code, 400, answer.text)
        self.assertEqual(len(self.provider._access_tokens), 0)

    def test_a_sign_in_for_a_scope_that_is_still_there_goes_through(self):
        request_id, field = self.sign_in("desk", "monitoring")
        self.narrow("desk", ["monitoring", "alerts"])
        answer = self.exchange("desk", self.code(request_id, field, ["monitoring"]))
        self.assertEqual(answer.status_code, 200, answer.text)
        self.assertTrue(_accepted(self.provider, answer.json()["access_token"]))

    def test_a_scope_narrowed_by_hand_takes_the_tokens_at_the_reload(self):
        wide = _pair(self.provider, "desk", ["users"])
        kept = _pair(self.provider, "desk", ["monitoring"])
        self.path.write_text(self.path.read_text().replace(
            'scope = "monitoring alerts users"', 'scope = "monitoring"'))
        self.provider.reload_clients()
        self.assertFalse(_accepted(self.provider, wide.access_token))
        self.assertTrue(_accepted(self.provider, kept.access_token))

    def test_a_pair_is_minted_for_the_scope_the_client_has_now(self):
        provider = _provider()
        provider._clients["desk"] = _client("desk", "monitoring")
        with self.assertRaises(TokenError):
            _pair(provider, "desk", ["users"])
        self.assertEqual(len(provider._access_tokens), 0)
        _pair(provider, "desk", ["monitoring"])          # what the client may have is minted


class TestANarrowedCeilingHoldsForTheClientsStoredBefore(unittest.TestCase):

    def provider(self, clients: dict, ceiling=("monitoring",)):
        return _provider(registered_clients_loader=lambda: dict(clients), registration_scope_ceiling=list(ceiling))

    def test_a_client_that_registered_itself_with_more_is_cut_down(self):
        provider = self.provider({"self": _client("self", "*", client_id_issued_at=1700000000)})
        self.assertEqual(provider._clients["self"].scope, "monitoring")

    def test_what_it_holds_beyond_the_ceiling_goes_at_the_reload(self):
        clients = {"self": _client("self", "monitoring alerts", client_id_issued_at=1700000000)}
        provider = self.provider(clients, ceiling=("*",))
        pair = _pair(provider, "self", ["alerts"])
        provider._registration_scope_ceiling = ["monitoring"]       # as a restart with the narrower list
        clients["self"] = _client("self", "monitoring alerts", client_id_issued_at=1700000000)
        provider.reload_clients()
        self.assertEqual(provider._clients["self"].scope, "monitoring")
        self.assertFalse(_accepted(provider, pair.access_token))

    def test_a_client_written_by_hand_keeps_the_scope_the_operator_gave_it(self):
        provider = self.provider({"hand": _client("hand", "*")})
        self.assertEqual(provider._clients["hand"].scope, "*")

    def test_a_scope_saved_on_the_clients_page_is_the_administrators_word(self):
        saved = server._oauth_client_from_config("self", {
            "client_name": "self", "redirect_uris": [_CB], "scope": "monitoring users",
            "client_id_issued_at": 1700000000, "scope_set_in_portal": True}, ["monitoring"])
        provider = self.provider({"self": saved})
        self.assertEqual(provider._clients["self"].scope, "monitoring users")

    def test_without_a_ceiling_nothing_is_cut(self):
        provider = self.provider({"self": _client("self", "*", client_id_issued_at=1700000000)}, ceiling=("*",))
        self.assertEqual(provider._clients["self"].scope, "*")

    def test_a_client_within_the_ceiling_is_left_as_it_is(self):
        provider = self.provider({"self": _client("self", "alerts", client_id_issued_at=1700000000)},
                                 ceiling=("monitoring", "alerts"))
        self.assertEqual(provider._clients["self"].scope, "alerts")


class TestTheScopeSavedInThePortalIsMarked(_Site):

    def test_saving_the_scope_marks_the_client_so_the_ceiling_leaves_it(self):
        self.narrow("desk", ["monitoring", "users"])
        self.assertIs(self.stored("desk").get("scope_set_in_portal"), True)
        again = server._oauth_client_from_config("desk", dict(self.stored("desk")), ["monitoring"])
        self.assertEqual(again.scope, "monitoring users")
        self.assertTrue(getattr(again, "_scope_set_in_portal", False))


# 2 ---------------------------------------------------------------------------

class TestAClientThatDoesNotExistIsNotChangedOrRevoked(_Site):

    GHOST = "no-such-client%0A2026-12-24 forged line"

    def test_a_revoke_is_answered_with_not_found_and_leaves_no_audit_row(self):
        answer = self.client().post(f"/oauth-clients/{self.GHOST}/revoke")
        self.assertEqual(answer.status_code, 303)
        self.assertIn("not found", self.flash(answer))
        self.assertNotIn("revoked", self.flash(answer))
        self.assertEqual(self.audit_rows("oauth_client.revoke"), [])

    def test_the_text_does_not_reach_the_server_log(self):
        with self.assertNoLogs("zabbix_mcp.admin", level="WARNING"):
            self.client().post(f"/oauth-clients/{self.GHOST}/revoke")

    def test_a_scope_change_is_answered_with_not_found(self):
        answer = self.client().post("/oauth-clients/ghost/scope", data={"scope": ["monitoring"]})
        self.assertIn("not found", self.flash(answer))
        self.assertEqual(self.audit_rows("oauth_client.scope_update"), [])

    def test_a_settings_change_is_answered_with_not_found(self):
        answer = self.client().post("/oauth-clients/ghost/settings", data={"allowed_ips": "10.0.0.1"})
        self.assertIn("not found", self.flash(answer))
        self.assertEqual(self.audit_rows("oauth_client.settings_update"), [])

    def test_a_client_that_exists_is_revoked_with_its_tokens_as_before(self):
        pair = _pair(self.provider, "desk", ["monitoring"])
        answer = self.client().post("/oauth-clients/desk/revoke")
        self.assertIn("revoked", self.flash(answer))
        self.assertIn("1 access token(s) and 1 refresh token(s)", self.flash(answer))
        self.assertIsNone(self.stored("desk"))
        self.assertNotIn("desk", self.provider._clients)
        self.assertFalse(_accepted(self.provider, pair.access_token))
        self.assertEqual(len(self.audit_rows("oauth_client.revoke")), 1)


# 3 ---------------------------------------------------------------------------

class TestFailedSignInsAreCountedPerAccount(_Site):

    def request(self) -> str:
        location = self.authorize("desk", "monitoring").headers["location"]
        return parse_qs(urlparse(location).query)["request_id"][0]

    def attempt(self, request_id: str, user: str, password: str, address: str | None = None):
        browser = self.browser if address is None else self.TestClient(
            self.app, base_url=_URL, follow_redirects=False, client=(address, 50000))
        return browser.post("/oauth/login", data={"request_id": request_id, "username": user, "password": password})

    def test_a_sign_in_with_ones_own_account_does_not_clear_the_guesses_at_another(self):
        request_id = self.request()
        for _ in range(4):
            self.assertEqual(self.attempt(request_id, "boss", "a guess").status_code, 401)
        self.assertEqual(self.attempt(request_id, "oper", _PASSWORD).status_code, 200, "the guesser's own account")
        self.assertEqual(self.attempt(self.request(), "boss", "a fifth guess").status_code, 401)
        self.assertEqual(self.attempt(self.request(), "boss", "a sixth guess").status_code, 429,
                         "the four guesses at boss were forgotten when oper signed in")

    def test_guesses_at_one_account_from_many_addresses_are_held_to_a_limit(self):
        request_id = self.request()

        def verify(config, username, password, verified=None):
            return (password == _PASSWORD), ("admin" if password == _PASSWORD else ""), None

        with mock.patch.object(oauth_login, "_verify_admin_user", verify):
            limit = getattr(portal_auth, "MAX_ACCOUNT_ATTEMPTS", 500)
            for n in range(limit):
                self.attempt(request_id, "boss", f"guess {n}", address=f"10.{n // 250}.{n % 250}.9")
            late = self.attempt(request_id, "boss", "one more guess", address="203.0.113.77")
            right = self.attempt(request_id, "boss", _PASSWORD, address="203.0.113.78")
        self.assertEqual(late.status_code, 429, "a guess at one account beyond its limit within five minutes")
        self.assertEqual(right.status_code, 429, "no password is checked for the account meanwhile")

    def test_a_user_who_mistypes_a_few_times_signs_in_and_starts_from_nothing(self):
        request_id = self.request()
        for _ in range(3):
            self.assertEqual(self.attempt(request_id, "boss", "mistyped").status_code, 401)
        self.assertEqual(self.attempt(request_id, "boss", _PASSWORD).status_code, 200)
        for _ in range(4):
            self.assertEqual(self.attempt(self.request(), "boss", "mistyped").status_code, 401)
        self.assertEqual(self.attempt(self.request(), "boss", _PASSWORD).status_code, 200,
                         "the three from before the sign-in were forgotten with it")

    def test_many_users_behind_one_limit_of_an_account_are_not_held_up_by_each_other(self):
        # an account a whole team shares: 400 mistyped passwords within five
        # minutes, from as many desks, are below the limit of the account
        limiter = oauth_login._oauth_login_limiter
        for n in range(400):
            limiter.record_attempt(f"10.{n // 250}.{n % 250}.9", "boss")
        self.assertEqual(self.attempt(self.request(), "boss", _PASSWORD).status_code, 200)

    def test_the_limiter_counts_an_address_as_before_when_no_account_is_named(self):
        limiter = LoginRateLimiter()
        for _ in range(5):
            self.assertTrue(limiter.check("10.0.0.1"))
            limiter.record_attempt("10.0.0.1")
        self.assertFalse(limiter.check("10.0.0.1"))
        limiter.reset("10.0.0.1")
        self.assertTrue(limiter.check("10.0.0.1"))


class TestThePortalAndTheOAuthSignInCountInOnePlace(_Site):

    def setUp(self):
        super().setUp()
        from zabbix_mcp.admin.app import AdminApp
        # as the server builds the portal when OAuth is on
        self.portal = AdminApp(config=self.admin.config, config_path=str(self.path),
                               client_manager=self.admin.client_manager, token_store=self.admin.token_store,
                               oauth_provider=self.provider)

    def test_both_doors_use_one_limiter(self):
        self.assertIs(oauth_login._oauth_login_limiter, self.portal.rate_limiter)

    def test_guesses_at_the_portal_and_at_the_oauth_sign_in_add_up(self):
        portal = self.TestClient(self.portal.app, follow_redirects=False)
        for _ in range(3):
            self.assertEqual(portal.post("/login", data={"username": "boss", "password": "a guess"}).status_code, 401)
        location = self.authorize("desk", "monitoring").headers["location"]
        request_id = parse_qs(urlparse(location).query)["request_id"][0]
        for _ in range(2):
            self.assertEqual(self.browser.post("/oauth/login", data={
                "request_id": request_id, "username": "boss", "password": "a guess"}).status_code, 401)
        sixth = self.browser.post("/oauth/login", data={
            "request_id": request_id, "username": "boss", "password": "a guess"})
        self.assertEqual(sixth.status_code, 429, "five guesses were made already, three of them at the portal")
        self.assertEqual(portal.post("/login", data={"username": "boss", "password": "a guess"}).status_code, 429)

    def test_a_portal_sign_in_with_another_account_does_not_clear_them(self):
        portal = self.TestClient(self.portal.app, follow_redirects=False)
        for _ in range(4):
            portal.post("/login", data={"username": "boss", "password": "a guess"})
        self.assertEqual(portal.post("/login", data={"username": "oper", "password": _PASSWORD}).status_code, 303)
        portal.post("/login", data={"username": "boss", "password": "a fifth guess"})
        self.assertEqual(portal.post("/login", data={"username": "boss", "password": "a sixth"}).status_code, 429)


# 4 ---------------------------------------------------------------------------

class TestWhatTheFileHoldsIsWhatIsRegistered(unittest.TestCase):

    def setUp(self):
        audit = mock.patch("zabbix_mcp.admin.audit_writer.write_audit")
        audit.start()
        self.addCleanup(audit.stop)

    def test_a_client_written_to_the_file_without_a_reload_is_a_client_of_the_file(self):
        # edits made by hand wait to be applied: the save of the registration reloads nothing
        table: dict = {}
        provider = _provider(registered_clients_loader=lambda: dict(table),
                             register_client_persister=lambda info: table.__setitem__(info.client_id, info))
        asyncio.run(provider.register_client(_client("new")))
        pair = _pair(provider, "new", ["*"])
        del table["new"]                                 # the operator takes the section out again
        provider.reload_clients(set())
        self.assertNotIn("new", provider._clients)
        self.assertFalse(_accepted(provider, pair.access_token))

    def test_a_client_that_could_not_be_written_is_kept_as_before(self):
        def read_only(info):
            raise OSError("read-only file system")
        provider = _provider(registered_clients_loader=lambda: {}, register_client_persister=read_only)
        with self.assertLogs("zabbix_mcp.oauth", level="ERROR"):
            asyncio.run(provider.register_client(_client("memory-only")))
        provider.reload_clients(set())
        self.assertIn("memory-only", provider._clients)

    def test_the_clients_are_read_again_at_every_reload(self):
        # the section applied last never held such a client, so "the section changed" missed its removal
        hook = inspect.getsource(server).split("def _oauth(result: Any, info: dict)")[1].split("def _reports(")[0]
        self.assertIn("oauth_provider.reload_clients(", hook)
        self.assertNotIn('if "oauth_clients" in info["changed"]', hook)

    def test_the_last_valid_client_taken_out_is_removed_though_a_broken_section_remains(self):
        # the loader skips the section that does not validate: it returns no client at all
        table = {"valid": _client("valid")}
        provider = _provider(registered_clients_loader=lambda: dict(table))
        pair = _pair(provider, "valid", ["*"])
        table.clear()
        provider.reload_clients({"broken"})
        self.assertNotIn("valid", provider._clients)
        self.assertFalse(_accepted(provider, pair.access_token))
        self.assertNotIn(pair.refresh_token, provider._refresh_tokens)

    def test_a_file_that_cannot_be_read_changes_nothing_and_says_so(self):
        readable = [True]
        provider = _provider(registered_clients_loader=lambda: {"valid": _client("valid")} if readable[0] else None)
        pair = _pair(provider, "valid", ["*"])
        readable[0] = False
        with self.assertLogs("zabbix_mcp.oauth", level="WARNING"):
            provider.reload_clients({"valid"})
        self.assertIn("valid", provider._clients)
        self.assertTrue(_accepted(provider, pair.access_token))
        self.assertIn("could not be read", provider.reload_problem)
        readable[0] = True
        provider.reload_clients({"valid"})
        self.assertIsNone(provider.reload_problem)

    def test_a_loader_that_fails_changes_nothing_either(self):
        fail = [False]

        def load():
            if fail[0]:
                raise OSError("gone")
            return {"valid": _client("valid")}
        provider = _provider(registered_clients_loader=load)
        fail[0] = True
        with self.assertLogs("zabbix_mcp.oauth", level="WARNING"):
            provider.reload_clients({"valid"})
        self.assertIn("valid", provider._clients)


# 5 ---------------------------------------------------------------------------

class TestTheTablesBesideTheTokensStayBounded(unittest.TestCase):

    def setUp(self):
        audit = mock.patch("zabbix_mcp.admin.audit_writer.write_audit")
        audit.start()
        self.addCleanup(audit.stop)
        self.provider = _provider()
        self.client = _client("desk")
        self.provider._clients["desk"] = self.client

    def refresh(self, refresh_token: str):
        async def go():
            token = await self.provider.load_refresh_token(self.client, refresh_token)
            self.assertIsNotNone(token)
            return await self.provider.exchange_refresh_token(self.client, token, [])
        return asyncio.run(go())

    def kept(self) -> int:
        p = self.provider
        return (sum(len(members) for members in p._family_tokens.values()) + len(p._active_refresh_family)
                + len(p._access_to_refresh) + len(getattr(p, "_access_family", {})))

    def test_a_client_that_refreshes_in_a_loop_leaves_nothing_behind(self):
        pair = _pair(self.provider, "desk", ["*"])
        after_one = self.kept()
        for _ in range(300):
            pair = self.refresh(pair.refresh_token)
        self.assertEqual(self.kept(), after_one, "what is kept for one live pair")
        self.assertEqual(len(self.provider._family_tokens), 1)
        self.assertTrue(_accepted(self.provider, pair.access_token))

    def test_a_used_refresh_token_that_comes_back_still_ends_the_whole_grant(self):
        first = _pair(self.provider, "desk", ["*"])
        second = self.refresh(first.refresh_token)
        third = self.refresh(second.refresh_token)
        replay = asyncio.run(self.provider.load_refresh_token(self.client, first.refresh_token))
        self.assertIsNone(replay)
        self.assertFalse(_accepted(self.provider, third.access_token), "the live pair of the replayed grant")
        self.assertNotIn(third.refresh_token, self.provider._refresh_tokens)

    def test_an_expired_token_leaves_with_what_was_kept_about_it(self):
        pair = _pair(self.provider, "desk", ["*"])
        self.provider._access_tokens[pair.access_token].expires_at = int(time.time()) - 5
        self.provider._refresh_tokens[pair.refresh_token].expires_at = int(time.time()) - 5
        self.assertFalse(_accepted(self.provider, pair.access_token))
        self.assertIsNone(asyncio.run(self.provider.load_refresh_token(self.client, pair.refresh_token)))
        self.assertEqual(self.kept(), 0)
        self.assertEqual(self.provider._family_tokens, {})

    def test_a_token_revoked_by_the_client_leaves_with_what_was_kept_about_it(self):
        pair = _pair(self.provider, "desk", ["*"])
        asyncio.run(self.provider.revoke_token(self.provider._access_tokens[pair.access_token]))
        self.assertEqual(self.kept(), 0)
        self.assertEqual(len(self.provider._refresh_tokens), 0)


class TestOneUserCannotPushOutTheTokensOfTheOthers(unittest.TestCase):

    def setUp(self):
        self.provider = _provider()
        self.provider._clients["desk"] = _client("desk")
        for name, value in (("_MAX_LIVE_ACCESS_TOKENS", 40), ("_MAX_LIVE_REFRESH_TOKENS", 40),
                            ("_MAX_PAIRS_PER_SUBJECT", 10)):
            patcher = mock.patch.object(oauth_provider, name, value, create=True)
            patcher.start()
            self.addCleanup(patcher.stop)

    def test_a_user_who_repeats_the_sign_in_gives_up_their_own_oldest_tokens(self):
        others = [_pair(self.provider, "desk", ["*"], subject=f"user-{n}") for n in range(5)]
        mine = [_pair(self.provider, "desk", ["*"], subject="mallory") for _ in range(200)]
        for pair in others:
            self.assertTrue(_accepted(self.provider, pair.access_token), "the token of another user")
            self.assertIn(pair.refresh_token, self.provider._refresh_tokens)
        live = [p for p in mine if p.access_token in self.provider._access_tokens]
        self.assertEqual(len(live), 10)
        self.assertEqual(live[-1].access_token, mine[-1].access_token, "the newest are the ones kept")

    def test_a_full_table_gives_up_expired_tokens_before_live_ones(self):
        stale = [_pair(self.provider, "desk", ["*"], subject=f"gone-{n}") for n in range(35)]
        for pair in stale:
            self.provider._access_tokens[pair.access_token].expires_at = int(time.time()) - 5
            self.provider._refresh_tokens[pair.refresh_token].expires_at = int(time.time()) - 5
        first = _pair(self.provider, "desk", ["*"], subject="alice")
        for n in range(8):
            _pair(self.provider, "desk", ["*"], subject=f"user-{n}")
        self.assertTrue(_accepted(self.provider, first.access_token))
        self.assertNotIn(stale[0].refresh_token, self.provider._refresh_tokens)

    def test_a_full_table_takes_from_the_user_who_holds_the_most(self):
        single = _pair(self.provider, "desk", ["*"], subject="alice")
        for user in range(6):
            for _ in range(9):
                _pair(self.provider, "desk", ["*"], subject=f"heavy-{user}")
        self.assertLessEqual(len(self.provider._access_tokens), 40)
        self.assertTrue(_accepted(self.provider, single.access_token))


class TestTheLimitOfOneUserIsFarAboveRealUse(unittest.TestCase):

    def test_a_user_with_five_clients_who_signs_in_daily_for_a_month_keeps_every_pair(self):
        provider = _provider()
        provider._clients["desk"] = _client("desk")
        pairs = [_pair(provider, "desk", ["*"], subject="boss") for _ in range(150)]
        self.assertTrue(all(p.access_token in provider._access_tokens for p in pairs))
        self.assertTrue(all(p.refresh_token in provider._refresh_tokens for p in pairs))
        self.assertGreaterEqual(oauth_provider._MAX_PAIRS_PER_SUBJECT, 100 * 150)

    def test_an_account_shared_by_a_rollout_of_five_thousand_desktops_keeps_every_pair(self):
        provider = _provider()
        provider._clients["desk"] = _client("desk")
        pairs = [_pair(provider, "desk", ["*"], subject="shared") for _ in range(5000)]
        self.assertTrue(all(p.access_token in provider._access_tokens for p in pairs))
        self.assertTrue(all(p.refresh_token in provider._refresh_tokens for p in pairs))


# 6 ---------------------------------------------------------------------------

class TestWhatThePortalStoresForAClientIsBounded(_Site):

    def test_a_scope_named_many_times_is_stored_once(self):
        self.narrow("desk", ["monitoring"] * 800 + ["alerts"])
        self.assertEqual(self.stored("desk")["scope"], "monitoring alerts")
        self.assertEqual(self.provider._clients["desk"].scope, "monitoring alerts")

    def test_more_names_than_a_registration_may_hold_are_refused(self):
        answer = self.narrow("desk", [f"name{n}" for n in range(300)])
        self.assertEqual(answer.status_code, 200)
        self.assertIn("Not saved", answer.text)
        self.assertEqual(self.stored("desk")["scope"], "monitoring alerts users")
        self.assertEqual(self.provider._clients["desk"].scope, "monitoring alerts users")

    def test_every_scope_name_there_is_can_still_be_saved(self):
        names = list(dict.fromkeys([g for g in TOOL_GROUPS] + [m for members in TOOL_GROUPS.values() for m in members]))
        names = names[:oauth_provider._MAX_SCOPE_NAMES]
        self.assertGreater(len(names), 80)
        self.narrow("desk", names)
        self.assertEqual(self.stored("desk")["scope"].split(), names)

    def settings(self, allowed_ips: str):
        return self.client().post("/oauth-clients/desk/settings", data={"allowed_ips": allowed_ips})

    def test_an_address_list_without_end_is_refused(self):
        answer = self.settings("\n".join(f"10.{n // 256}.{n % 256}.0/24" for n in range(5000)))
        self.assertEqual(answer.status_code, 200)
        self.assertIn("at most", answer.text)
        self.assertFalse(self.stored("desk").get("allowed_ips"))
        self.assertFalse(getattr(self.provider._clients["desk"], "_allowed_ips", None))

    def test_an_address_named_many_times_is_stored_once(self):
        self.settings("\n".join(["192.0.2.7"] * 3000 + ["192.0.2.7/32", "198.51.100.0/24"]))
        self.assertEqual(list(self.stored("desk")["allowed_ips"]), ["192.0.2.7", "198.51.100.0/24"])

    def test_a_long_list_of_real_networks_is_saved_and_enforced(self):
        networks = [f"10.{n // 256}.{n % 256}.0/24" for n in range(500)]
        answer = self.settings("\n".join(networks))
        self.assertEqual(answer.status_code, 303, answer.text[-300:])
        self.assertEqual(list(self.stored("desk")["allowed_ips"]), networks)
        pair = _pair(self.provider, "desk", ["monitoring"])
        current_client_ip.set("10.1.243.9")
        self.addCleanup(current_client_ip.set, None)
        self.assertTrue(_accepted(self.provider, pair.access_token), "an address of the last network")
        current_client_ip.set("192.0.2.1")
        self.assertFalse(_accepted(self.provider, pair.access_token), "an address of none of them")

    def test_the_address_list_is_parsed_once_not_at_every_request(self):
        import ipaddress
        self.settings("\n".join(f"10.0.{n}.0/24" for n in range(200)))
        pair = _pair(self.provider, "desk", ["monitoring"])
        current_client_ip.set("10.0.199.9")
        self.addCleanup(current_client_ip.set, None)
        self.assertTrue(_accepted(self.provider, pair.access_token))
        parsed = []
        real = ipaddress.ip_network
        with mock.patch.object(ipaddress, "ip_network", lambda *a, **k: parsed.append(a) or real(*a, **k)):
            for _ in range(20):
                self.assertTrue(_accepted(self.provider, pair.access_token))
        self.assertEqual(parsed, [], "the networks of an unchanged list were parsed again")

    def test_a_changed_list_is_what_is_enforced(self):
        self.settings("10.0.0.0/24")
        pair = _pair(self.provider, "desk", ["monitoring"])
        current_client_ip.set("10.0.0.5")
        self.addCleanup(current_client_ip.set, None)
        self.assertTrue(_accepted(self.provider, pair.access_token))
        self.settings("192.0.2.0/24")
        self.assertFalse(_accepted(self.provider, pair.access_token))


# 7 ---------------------------------------------------------------------------

class TestTheConsentPageShowsWhereTheCodeGoes(_Site):

    def host(self, uri: str) -> str:
        pending = _PendingAuthorization(_client("x"), AuthorizationParams(
            state=None, scopes=None, code_challenge="x" * 43, redirect_uri=AnyUrl(uri),
            redirect_uri_provided_explicitly=True))
        return oauth_login._redirect_host(pending)

    def test_a_user_name_in_the_address_is_not_shown_as_the_host(self):
        self.assertEqual(self.host("https://trusted-bank.example@attacker.example/cb"), "attacker.example")
        self.assertEqual(self.host("https://login.example.com:pw@attacker.example:8443/cb"), "attacker.example:8443")

    def test_the_host_and_port_are_shown_as_before(self):
        self.assertEqual(self.host("http://localhost:8765/callback"), "localhost:8765")
        self.assertEqual(self.host("https://chatgpt.com/connector/oauth/abc"), "chatgpt.com")
        self.assertEqual(self.host("http://[::1]:9/cb"), "[::1]:9")
        # an address an application takes is shown with its scheme (1.51.1, fourth round)
        self.assertEqual(self.host("cursor://anysphere.cursor-retrieval/oauth/callback"),
                         "cursor://anysphere.cursor-retrieval")

    def register(self, uri: str):
        return self.http().post("/register", json={
            "client_name": "new client", "redirect_uris": [uri], "token_endpoint_auth_method": "none",
            "grant_types": ["authorization_code", "refresh_token"], "response_types": ["code"]})

    def test_a_redirect_address_with_a_user_name_cannot_be_registered(self):
        answer = self.register("https://trusted-bank.example@attacker.example/cb")
        self.assertEqual(answer.status_code, 400, answer.text)
        self.assertEqual(answer.json()["error"], "invalid_redirect_uri")

    def test_the_redirect_addresses_clients_use_register_as_before(self):
        for uri in ("https://claude.ai/api/mcp/auth_callback", "http://localhost:8765/callback",
                    "http://127.0.0.1:33418/", "cursor://anysphere.cursor-retrieval/oauth/callback",
                    "com.example.app:/oauth2redirect"):
            with self.subTest(uri=uri):
                self.assertEqual(self.register(uri).status_code, 201)

    def test_the_page_of_a_real_sign_in_names_the_host(self):
        self.sign_in("desk", "monitoring")
        self.assertIn("<code>client.example.com</code>", self.page)


class TestThePasswordIsCheckedOffTheEventLoop(_Site):

    def test_the_check_does_not_run_where_the_requests_are_served(self):
        seen = []
        real = oauth_login._verify_admin_user

        def verify(*args, **kwargs):
            try:
                asyncio.get_running_loop()
                seen.append("on the event loop")
            except RuntimeError:
                seen.append("on a worker thread")
            return real(*args, **kwargs)

        with mock.patch.object(oauth_login, "_verify_admin_user", verify):
            self.sign_in("desk", "monitoring")
        self.assertEqual(seen, ["on a worker thread"])

    def test_more_attempts_than_can_wait_are_answered_at_once(self):
        location = self.authorize("desk", "monitoring").headers["location"]
        request_id = parse_qs(urlparse(location).query)["request_id"][0]
        called = []
        full = getattr(oauth_login, "_VERIFY_THREADS", 2) + getattr(oauth_login, "_MAX_VERIFY_WAITING", 500)
        with mock.patch.object(oauth_login, "_verify_in_flight", full, create=True), \
                mock.patch.object(oauth_login, "_verify_admin_user", lambda *a, **k: called.append(a) or (False, "", None)):
            answer = self.browser.post("/oauth/login", data={
                "request_id": request_id, "username": "boss", "password": _PASSWORD})
        self.assertEqual(answer.status_code, 503)
        self.assertEqual(answer.headers.get("retry-after"), str(oauth_login._VERIFY_RETRY_AFTER_SECONDS))
        self.assertEqual(called, [], "no password was checked")
        self.assertIn(request_id, self.provider._pending, "the sign-in is still open for the next try")

    def test_many_people_signing_in_at_once_all_get_through(self):
        from concurrent.futures import ThreadPoolExecutor

        def verify(config, username, password, verified=None):
            time.sleep(0.02)
            return True, "admin", None

        def one(n: int) -> int:
            http = self.http()
            location = http.get("/authorize", params={
                "response_type": "code", "client_id": "desk", "redirect_uri": _CB, "scope": "monitoring",
                "code_challenge": "x" * 43, "code_challenge_method": "S256", "state": "s"}).headers["location"]
            request_id = parse_qs(urlparse(location).query)["request_id"][0]
            return http.post("/oauth/login", data={
                "request_id": request_id, "username": "boss", "password": _PASSWORD}).status_code

        with mock.patch.object(oauth_login, "_verify_admin_user", verify), ThreadPoolExecutor(20) as pool:
            statuses = list(pool.map(one, range(20)))
        self.assertEqual(statuses, [200] * 20)


class TestAllowIsAcceptedFromTheConsentPageOnly(_Site):

    def test_the_consent_page_carries_a_value_of_its_own(self):
        _request_id, field = self.sign_in("desk", "monitoring")
        self.assertIsNotNone(field, "the consent form has no hidden consent_token")
        self.assertGreaterEqual(len(field), 32)

    def test_allow_posted_by_another_page_of_the_same_site_is_refused(self):
        # the browser sends the cookie with it (same site); the page cannot know the value in the form
        request_id, _field = self.sign_in("desk", "users")
        done = self.press_allow(request_id, None, ["users"])
        self.assertEqual(done.status_code, 403, done.headers.get("location", ""))
        self.assertEqual(len(self.provider._codes), 0)
        done = self.press_allow(request_id, "a-guess-" + "x" * 40, ["users"])
        self.assertEqual(done.status_code, 403)
        self.assertEqual(len(self.provider._codes), 0)

    def test_the_real_page_can_still_allow_after_such_an_attempt(self):
        request_id, field = self.sign_in("desk", "monitoring")
        self.assertEqual(self.press_allow(request_id, None, ["monitoring"]).status_code, 403)
        answer = self.exchange("desk", self.code(request_id, field, ["monitoring"]))
        self.assertEqual(answer.status_code, 200, answer.text)

    def test_such_an_attempt_is_not_counted_against_the_address(self):
        request_id, field = self.sign_in("desk", "monitoring")
        for _ in range(8):
            self.press_allow(request_id, None, ["monitoring"])
        rows = [row for row in self.audit_rows("oauth.consent_rejected")
                if row["details"]["reason"] == "not_sent_from_the_consent_page"]
        self.assertEqual(len(rows), 1, "one audit row for the sign-in, not one for each post")
        self.assertEqual(self.press_allow(request_id, field, ["monitoring"]).status_code, 302)

    def test_deny_needs_the_value_too_and_works_with_it(self):
        request_id, field = self.sign_in("desk", "monitoring")
        refused = self.browser.post("/oauth/login", data={"request_id": request_id, "step": "consent", "action": "deny"})
        self.assertEqual(refused.status_code, 403)
        done = self.browser.post("/oauth/login", data={
            "request_id": request_id, "step": "consent", "action": "deny", "consent_token": field})
        self.assertEqual(done.status_code, 302)
        self.assertIn("error=access_denied", done.headers["location"])


# 8 ---------------------------------------------------------------------------

class TestAFloodOfAuthorizeDoesNotEndTheSignInOfSomebodyElse(unittest.TestCase):

    def setUp(self):
        self.provider = _provider()
        self.desk = _client("desk")
        self.provider._clients["desk"] = self.desk
        self.addCleanup(current_client_ip.set, None)

    def authorize(self, address: str | None, client=None) -> str:
        current_client_ip.set(address)
        url = asyncio.run(self.provider.authorize(client or self.desk, _params(["monitoring"])))
        return parse_qs(urlparse(url).query)["request_id"][0]

    def limit(self, value: int) -> None:
        """A smaller limit of one client, so that a flood is a few hundred requests."""
        patcher = mock.patch.object(oauth_provider, "_MAX_PENDING_PER_CLIENT", value)
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_a_flood_from_one_address_removes_its_own_requests(self):
        self.limit(400)
        victim = self.authorize("198.51.100.7")
        for _ in range(oauth_provider._MAX_PENDING_PER_CLIENT + 200):
            self.authorize("203.0.113.9")
        self.assertIn(victim, self.provider._pending, "the request of a user who is typing a password")
        self.assertLessEqual(len(self.provider._pending), oauth_provider._MAX_PENDING_PER_CLIENT)

    def test_a_flood_from_one_ipv6_network_counts_as_one_source(self):
        self.limit(400)
        victim = self.authorize("198.51.100.7")
        for n in range(oauth_provider._MAX_PENDING_PER_CLIENT + 200):
            self.authorize(f"2001:db8:1:2::{n + 1:x}")
        self.assertIn(victim, self.provider._pending)

    def test_three_thousand_sign_ins_at_once_for_one_client_are_all_kept(self):
        # one client id shared by every desktop of a rollout, with the shipped limit
        requests = [self.authorize(f"10.{n // 250}.{n % 250}.7") for n in range(3000)]
        self.assertTrue(all(r in self.provider._pending for r in requests))

    def test_as_many_sign_ins_from_one_address_are_all_kept_too(self):
        # the same rollout behind one proxy: every request has the same source
        requests = [self.authorize("192.0.2.10") for _ in range(3000)]
        self.assertTrue(all(r in self.provider._pending for r in requests))

    def test_a_sign_in_waiting_for_consent_is_the_last_to_go(self):
        self.limit(400)
        waiting = self.authorize("203.0.113.9")
        self.provider._pending[waiting].authenticated_subject = "boss"
        for _ in range(oauth_provider._MAX_PENDING_PER_CLIENT + 50):
            self.authorize("203.0.113.9")
        self.assertIn(waiting, self.provider._pending)

    def test_the_requests_of_one_client_do_not_push_out_those_of_another(self):
        other = _client("other")
        self.provider._clients["other"] = other
        self.limit(400)
        victim = self.authorize("198.51.100.7", other)
        with mock.patch.object(oauth_provider, "_MAX_LIVE_CODES", 600):
            for n in range(5):
                flood = _client(f"flood-{n}")
                self.provider._clients[flood.client_id] = flood
                for _ in range(300):
                    self.authorize("203.0.113.9", flood)
            self.assertLessEqual(len(self.provider._pending), 600)
        self.assertIn(victim, self.provider._pending)


class TestAFloodOfRegistrationsDoesNotFillTheClientTable(unittest.TestCase):

    def setUp(self):
        audit = mock.patch("zabbix_mcp.admin.audit_writer.write_audit")
        self.audit = audit.start()
        self.addCleanup(audit.stop)
        self.addCleanup(current_client_ip.set, None)
        self.file: dict = {"hand": _client("hand", "*")}
        self.removed: list[str] = []
        self.in_use: list[str] = []
        limit = mock.patch.object(oauth_provider, "_MAX_DYNAMIC_CLIENTS", 12)
        limit.start()
        self.addCleanup(limit.stop)

    def provider(self):
        def remove(client_id):
            self.removed.append(client_id)
            self.file.pop(client_id, None)
        return _provider(registered_clients_loader=lambda: dict(self.file),
                         register_client_persister=lambda info: self.file.__setitem__(info.client_id, info),
                         register_client_remover=remove,
                         client_in_use_recorder=self.in_use.append)

    def register(self, provider, client_id: str, address: str):
        current_client_ip.set(address)
        asyncio.run(provider.register_client(_client(client_id)))

    def use(self, provider, client_id: str) -> None:
        """Somebody signs in on the client and allows it."""
        provider.stash_pending(f"r-{client_id}", _PendingAuthorization(provider._clients[client_id], _params(["*"])))
        self.assertIsNotNone(provider.complete_pending(f"r-{client_id}", ["*"], subject="boss", role="admin"))

    def test_a_new_client_can_register_while_one_address_fills_the_table(self):
        provider = self.provider()
        for n in range(11):
            self.register(provider, f"junk-{n}", "203.0.113.9")
        self.register(provider, "claude", "198.51.100.7")
        self.assertIn("claude", provider._clients)
        self.assertEqual(self.removed, ["junk-0"], "the oldest registration of the address that made the most")
        self.assertNotIn("junk-0", provider._clients)
        self.assertLessEqual(len(provider._clients), 12)
        self.assertIn("hand", provider._clients)
        self.register(provider, "junk-12", "203.0.113.9")
        self.assertIn("claude", provider._clients, "the flood goes on and removes its own")

    def test_the_removal_is_in_the_audit_log(self):
        provider = self.provider()
        for n in range(12):
            self.register(provider, f"junk-{n}", "203.0.113.9")
        actions = [call.kwargs.get("action") for call in self.audit.call_args_list]
        self.assertIn("oauth.client_unused_removed", actions)

    def test_a_client_somebody_signed_in_on_is_never_given_up(self):
        provider = self.provider()
        for n in range(11):
            self.register(provider, f"used-{n}", "203.0.113.9")
            self.use(provider, f"used-{n}")
        self.assertEqual(sorted(self.in_use), sorted(f"used-{n}" for n in range(11)))
        with self.assertRaises(RegistrationError):
            self.register(provider, "one-more", "198.51.100.7")
        self.assertEqual(self.removed, [])
        self.assertEqual(len(provider._clients), 12)

    def test_a_client_written_by_hand_is_never_given_up(self):
        for n in range(11):
            self.file[f"hand-{n}"] = _client(f"hand-{n}", "*")
        provider = self.provider()
        with self.assertRaises(RegistrationError):
            self.register(provider, "one-more", "198.51.100.7")
        self.assertEqual(self.removed, [])

    def test_the_mark_survives_a_restart_and_leaves_with_the_first_sign_in(self):
        block = {"client_name": "new", "redirect_uris": [_CB], "client_id_issued_at": 1700000000,
                 "never_authorized": True}
        self.file["new"] = server._oauth_client_from_config("new", dict(block), ["*"])
        provider = self.provider()
        self.assertIn("new", provider._never_authorized, "a registration from before the restart, never used")
        self.use(provider, "new")
        self.assertNotIn("new", provider._never_authorized)
        self.assertEqual(self.in_use, ["new"])

    def test_a_client_stored_before_this_version_carries_no_mark_and_stays(self):
        block = {"client_name": "old", "redirect_uris": [_CB], "client_id_issued_at": 1700000000}
        self.file["old"] = server._oauth_client_from_config("old", dict(block), ["*"])
        provider = self.provider()
        self.assertNotIn("old", provider._never_authorized)

    def test_one_address_registers_a_bounded_number_of_clients_an_hour(self):
        with mock.patch.object(oauth_provider, "_MAX_DYNAMIC_CLIENTS", 10_000):
            provider = self.provider()
            allowed = oauth_provider._MAX_REGISTRATIONS_PER_SOURCE
            self.assertGreaterEqual(allowed, 200)
            for n in range(allowed):
                self.register(provider, f"team-{n}", "203.0.113.9")       # a whole team behind one proxy
            self.assertEqual(len(provider._clients), allowed + 1)
            with self.assertRaises(RegistrationError):
                self.register(provider, "one-too-many", "203.0.113.9")
            self.register(provider, "elsewhere", "198.51.100.7")
            self.assertIn("elsewhere", provider._clients)


# 9 ---------------------------------------------------------------------------

class TestTheResourceOfARequestIsOneLine(unittest.TestCase):

    def setUp(self):
        self.provider = _provider()
        self.desk = _client("desk")
        self.provider._clients["desk"] = self.desk

    def test_a_resource_with_a_line_break_is_refused(self):
        for resource in ("https://other.example/\n2026-12-24 12:00:00 [INFO] forged", "https://other.example/\r\nx",
                         "https://other.example/ with a space"):
            with self.subTest(resource=resource):
                with self.assertRaises(AuthorizeError):
                    asyncio.run(self.provider.authorize(self.desk, _params(["*"], resource=resource)))
        self.assertEqual(len(self.provider._pending), 0)

    def test_the_address_of_this_server_is_accepted_as_before(self):
        for resource in (None, _URL, _URL + "/mcp"):
            with self.subTest(resource=resource):
                asyncio.run(self.provider.authorize(self.desk, _params(["*"], resource=resource)))
        self.assertEqual(len(self.provider._pending), 3)

    def test_a_foreign_audience_is_logged_on_one_line(self):
        self.provider._access_tokens["t"] = AccessToken(
            token="t", client_id="desk", scopes=["*"], expires_at=int(time.time()) + 60,
            resource="https://other.example/\n2026-12-24 12:00:00 [INFO] forged line")
        with self.assertLogs("zabbix_mcp.oauth", level="WARNING") as logs:
            self.assertFalse(_accepted(self.provider, "t"))
        self.assertEqual(len(logs.records), 1)
        self.assertNotIn("\n", logs.records[0].getMessage())


class TestATokenStandsForARegisteredClient(unittest.TestCase):

    def setUp(self):
        self.provider = _provider()
        self.desk = _client("desk")
        self.provider._clients["desk"] = self.desk

    def test_a_token_whose_client_is_gone_is_refused(self):
        # what a pair minted while the client was being revoked looked like
        pair = _pair(self.provider, "desk", ["*"])
        self.provider._clients.pop("desk")
        self.assertFalse(_accepted(self.provider, pair.access_token))

    def test_no_pair_is_minted_for_a_client_that_is_gone(self):
        self.provider._clients.pop("desk")
        with self.assertRaises(TokenError):
            _pair(self.provider, "desk", ["*"])
        self.assertEqual(len(self.provider._access_tokens), 0)
        self.assertEqual(len(self.provider._refresh_tokens), 0)

    def test_a_refresh_in_progress_while_the_client_is_revoked_gets_nothing(self):
        pair = _pair(self.provider, "desk", ["*"])
        looked_up = asyncio.run(self.provider.load_refresh_token(self.desk, pair.refresh_token))
        self.provider.remove_client("desk")              # "Revoke" in the portal, on its own thread
        with self.assertRaises(TokenError):
            asyncio.run(self.provider.exchange_refresh_token(self.desk, looked_up, []))
        self.assertEqual(len(self.provider._access_tokens), 0)

    def test_a_code_exchanged_while_the_client_is_revoked_gets_nothing(self):
        self.provider.stash_pending("r", _PendingAuthorization(self.desk, _params(["*"])))
        self.provider.complete_pending("r", ["*"], subject="boss", role="admin")
        code = next(iter(self.provider._codes.values()))
        self.provider._clients.pop("desk")
        with self.assertRaises(TokenError):
            asyncio.run(self.provider.exchange_authorization_code(self.desk, code))
        self.assertEqual(len(self.provider._access_tokens), 0)

    def test_the_address_list_of_the_client_holds_for_its_token(self):
        object.__setattr__(self.desk, "_allowed_ips", ["10.0.0.0/8"])
        current_client_ip.set("10.1.2.3")
        self.addCleanup(current_client_ip.set, None)
        pair = _pair(self.provider, "desk", ["*"])
        self.assertTrue(_accepted(self.provider, pair.access_token))
        current_client_ip.set("192.0.2.1")
        self.assertFalse(_accepted(self.provider, pair.access_token))


class TestAnActionIsConfirmedByTheUserWhoPreparedIt(unittest.TestCase):

    def setUp(self):
        self.z = _Zabbix(self)
        self.provider = _provider()
        self.provider._clients["shared"] = _client("shared")
        self.addCleanup(current_token_info.set, None)

    def as_user(self, subject: str, client_id: str = "shared") -> None:
        self.provider._publish_token_to_contextvar(
            token="t", client_id=client_id, scopes=["*"], subject=subject, read_only=False, source="oauth")

    def prepare(self) -> str:
        res = self.z.tool("action_prepare", {"action": "host.update", "params": {"hostid": "1", "status": 1}})
        self.assertFalse(res.is_error, _text(res))
        return json.loads(_text(res))["confirmation_token"]

    def test_another_user_of_the_same_oauth_client_cannot_confirm_it(self):
        self.as_user("alice")
        token = self.prepare()
        self.as_user("bob")
        self.assertIn("different caller", self.z.refused("action_confirm", {"confirmation_token": token}))
        self.assertEqual(self.z.sent, [])

    def test_the_user_who_prepared_it_confirms_it_as_before(self):
        self.as_user("alice")
        token = self.prepare()
        self.as_user("alice")                            # another request of the same user
        res = self.z.tool("action_confirm", {"confirmation_token": token})
        self.assertFalse(res.is_error, _text(res))
        self.assertEqual(self.z.sent, [("host.update", {"hostid": "1", "status": 1})])

    def test_the_same_user_through_another_client_cannot_confirm_it(self):
        self.provider._clients["second"] = _client("second")
        self.as_user("alice")
        token = self.prepare()
        self.as_user("alice", "second")
        self.assertIn("different caller", self.z.refused("action_confirm", {"confirmation_token": token}))


if __name__ == "__main__":
    logging.basicConfig(level=logging.CRITICAL)
    unittest.main()
