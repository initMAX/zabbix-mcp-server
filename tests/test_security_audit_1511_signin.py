"""Sign-in hardening for v1.51.1.

1. An OAuth login is bound to the password it was made with. The fingerprint
   of the verified password hash is taken at the credential step, checked
   again at consent and at the code exchange, and carried by the tokens. A
   password changed while a login waits on the consent page, or while a code
   is held, ends that login. Before, the fingerprint was read when the tokens
   were made, so they were stamped with the new password.
2. Only a POST is a form submission. Starlette adds HEAD to every route that
   lists GET; a HEAD with a body was parsed as a form by the portal login, by
   the portal's form pages and by the OAuth sign-in, past the body limit, the
   CSRF check and the POST rate limit, which all looked at the method name.
   The body limits of both ports now hold for every method.
3. A scope named many times on /authorize is kept once, so the
   oauth.consent_granted audit row stays small.
4. A pending /authorize request has a bounded state, resource and
   code_challenge, expired ones are removed when the next one arrives, and
   one client cannot push the logins of another out of the table.

In process: the SDK's auth routes and the server's own login and consent
handler, and the portal through its whole middleware chain.
"""

from __future__ import annotations

import asyncio
import json
import os
import sys
import time
import unittest
from unittest import mock
from urllib.parse import parse_qs, urlparse

sys.path.insert(0, os.path.dirname(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from test_oauth_scope_ceiling import _CB, _Flow, _URL  # noqa: E402
from test_portal_forms_1461 import _Case  # noqa: E402
from test_reload_e2e import _password_hash  # noqa: E402

from mcp.server.auth.provider import AuthorizationParams, AuthorizeError  # noqa: E402
from mcp.shared.auth import OAuthClientInformationFull  # noqa: E402
from pydantic import AnyUrl  # noqa: E402

from zabbix_mcp import oauth_provider, server  # noqa: E402
from zabbix_mcp.admin.auth import current_password_fingerprint, user_still_valid  # noqa: E402
from zabbix_mcp.oauth_provider import ZmcpOAuthProvider, _PendingAuthorization  # noqa: E402
from zabbix_mcp.token_store import TokenStore  # noqa: E402

_PASSWORD = "Portal-forms-147!"


class _BoundFlow(_Flow):
    """The flow with the provider checking users against config.toml, as server.py wires it."""

    default_scopes = None

    def make_provider(self, **more):
        path = str(self.path)
        return ZmcpOAuthProvider(
            public_url=_URL, token_store=TokenStore(),
            subject_check=lambda subject, role, fingerprint=None: user_still_valid(path, subject, role, fingerprint),
            subject_fingerprint=lambda subject: current_password_fingerprint(path, subject),
            **more)

    def change(self, old: str, new: str) -> None:
        """Rewrite config.toml as the portal does when an administrator saves a user."""
        text = self.path.read_text()
        self.assertIn(old, text)
        self.path.write_text(text.replace(old, new, 1))
        # the users are cached by the file's time stamp and size
        stamp = time.time() + 5
        os.utime(self.path, (stamp, stamp))

    def new_password_for_boss(self) -> None:
        # [admin.users.boss] comes first in the file
        start = self.path.read_text().index("[admin.users.boss]")
        line = self.path.read_text()[start:].split("\n")[1]
        self.assertTrue(line.startswith("password_hash"), line)
        self.change(line, f'password_hash = "{_password_hash("A-new-password-151!")}"')

    def code(self, client_id: str, request_id: str, ticked: list[str]) -> str:
        done = self.browser.post("/oauth/login", data={
            "request_id": request_id, "step": "consent", "action": "allow", "scope": ticked})
        self.assertEqual(done.status_code, 302, done.text[-300:])
        return parse_qs(urlparse(done.headers["location"]).query)["code"][0]

    def exchange(self, client_id: str, code: str):
        return self.browser.post("/token", data={
            "grant_type": "authorization_code", "code": code, "redirect_uri": _CB,
            "client_id": client_id, "code_verifier": self.verifier})

    def audit_rows(self, action: str) -> list[dict]:
        if not self.audit.exists():
            return []
        rows = [json.loads(line) for line in self.audit.read_text().splitlines()]
        return [row for row in rows if row["action"] == action]


# 1 ---------------------------------------------------------------------------

class TestALoginWaitingForConsentIsBoundToThePassword(_BoundFlow):

    def setUp(self):
        super().setUp()
        self.client_id = self.add_client("desk", "monitoring")

    def test_a_password_changed_between_login_and_consent_ends_the_login(self):
        request_id, _, _ = self.consent(self.client_id, "monitoring")
        self.new_password_for_boss()
        done = self.browser.post("/oauth/login", data={
            "request_id": request_id, "step": "consent", "action": "allow", "scope": ["monitoring"]})
        self.assertEqual(done.status_code, 403, done.headers.get("location", ""))
        self.assertNotIn("location", done.headers)
        self.assertEqual(len(self.provider._codes), 0, "no code was issued")
        self.assertNotIn(request_id, self.provider._pending, "the login is over, not left to be retried")
        self.assertEqual([row["details"]["reason"] for row in self.audit_rows("oauth.consent_rejected")],
                         ["user_changed_since_login"])
        self.assertEqual(self.audit_rows("oauth.consent_granted"), [])

    def test_a_user_given_another_role_between_login_and_consent_grants_nothing(self):
        request_id, _, _ = self.consent(self.client_id, "monitoring")
        self.change('role = "admin"', 'role = "viewer"')
        done = self.browser.post("/oauth/login", data={
            "request_id": request_id, "step": "consent", "action": "allow", "scope": ["monitoring"]})
        self.assertEqual(done.status_code, 403)
        self.assertEqual(len(self.provider._codes), 0)

    def test_the_login_step_records_the_fingerprint_of_the_password_it_verified(self):
        request_id, _, _ = self.consent(self.client_id, "monitoring")
        self.assertEqual(self.provider._pending[request_id].authenticated_pwfp,
                         current_password_fingerprint(str(self.path), "boss"))

    def test_a_consent_with_nothing_changed_gives_working_tokens(self):
        request_id, _, _ = self.consent(self.client_id, "monitoring")
        answer = self.exchange(self.client_id, self.code(self.client_id, request_id, ["monitoring"]))
        self.assertEqual(answer.status_code, 200, answer.text)
        token = answer.json()
        self.assertIsNotNone(asyncio.run(self.provider.load_access_token(token["access_token"])))
        again = self.browser.post("/token", data={
            "grant_type": "refresh_token", "refresh_token": token["refresh_token"], "client_id": self.client_id})
        self.assertEqual(again.status_code, 200, again.text)
        self.assertIsNotNone(asyncio.run(self.provider.load_access_token(again.json()["access_token"])))

    def test_deny_still_goes_back_to_the_client(self):
        request_id, _, _ = self.consent(self.client_id, "monitoring")
        done = self.browser.post("/oauth/login", data={"request_id": request_id, "step": "consent", "action": "deny"})
        self.assertEqual(done.status_code, 302)
        self.assertEqual(parse_qs(urlparse(done.headers["location"]).query)["error"], ["access_denied"])


class TestACodeIsBoundToThePasswordItWasObtainedWith(_BoundFlow):

    def setUp(self):
        super().setUp()
        self.client_id = self.add_client("desk", "monitoring")

    def test_a_code_held_over_a_password_change_is_not_exchanged(self):
        request_id, _, _ = self.consent(self.client_id, "monitoring")
        code = self.code(self.client_id, request_id, ["monitoring"])
        self.new_password_for_boss()
        answer = self.exchange(self.client_id, code)
        self.assertEqual(answer.status_code, 400, answer.text)
        self.assertEqual(answer.json()["error"], "invalid_grant")
        self.assertEqual(len(self.provider._access_tokens), 0)
        self.assertEqual(len(self.provider._refresh_tokens), 0)
        self.assertEqual(len(self.provider._codes), 0, "the code is spent all the same")

    def test_a_code_of_a_user_removed_since_is_not_exchanged(self):
        request_id, _, _ = self.consent(self.client_id, "monitoring", user="oper")
        code = self.code(self.client_id, request_id, ["monitoring"])
        self.change("[admin.users.oper]", "[admin.users.somebody_else]")
        answer = self.exchange(self.client_id, code)
        self.assertEqual(answer.status_code, 400, answer.text)
        self.assertEqual(len(self.provider._access_tokens), 0)

    def test_the_tokens_carry_the_fingerprint_taken_at_the_login(self):
        request_id, _, _ = self.consent(self.client_id, "monitoring")
        at_login = self.provider._pending[request_id].authenticated_pwfp
        self.assertTrue(at_login)
        code = self.code(self.client_id, request_id, ["monitoring"])
        self.assertEqual(getattr(self.provider._codes[code], "_pwfp", None), at_login)
        token = self.exchange(self.client_id, code).json()
        self.assertEqual(self.provider._access_tokens[token["access_token"]]._pwfp, at_login)
        self.assertEqual(self.provider._refresh_tokens[token["refresh_token"]]._pwfp, at_login)

    def test_a_token_pair_is_stamped_with_the_fingerprint_it_is_given_not_with_the_current_one(self):
        current = {"op": "fp-new"}
        provider = ZmcpOAuthProvider(
            public_url=_URL, token_store=None,
            subject_check=lambda subject, role, fp=None: fp is None or fp == current.get(subject),
            subject_fingerprint=lambda subject: current.get(subject))
        provider._clients["c"] = OAuthClientInformationFull(client_id="c", redirect_uris=[AnyUrl(_CB)])
        pair = provider._mint_token_pair(client_id="c", scopes=["*"], subject="op", role="admin",
                                         resource=None, password_fingerprint="fp-at-login")
        self.assertEqual(provider._access_tokens[pair.access_token]._pwfp, "fp-at-login")
        self.assertIsNone(asyncio.run(provider.load_access_token(pair.access_token)),
                          "the password is another one by now")

    def test_without_a_fingerprint_from_the_login_the_current_one_is_taken_as_before(self):
        provider = ZmcpOAuthProvider(public_url=_URL, token_store=None,
                                     subject_check=lambda subject, role, fp=None: fp == "fp1",
                                     subject_fingerprint=lambda subject: "fp1")
        provider._clients["c"] = OAuthClientInformationFull(client_id="c", redirect_uris=[AnyUrl(_CB)])
        pair = provider._mint_token_pair(client_id="c", scopes=["*"], subject="op", role="admin", resource=None)
        self.assertEqual(provider._access_tokens[pair.access_token]._pwfp, "fp1")
        self.assertIsNotNone(asyncio.run(provider.load_access_token(pair.access_token)))

    def test_a_refresh_keeps_the_fingerprint_of_the_grant(self):
        current = {"op": "fp1"}
        provider = ZmcpOAuthProvider(public_url=_URL, token_store=None,
                                     subject_check=lambda subject, role, fp=None: fp == current.get(subject),
                                     subject_fingerprint=lambda subject: current.get(subject))
        client = OAuthClientInformationFull(client_id="c", redirect_uris=[AnyUrl(_CB)])
        provider._clients["c"] = client
        pair = provider._mint_token_pair(client_id="c", scopes=["*"], subject="op", role="admin", resource=None)
        refresh = asyncio.run(provider.load_refresh_token(client, pair.refresh_token))
        # the password changes after the refresh token was looked up and before the new pair is made
        current["op"] = "fp2"
        rotated = asyncio.run(provider.exchange_refresh_token(client, refresh, []))
        self.assertEqual(provider._access_tokens[rotated.access_token]._pwfp, "fp1")
        self.assertIsNone(asyncio.run(provider.load_access_token(rotated.access_token)))


# 2 ---------------------------------------------------------------------------

def _through(layer, path: str, chunks: list[bytes], method: str):
    """Send *chunks* through a body limit layer; (status, what the app received)."""
    got: list[bytes] = []
    sent: list[dict] = []

    async def app(scope, receive, send):
        while True:
            message = await receive()
            got.append(message.get("body", b""))
            if not message.get("more_body"):
                break
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"ok"})

    queue = [{"type": "http.request", "body": c, "more_body": i < len(chunks) - 1} for i, c in enumerate(chunks)]

    async def receive():
        return queue.pop(0) if queue else {"type": "http.disconnect"}

    async def send(message):
        sent.append(message)

    scope = {"type": "http", "method": method, "path": path, "headers": []}
    asyncio.run(layer(app)(scope, receive, send))
    return sent[0]["status"], b"".join(got)


class TestTheMcpBodyLimitHoldsForEveryMethod(unittest.TestCase):

    @staticmethod
    def layer(app):
        return server._McpBodyLimit(app, "/oauth/login")

    def test_a_head_on_the_sign_in_path_is_capped_at_64_kb_and_never_reaches_the_app(self):
        for method in ("HEAD", "GET", "DELETE", "OPTIONS"):
            with self.subTest(method=method):
                self.assertEqual(_through(self.layer, "/oauth/login", [b"x" * (64 * 1024 + 1)], method), (413, b""))

    def test_a_head_on_authorize_is_capped_at_the_default(self):
        # the SDK's /authorize parses the body of every method that is not GET
        chunks = [b"x" * (1024 * 1024)] * 5
        status, got = _through(self.layer, "/authorize", chunks, "HEAD")
        self.assertEqual(status, 413)
        self.assertLessEqual(len(got), 4 * 1024 * 1024)

    def test_a_declared_length_over_the_limit_is_refused_for_a_head_before_anything_is_read(self):
        sent: list[dict] = []

        async def app(scope, receive, send):
            raise AssertionError("the app must not be called")

        async def receive():
            raise AssertionError("nothing must be read")

        async def send(message):
            sent.append(message)

        scope = {"type": "http", "method": "HEAD", "path": "/oauth/login",
                 "headers": [(b"content-length", b"1000000000")]}
        asyncio.run(self.layer(app)(scope, receive, send))
        self.assertEqual(sent[0]["status"], 413)

    def test_requests_without_a_body_pass_as_before(self):
        for method, path in (("GET", "/oauth/login"), ("HEAD", "/oauth/login"), ("GET", "/mcp"),
                             ("DELETE", "/mcp"), ("GET", "/authorize"), ("OPTIONS", "/mcp")):
            with self.subTest(method=method, path=path):
                self.assertEqual(_through(self.layer, path, [b""], method), (200, b""))

    def test_a_post_within_the_limit_reaches_the_app_unchanged(self):
        self.assertEqual(_through(self.layer, "/oauth/login", [b"a" * 500, b"b" * 500], "POST"),
                         (200, b"a" * 500 + b"b" * 500))
        self.assertEqual(_through(self.layer, "/mcp", [b"x" * (4 * 1024 * 1024)], "POST")[0], 200)


class TestOnlyAPostSubmitsTheOAuthSignIn(_BoundFlow):

    def setUp(self):
        super().setUp()
        self.client_id = self.add_client("desk", "monitoring")
        location = self.authorize(self.client_id, "monitoring").headers["location"]
        self.request_id = parse_qs(urlparse(location).query)["request_id"][0]

    def test_a_head_with_the_right_password_does_not_log_in(self):
        answer = self.browser.request("HEAD", "/oauth/login", data={
            "request_id": self.request_id, "username": "boss", "password": _PASSWORD})
        self.assertIsNone(self.provider._pending[self.request_id].authenticated_subject)
        self.assertNotIn("set-cookie", answer.headers)
        self.assertEqual(self.audit_rows("oauth.login_success"), [])

    def test_a_head_with_a_wrong_password_writes_no_audit_row_and_parses_no_form(self):
        self.browser.request("HEAD", "/oauth/login", data={
            "request_id": self.request_id, "username": "u" * 5000, "password": "wrong"})
        self.assertEqual(self.audit_rows("oauth.login_failed"), [])

    def test_a_head_of_the_sign_in_link_is_answered_like_a_get(self):
        answer = self.browser.request("HEAD", f"/oauth/login?request_id={self.request_id}")
        self.assertEqual(answer.status_code, 200)
        page = self.browser.get(f"/oauth/login?request_id={self.request_id}")
        self.assertEqual(page.status_code, 200)
        self.assertIn('name="password"', page.text)

    def test_a_post_logs_in_as_before(self):
        page = self.browser.post("/oauth/login", data={
            "request_id": self.request_id, "username": "boss", "password": _PASSWORD})
        self.assertEqual(page.status_code, 200)
        self.assertEqual(self.provider._pending[self.request_id].authenticated_subject, "boss")
        wrong = self.http().post("/oauth/login", data={
            "request_id": self.request_id, "username": "boss", "password": "wrong"})
        self.assertEqual(wrong.status_code, 401)


class TestOnlyAPostSubmitsAPortalForm(_Case):

    def anonymous(self):
        return self.TestClient(self.admin.app, follow_redirects=False)

    def test_a_head_on_login_with_the_right_password_opens_no_session(self):
        before = len(self.admin.sessions._sessions)
        answer = self.anonymous().request("HEAD", "/login", data={"username": "boss", "password": _PASSWORD})
        self.assertEqual(answer.status_code, 200)
        self.assertNotIn("admin_session", answer.headers.get("set-cookie", ""))
        self.assertEqual(len(self.admin.sessions._sessions), before)

    def test_a_head_on_login_with_a_wrong_password_is_not_a_failed_login(self):
        answer = self.anonymous().request("HEAD", "/login", data={"username": "boss", "password": "wrong"})
        self.assertEqual(answer.status_code, 200)
        self.assertFalse(self.audit.exists() and "login_failure" in self.audit.read_text())

    def test_a_head_on_login_over_the_body_limit_is_refused_before_the_form_is_parsed(self):
        answer = self.anonymous().request(
            "HEAD", "/login", content=b"username=" + b"x" * (64 * 1024),
            headers={"content-type": "application/x-www-form-urlencoded"})
        self.assertEqual(answer.status_code, 413)

    def test_a_head_on_a_form_page_saves_nothing(self):
        # a HEAD is not checked for a CSRF token, so it must not be a submission
        client = self.client()
        del client.headers["X-CSRF-Token"]
        answer = client.request("HEAD", "/users/create", data={
            "username": "planted", "password": "Planted-user-151!", "role": "admin"})
        self.assertEqual(answer.status_code, 200)
        self.assertNotIn("planted", self.doc()["admin"]["users"])

    def test_a_get_with_a_body_over_the_limit_is_refused(self):
        answer = self.anonymous().request("GET", "/login", content=b"x" * (64 * 1024 + 1))
        self.assertEqual(answer.status_code, 413)

    def test_login_and_the_form_pages_work_as_before(self):
        anonymous = self.anonymous()
        self.assertEqual(anonymous.get("/login").status_code, 200)
        self.assertEqual(anonymous.request("HEAD", "/login").status_code, 200)
        done = anonymous.post("/login", data={"username": "boss", "password": _PASSWORD})
        self.assertEqual(done.status_code, 303, done.text[-300:])
        self.assertIn("admin_session", done.headers.get("set-cookie", ""))
        wrong = self.anonymous().post("/login", data={"username": "boss", "password": "wrong"})
        self.assertEqual(wrong.status_code, 401)
        client = self.client()
        self.assertEqual(client.get("/users/create").status_code, 200)
        self.assertEqual(client.request("HEAD", "/users/create").status_code, 200)
        created = client.post("/users/create", data={
            "username": "wanted", "password": "Wanted-user-151!", "password_confirm": "Wanted-user-151!",
            "role": "viewer"})
        self.assertIn(created.status_code, (200, 303), created.text[-300:])
        self.assertIn("wanted", self.doc()["admin"]["users"])

    def test_a_post_without_a_csrf_token_is_still_refused(self):
        client = self.client()
        del client.headers["X-CSRF-Token"]
        answer = client.post("/users/create", data={
            "username": "planted", "password": "Planted-user-151!", "role": "admin"})
        self.assertEqual(answer.status_code, 403)
        self.assertNotIn("planted", self.doc()["admin"]["users"])


# 3 ---------------------------------------------------------------------------

class TestAScopeIsKeptOnce(_BoundFlow):

    def setUp(self):
        super().setUp()
        self.client_id = self.add_client("desk", "monitoring alerts")

    def post_authorize(self, scope: str) -> str:
        self.authorize(self.client_id, None)          # a verifier and a browser
        answer = self.browser.post("/authorize", data={
            "response_type": "code", "client_id": self.client_id, "redirect_uri": _CB,
            "code_challenge": "c" * 43, "code_challenge_method": "S256", "state": "s", "scope": scope})
        location = answer.headers["location"]
        self.assertIn("request_id=", location, location)
        return parse_qs(urlparse(location).query)["request_id"][0]

    def test_a_scope_repeated_on_authorize_is_stored_once(self):
        request_id = self.post_authorize(" ".join(["monitoring"] * 20000))
        self.assertEqual(self.provider._pending[request_id].params.scopes, ["monitoring"])

    def test_the_consent_granted_row_stays_small(self):
        request_id = self.post_authorize(" ".join(["monitoring"] * 20000))
        page = self.browser.post("/oauth/login", data={
            "request_id": request_id, "username": "boss", "password": _PASSWORD})
        self.assertEqual(page.status_code, 200)
        import re
        token = re.search(r'name="consent_token" value="([^"]+)"', page.text).group(1)
        done = self.browser.post("/oauth/login", data={
            "request_id": request_id, "step": "consent", "action": "allow", "scope": ["monitoring"] * 500,
            "consent_token": token})
        self.assertEqual(done.status_code, 302, done.text[-300:])
        row = self.audit_rows("oauth.consent_granted")[0]
        self.assertEqual(row["details"]["requested_scopes"], ["monitoring"])
        self.assertEqual(row["details"]["granted_scopes"], ["monitoring"])
        self.assertLess(max(len(line) for line in self.audit.read_text().splitlines()), 1000)

    def test_a_scope_ticked_many_times_is_on_the_token_once(self):
        request_id, _, _ = self.consent(self.client_id, "monitoring alerts")
        self.assertEqual(self.allow(self.client_id, request_id, ["alerts"] * 300 + ["monitoring"]),
                         ["alerts", "monitoring"])

    def test_the_scopes_a_client_asks_for_keep_their_order(self):
        request_id, offered, ticked = self.consent(self.client_id, "monitoring alerts")
        self.assertEqual((offered, ticked), (["monitoring", "alerts"], ["monitoring", "alerts"]))
        self.assertEqual(self.provider._pending[request_id].params.scopes, ["monitoring", "alerts"])
        self.assertEqual(self.allow(self.client_id, request_id, ["monitoring", "alerts"]), ["monitoring", "alerts"])


# 4 ---------------------------------------------------------------------------

def _client(client_id: str) -> OAuthClientInformationFull:
    return OAuthClientInformationFull(client_id=client_id, redirect_uris=[AnyUrl(_CB)], scope="monitoring")


def _params(**over) -> AuthorizationParams:
    values = {"state": "s", "scopes": ["monitoring"], "code_challenge": "c" * 43,
              "redirect_uri": AnyUrl(_CB), "redirect_uri_provided_explicitly": True}
    values.update(over)
    return AuthorizationParams(**values)


class TestWhatAnAuthorizeRequestMayPark(_BoundFlow):

    def setUp(self):
        super().setUp()
        self.client_id = self.add_client("desk", "monitoring")

    def authorize_with_state(self, state: str):
        return self.http().post("/authorize", data={
            "response_type": "code", "client_id": self.client_id, "redirect_uri": _CB,
            "code_challenge": "c" * 43, "code_challenge_method": "S256", "state": state})

    def test_an_over_long_state_is_refused_and_nothing_is_kept(self):
        # the SDK hands the state back to the client with the refusal
        answer = self.authorize_with_state("s" * 4097)
        self.assertEqual(answer.status_code, 302)
        location = answer.headers["location"]
        self.assertTrue(location.startswith(_CB + "?"), location[:200])
        self.assertEqual(parse_qs(urlparse(location).query)["error"], ["invalid_request"])
        self.assertEqual(len(self.provider._pending), 0)

    def test_a_state_of_4096_characters_is_taken(self):
        answer = self.authorize_with_state("s" * 4096)
        self.assertIn("request_id=", answer.headers["location"])
        self.assertEqual(len(self.provider._pending), 1)

    def test_an_over_long_resource_or_code_challenge_is_refused(self):
        client = _client("desk")
        for over in ({"resource": "https://mcp.example.com/" + "r" * 2000}, {"code_challenge": "c" * 129}):
            with self.subTest(field=list(over)[0]):
                with self.assertRaises(AuthorizeError) as refused:
                    asyncio.run(self.provider.authorize(client, _params(**over)))
                self.assertEqual(refused.exception.error, "invalid_request")
        self.assertEqual(len(self.provider._pending), 0)

    def test_the_resource_and_challenge_clients_send_are_taken(self):
        client = _client("desk")
        asyncio.run(self.provider.authorize(client, _params(resource=_URL + "/mcp", code_challenge="c" * 128)))
        self.assertEqual(len(self.provider._pending), 1)


class TestThePendingTable(unittest.TestCase):

    def setUp(self):
        self.provider = ZmcpOAuthProvider(public_url=_URL, token_store=None)
        # the limit these tests were written for; the shipped one is far higher
        limit = mock.patch.object(oauth_provider, "_MAX_PENDING_PER_CLIENT", 40)
        limit.start()
        self.addCleanup(limit.stop)

    def stash(self, client_id: str, name: str, **state) -> _PendingAuthorization:
        pending = _PendingAuthorization(_client(client_id), _params())
        for key, value in state.items():
            setattr(pending, key, value)
        self.provider.stash_pending(name, pending)
        return pending

    def test_expired_requests_leave_when_the_next_one_arrives(self):
        for n in range(50):
            self.stash(f"client-{n}", f"old-{n}", expires_at=time.time() - 1)
        self.stash("desk", "live")
        self.stash("other", "new")
        self.assertEqual(sorted(self.provider._pending), ["live", "new"])

    def test_one_client_cannot_push_out_the_logins_of_another(self):
        self.stash("desk", "a-real-login")
        for n in range(oauth_provider._MAX_LIVE_CODES + 50):
            self.stash("flood", f"f-{n}")
        self.assertIn("a-real-login", self.provider._pending)
        mine = [k for k in self.provider._pending if k.startswith("f-")]
        self.assertEqual(len(mine), oauth_provider._MAX_PENDING_PER_CLIENT)
        self.assertIn(f"f-{oauth_provider._MAX_LIVE_CODES + 49}", mine, "the newest are the ones kept")

    def test_a_full_table_takes_from_the_client_that_holds_the_most(self):
        # The limit of one client times the number of clients is no longer below
        # the size of the table, so the table itself must not take from a
        # client with a few logins while others hold hundreds.
        for n in range(3):
            self.stash("desk", f"desk-{n}")
        clients = oauth_provider._MAX_LIVE_CODES // oauth_provider._MAX_PENDING_PER_CLIENT + 2
        for c in range(clients):
            for n in range(oauth_provider._MAX_PENDING_PER_CLIENT):
                self.stash(f"flood-{c}", f"f-{c}-{n}")
        self.assertLess(len(self.provider._pending), oauth_provider._MAX_LIVE_CODES + 1)
        for n in range(3):
            self.assertIn(f"desk-{n}", self.provider._pending)

    def test_a_login_waiting_for_consent_outlives_a_flood_on_its_own_client(self):
        self.stash("desk", "at-consent", authenticated_subject="boss")
        for n in range(500):
            self.stash("desk", f"f-{n}")
        self.assertIn("at-consent", self.provider._pending)
        self.assertEqual(len(self.provider._pending), oauth_provider._MAX_PENDING_PER_CLIENT)

    def test_logins_under_the_limit_are_all_kept(self):
        for n in range(oauth_provider._MAX_PENDING_PER_CLIENT):
            self.stash("desk", f"login-{n}")
        self.assertEqual(len(self.provider._pending), oauth_provider._MAX_PENDING_PER_CLIENT)
        self.assertIn("login-0", self.provider._pending)

    def test_the_table_as_a_whole_stays_bounded(self):
        for n in range(oauth_provider._MAX_LIVE_CODES + 20):
            self.stash(f"client-{n}", f"r-{n}")
        self.assertLess(len(self.provider._pending), oauth_provider._MAX_LIVE_CODES + 1)


if __name__ == "__main__":
    unittest.main()
