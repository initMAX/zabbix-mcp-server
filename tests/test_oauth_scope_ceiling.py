"""[oauth].default_scopes is the ceiling of a client that registers itself, and
an /authorize without a scope means the client's registered scope (v1.47).

Settings - OAuth calls the option "the most a client that registered itself
may ask for". It was the default of a client that asked for nothing only:

A. a client that registered WITH scope "*" was stored with "*";
B. a client registered with "monitoring" that left the scope out of
   /authorize was offered "*" and every group on the consent page, and the
   token carried ["*"] - past [oauth].default_scopes and past the scope of a
   hand-written [oauth_clients.<id>] alike.

The whole flow runs in-process: the SDK's auth routes and the server's own
login and consent handler, wired as server.py wires them.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import inspect
import os
import re
import secrets
import sys
import unittest
from urllib.parse import parse_qs, urlparse

sys.path.insert(0, os.path.dirname(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from test_portal_forms_1461 import _Case as _PortalCase  # noqa: E402

from mcp.server.auth.routes import create_auth_routes  # noqa: E402
from mcp.server.auth.settings import ClientRegistrationOptions, RevocationOptions  # noqa: E402
from mcp.shared.auth import OAuthClientInformationFull  # noqa: E402
from pydantic import AnyHttpUrl  # noqa: E402
from starlette.applications import Starlette  # noqa: E402
from starlette.routing import Route  # noqa: E402

from zabbix_mcp import oauth_login  # noqa: E402
from zabbix_mcp.config import load_config  # noqa: E402
from zabbix_mcp.oauth_provider import ZmcpOAuthProvider  # noqa: E402
from zabbix_mcp.token_store import TokenStore  # noqa: E402

_URL = "https://mcp.example.com"
_CB = "https://client.example.com/cb"
_GROUPS = ["monitoring", "data_collection", "alerts", "users", "administration", "extensions"]


class _Flow(_PortalCase):
    """A provider and its routes over the portal test config, [oauth] as given."""

    default_scopes: str | None = '["monitoring"]'

    def setUp(self):
        super().setUp()
        oauth = "[oauth]\nenabled = true\n"
        if self.default_scopes is not None:
            oauth += f"default_scopes = {self.default_scopes}\n"
        self.path.write_text(self.path.read_text().replace(
            "[server]\n", f'[server]\npublic_url = "{_URL}"\n', 1) + oauth)
        self.config = load_config(str(self.path))
        object.__setattr__(self.config, "_config_path", str(self.path))
        oauth_login._oauth_login_limiter.reset("testclient")
        self.provider = self.make_provider()
        routes = create_auth_routes(
            self.provider, AnyHttpUrl(_URL),
            client_registration_options=ClientRegistrationOptions(
                enabled=True, valid_scopes=None, default_scopes=list(self.config.oauth.default_scopes)),
            revocation_options=RevocationOptions(enabled=True))

        async def login(request):
            return await oauth_login.handle_oauth_login(request, self.provider, self.config)
        self.app = Starlette(routes=routes + [Route("/oauth/login", login, methods=["GET", "POST"])])

    def make_provider(self, **more):
        return ZmcpOAuthProvider(public_url=_URL, token_store=TokenStore(),
                                 registration_scope_ceiling=list(self.config.oauth.default_scopes), **more)

    def http(self):
        return self.TestClient(self.app, base_url=_URL, follow_redirects=False)

    def register(self, scope: str | None):
        body = {"client_name": "new client", "redirect_uris": [_CB], "token_endpoint_auth_method": "none",
                "grant_types": ["authorization_code", "refresh_token"], "response_types": ["code"]}
        if scope is not None:
            body["scope"] = scope
        return self.http().post("/register", json=body)

    def add_client(self, client_id: str, scope: str | None) -> str:
        """A client that is in config.toml already: written by hand, or registered before."""
        self.provider._clients[client_id] = OAuthClientInformationFull.model_validate({
            "client_id": client_id, "client_name": client_id, "redirect_uris": [_CB],
            "token_endpoint_auth_method": "none", **({} if scope is None else {"scope": scope})})
        return client_id

    def authorize(self, client_id: str, scope: str | None):
        self.verifier = secrets.token_urlsafe(48)
        challenge = base64.urlsafe_b64encode(hashlib.sha256(self.verifier.encode()).digest()).rstrip(b"=").decode()
        query = {"response_type": "code", "client_id": client_id, "redirect_uri": _CB,
                 "code_challenge": challenge, "code_challenge_method": "S256", "state": "s"}
        if scope is not None:
            query["scope"] = scope
        self.browser = self.http()
        return self.browser.get("/authorize", params=query)

    def consent(self, client_id: str, scope: str | None, user: str = "boss"):
        """Up to the consent page: (request id, the scopes it offers, the ones pre-ticked)."""
        location = self.authorize(client_id, scope).headers["location"]
        self.assertIn("request_id=", location, location)
        request_id = parse_qs(urlparse(location).query)["request_id"][0]
        page = self.browser.post("/oauth/login", data={
            "request_id": request_id, "username": user, "password": "Portal-forms-147!"})
        self.assertEqual(page.status_code, 200, page.text[-300:])
        # The consent page carries a value of its own that Allow and Deny send
        # back: the browser passes it on with every consent it posts from here.
        token = re.search(r'name="consent_token" value="([^"]+)"', page.text).group(1)
        post = self.browser.post

        def _post(url, *args, **kwargs):
            data = kwargs.get("data")
            if url == "/oauth/login" and isinstance(data, dict) and data.get("step") == "consent":
                kwargs["data"] = {**data, "consent_token": token}
            return post(url, *args, **kwargs)
        self.browser.post = _post
        boxes = [tag for tag in re.findall(r"<input[^>]*>", page.text) if 'name="scope"' in tag]
        value = lambda tag: re.search(r'value="([^"]*)"', tag).group(1)  # noqa: E731
        return (request_id, [value(t) for t in boxes],
                [value(t) for t in boxes if re.search(r"\bchecked\b", t)])

    def allow(self, client_id: str, request_id: str, ticked: list[str]):
        """Press Allow with *ticked*; the scopes on the access token, or the refusal."""
        done = self.browser.post("/oauth/login", data={
            "request_id": request_id, "step": "consent", "action": "allow", "scope": ticked})
        if "code=" not in done.headers.get("location", ""):
            return done
        code = parse_qs(urlparse(done.headers["location"]).query)["code"][0]
        token = self.browser.post("/token", data={
            "grant_type": "authorization_code", "code": code, "redirect_uri": _CB,
            "client_id": client_id, "code_verifier": self.verifier}).json()
        return list(asyncio.run(self.provider.load_access_token(token["access_token"])).scopes)


class TestTheCeilingAtRegistration(_Flow):

    def test_a_client_without_a_scope_gets_the_default_as_before(self):
        answer = self.register(None)
        self.assertEqual(answer.status_code, 201)
        self.assertEqual(answer.json()["scope"], "monitoring")

    def test_a_client_that_asks_for_everything_is_cut_down_not_refused(self):
        for asked in ("*", "users administration", "monitoring users", "* monitoring"):
            with self.subTest(asked=asked):
                answer = self.register(asked)
                self.assertEqual(answer.status_code, 201, answer.text)
                self.assertEqual(answer.json()["scope"], "monitoring", "the answer says what the client got")
                self.assertEqual(self.provider._clients[answer.json()["client_id"]].scope, "monitoring")

    def test_what_is_written_to_config_is_the_cut_down_scope(self):
        written = []
        self.provider = self.make_provider(register_client_persister=written.append)
        asyncio.run(self.provider.register_client(OAuthClientInformationFull.model_validate(
            {"client_id": "direct", "redirect_uris": [_CB], "token_endpoint_auth_method": "none", "scope": "*"})))
        self.assertEqual([c.scope for c in written], ["monitoring"])

    def test_the_token_of_a_client_that_asked_for_everything(self):
        client_id = self.register("*").json()["client_id"]
        request_id, offered, ticked = self.consent(client_id, None)
        self.assertEqual((offered, ticked), (["monitoring"], ["monitoring"]))
        refused = self.allow(client_id, request_id, ["*"])
        self.assertEqual(refused.status_code, 400, "a forged * on the consent form")
        request_id, _, _ = self.consent(client_id, "monitoring")
        self.assertEqual(self.allow(client_id, request_id, ["monitoring"]), ["monitoring"])

    def test_such_a_client_that_still_sends_a_star_to_authorize_gets_invalid_scope(self):
        # The SDK takes the registered scope for an exact list. The cost of
        # the ceiling: a client that does not read the answer of /register.
        client_id = self.register("*").json()["client_id"]
        location = self.authorize(client_id, "*").headers["location"]
        self.assertTrue(location.startswith(_CB + "?"), location)
        self.assertEqual(parse_qs(urlparse(location).query)["error"], ["invalid_scope"])

    def test_the_server_hands_the_option_to_the_provider(self):
        from zabbix_mcp import server
        self.assertIn("registration_scope_ceiling=list(config.oauth.default_scopes)", inspect.getsource(server))


class TestSeveralScopesAsTheCeiling(_Flow):
    default_scopes = '["monitoring", "extensions"]'

    def test_a_part_of_the_ceiling_is_kept_as_asked(self):
        for asked, stored in (("extensions", "extensions"), ("extensions monitoring", "extensions monitoring"),
                              ("extensions users", "extensions"), ("*", "monitoring extensions"),
                              (None, "monitoring extensions")):
            with self.subTest(asked=asked):
                self.assertEqual(self.register(asked).json()["scope"], stored)


class TestTheCeilingWithoutRegardToCase(_Flow):
    default_scopes = '["Monitoring", "Extensions"]'

    def test_a_scope_of_the_ceiling_in_another_case_is_kept(self):
        self.assertEqual(self.register("extensions").json()["scope"], "extensions")
        # the whole ceiling, in lower case: that is how scopes are compared at /authorize and at consent
        self.assertEqual(self.register("users").json()["scope"], "monitoring extensions")

    def test_what_is_stored_is_lower_case_and_once_each(self):
        self.assertEqual(self.register("MONITORING").json()["scope"], "monitoring")
        self.assertEqual(self.register("monitoring Monitoring extensions").json()["scope"], "monitoring extensions")


class TestABlankEntryIsNoCeilingOfNothing(_Flow):
    default_scopes = '["", "monitoring"]'

    def test_the_blank_is_dropped_and_the_rest_is_the_ceiling(self):
        self.assertEqual(self.register("*").json()["scope"], "monitoring")
        self.assertEqual(self.register(None).json()["scope"], "monitoring")


class TestNoCeilingWhereNoneIsConfigured(_Flow):
    default_scopes = None  # the option is not in the file: "*"

    def test_a_client_registers_with_what_it_asks_for(self):
        self.assertEqual(self.config.oauth.default_scopes, ["*"])
        for asked, stored in (("*", "*"), ("monitoring", "monitoring"), ("users administration", "users administration"),
                              (None, "*")):
            with self.subTest(asked=asked):
                self.assertEqual(self.register(asked).json()["scope"], stored)

    def test_a_star_beside_other_scopes_is_no_ceiling_either(self):
        self.provider = ZmcpOAuthProvider(public_url=_URL, token_store=TokenStore(),
                                          registration_scope_ceiling=["monitoring", "*"])
        client = OAuthClientInformationFull.model_validate(
            {"client_id": "direct", "redirect_uris": [_CB], "token_endpoint_auth_method": "none", "scope": "users"})
        asyncio.run(self.provider.register_client(client))
        self.assertEqual(client.scope, "users")

    def test_everything_is_offered_to_a_client_registered_with_a_star(self):
        client_id = self.register("*").json()["client_id"]
        for sent in (None, "*"):
            with self.subTest(sent=sent):
                request_id, offered, ticked = self.consent(client_id, sent)
                self.assertEqual((offered, ticked), (["*"] + _GROUPS, ["*"]))
                self.assertEqual(self.allow(client_id, request_id, ["*"]), ["*"])


class TestAuthorizeWithoutAScope(_Flow):
    """The provider as it was built before: these need no ceiling."""

    def make_provider(self, **more):
        return ZmcpOAuthProvider(public_url=_URL, token_store=TokenStore(), **more)

    def test_it_means_the_registered_scope_not_everything(self):
        client_id = self.add_client("by-hand", "monitoring")
        request_id, offered, ticked = self.consent(client_id, None)
        self.assertEqual(offered, ["monitoring"])
        self.assertEqual(ticked, ["monitoring"])
        self.assertEqual(self.allow(client_id, request_id, ["monitoring"]), ["monitoring"])

    def test_a_star_posted_to_the_consent_step_is_not_granted(self):
        client_id = self.add_client("by-hand", "monitoring alerts")
        request_id, offered, _ = self.consent(client_id, None)
        self.assertEqual(offered, ["monitoring", "alerts"])
        refused = self.allow(client_id, request_id, ["*"])
        self.assertEqual(getattr(refused, "status_code", refused), 400)
        self.assertFalse(self.provider._access_tokens)
        request_id, _, _ = self.consent(client_id, None)
        self.assertEqual(self.allow(client_id, request_id, ["alerts", "users"]), ["alerts"])

    def test_the_role_of_who_signs_in_still_narrows_it(self):
        client_id = self.add_client("by-hand", "monitoring users")
        request_id, offered, ticked = self.consent(client_id, None, user="oper")
        self.assertEqual(offered, ["monitoring", "users"])
        self.assertEqual(ticked, ["monitoring"], "users is beyond an operator")
        self.assertEqual(self.allow(client_id, request_id, ["monitoring", "users"]), ["monitoring"])

    def test_a_scope_that_is_sent_works_as_before(self):
        client_id = self.add_client("by-hand", "monitoring alerts")
        request_id, offered, _ = self.consent(client_id, "alerts")
        self.assertEqual(offered, ["alerts"])
        self.assertEqual(self.allow(client_id, request_id, ["alerts"]), ["alerts"])
        location = self.authorize(client_id, "users").headers["location"]
        self.assertEqual(parse_qs(urlparse(location).query)["error"], ["invalid_scope"])

    def test_a_client_registered_with_a_star_is_offered_everything_as_before(self):
        client_id = self.add_client("old", "*")
        request_id, offered, ticked = self.consent(client_id, None)
        self.assertEqual((offered, ticked), (["*"] + _GROUPS, ["*"]))
        self.assertEqual(self.allow(client_id, request_id, ["*"]), ["*"])

    def test_a_hand_written_client_without_a_scope_is_offered_everything_as_before(self):
        for scope in (None, ""):
            with self.subTest(scope=scope):
                client_id = self.add_client("no-scope", scope)
                request_id, offered, ticked = self.consent(client_id, None)
                self.assertEqual((offered, ticked), (["*"] + _GROUPS, ["*"]))
                self.assertEqual(self.allow(client_id, request_id, ["monitoring"]), ["monitoring"])


if __name__ == "__main__":
    unittest.main()
