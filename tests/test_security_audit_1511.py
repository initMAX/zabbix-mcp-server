"""Three findings of the code audit that followed the v1.51 security report.

A. An OAuth client is held to the same rule as a static token: a role changes
   only what it could have handed out. An operator emptied the address list
   an admin had put on a client registered with every scope, raised its token
   lifetimes, narrowed its scope and revoked it.
B. A role in config.toml that is not admin, operator or viewer ("Viewer",
   "readonly") counted as an operator in the token and template handlers,
   which refused only "viewer".
C. The scope a client registers was stored as sent, up to the 4 MiB body
   limit, and read again on every /authorize.
D. The ways a server could end up without authentication, or with a token
   its admin had taken away: OAuth switched off and then the last token
   deleted with no warning, a [tokens] section that gave no token, a deleted
   legacy token imported again from [server].auth_token, and a changed
   auth_token that is silently not the one accepted.

In process, through the whole middleware chain of the portal and the SDK's
own registration route.
"""

from __future__ import annotations

import os
import re
import sys
import unittest

sys.path.insert(0, os.path.dirname(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from test_oauth_scope_ceiling import _Flow  # noqa: E402
from test_portal_forms_1461 import _Case  # noqa: E402
from test_reload_e2e import _password_hash  # noqa: E402

_CLIENTS = '''
[oauth_clients.wide]
client_name = "Wide"
redirect_uris = ["https://wide.example.com/cb"]
scope = "*"
allowed_ips = ["10.0.0.5"]
access_token_ttl_seconds = 600

[oauth_clients.users]
client_name = "Users"
redirect_uris = ["https://users.example.com/cb"]
scope = "monitoring users"

[oauth_clients.bare]
client_name = "Bare"
redirect_uris = ["https://bare.example.com/cb"]
'''

_SETTINGS = {"allowed_ips": "", "access_token_ttl_seconds": "2592000", "refresh_token_ttl_seconds": "31536000"}


# A ---------------------------------------------------------------------------

class TestAnOAuthClientAboveTheRole(_Case):

    def setUp(self):
        super().setUp()
        with open(self.path, "a", encoding="utf-8") as config:
            config.write(_CLIENTS)
        self.before = self.path.read_text()

    def stored(self, client_id: str) -> dict:
        return dict(self.doc()["oauth_clients"][client_id])

    def test_an_operator_cannot_change_its_settings(self):
        for client_id in ("wide", "users", "bare"):
            with self.subTest(client=client_id):
                r = self.client("oper", "operator").post(f"/oauth-clients/{client_id}/settings", data=_SETTINGS)
                self.assertEqual(r.status_code, 303, r.text[:300])
                self.assertIn("only an admin can change it", self.flash(r))
                self.assertEqual(self.path.read_text(), self.before)
        self.assertEqual(list(self.stored("wide")["allowed_ips"]), ["10.0.0.5"])
        self.assertEqual(self.stored("wide")["access_token_ttl_seconds"], 600)

    def test_an_operator_cannot_narrow_its_scope(self):
        # within the operator's own cap, so the check of the new scope passes
        r = self.client("oper", "operator").post("/oauth-clients/wide/scope", data={"scope": ["monitoring"]})
        self.assertEqual(r.status_code, 303, r.text[:300])
        self.assertIn("only an admin can change it", self.flash(r))
        self.assertEqual(self.path.read_text(), self.before)

    def test_an_operator_cannot_revoke_it(self):
        r = self.client("oper", "operator").post("/oauth-clients/wide/revoke")
        self.assertEqual(r.status_code, 303, r.text[:300])
        self.assertIn("only an admin can revoke it", self.flash(r))
        self.assertEqual(self.path.read_text(), self.before)

    def test_the_running_client_counts_as_well_as_the_file(self):
        """The file says "monitoring", the running server still holds "*"."""
        from types import SimpleNamespace
        live = SimpleNamespace(scope="*")
        self.admin.oauth_provider = SimpleNamespace(_clients={"c1": live}, _access_tokens={}, _refresh_tokens={})
        r = self.client("oper", "operator").post("/oauth-clients/c1/settings", data=_SETTINGS)
        self.assertIn("only an admin can change it", self.flash(r))
        self.assertEqual(self.path.read_text(), self.before)
        self.assertFalse(hasattr(live, "_allowed_ips"))

    def test_the_pages_offer_an_operator_no_action_on_it(self):
        operator = self.client("oper", "operator")
        page = operator.get("/oauth-clients/wide").text
        self.assertNotIn('action="/oauth-clients/wide/settings"', page)
        self.assertNotIn('action="/oauth-clients/wide/scope"', page)
        self.assertNotIn('action="/oauth-clients/wide/revoke"', page)
        self.assertIn("only an admin can change or revoke it", page)
        object.__setattr__(self.admin.config.oauth, "enabled", True)    # the table is shown while OAuth runs
        listing = operator.get("/oauth-clients").text
        self.assertIn("Admin only", listing)
        self.assertNotIn('action="/oauth-clients/wide/revoke"', listing)
        self.assertNotIn('action="/oauth-clients/bare/revoke"', listing)
        self.assertIn('action="/oauth-clients/c1/revoke"', listing)

    def test_an_operator_keeps_a_client_within_the_role(self):
        operator = self.client("oper", "operator")
        page = operator.get("/oauth-clients/c1").text
        self.assertIn('action="/oauth-clients/c1/settings"', page)
        self.assertNotIn("only an admin can change or revoke it", page)
        r = operator.post("/oauth-clients/c1/settings", data={**_SETTINGS, "allowed_ips": "10.1.0.0/16"})
        self.assertIn("Client settings updated", self.flash(r))
        self.assertEqual(list(self.stored("c1")["allowed_ips"]), ["10.1.0.0/16"])
        r = operator.post("/oauth-clients/c1/scope", data={"scope": ["monitoring", "alerts"]})
        self.assertIn("Scope updated", self.flash(r))
        self.assertEqual(self.stored("c1")["scope"], "monitoring alerts")
        r = operator.post("/oauth-clients/c1/revoke")
        self.assertIn("revoked", self.flash(r))
        self.assertNotIn("c1", self.doc()["oauth_clients"])

    def test_an_admin_keeps_every_action(self):
        admin = self.client()
        page = admin.get("/oauth-clients/wide").text
        self.assertIn('action="/oauth-clients/wide/settings"', page)
        self.assertIn('action="/oauth-clients/wide/revoke"', page)
        r = admin.post("/oauth-clients/wide/settings", data=_SETTINGS)
        self.assertIn("Client settings updated", self.flash(r))
        self.assertEqual(list(self.stored("wide")["allowed_ips"]), [])
        r = admin.post("/oauth-clients/wide/scope", data={"scope": ["monitoring"]})
        self.assertIn("Scope updated", self.flash(r))
        r = admin.post("/oauth-clients/users/revoke")
        self.assertIn("revoked", self.flash(r))
        self.assertNotIn("users", self.doc()["oauth_clients"])

    def test_the_rule(self):
        from zabbix_mcp.admin.views.oauth_clients import _client_above_role
        for role, scope, above in (
            ("admin", "*", False), ("admin", None, False),
            ("operator", "monitoring alerts", False), ("operator", "host", False),
            ("operator", "*", True), ("operator", "monitoring users", True),
            ("operator", "", True), ("operator", None, True), ("operator", ["monitoring"], True),
            ("viewer", "monitoring", True), ("Operator", "monitoring", True),
        ):
            with self.subTest(role=role, scope=scope):
                self.assertIs(_client_above_role(role, scope), above)

    def test_every_handler_that_changes_a_client_asks_it(self):
        import inspect
        from zabbix_mcp.admin.views import oauth_clients
        for handler in (oauth_clients.oauth_client_scope_update, oauth_clients.oauth_client_settings_update,
                        oauth_clients.oauth_client_revoke):
            self.assertIn("_client_refused(admin_app, session.role, client_id)", inspect.getsource(handler),
                          handler.__name__)


# B ---------------------------------------------------------------------------

_ODD_USERS = '''
[admin.users.guest]
password_hash = "{h}"
role = "Viewer"
[admin.users.typo]
password_hash = "{h}"
role = "readonly"
[admin.users.chief]
password_hash = "{h}"
role = "Admin"
'''


class TestARoleThePortalDoesNotKnow(_Case):

    def setUp(self):
        super().setUp()
        with open(self.path, "a", encoding="utf-8") as config:
            config.write(_ODD_USERS.format(h=_password_hash("Portal-forms-147!")))
        from zabbix_mcp.config import load_config
        self.admin.config = load_config(str(self.path))
        self.before = self.path.read_text()

    def sign_in(self, user: str):
        """Through the sign-in form, as the user would: the role comes from config.toml."""
        client = self.TestClient(self.admin.app, follow_redirects=False)
        page = client.get("/login")
        csrf = re.search(r'name="csrf_token" value="([^"]*)"', page.text)
        data = {"username": user, "password": "Portal-forms-147!"}
        if csrf:
            data["csrf_token"] = csrf.group(1)
        r = client.post("/login", data=data)
        self.assertEqual(r.status_code, 303, r.text[:300])
        token = client.cookies.get("admin_session")
        session = self.admin.sessions.validate_session(token)
        self.assertIsNotNone(session, "not signed in")
        client.headers["X-CSRF-Token"] = session.csrf_token
        return client, session

    def test_it_signs_in_as_a_viewer(self):
        for user in ("guest", "typo", "chief"):
            with self.subTest(user=user):
                _client, session = self.sign_in(user)
                self.assertEqual(session.role, "viewer")
        _client, session = self.sign_in("oper")
        self.assertEqual(session.role, "operator")
        _client, session = self.sign_in("boss")
        self.assertEqual(session.role, "admin")

    def test_the_session_lasts_past_the_first_request(self):
        """The session is checked against the file on every request: the role as
        written and the role of the session count as the same one."""
        client, _session = self.sign_in("guest")
        self.assertEqual(client.get("/tokens").status_code, 200)
        self.assertEqual(client.get("/tokens").status_code, 200)

    def test_it_cannot_create_a_token(self):
        for user in ("guest", "typo", "chief"):
            with self.subTest(user=user):
                client, _session = self.sign_in(user)
                r = client.post("/tokens/create", data={
                    "name": "mine", "scopes": ["monitoring"], "allowed_servers": "*"})
                self.assertEqual(r.status_code, 303, r.text[:300])
                self.assertIn("needs an operator account", self.flash(r))
                self.assertNotIn("zmcp_", r.text)
        self.assertEqual(self.path.read_text(), self.before)
        self.assertEqual(sorted(self.doc()["tokens"]), ["ci"])

    def test_it_cannot_regenerate_edit_or_revoke_a_token(self):
        client, _session = self.sign_in("guest")
        for path, data in (("/tokens/ci/regenerate", {}), ("/tokens/ci/revoke", {}),
                           ("/tokens/ci", {"name": "CI", "scopes": ["monitoring"], "_cfg_mtime": self.mtime()})):
            with self.subTest(path=path):
                r = client.post(path, data=data)
                self.assertEqual(r.status_code, 303, r.text[:300])
                self.assertIn("needs an operator account", self.flash(r))
                self.assertNotIn("zmcp_", r.text)
        self.assertEqual(self.path.read_text(), self.before)

    def test_it_cannot_write_a_report_template(self):
        client, _session = self.sign_in("guest")
        r = client.post("/templates/create", data={"name": "mine", "content": "<p>x</p>"})
        self.assertEqual(r.status_code, 303, r.text[:300])
        self.assertIn("needs an operator account", self.flash(r))

    def test_a_session_made_with_such_a_role_is_a_viewer_too(self):
        """Not only the sign-in form: whatever makes a session gets one of the three roles."""
        for role in ("Viewer", "readonly", "Operator", "ADMIN", "", " operator"):
            with self.subTest(role=role):
                token = self.admin.sessions.create_session("guest", role, "testclient")
                self.assertEqual(self.admin.sessions.validate_session(token).role, "viewer")

    def test_the_handlers_name_the_roles_that_may(self):
        """An allow-list: a role nobody thought of is refused, not let through."""
        import inspect
        from zabbix_mcp.admin.views import templates, tokens
        for handler in (tokens.token_create, tokens.token_detail, tokens.token_revoke, tokens.token_regenerate,
                        templates.template_create, templates.template_edit, templates.template_preview):
            source = inspect.getsource(handler)
            self.assertNotIn('session.role == "viewer"', source, handler.__name__)
            self.assertNotIn('session.role != "viewer"', source, handler.__name__)
            self.assertIn('("admin", "operator")', source, handler.__name__)

    def test_the_token_rule_refuses_an_unknown_role(self):
        from types import SimpleNamespace
        from zabbix_mcp.admin.views.tokens import _above_role, _stored_above_role
        token = SimpleNamespace(scopes=["monitoring"], allow_metrics=False)
        for role in ("Viewer", "readonly", "Operator", ""):
            with self.subTest(role=role):
                self.assertTrue(_above_role(role, token))
                self.assertTrue(_stored_above_role(role, {"scopes": ["monitoring"]}))
        self.assertFalse(_above_role("operator", token))
        self.assertFalse(_stored_above_role("operator", {"scopes": ["monitoring"]}))


# C ---------------------------------------------------------------------------

class TestTheScopeAClientRegistersIsBounded(_Flow):

    default_scopes = None       # the default: ["*"], which is no ceiling

    def test_a_long_scope_is_refused(self):
        # names that differ: MCP SDK 2.4 folds a repeated name before the
        # provider sees the scope, so only different names reach the bound
        r = self.register(" ".join(f"scope{n}" for n in range(400)))          # 3,300 characters
        self.assertEqual(r.status_code, 400, r.text[:300])
        self.assertEqual(r.json()["error"], "invalid_client_metadata")
        self.assertEqual(self.provider._clients, {})

    def test_megabytes_of_names_are_refused(self):
        r = self.register(" ".join(f"a{n}" for n in range(30_000)))        # 200 kB, under the body limit
        self.assertEqual(r.status_code, 400, r.text[:300])
        self.assertEqual(self.provider._clients, {})

    def test_many_short_names_are_refused(self):
        r = self.register(" ".join(f"s{i}" for i in range(101)))    # under 2,000 characters
        self.assertEqual(r.status_code, 400, r.text[:300])
        self.assertEqual(self.provider._clients, {})

    def test_every_scope_there_is_still_registers(self):
        from zabbix_mcp.config import TOOL_GROUPS
        names = sorted(set(TOOL_GROUPS) | {prefix for group in TOOL_GROUPS.values() for prefix in group})
        r = self.register(" ".join(names))
        self.assertEqual(r.status_code, 201, r.text[:300])
        self.assertEqual(r.json()["scope"].split(), names)

    def test_the_usual_registrations_are_untouched(self):
        for scope in (None, "*", "monitoring alerts"):
            with self.subTest(scope=scope):
                self.assertEqual(self.register(scope).status_code, 201)


class TestTheRestOfARegistrationIsBounded(_Flow):
    """contacts, jwks, software_id and the optional URIs had no limit but the body's."""

    default_scopes = None

    def post(self, **more):
        return self.http().post("/register", json={
            "client_name": "new client", "redirect_uris": ["https://client.example.com/cb"],
            "token_endpoint_auth_method": "none", "grant_types": ["authorization_code", "refresh_token"],
            "response_types": ["code"], **more})

    def test_large_fields_the_server_does_not_use_are_refused(self):
        for field, value in (("contacts", ["a" * 1000] * 100), ("jwks", {"keys": [{"n": "A" * 100_000}]}),
                             ("software_id", "s" * 100_000), ("software_version", "v" * 100_000),
                             ("client_uri", "https://client.example.com/" + "p" * 100_000)):
            with self.subTest(field=field):
                r = self.post(**{field: value})
                self.assertEqual(r.status_code, 400, r.text[:200])
                self.assertEqual(r.json()["error"], "invalid_client_metadata")
        self.assertEqual(self.provider._clients, {})

    def test_a_registration_at_the_limits_of_the_named_fields_still_fits(self):
        r = self.post(client_name="n" * 100, scope="monitoring alerts",
                      redirect_uris=["https://client.example.com/cb?" + "q" * 1960 + str(i) for i in range(10)])
        self.assertEqual(r.status_code, 201, r.text[:300])

    def test_ordinary_optional_fields_are_kept(self):
        r = self.post(contacts=["ops@example.com"], software_id="client", software_version="1.2.3",
                      client_uri="https://client.example.com/", logo_uri="https://client.example.com/logo.png")
        self.assertEqual(r.status_code, 201, r.text[:300])
        self.assertEqual(r.json()["software_version"], "1.2.3")

    def test_the_audit_row_of_a_registration_stays_small(self):
        self.assertEqual(self.post(scope=" ".join(f"s{i}" for i in range(100))).status_code, 201)
        rows = [line for line in self.audit.read_text().splitlines() if "oauth.client_register" in line]
        self.assertEqual(len(rows), 1)
        self.assertLess(len(rows[0]), 4096)


class TestItIsBoundedUnderACeilingToo(_Flow):

    default_scopes = '["monitoring"]'

    def test_a_long_scope_is_refused(self):
        r = self.register(" ".join(f"scope{n}" for n in range(400)))
        self.assertEqual(r.status_code, 400, r.text[:300])
        self.assertEqual(self.provider._clients, {})

    def test_more_than_the_ceiling_is_still_cut_down(self):
        r = self.register("monitoring users")
        self.assertEqual(r.status_code, 201, r.text[:300])
        self.assertEqual(r.json()["scope"], "monitoring")


# D ---------------------------------------------------------------------------

class TestTheLastTokenAfterOAuthWasSwitchedOff(_Case):
    """[oauth].enabled is read at start: after the switch-off the running
    value is still true, and the file is what the next start reads."""

    def setUp(self):
        super().setUp()
        object.__setattr__(self.admin.config.oauth, "enabled", True)       # as the server started

    def oauth_in_file(self, enabled: bool) -> None:
        with open(self.path, "a", encoding="utf-8") as config:
            config.write(f"\n[oauth]\nenabled = {'true' if enabled else 'false'}\n")

    def test_deleting_it_warns(self):
        self.oauth_in_file(False)
        r = self.client().post("/tokens/ci/delete")
        self.assertEqual(r.status_code, 303, r.text[:300])
        self.assertIn("WITHOUT authentication", self.flash(r))
        self.assertIn("OAuth is switched off in config.toml", self.flash(r))
        self.assertNotIn("ci", self.doc().get("tokens", {}))

    def test_deleting_it_in_bulk_warns(self):
        self.oauth_in_file(False)
        r = self.client().post("/tokens/bulk-delete", data={"ids": ["ci"]})
        self.assertEqual(r.status_code, 303, r.text[:300])
        self.assertIn("WITHOUT authentication", self.flash(r))

    def test_no_warning_while_the_file_keeps_oauth_on(self):
        self.oauth_in_file(True)
        r = self.client().post("/tokens/ci/delete")
        self.assertNotIn("WITHOUT authentication", self.flash(r))
        self.assertIn("deleted", self.flash(r))

    def test_no_warning_while_another_token_is_left(self):
        self.oauth_in_file(False)
        from zabbix_mcp.token_store import TokenStore
        _raw, token_hash = TokenStore.generate_token()
        with open(self.path, "a", encoding="utf-8") as config:
            config.write(f'\n[tokens.other]\nname = "Other"\ntoken_hash = "{token_hash}"\n')
        r = self.client().post("/tokens/ci/delete")
        self.assertNotIn("WITHOUT authentication", self.flash(r))

    def test_the_last_token_of_a_server_without_oauth_warns_as_before(self):
        object.__setattr__(self.admin.config.oauth, "enabled", False)
        r = self.client().post("/tokens/ci/delete")
        self.assertIn("every client is refused now", self.flash(r))
        self.assertIn("WITHOUT authentication", self.flash(r))

    def test_the_restart_notice_goes_by_the_file_too(self):
        import inspect
        from types import SimpleNamespace
        from zabbix_mcp import server
        self.oauth_in_file(False)
        running = SimpleNamespace(server=SimpleNamespace(auth_token=None), oauth=SimpleNamespace(enabled=True))
        self.assertEqual(server._auth_in_file(str(self.path), running), (False, False))
        self.assertEqual(server._auth_in_file(None, running), (False, True))
        self.assertEqual(server._auth_in_file(str(self.dir / "absent.toml"), running), (False, True))
        self.assertIn("_auth_in_file(reloader.path, config)", inspect.getsource(server._wire_reload))


_LEGACY = """
[tokens.legacy]
name = "Legacy Token"
token_hash = "{h}"
scopes = ["*"]
read_only = false
is_legacy = true
"""


class TestADeletedLegacyTokenStaysDeleted(_Case):

    SECRET = "legacy-secret-0123456789abcdef0123456789abcdef"

    def setUp(self):
        super().setUp()
        import hashlib
        from zabbix_mcp.admin.config_writer import load_config_document
        text = self.path.read_text().replace("[server]\n", f'[server]\nauth_token = "{self.SECRET}"\n', 1)
        self.path.write_text(text + _LEGACY.format(h="sha256:" + hashlib.sha256(self.SECRET.encode()).hexdigest()))
        self.admin.token_store.load_from_config(load_config_document(str(self.path)).get("tokens", {}))

    def next_start(self):
        """The token store as the next start builds it (server.run_server)."""
        from zabbix_mcp.config import load_config
        from zabbix_mcp.token_store import TokenStore
        config = load_config(str(self.path))
        store = TokenStore()
        tokens = self.doc().get("tokens", {})
        if tokens:
            store.load_from_config(tokens)
        if config.server.auth_token and store.token_count == 0:
            store.load_legacy_token(config.server.auth_token)
        return store

    def test_its_source_goes_with_it(self):
        self.assertIsNotNone(self.next_start().verify(self.SECRET))
        r = self.client().post("/tokens/legacy/delete")
        self.assertEqual(r.status_code, 303, r.text[:300])
        self.assertIn("auth_token in [server] of config.toml, was removed too", self.flash(r))
        self.assertNotIn("auth_token", self.doc()["server"])
        self.assertNotIn(self.SECRET, self.path.read_text())

    def test_it_is_not_back_after_the_last_token_went(self):
        admin = self.client()
        admin.post("/tokens/legacy/delete")
        admin.post("/tokens/ci/delete")
        store = self.next_start()
        self.assertEqual(store.token_count, 0)
        self.assertIsNone(store.verify(self.SECRET))

    def test_in_bulk_as_well(self):
        r = self.client().post("/tokens/bulk-delete", data={"ids": ["legacy", "ci"]})
        self.assertIn("was removed too", self.flash(r))
        self.assertIn("WITHOUT authentication", self.flash(r))
        self.assertNotIn("auth_token", self.doc()["server"])
        self.assertIsNone(self.next_start().verify(self.SECRET))

    def test_deleting_another_token_leaves_it(self):
        r = self.client().post("/tokens/ci/delete")
        self.assertNotIn("removed too", self.flash(r))
        self.assertEqual(self.doc()["server"]["auth_token"], self.SECRET)
        self.assertIn("legacy", self.doc()["tokens"])

    def test_the_removal_is_in_the_audit_log(self):
        self.client().post("/tokens/legacy/delete")
        self.assertIn("auth_token_remove", self.audit.read_text())


class TestAChangedAuthTokenIsNamedAtStart(unittest.TestCase):

    def store(self, secret: str | None):
        import hashlib
        from zabbix_mcp.token_store import TokenStore
        store = TokenStore()
        if secret is not None:
            store.load_from_config({"legacy": {
                "name": "Legacy Token", "is_legacy": True, "scopes": ["*"],
                "token_hash": "sha256:" + hashlib.sha256(secret.encode()).hexdigest()}})
        return store

    def test_a_value_that_is_not_the_migrated_one(self):
        from zabbix_mcp import server
        with self.assertLogs("zabbix_mcp", level="WARNING") as logs:
            self.assertTrue(server._warn_auth_token_not_accepted("the-new-value", self.store("the-old-value")))
        text = "\n".join(logs.output)
        self.assertIn("its value is not accepted", text)
        self.assertIn("still valid as [tokens.legacy]", text)
        self.assertNotIn("the-new-value", text)
        self.assertNotIn("the-old-value", text)

    def test_nothing_is_said_when_it_is_the_one_accepted_or_there_is_none(self):
        from zabbix_mcp import server
        with self.assertNoLogs("zabbix_mcp", level="WARNING"):
            self.assertFalse(server._warn_auth_token_not_accepted("same", self.store("same")))
            self.assertFalse(server._warn_auth_token_not_accepted(None, self.store("same")))
            # before the migration: the start imports it
            self.assertFalse(server._warn_auth_token_not_accepted("first-start", self.store(None)))

    def test_the_start_asks(self):
        import inspect
        from zabbix_mcp import server
        self.assertIn("_warn_auth_token_not_accepted(config.server.auth_token, token_store)",
                      inspect.getsource(server.run_server))


class TestOneBadTokenEntryDoesNotTakeTheOthers(unittest.TestCase):

    def test_an_entry_the_loader_raises_on_is_skipped(self):
        from unittest import mock
        from zabbix_mcp import timezones
        from zabbix_mcp.token_store import TokenStore
        good, good_hash = TokenStore.generate_token()
        _bad, bad_hash = TokenStore.generate_token()

        def platform_error(name):
            if name == "Europe":
                raise IsADirectoryError(21, "Is a directory")       # what CPython 3.10 to 3.12 do
            return name
        store = TokenStore()
        with mock.patch.object(timezones, "validate_timezone", platform_error), \
                self.assertLogs("zabbix_mcp", level="ERROR") as logs:
            store.load_from_config({
                "bad": {"name": "Bad", "token_hash": bad_hash, "timezone": "Europe"},
                "good": {"name": "Good", "token_hash": good_hash, "scopes": ["monitoring"]},
            })
        self.assertEqual(store.token_count, 1)
        self.assertIsNotNone(store.verify(good))
        self.assertIn("Token 'bad' could not be loaded and is skipped", "\n".join(logs.output))


class TestATokensSectionWithoutATokenStartsClosed(unittest.TestCase):
    """A real server: the defect was in what run_server wires."""

    def start(self, tokens: str):
        import socket
        import subprocess
        import tempfile
        import time
        import urllib.error
        import urllib.request
        from pathlib import Path
        root = Path(__file__).resolve().parent.parent
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            port = probe.getsockname()[1]
        config = Path(tmp.name) / "config.toml"
        config.write_text(f'[server]\ntransport = "http"\nhost = "127.0.0.1"\nport = {port}\n'
                          f'log_file = "{tmp.name}/server.log"\n[admin]\nenabled = false\n'
                          '[zabbix.x]\nurl = "https://127.0.0.1:65535"\napi_token = "t"\nverify_ssl = false\n'
                          + tokens)
        log = open(Path(tmp.name) / "out.log", "w")
        self.addCleanup(log.close)
        process = subprocess.Popen(
            [sys.executable, "-c", "from zabbix_mcp.cli import main; main()", "--config", str(config)],
            stdout=log, stderr=subprocess.STDOUT, env=dict(os.environ, PYTHONPATH=str(root / "src")))

        def stop():
            process.terminate()
            try:
                process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                process.kill()
        self.addCleanup(stop)
        deadline = time.time() + 40
        while True:
            try:
                with urllib.request.urlopen(f"http://127.0.0.1:{port}/health", timeout=2) as answer:
                    if answer.status == 200:
                        break
            except Exception:
                if time.time() > deadline or process.poll() is not None:
                    self.fail("server did not start: " + (Path(tmp.name) / "out.log").read_text()[-1500:])
                time.sleep(0.3)
        request = urllib.request.Request(
            f"http://127.0.0.1:{port}/mcp", method="POST",
            headers={"Content-Type": "application/json", "Accept": "application/json, text/event-stream"},
            data=b'{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18",'
                 b'"capabilities":{},"clientInfo":{"name":"t","version":"0"}}}')
        try:
            with urllib.request.urlopen(request, timeout=10) as answer:
                status = answer.status
        except urllib.error.HTTPError as error:
            status = error.code
        return status, (Path(tmp.name) / "server.log").read_text()

    def test_a_section_whose_entries_are_no_tokens(self):
        status, log = self.start('[tokens.ci]\nname = "CI"\nscopes = ["monitoring"]\n')
        self.assertEqual(status, 401)
        self.assertIn("no token could be loaded", log)
        self.assertNotIn("server is unauthenticated", log)

    def test_no_section_is_an_open_server_on_loopback_as_before(self):
        status, _log = self.start("")
        self.assertEqual(status, 200)


if __name__ == "__main__":
    unittest.main()
