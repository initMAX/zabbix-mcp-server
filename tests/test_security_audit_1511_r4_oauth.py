"""OAuth, tokens and the audit log for v1.51.1, fourth part.

 1. A token refreshed from a grant keeps the audience the grant was made for:
    one that was granted for another resource server is refused here before
    and after every refresh. The addresses clients send for this server (with
    or without a path, a trailing slash, the host in another case, the default
    port) work as before, and nothing is refused at /authorize.
 2. The token store is read from config.toml at every reload, so a token the
    portal put in while edits made by hand waited leaves when it is taken out
    of the file by hand.
 3. ``[tokens.legacy]`` follows ``[server].auth_token``: a value replaced in
    the file is the one accepted after the restart and the old one is not. A
    token that was regenerated in the portal is not overwritten. A removed
    line does not end the token, and every start says so.
 4. A failed OAuth sign-in writes a short row: a name no account can have is
    answered before anything is logged, a name that is no account is written
    as the placeholder the portal uses, and a text is bounded by what it takes
    in the file.
 5. A registration writes a short row, and the rows written before a login
    have a budget of their own, so they cannot push the others out.
 6. Smaller ones: the ceiling of self-registered clients is the
    administrator's, a sign-in posted by another site is not counted, the
    pages are not framed, an application address is shown with its scheme, a
    user named "anonymous" loses the grants like any other, a code removed
    with its user gives no tokens, a session belongs to the user, IPv4-mapped
    addresses are counted apart, and a refusal follows the client's log switch.

In process: the SDK's auth routes with the server's own sign-in handler, the
portal through its whole middleware chain, the reloader with the hooks of the
server, and the start of the token store as ``run_server`` does it.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import os
import re
import sys
import time
import unittest
from types import SimpleNamespace
from unittest import mock
from urllib.parse import parse_qs, urlparse

sys.path.insert(0, os.path.dirname(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from test_oauth_scope_ceiling import _CB, _URL  # noqa: E402
from test_portal_forms_1461 import _Case as _PortalCase  # noqa: E402
from test_security_audit_1511_r2_oauth import _PASSWORD, _Site, _client, _params, _provider  # noqa: E402

from mcp.server.auth.provider import TokenError  # noqa: E402

from zabbix_mcp import limits, oauth_login, oauth_provider, reload, server  # noqa: E402
from zabbix_mcp.admin import audit_writer, config_writer  # noqa: E402
from zabbix_mcp.config import load_config  # noqa: E402
from zabbix_mcp.oauth_provider import _PendingAuthorization  # noqa: E402
from zabbix_mcp.token_store import LOG_OWNER_OFF, TokenStore, current_client_ip  # noqa: E402


def _hash(secret: str) -> str:
    return "sha256:" + hashlib.sha256(secret.encode()).hexdigest()


def _accepted(provider, access_token: str) -> bool:
    return asyncio.run(provider.load_access_token(access_token)) is not None


# 1 ---------------------------------------------------------------------------

class TestARefreshedTokenKeepsTheAudienceOfTheGrant(_Site):

    def grant(self, resource: str | None) -> dict:
        """A whole sign-in on "desk" with *resource* at /authorize: the token answer."""
        import base64
        import secrets
        self.verifier = secrets.token_urlsafe(48)
        challenge = base64.urlsafe_b64encode(hashlib.sha256(self.verifier.encode()).digest()).rstrip(b"=").decode()
        query = {"response_type": "code", "client_id": "desk", "redirect_uri": _CB, "scope": "monitoring",
                 "code_challenge": challenge, "code_challenge_method": "S256", "state": "s"}
        if resource is not None:
            query["resource"] = resource
        self.browser = self.http()
        answer = self.browser.get("/authorize", params=query)
        self.assertEqual(answer.status_code, 302, answer.text[-300:])
        self.assertIn("request_id=", answer.headers["location"], "nothing is refused at /authorize")
        request_id = parse_qs(urlparse(answer.headers["location"]).query)["request_id"][0]
        page = self.browser.post("/oauth/login", data={
            "request_id": request_id, "username": "boss", "password": _PASSWORD})
        self.assertEqual(page.status_code, 200, page.text[-300:])
        field = re.search(r'name="consent_token" value="([^"]+)"', page.text).group(1)
        token = self.exchange("desk", self.code(request_id, field, ["monitoring"]))
        self.assertEqual(token.status_code, 200, token.text)
        return token.json()

    def refresh(self, token: dict) -> dict:
        answer = self.browser.post("/token", data={
            "grant_type": "refresh_token", "refresh_token": token["refresh_token"], "client_id": "desk"})
        self.assertEqual(answer.status_code, 200, answer.text)
        return answer.json()

    def test_a_token_granted_for_another_server_is_not_accepted_after_a_refresh(self):
        with self.assertLogs("zabbix_mcp.oauth", level="WARNING"):
            first = self.grant("https://other-mcp.example/mcp")
            self.assertFalse(_accepted(self.provider, first["access_token"]))
            second = self.refresh(first)
            self.assertFalse(_accepted(self.provider, second["access_token"]),
                             "the refresh turned a token for another server into one for this server")
            third = self.refresh(second)
            self.assertFalse(_accepted(self.provider, third["access_token"]), "and so did the refresh after it")

    def test_the_refreshed_token_carries_the_audience_that_was_asked_for(self):
        with self.assertLogs("zabbix_mcp.oauth", level="WARNING"):
            second = self.refresh(self.grant("https://other-mcp.example/mcp"))
        self.assertEqual(self.provider._access_tokens[second["access_token"]].resource,
                         "https://other-mcp.example/mcp")

    def test_the_addresses_clients_send_for_this_server_work_before_and_after_a_refresh(self):
        for resource in (None, _URL, _URL + "/", _URL + "/mcp", _URL + "/mcp/", _URL + "/sse"):
            with self.subTest(resource=resource):
                first = self.grant(resource)
                self.assertTrue(_accepted(self.provider, first["access_token"]))
                second = self.refresh(first)
                self.assertTrue(_accepted(self.provider, second["access_token"]))
                self.assertTrue(_accepted(self.provider, self.refresh(second)["access_token"]))

    def test_the_same_address_written_another_way_is_this_server(self):
        # a client that sends the address as its user typed it: such a token
        # used to work only from its first refresh on, which is the defect
        for resource in ("https://MCP.Example.COM/mcp", "https://mcp.example.com:443", "HTTPS://mcp.example.com:443/mcp/"):
            with self.subTest(resource=resource):
                first = self.grant(resource)
                self.assertTrue(_accepted(self.provider, first["access_token"]))
                self.assertTrue(_accepted(self.provider, self.refresh(first)["access_token"]))

    def test_what_is_not_this_server_stays_refused(self):
        matches = oauth_provider._audience_matches
        for other in ("https://mcp.example.com.attacker.example/mcp", "http://mcp.example.com/mcp",
                      "https://mcp.example.com:8443/mcp", "https://user@mcp.example.com/mcp",
                      "https://mcp.example.computer", "cursor://mcp.example.com", "not a url"):
            with self.subTest(other=other):
                self.assertFalse(matches(other, _URL))

    def test_the_log_says_why_such_a_client_is_refused(self):
        with self.assertLogs("zabbix_mcp.oauth", level="WARNING") as logs:
            self.grant("https://other-mcp.example/mcp")
        text = "\n".join(logs.output)
        self.assertIn("'https://other-mcp.example/mcp', which is not this MCP server", text)
        self.assertIn("[server].public_url", text)

    def test_nothing_is_logged_for_a_grant_for_this_server(self):
        with self.assertNoLogs("zabbix_mcp.oauth", level="WARNING"):
            self.refresh(self.grant(_URL + "/mcp"))


# 2 ---------------------------------------------------------------------------

class TestTheTokenStoreIsReadAtEveryReload(_PortalCase):
    """The portal over the reloader of a running server, with the server's own hooks."""

    def setUp(self):
        super().setUp()
        self.reloader = self.admin.reloader
        self.store = self.admin.token_store
        config_writer.on_config_written(self.path, self.reloader.after_write, before=self.reloader.before_write)
        self.addCleanup(config_writer.on_config_written, self.path, None)
        server._wire_reload(
            self.reloader, config=self.admin.config, mcp=mock.MagicMock(), client_manager=mock.MagicMock(),
            token_store=self.store, oauth_provider=None, health_monitor=mock.MagicMock(), transport="stdio",
            host="127.0.0.1", port=8080, sdk_security=mock.MagicMock(), access_layers={}, auth_at_start=True)

    def edit_by_hand(self, change) -> None:
        self.path.write_text(change(self.path.read_text()))

    def a_token_made_while_hand_edits_wait(self) -> None:
        # an edit made outside the portal that nobody applied yet
        self.edit_by_hand(lambda text: "# a note made by hand\n" + text)
        answer = self.client().post("/tokens/create", data={
            "name": "Late", "scopes": "monitoring", "allowed_servers": "a", "read_only": "1"})
        self.assertEqual(answer.status_code, 200, answer.text[-300:])
        self.assertIn("late", self.doc()["tokens"])
        self.assertIsNotNone(self.store.get_token("late"), "the portal puts a token change into effect at once")
        self.assertTrue(self.reloader.outside_pending, "the edit made by hand still waits")

    def without_the_table(self, token_id: str):
        def change(text: str) -> str:
            head, _sep, rest = text.partition(f"[tokens.{token_id}]\n")
            tail = rest.partition("\n[")
            return head + ("[" + tail[2] if tail[1] else "")
        return change

    def test_a_token_taken_out_of_the_file_by_hand_is_gone_after_the_reload(self):
        self.a_token_made_while_hand_edits_wait()
        self.edit_by_hand(self.without_the_table("late"))
        self.assertNotIn("late", self.doc().get("tokens", {}))
        result = self.reloader.apply(source="SIGHUP")
        self.assertTrue(result.ok, result.error)
        self.assertIsNone(self.store.get_token("late"),
                          "the token the owner removed from config.toml still authenticates")
        self.assertIsNotNone(self.store.get_token("ci"), "the other token stays")

    def test_a_token_revoked_by_hand_is_revoked_after_the_reload(self):
        self.a_token_made_while_hand_edits_wait()
        self.edit_by_hand(lambda text: text.replace('[tokens.late]\n', '[tokens.late]\nis_active = false\n', 1))
        self.assertTrue(self.reloader.apply(source="SIGHUP").ok)
        self.assertTrue(self.store.get_token("late").revoked)

    def test_the_reload_says_that_the_tokens_changed(self):
        self.a_token_made_while_hand_edits_wait()
        self.edit_by_hand(self.without_the_table("late"))
        result = self.reloader.apply(source="SIGHUP")
        self.assertIn("MCP tokens", " | ".join(change.text() for change in result.applied))

    def test_a_reload_that_changes_no_token_reports_none(self):
        self.edit_by_hand(lambda text: "# a note made by hand\n" + text)
        result = self.reloader.apply(source="SIGHUP")
        self.assertTrue(result.ok, result.error)
        self.assertNotIn("MCP tokens", " | ".join(change.text() for change in result.applied))
        self.assertIsNotNone(self.store.get_token("ci"))

    def test_the_use_count_of_a_token_survives_a_reload(self):
        self.store.get_token("ci").use_count = 7
        self.reloader.apply(source="SIGHUP")
        self.assertEqual(self.store.get_token("ci").use_count, 7)

    def test_a_legacy_token_that_lives_in_memory_only_stays_while_the_file_names_none(self):
        # a start whose config.toml could not be written: auth_token is in the store only
        store = TokenStore()
        store.load_legacy_token("only-in-memory-0123456789abcdef")
        config = SimpleNamespace(server=SimpleNamespace(auth_token="only-in-memory-0123456789abcdef"))
        self.assertFalse(server._reload_token_store(store, config, None))
        self.assertIsNotNone(store.verify("only-in-memory-0123456789abcdef"))
        # and it gives way to the tokens of the file, as before
        self.assertTrue(server._reload_token_store(store, config, {"x": {"token_hash": _hash("x-secret")}}))
        self.assertIsNone(store.verify("only-in-memory-0123456789abcdef"))


# 3 ---------------------------------------------------------------------------

_LEGACY = '''
[tokens.legacy]
name = "Legacy Token"
token_hash = "{h}"
migrated_from = "{h}"
scopes = ["monitoring"]
read_only = true
is_legacy = true
'''


class TestTheLegacyTokenFollowsAuthToken(_PortalCase):

    OLD = "legacy-secret-old-0123456789abcdef0123456789"
    NEW = "legacy-secret-new-fedcba9876543210fedcba9876"

    def setUp(self):
        super().setUp()
        # a server that was started once with auth_token: the token is migrated
        self.set_auth_token(self.OLD)
        self.path.write_text(self.path.read_text() + _LEGACY.format(h=_hash(self.OLD)))

    def set_auth_token(self, value: str | None) -> None:
        text = re.sub(r'(?m)^auth_token = .*\n', "", self.path.read_text())
        if value is not None:
            text = text.replace("[server]\n", f'[server]\nauth_token = "{value}"\n', 1)
        self.path.write_text(text)

    def start(self) -> TokenStore:
        """The token store as a start builds it (server.run_server)."""
        config = load_config(str(self.path))
        object.__setattr__(config, "_config_path", str(self.path))     # as cli.main does
        store = TokenStore()
        tokens = self.doc().get("tokens", {})
        if tokens:
            store.load_from_config(tokens)
        server._adopt_legacy_token(config, store)
        server._warn_auth_token_not_accepted(config.server.auth_token, store)
        self.config = config
        return store

    def test_a_replaced_auth_token_is_the_one_accepted_after_the_restart(self):
        self.set_auth_token(self.NEW)
        with self.assertLogs("zabbix_mcp", level="WARNING") as logs:
            store = self.start()
        self.assertIsNone(store.verify(self.OLD), "the value the owner replaced still authenticates")
        self.assertIsNotNone(store.verify(self.NEW), "the value in config.toml is refused")
        said = [line for line in logs.output if "auth_token" in line]
        self.assertEqual(len(said), 1, said)
        self.assertIn("[tokens.legacy] now accepts the new value", said[0])
        self.assertNotIn(self.NEW, "\n".join(logs.output))
        self.assertNotIn(self.OLD, "\n".join(logs.output))

    def test_the_file_holds_the_new_hash_and_what_was_set_for_the_token_stays(self):
        self.set_auth_token(self.NEW)
        with self.assertLogs("zabbix_mcp", level="WARNING"):
            store = self.start()
        stored = self.doc()["tokens"]["legacy"]
        self.assertEqual(stored["token_hash"], _hash(self.NEW))
        self.assertEqual(list(stored["scopes"]), ["monitoring"])
        self.assertIs(stored["read_only"], True)
        token = store.get_token("legacy")
        self.assertEqual((token.scopes, token.read_only, token.is_legacy), (["monitoring"], True, True))
        # the next start has nothing to do and says nothing
        with self.assertNoLogs("zabbix_mcp", level="WARNING"):
            self.assertIsNotNone(self.start().verify(self.NEW))

    def test_a_revoked_legacy_token_stays_revoked(self):
        self.path.write_text(self.path.read_text().replace("is_legacy = true\n", "is_legacy = true\nis_active = false\n"))
        self.set_auth_token(self.NEW)
        with self.assertLogs("zabbix_mcp", level="WARNING"):
            store = self.start()
        self.assertIsNone(store.verify(self.OLD))
        self.assertIsNone(store.verify(self.NEW))

    def test_an_unchanged_auth_token_changes_nothing_and_says_nothing(self):
        before = self.path.read_text()
        with self.assertNoLogs("zabbix_mcp", level="WARNING"):
            store = self.start()
        self.assertIsNotNone(store.verify(self.OLD))
        self.assertEqual(self.path.read_text(), before)

    def test_a_table_of_an_earlier_version_is_never_overwritten_by_auth_token(self):
        # Up to 1.51 a regenerate in the portal left no trace on the table, so a
        # table without "migrated_from" whose hash differs from auth_token may
        # hold the newer secret: the line in [server] must not bring the old one back.
        regenerated = "regenerated-in-the-portal-on-1.51-0123456789abcdef"
        text = self.path.read_text().replace(f'migrated_from = "{_hash(self.OLD)}"\n', "")
        self.path.write_text(text.replace(_hash(self.OLD), _hash(regenerated)))
        before = self.path.read_text()
        with self.assertLogs("zabbix_mcp", level="WARNING") as logs:
            store = self.start()
        self.assertIsNotNone(store.verify(regenerated), "the upgrade destroyed the regenerated secret")
        self.assertIsNone(store.verify(self.OLD), "the upgrade brought the replaced auth_token back")
        self.assertEqual(self.path.read_text(), before)
        self.assertIn("its value is not accepted", "\n".join(logs.output))
        server._reload_token_store(store, self.config, self.doc()["tokens"])
        self.assertIsNotNone(store.verify(regenerated))
        self.assertIsNone(store.verify(self.OLD))

    def test_a_token_regenerated_after_the_migration_is_not_followed_even_without_created_by(self):
        regenerated = "regenerated-later-0123456789abcdef0123456789abcd"
        text = self.path.read_text()
        self.path.write_text(text.replace(f'token_hash = "{_hash(self.OLD)}"', f'token_hash = "{_hash(regenerated)}"'))
        self.set_auth_token(self.NEW)
        with self.assertLogs("zabbix_mcp", level="WARNING"):
            store = self.start()
        self.assertIsNotNone(store.verify(regenerated))
        self.assertIsNone(store.verify(self.NEW))

    def test_a_migration_records_the_value_it_was_made_from(self):
        from zabbix_mcp.admin.config_writer import load_config_document, save_config_document
        doc = load_config_document(str(self.path))
        del doc["tokens"]               # a server that never had [tokens]
        save_config_document(str(self.path), doc)
        store = self.start()
        self.assertIsNotNone(store.verify(self.OLD))
        table = self.doc()["tokens"]["legacy"]
        self.assertEqual(table["migrated_from"], _hash(self.OLD))
        self.assertEqual(table["token_hash"], _hash(self.OLD))

    def test_a_token_regenerated_in_the_portal_is_not_put_back_to_auth_token(self):
        self.admin.token_store.load_from_config(self.doc()["tokens"])
        page = self.client().post("/tokens/legacy/regenerate")
        self.assertEqual(page.status_code, 200, page.text[-300:])
        regenerated = self.doc()["tokens"]["legacy"]["token_hash"]
        self.assertNotEqual(regenerated, _hash(self.OLD))
        # auth_token still holds the value the token had before (the leaked one)
        with self.assertLogs("zabbix_mcp", level="WARNING") as logs:
            store = self.start()
        self.assertIsNone(store.verify(self.OLD), "the restart brought the replaced secret back")
        self.assertEqual(self.doc()["tokens"]["legacy"]["token_hash"], regenerated)
        self.assertEqual(store.get_token("legacy").token_hash, regenerated)
        self.assertIn("its value is not accepted", "\n".join(logs.output))

    def test_a_removed_auth_token_does_not_end_the_token_and_every_start_says_so(self):
        # removing the line is what the portal and the start ask for after the migration
        self.set_auth_token(None)
        for _start in range(2):
            with self.assertLogs("zabbix_mcp", level="WARNING") as logs:
                store = self.start()
            self.assertIsNotNone(store.verify(self.OLD))
            text = "\n".join(logs.output)
            self.assertIn("no [server].auth_token", text)
            self.assertIn("still accepted", text)
            self.assertIn("[tokens.legacy]", text)
            self.assertIn("delete or revoke that token on the Tokens page", text)
            self.assertNotIn(self.OLD, text)

    def test_nothing_is_said_once_the_token_is_ended_or_made_an_ordinary_one(self):
        self.set_auth_token(None)
        text = self.path.read_text()
        for change in (lambda t: t.replace("is_legacy = true\n", "is_legacy = true\nis_active = false\n"),
                       lambda t: t.replace("is_legacy = true\n", "is_legacy = false\n"),
                       lambda t: t.replace("is_legacy = true\n", 'is_legacy = true\ncreated_by = "boss"\n'),
                       lambda t: t.partition("\n[tokens.legacy]")[0] + "\n"):
            self.path.write_text(change(text))
            with self.assertNoLogs("zabbix_mcp", level="WARNING"):
                self.start()

    def test_a_config_that_cannot_be_written_still_takes_the_new_value(self):
        self.set_auth_token(self.NEW)
        with mock.patch.object(config_writer, "save_config_document", side_effect=OSError("read-only file system")):
            with self.assertLogs("zabbix_mcp", level="WARNING") as logs:
                store = self.start()
        self.assertIsNone(store.verify(self.OLD))
        self.assertIsNotNone(store.verify(self.NEW))
        self.assertIn("could not be written", "\n".join(logs.output))
        # the file still holds the old hash: a reload does not bring the old value back
        self.assertEqual(self.doc()["tokens"]["legacy"]["token_hash"], _hash(self.OLD))
        server._reload_token_store(store, self.config, self.doc()["tokens"])
        self.assertIsNone(store.verify(self.OLD))
        self.assertIsNotNone(store.verify(self.NEW))

    def test_other_tokens_are_never_touched(self):
        self.set_auth_token(self.NEW)
        before = self.doc()["tokens"]["ci"]["token_hash"]
        with self.assertLogs("zabbix_mcp", level="WARNING"):
            store = self.start()
        self.assertEqual(self.doc()["tokens"]["ci"]["token_hash"], before)
        self.assertEqual(store.get_token("ci").token_hash, before)

    def test_the_first_start_migrates_the_token_as_before(self):
        self.path.write_text(self.path.read_text().partition("\n[tokens.")[0] + "\n")
        store = self.start()
        self.assertIsNotNone(store.verify(self.OLD))
        self.assertEqual(self.doc()["tokens"]["legacy"]["token_hash"], _hash(self.OLD))

    def test_the_reload_text_does_not_promise_that_a_restart_ends_the_old_value(self):
        why = reload.SETTINGS["server.auth_token"][2]
        self.assertNotIn("read once at start", why)
        self.assertIn("removed line does not end that token", why)
        self.assertIn("replaces the one in [tokens.legacy]", why)


# 4 ---------------------------------------------------------------------------

class TestAFailedOAuthSignInWritesAShortRow(_Site):

    def request(self) -> str:
        location = self.authorize("desk", "monitoring").headers["location"]
        return parse_qs(urlparse(location).query)["request_id"][0]

    def attempt(self, request_id: str, user: str, password: str):
        return self.browser.post("/oauth/login", data={"request_id": request_id, "username": user, "password": password})

    def size(self) -> int:
        return self.audit.stat().st_size if self.audit.exists() else 0

    def test_a_name_no_account_can_have_is_answered_without_a_row(self):
        request_id = self.request()
        name = "\U0001F600" * 4096           # twelve characters each in the file
        for _ in range(8):
            answer = self.attempt(request_id, name, "")
            self.assertEqual(answer.status_code, 401)
            self.assertIn("Invalid username or password.", answer.text)
        self.assertEqual(self.size(), 0, "a failed sign-in wrote a row of about 49 KB")
        self.assertEqual(self.audit_rows("oauth.login_failed"), [])
        # nothing was counted for it either: the real user of this address still signs in
        self.assertEqual(self.attempt(request_id, "boss", _PASSWORD).status_code, 200)

    def test_a_password_no_account_can_have_is_answered_the_same_way(self):
        answer = self.attempt(self.request(), "boss", "x" * 1025)
        self.assertEqual(answer.status_code, 401)
        self.assertEqual(self.size(), 0)

    def test_the_longest_name_and_password_an_account_can_have_are_still_checked(self):
        answer = self.attempt(self.request(), "n" * 64, "p" * 1024)
        self.assertEqual(answer.status_code, 401)
        self.assertEqual(len(self.audit_rows("oauth.login_failed")), 1)

    def test_a_name_that_is_no_account_is_not_written(self):
        # people type their password into the name field
        self.attempt(self.request(), "Portal-forms-147!", "boss")
        row = self.audit_rows("oauth.login_failed")[-1]
        self.assertEqual(row["user"], "(unknown user)")
        self.assertNotIn("Portal-forms-147!", self.audit.read_text())

    def test_the_name_of_an_account_is_written_as_before(self):
        request_id = self.request()
        self.attempt(request_id, "boss", "a wrong password")
        self.attempt(request_id, "boss", "")
        self.assertEqual([row["user"] for row in self.audit_rows("oauth.login_failed")], ["boss", "boss"])
        row = self.audit_rows("oauth.login_failed")[0]
        self.assertEqual((row["target_id"], row["details"]["reason"]), ("desk", "invalid_credentials"))

    def test_a_failed_sign_in_is_a_few_hundred_bytes(self):
        request_id = self.request()
        for name in ("boss", "\U0001F600" * 64, "x" * 64):
            before = self.size()
            self.attempt(request_id, name, "wrong")
            self.assertLess(self.size() - before, 600, name[:8])

    def test_a_sign_in_still_works(self):
        request_id, field = self.sign_in("desk", "monitoring")
        self.assertIsNotNone(field)
        self.assertEqual(self.audit_rows("oauth.login_success")[-1]["user"], "boss")


class TestATextIsBoundedByWhatItTakesInTheFile(unittest.TestCase):

    def line(self, **entry) -> str:
        return audit_writer._entry_line({"action": "tool_call", "user": "boss", "details": {}, **entry})

    def test_characters_that_are_written_as_escapes_count_as_what_they_take(self):
        line = self.line(user="\U0001F600" * 4096)
        self.assertLess(len(line), 9000, "4096 characters were 49 KB of the file")
        self.assertIn("(4096 characters, cut)", json.loads(line)["user"])
        self.assertLess(len(self.line(details={"text": "\x00" * 4096})), 9000)

    def test_a_long_text_in_plain_letters_is_kept_as_before(self):
        text = "a" * 4096
        self.assertEqual(json.loads(self.line(details={"text": text}))["details"]["text"], text)
        cut = json.loads(self.line(details={"text": "a" * 5000}))["details"]["text"]
        self.assertTrue(cut.startswith("a" * 4096 + "... (5000 characters, cut)"))

    def test_a_text_in_another_script_of_ordinary_length_is_kept_whole(self):
        text = "\u017dlu\u0165ou\u010dk\u00fd k\u016f\u0148 \u00fap\u011bl \u010f\u00e1belsk\u00e9 \u00f3dy. " * 20 + "\u76e3\u8996\u30b5\u30fc\u30d0\u30fc\u306e\u969c\u5bb3 " * 50
        self.assertEqual(json.loads(self.line(details={"text": text}))["details"]["text"], text)


# 5 ---------------------------------------------------------------------------

class TestARegistrationWritesAShortRow(_Site):

    def register_many_addresses(self, name: str = "new client", scope: str | None = None):
        body = {"client_name": name, "token_endpoint_auth_method": "none",
                "redirect_uris": [f"https://client.example.com/{n}/" + "a" * 1960 for n in range(10)],
                "grant_types": ["authorization_code", "refresh_token"], "response_types": ["code"]}
        if scope is not None:
            body["scope"] = scope
        return self.http().post("/register", json=body)

    def test_ten_addresses_of_two_thousand_characters_are_not_written_in_full(self):
        answer = self.register_many_addresses()
        self.assertEqual(answer.status_code, 201, answer.text[:300])
        self.assertEqual(len(answer.json()["redirect_uris"]), 10, "the registration itself is as before")
        self.assertLess(self.audit.stat().st_size, 2200, "one registration wrote a row of about 20 KB")
        row = self.audit_rows("oauth.client_register")[-1]
        self.assertEqual(row["details"]["redirect_uri_count"], 10)
        self.assertLessEqual(len(row["details"]["redirect_uris"]), 5)
        self.assertTrue(all(len(uri) <= 203 for uri in row["details"]["redirect_uris"]))

    def test_a_name_of_escaped_characters_does_not_make_the_row_long(self):
        self.assertEqual(self.register_many_addresses(name="\U0001F600" * 100).status_code, 201)
        self.assertLess(self.audit.stat().st_size, 2200)
        row = self.audit_rows("oauth.client_register")[-1]
        self.assertEqual((row["action"], row["target_type"]), ("oauth.client_register", "oauth_client"))

    def test_an_ordinary_registration_is_written_as_before(self):
        answer = self.register("monitoring")
        self.assertEqual(answer.status_code, 201, answer.text[:300])
        row = self.audit_rows("oauth.client_register")[-1]
        self.assertEqual(row["details"], {"client_name": "new client", "redirect_uris": [_CB],
                                          "token_endpoint_auth_method": "none", "scope": "monitoring"})
        self.assertEqual(row["target_id"], answer.json()["client_id"])


class TestRowsWrittenBeforeALoginHaveTheirOwnBudget(_PortalCase):

    def rows(self, action: str | None = None) -> list[dict]:
        if not self.audit.exists():
            return []
        rows = [json.loads(line) for line in self.audit.read_text().splitlines()]
        return [row for row in rows if action is None or row["action"] == action]

    def test_one_address_writes_a_bounded_number_of_such_rows_an_hour(self):
        with self.assertLogs("zabbix_mcp.admin", level="WARNING") as logs:
            for n in range(audit_writer.BEFORE_LOGIN_ROWS_PER_SOURCE + 50):
                audit_writer.write_audit("oauth.login_failed", user="(unknown user)", ip="203.0.113.9")
        self.assertEqual(len(self.rows("oauth.login_failed")), audit_writer.BEFORE_LOGIN_ROWS_PER_SOURCE)
        self.assertEqual(len(logs.output), 1, "said once, not for every row that was left out")
        self.assertIn("audit_rows_before_login_per_address_per_hour", logs.output[0])
        # another address is written as before
        audit_writer.write_audit("oauth.login_failed", user="boss", ip="198.51.100.7")
        self.assertEqual(self.rows()[-1]["ip"], "198.51.100.7")

    def test_one_ipv6_network_counts_as_one_address(self):
        with self.assertLogs("zabbix_mcp.admin", level="WARNING"):
            for n in range(audit_writer.BEFORE_LOGIN_ROWS_PER_SOURCE + 50):
                audit_writer.write_audit("oauth.client_register", ip=f"2001:db8:1:2::{n:x}")
        self.assertEqual(len(self.rows()), audit_writer.BEFORE_LOGIN_ROWS_PER_SOURCE)

    def test_a_flood_from_many_addresses_cannot_push_the_other_rows_out(self):
        audit_writer.write_audit("token_create", user="boss", target_type="token", target_id="ci", ip="10.0.0.1")
        with self.assertLogs("zabbix_mcp.admin", level="WARNING") as logs:
            for n in range(audit_writer.BEFORE_LOGIN_ROWS_TOTAL * 2):
                audit_writer.write_audit(
                    "oauth.client_register", user="(dynamic registration)", target_type="oauth_client",
                    details={"client_name": "x" * 100, "redirect_uris": ["https://c.example/" + "a" * 180] * 5,
                             "scope": "s" * 256},
                    ip=f"10.{n // 60000}.{n // 250 % 240}.{n % 250}")
        self.assertEqual(len(self.rows("oauth.client_register")), audit_writer.BEFORE_LOGIN_ROWS_TOTAL)
        self.assertIn("audit_rows_before_login_per_hour", "\n".join(logs.output))
        # an hour of it is a few megabytes of a log that keeps 150 MB
        self.assertLess(self.audit.stat().st_size,
                        audit_writer.BEFORE_LOGIN_ROWS_TOTAL * audit_writer.MAX_BEFORE_LOGIN_ENTRY_CHARS + 4096)
        self.assertLess(self.audit.stat().st_size, audit_writer.MAX_AUDIT_SIZE // 5)
        # what signed-in users do is written all the while
        audit_writer.write_audit("token_delete", user="boss", target_type="token", target_id="ci", ip="10.0.0.1")
        audit_writer.write_audit("login_success", user="boss", ip="10.0.0.1")
        self.assertEqual([row["action"] for row in self.rows()[-2:]], ["token_delete", "login_success"])
        self.assertEqual(self.rows()[0]["action"], "token_create")

    def test_the_first_row_of_the_next_hour_says_how_many_were_left_out(self):
        budget = audit_writer._BeforeLoginBudget()
        limit = audit_writer.BEFORE_LOGIN_ROWS_PER_SOURCE
        taken = [budget.take("203.0.113.9", "log", now=10.0) for _ in range(limit + 7)]
        self.assertEqual([t[0] for t in taken].count(True), limit)
        self.assertEqual(sum(1 for t in taken if t[2]), 1)
        written, left_out, _said = budget.take("203.0.113.9", "log", now=10.0 + audit_writer.BEFORE_LOGIN_WINDOW_SECONDS)
        self.assertEqual((written, left_out), (True, 7))
        self.assertEqual(budget.take("203.0.113.9", "log", now=11.0 + audit_writer.BEFORE_LOGIN_WINDOW_SECONDS)[:2],
                         (True, 0))

    def test_the_count_is_written_into_the_row(self):
        with mock.patch.object(audit_writer, "_before_login_budget") as budget:
            budget.take.return_value = (True, 42, "")
            audit_writer.write_audit("oauth.login_failed", user="boss", details={"reason": "invalid_credentials"})
        self.assertEqual(self.rows()[-1]["details"],
                         {"reason": "invalid_credentials", "rows_before_login_not_written": 42})

    def test_a_row_before_a_login_is_short_whatever_it_is_given(self):
        audit_writer.write_audit("oauth.login_failed", user="\U0001F600" * 4096, target_id="t" * 4096,
                                 details={"client_name": "n" * 4096, "more": ["x" * 4096] * 20}, ip="203.0.113.9")
        self.assertLessEqual(len(self.audit.read_text().splitlines()[-1]), audit_writer.MAX_BEFORE_LOGIN_ENTRY_CHARS)
        self.assertEqual(self.rows()[-1]["action"], "oauth.login_failed")

    def test_the_failed_sign_ins_of_the_portal_come_under_it_too(self):
        self.assertIn("login_failure", audit_writer.BEFORE_LOGIN_ACTIONS)
        self.assertIn("oauth.login_failed", audit_writer.BEFORE_LOGIN_ACTIONS)
        self.assertIn("oauth.client_register", audit_writer.BEFORE_LOGIN_ACTIONS)
        self.assertNotIn("login_success", audit_writer.BEFORE_LOGIN_ACTIONS)
        self.assertNotIn("tool_call", audit_writer.BEFORE_LOGIN_ACTIONS)

    def test_the_budget_is_far_above_what_the_address_limits_let_through(self):
        # five failed sign-ins in five minutes and 200 registrations an hour per address
        from zabbix_mcp.admin.auth import LoginRateLimiter
        per_hour = LoginRateLimiter.MAX_ATTEMPTS * 3600 // LoginRateLimiter.WINDOW
        self.assertGreaterEqual(audit_writer.BEFORE_LOGIN_ROWS_PER_SOURCE,
                                per_hour + oauth_provider._MAX_REGISTRATIONS_PER_SOURCE)
        self.assertGreaterEqual(audit_writer.BEFORE_LOGIN_ROWS_TOTAL, 10 * audit_writer.BEFORE_LOGIN_ROWS_PER_SOURCE)

    def test_both_bounds_are_limits_an_operator_can_set(self):
        self.assertEqual(limits.BY_NAME["audit_rows_before_login_per_address_per_hour"].default,
                         audit_writer.BEFORE_LOGIN_ROWS_PER_SOURCE)
        self.assertEqual(limits.BY_NAME["audit_rows_before_login_per_hour"].default,
                         audit_writer.BEFORE_LOGIN_ROWS_TOTAL)


# 6 ---------------------------------------------------------------------------

class TestTheCeilingIsTheAdministrators(_Site):

    default_scopes = '["monitoring"]'

    def setUp(self):
        super().setUp()
        # a client that registered itself (it has the time of its registration)
        # and one written by hand, both within what an operator may hand out
        self.path.write_text(self.path.read_text() + (
            f'\n[oauth_clients.self]\nclient_name = "Self"\nredirect_uris = ["{_CB}"]\n'
            'scope = "monitoring"\ntoken_endpoint_auth_method = "none"\nclient_id_issued_at = 1700000000\n'
            f'\n[oauth_clients.hand]\nclient_name = "Hand"\nredirect_uris = ["{_CB}"]\n'
            'scope = "monitoring"\ntoken_endpoint_auth_method = "none"\n'))
        self.provider.reload_clients()

    def test_an_operator_cannot_give_a_self_registered_client_more_than_the_ceiling(self):
        answer = self.narrow("self", ["monitoring", "alerts"], user="oper", role="operator")
        self.assertEqual(answer.status_code, 200, self.flash(answer))
        self.assertIn("beyond [oauth].default_scopes", answer.text)
        self.assertEqual(self.stored("self")["scope"], "monitoring")
        self.assertEqual(self.provider._clients["self"].scope, "monitoring")

    def test_a_save_by_an_operator_does_not_take_the_client_out_from_under_the_ceiling(self):
        answer = self.narrow("self", ["monitoring"], user="oper", role="operator")
        self.assertEqual(answer.status_code, 303, answer.text[-300:])
        self.assertNotIn("scope_set_in_portal", self.stored("self"))
        self.assertFalse(getattr(self.provider._clients["self"], "_scope_set_in_portal", False))

    def test_an_administrator_gives_more_and_that_is_kept(self):
        answer = self.narrow("self", ["monitoring", "alerts"])
        self.assertEqual(answer.status_code, 303, answer.text[-300:])
        self.assertEqual(self.stored("self")["scope"], "monitoring alerts")
        self.assertIs(self.stored("self")["scope_set_in_portal"], True)
        self.assertEqual(self.provider._clients["self"].scope, "monitoring alerts")
        # an operator may then take a scope away again, and the administrator's word stays
        answer = self.narrow("self", ["alerts"], user="oper", role="operator")
        self.assertEqual(answer.status_code, 303, answer.text[-300:])
        self.assertEqual(self.stored("self")["scope"], "alerts")
        self.assertIs(self.stored("self")["scope_set_in_portal"], True)
        self.assertEqual(self.provider._clients["self"].scope, "alerts")

    def test_a_client_written_by_hand_is_changed_by_an_operator_as_before(self):
        answer = self.narrow("hand", ["monitoring", "alerts"], user="oper", role="operator")
        self.assertEqual(answer.status_code, 303, answer.text[-300:])
        self.assertEqual(self.stored("hand")["scope"], "monitoring alerts")


class TestASignInPostedByAnotherSiteIsNotCounted(_Site):

    def request(self) -> str:
        location = self.authorize("desk", "monitoring").headers["location"]
        return parse_qs(urlparse(location).query)["request_id"][0]

    def test_such_posts_do_not_close_the_sign_in_for_the_address(self):
        request_id = self.request()
        for _ in range(8):
            answer = self.browser.post(
                "/oauth/login", data={"request_id": request_id, "username": "boss", "password": "a guess"},
                headers={"Sec-Fetch-Site": "cross-site", "Origin": "https://attacker.example"})
            self.assertEqual(answer.status_code, 403)
            self.assertIn("page of another site", answer.text)
        self.assertEqual(self.audit_rows("oauth.login_failed"), [])
        answer = self.browser.post("/oauth/login", data={
            "request_id": request_id, "username": "boss", "password": _PASSWORD},
            headers={"Sec-Fetch-Site": "same-origin", "Origin": _URL})
        self.assertEqual(answer.status_code, 200, "the people at that address were locked out by a foreign page")

    def test_a_consent_post_of_another_site_is_not_counted_either(self):
        request_id = self.request()
        for _ in range(8):
            self.browser.post("/oauth/login", data={"request_id": request_id, "step": "consent", "action": "allow"},
                              headers={"Sec-Fetch-Site": "cross-site"})
        self.assertTrue(oauth_login._oauth_login_limiter.check("testclient"))

    def test_a_browser_that_names_only_the_origin_is_held_to_it(self):
        request_id = self.request()
        data = {"request_id": request_id, "username": "boss", "password": "a guess"}
        self.assertEqual(self.browser.post("/oauth/login", data=data,
                                           headers={"Origin": "https://attacker.example"}).status_code, 403)
        for origin in (_URL, "https://MCP.example.com:443", "null"):
            with self.subTest(origin=origin):
                self.assertEqual(self.browser.post("/oauth/login", data=data, headers={"Origin": origin}).status_code, 401)

    def test_a_client_that_sends_neither_header_is_served_as_before(self):
        self.assertEqual(self.browser_post_plain().status_code, 200)

    def browser_post_plain(self):
        request_id = self.request()
        return self.browser.post("/oauth/login", data={
            "request_id": request_id, "username": "boss", "password": _PASSWORD})


class TestTheSignInPagesAreNotFramed(_Site):

    def check(self, response) -> None:
        self.assertEqual(response.headers.get("x-frame-options"), "DENY")
        self.assertIn("frame-ancestors 'none'", response.headers.get("content-security-policy", ""))
        self.assertEqual(response.headers.get("cache-control"), "no-store")

    def test_the_sign_in_form_the_consent_page_and_the_error_page(self):
        location = self.authorize("desk", "monitoring").headers["location"]
        request_id = parse_qs(urlparse(location).query)["request_id"][0]
        self.check(self.browser.get("/oauth/login", params={"request_id": request_id}))
        self.check(self.browser.post("/oauth/login", data={
            "request_id": request_id, "username": "boss", "password": "wrong"}))
        self.check(self.browser.post("/oauth/login", data={
            "request_id": request_id, "username": "boss", "password": _PASSWORD}))
        self.check(self.browser.get("/oauth/login", params={"request_id": "no-such-request"}))


class TestAnApplicationAddressIsShownWithItsScheme(unittest.TestCase):

    def host(self, uri: str) -> str:
        from mcp.server.auth.provider import AuthorizationParams
        from pydantic import AnyUrl
        pending = _PendingAuthorization(_client("x"), AuthorizationParams(
            state=None, scopes=None, code_challenge="x" * 43, redirect_uri=AnyUrl(uri),
            redirect_uri_provided_explicitly=True))
        return oauth_login._redirect_host(pending)

    def test_the_host_of_a_custom_scheme_does_not_read_as_a_web_host(self):
        self.assertEqual(self.host("evilapp://login.example-bank.com/cb"), "evilapp://login.example-bank.com")
        self.assertEqual(self.host("cursor://anysphere.cursor-retrieval/oauth/callback"),
                         "cursor://anysphere.cursor-retrieval")

    def test_a_web_address_is_shown_as_before(self):
        self.assertEqual(self.host("http://localhost:8765/callback"), "localhost:8765")
        self.assertEqual(self.host("https://chatgpt.com/connector/oauth/abc"), "chatgpt.com")


class _Provider(unittest.TestCase):

    def setUp(self):
        audit = mock.patch("zabbix_mcp.admin.audit_writer.write_audit")
        audit.start()
        self.addCleanup(audit.stop)
        self.provider = _provider()
        self.desk = _client("desk", "*")
        self.provider._clients["desk"] = self.desk

    def pair(self, subject: str, role: str = "admin"):
        return self.provider._mint_token_pair(client_id="desk", scopes=["*"], subject=subject, role=role,
                                              resource=None)

    def code(self, subject: str):
        self.provider.stash_pending("r1", _PendingAuthorization(self.desk, _params(["*"])))
        location = self.provider.complete_pending("r1", ["*"], subject=subject, role="admin")
        code = parse_qs(urlparse(location).query)["code"][0]
        return asyncio.run(self.provider.load_authorization_code(self.desk, code))


class TestAUserNamedAnonymousLosesTheGrantsLikeAnyOther(_Provider):

    def test_the_tokens_of_that_user_are_removed(self):
        pair = self.pair("anonymous", role="operator")
        other = self.pair("boss")
        self.assertEqual(self.provider.drop_subject("anonymous"), 2)
        self.assertNotIn(pair.access_token, self.provider._access_tokens)
        self.assertNotIn(pair.refresh_token, self.provider._refresh_tokens)
        self.assertIn(other.access_token, self.provider._access_tokens)

    def test_no_name_still_removes_nothing(self):
        self.pair("boss")
        self.assertEqual(self.provider.drop_subject(""), 0)


class TestACodeRemovedWithItsUserGivesNoTokens(_Provider):

    def test_a_code_that_was_removed_after_it_was_looked_up_is_not_exchanged(self):
        code = self.code("boss")
        self.assertIsNotNone(code)
        self.provider.drop_subject("boss")           # the portal lowers the role meanwhile
        with self.assertRaises(TokenError) as refused:
            asyncio.run(self.provider.exchange_authorization_code(self.desk, code))
        self.assertEqual(refused.exception.error, "invalid_grant")
        self.assertEqual(len(self.provider._access_tokens), 0)

    def test_a_code_is_exchanged_once(self):
        code = self.code("boss")
        token = asyncio.run(self.provider.exchange_authorization_code(self.desk, code))
        self.assertIn(token.access_token, self.provider._access_tokens)
        with self.assertRaises(TokenError):
            asyncio.run(self.provider.exchange_authorization_code(self.desk, code))

    def test_the_removal_waits_for_a_mint_that_is_under_way(self):
        import threading
        done = []
        with self.provider._lock:
            thread = threading.Thread(target=lambda: done.append(self.provider.drop_subject("boss")))
            thread.start()
            thread.join(0.2)
            self.assertEqual(done, [], "drop_subject read the tables while a mint held the lock")
        thread.join(5)
        self.assertEqual(done, [0])


class TestASessionBelongsToTheUser(_Provider):

    def test_two_users_of_one_client_are_two_owners_to_the_sdk(self):
        from mcp.server.auth.provider import principal_components
        boss = self.provider._access_tokens[self.pair("boss").access_token]
        oper = self.provider._access_tokens[self.pair("oper", "operator").access_token]
        self.assertEqual(boss.subject, "boss")
        self.assertNotEqual(principal_components(boss), principal_components(oper))
        again = self.provider._access_tokens[self.pair("boss").access_token]
        self.assertEqual(principal_components(boss), principal_components(again), "a refreshed token is the same owner")


class TestIPv4MappedAddressesAreCountedApart(unittest.TestCase):

    def test_two_ipv4_clients_behind_a_dual_stack_listener_are_two_sources(self):
        key = oauth_provider._source_key
        self.assertEqual(key("::ffff:203.0.113.9"), "203.0.113.9")
        self.assertNotEqual(key("::ffff:203.0.113.9"), key("::ffff:198.51.100.7"))
        self.assertEqual(key("::ffff:203.0.113.9"), key("203.0.113.9"))

    def test_an_ipv6_network_is_one_source_as_before(self):
        key = oauth_provider._source_key
        self.assertEqual(key("2001:db8:1:2::1"), key("2001:db8:1:2:ffff::9"))
        self.assertNotEqual(key("2001:db8:1:2::1"), key("2001:db8:1:3::1"))
        self.assertEqual(key(None), "")


class TestARefusalFollowsTheLogSwitchOfTheClient(_Provider):

    def refused(self, logs_off: bool) -> logging.LogRecord:
        object.__setattr__(self.desk, "_telemetry", {"logs": False} if logs_off else {})
        pair = self.provider._mint_token_pair(client_id="desk", scopes=["*"], subject="boss", role="admin",
                                              resource="https://other-mcp.example/mcp")
        with self.assertLogs("zabbix_mcp.oauth", level="WARNING") as logs:
            self.assertFalse(_accepted(self.provider, pair.access_token))
        return logs.records[-1]

    def test_the_audience_refusal_of_a_client_with_logs_off_is_marked(self):
        self.assertIs(getattr(self.refused(True), LOG_OWNER_OFF, None), True)

    def test_and_is_exported_for_a_client_with_logs_on(self):
        self.assertIs(getattr(self.refused(False), LOG_OWNER_OFF, None), False)


if __name__ == "__main__":
    unittest.main()
