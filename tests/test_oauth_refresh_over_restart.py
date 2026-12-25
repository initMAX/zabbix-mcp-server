#
# Zabbix MCP Server
# Copyright (C) 2026 initMAX s.r.o.
#
# This program is free software: you can redistribute it and/or modify
# it under the terms of the GNU Affero General Public License as published by
# the Free Software Foundation, version 3.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
# GNU Affero General Public License for more details.
#
# You should have received a copy of the GNU Affero General Public License
# along with this program. If not, see <https://www.gnu.org/licenses/>.
#

"""Issue #132: an OAuth sign-in outlives a restart of the server.

A "restart" here is a second provider built over the same file: nothing of
the first one's memory reaches it.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import os
import stat
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).parent.parent / "src"))

from mcp.shared.auth import OAuthClientInformationFull  # noqa: E402

from zabbix_mcp import oauth_provider as op  # noqa: E402
from zabbix_mcp import oauth_refresh_file as rf  # noqa: E402
from zabbix_mcp.oauth_provider import ZmcpOAuthProvider  # noqa: E402
from zabbix_mcp.oauth_refresh_file import RefreshTokenFile  # noqa: E402


def _client(client_id: str = "c", scope: str | None = None) -> OAuthClientInformationFull:
    data = {"client_id": client_id, "redirect_uris": ["http://127.0.0.1:9/cb"]}
    if scope is not None:
        data["scope"] = scope
    return OAuthClientInformationFull.model_validate(data)


def _run(coro):
    return asyncio.run(coro)


class _Restarts(unittest.TestCase):

    def setUp(self):
        held = tempfile.TemporaryDirectory()
        self.addCleanup(held.cleanup)
        self.path = Path(held.name) / rf.FILE_NAME
        self.clients = {"c": _client("c"), "d": _client("d")}
        #: (subject, role, fingerprint) -> still valid; the portal's answer
        self.valid = lambda subject, role, fingerprint=None: True

    def start(self, *, persist: bool = True) -> ZmcpOAuthProvider:
        """A server start: a provider that knows only config and the file."""
        return ZmcpOAuthProvider(
            public_url="https://mcp.example.com", token_store=None,
            registered_clients_loader=lambda: dict(self.clients),
            subject_check=lambda subject, role, fingerprint=None: self.valid(subject, role, fingerprint),
            refresh_token_file=RefreshTokenFile(self.path) if persist else None)

    @staticmethod
    def sign_in(provider, client_id="c", subject="alice", role="operator", scopes=("monitoring",), **more):
        return provider._mint_token_pair(client_id=client_id, scopes=list(scopes), subject=subject,
                                         role=role, resource=more.pop("resource", None), **more)

    def refresh(self, provider, refresh_token: str, client_id="c"):
        """What POST /token with grant_type=refresh_token does; None when refused."""
        client = self.clients.get(client_id) or _client(client_id)
        loaded = _run(provider.load_refresh_token(client, refresh_token))
        if loaded is None:
            return None
        return _run(provider.exchange_refresh_token(client, loaded, []))

    def lines(self) -> list[dict]:
        return [json.loads(line) for line in self.path.read_text().splitlines()]


class TestASignInOutlivesARestart(_Restarts):

    def test_the_refresh_token_of_before_the_restart_gives_a_new_pair(self):
        pair = self.sign_in(self.start(), timezone="Europe/Prague", password_fingerprint="fp1",
                            resource="https://mcp.example.com/mcp")
        after = self.start()
        self.assertEqual(after.restored_refresh_tokens, 1)
        self.assertEqual(_run(after.load_access_token(pair.access_token)), None,
                         "access tokens are not kept: the client refreshes")
        new = self.refresh(after, pair.refresh_token)
        self.assertIsNotNone(new)
        self.assertNotEqual(new.refresh_token, pair.refresh_token)
        access = _run(after.load_access_token(new.access_token))
        self.assertEqual((access._subject, access._role, access._timezone, access._pwfp),
                         ("alice", "operator", "Europe/Prague", "fp1"))
        self.assertEqual(access.scopes, ["monitoring"])
        self.assertEqual(access.resource, "https://mcp.example.com/mcp")

    def test_it_goes_on_over_several_restarts(self):
        token = self.sign_in(self.start()).refresh_token
        for _ in range(4):
            token = self.refresh(self.start(), token).refresh_token
        self.assertIsNotNone(self.refresh(self.start(), token))

    def test_the_rotation_is_on_disk_when_the_pair_is_returned(self):
        provider = self.start()
        pair = self.sign_in(provider)
        new = self.refresh(provider, pair.refresh_token)
        # no orderly end of the process: the file is read as it stands
        after = self.start()
        self.assertEqual(after.restored_refresh_tokens, 1)
        self.assertIsNotNone(self.refresh(after, new.refresh_token), "the new token is the one that is kept")

    def test_without_the_file_a_restart_ends_the_sign_in_as_before(self):
        pair = self.sign_in(self.start(persist=False))
        self.assertFalse(self.path.exists())
        self.assertIsNone(self.refresh(self.start(persist=False), pair.refresh_token))


class TestTheFileHoldsNoCredential(_Restarts):

    def test_only_digests_and_what_the_checks_need(self):
        provider = self.start()
        pair = self.sign_in(provider, password_fingerprint="fp1")
        second = self.refresh(provider, pair.refresh_token)
        text = self.path.read_text()
        for secret in (pair.access_token, pair.refresh_token, second.access_token, second.refresh_token):
            self.assertNotIn(secret, text)
        digest = hashlib.sha256(second.refresh_token.encode()).hexdigest()
        self.assertIn(digest, text)
        self.assertNotIn(hashlib.sha256(second.access_token.encode()).hexdigest(), text,
                         "access tokens are not in the file in any form")

    def test_it_is_readable_by_the_service_account_only(self):
        self.sign_in(self.start())
        self.assertEqual(stat.S_IMODE(os.stat(self.path).st_mode), 0o600)

    def test_a_digest_from_the_file_is_no_token(self):
        pair = self.sign_in(self.start())
        digest = hashlib.sha256(pair.refresh_token.encode())
        after = self.start()
        for presented in (digest.hexdigest(), digest.digest().decode("latin-1"), "", "sha256:" + digest.hexdigest()):
            with self.subTest(presented[:12]):
                self.assertIsNone(self.refresh(after, presented))
        self.assertIsNotNone(self.refresh(after, pair.refresh_token), "and the real one still works")


class TestWhatEndsASignInEndsItOverARestartToo(_Restarts):

    def test_a_used_refresh_token_presented_after_the_restart_ends_its_family(self):
        provider = self.start()
        first = self.sign_in(provider)
        second = self.refresh(provider, first.refresh_token)
        after = self.start()
        with mock.patch("zabbix_mcp.admin.audit_writer.write_audit") as audit:
            self.assertIsNone(self.refresh(after, first.refresh_token))
        self.assertEqual(audit.call_args.kwargs["details"]["reason"], "refresh_token_reuse_detected")
        self.assertIsNone(self.refresh(after, second.refresh_token), "the live token of the family went with it")
        self.assertIsNone(self.refresh(self.start(), second.refresh_token), "and stays gone")

    def test_a_revoked_token_does_not_come_back(self):
        provider = self.start()
        pair = self.sign_in(provider)
        loaded = _run(provider.load_refresh_token(self.clients["c"], pair.refresh_token))
        with mock.patch("zabbix_mcp.admin.audit_writer.write_audit"):
            _run(provider.revoke_token(loaded))
        self.assertIsNone(self.refresh(self.start(), pair.refresh_token))

    def test_a_token_revoked_after_the_restart_before_it_was_presented(self):
        pair = self.sign_in(self.start())
        after = self.start()
        self.assertEqual(after.remove_client("c")["refresh tokens"], 1)
        self.assertIsNone(self.refresh(self.start(), pair.refresh_token))

    def test_a_client_removed_while_the_server_was_down(self):
        pair = self.sign_in(self.start())
        other = self.sign_in(self.start(), client_id="d")
        del self.clients["c"]
        after = self.start()
        self.assertEqual(after.restored_refresh_tokens, 1)
        self.assertIsNone(self.refresh(after, pair.refresh_token))
        self.assertIsNotNone(self.refresh(after, other.refresh_token, client_id="d"))
        self.clients["c"] = _client("c")            # registered again under the same id
        self.assertIsNone(self.refresh(self.start(), pair.refresh_token))

    def test_a_token_of_another_client_is_refused(self):
        pair = self.sign_in(self.start())
        after = self.start()
        self.assertIsNone(self.refresh(after, pair.refresh_token, client_id="d"))

    def test_a_deleted_or_changed_user(self):
        pair = self.sign_in(self.start(), password_fingerprint="fp1")
        seen = []

        def gone(subject, role, fingerprint=None):
            seen.append((subject, role, fingerprint))
            return False
        self.valid = gone
        after = self.start()
        self.assertIsNone(self.refresh(after, pair.refresh_token))
        self.assertEqual(seen, [("alice", "operator", "fp1")], "asked with what the grant was made with")
        self.valid = lambda subject, role, fingerprint=None: True
        self.assertIsNone(self.refresh(self.start(), pair.refresh_token), "refused once, gone for good")

    def test_a_user_dropped_by_the_portal_after_the_restart(self):
        pair = self.sign_in(self.start())
        keep = self.sign_in(self.start(), subject="bob")
        after = self.start()
        self.assertEqual(after.drop_subject("alice"), 1)
        again = self.start()
        self.assertIsNone(self.refresh(again, pair.refresh_token))
        self.assertIsNotNone(self.refresh(again, keep.refresh_token))

    def test_an_expired_token(self):
        provider = self.start()
        pair = self.sign_in(provider, refresh_ttl_override=60)
        with mock.patch.object(op.time, "time", return_value=time.time() + 120):
            after = self.start()
            self.assertEqual(after.restored_refresh_tokens, 0)
            self.assertIsNone(self.refresh(after, pair.refresh_token))
        self.assertEqual([entry.get("op") for entry in self.lines()], [None])

    def test_a_scope_narrowed_while_the_server_was_down(self):
        pair = self.sign_in(self.start(), scopes=("monitoring", "users"))
        self.clients["c"] = _client("c", scope="monitoring")
        after = self.start()
        from mcp.server.auth.provider import TokenError
        loaded = _run(after.load_refresh_token(self.clients["c"], pair.refresh_token))
        self.assertIsNotNone(loaded)
        # (TokenError is a frozen dataclass: assertRaises cannot hold it)
        try:
            _run(after.exchange_refresh_token(self.clients["c"], loaded, []))
        except TokenError as refused:
            self.assertEqual(refused.error, "invalid_scope")
        else:
            self.fail("a grant wider than the client's scope was refreshed")

    def test_switched_off_the_file_of_an_earlier_run_goes(self):
        pair = self.sign_in(self.start())
        RefreshTokenFile(self.path).remove()        # what the server does at a start with the option off
        self.assertFalse(self.path.exists())
        self.assertIsNone(self.refresh(self.start(), pair.refresh_token))


class TestAFileThatCannotBeTrusted(_Restarts):

    def damaged(self, content: bytes) -> ZmcpOAuthProvider:
        pair = self.sign_in(self.start())
        self.path.write_bytes(content)
        with self.assertLogs("zabbix_mcp.oauth", level="WARNING") as logs:
            after = self.start()
        self.assertIn("is not used", "\n".join(logs.output))
        self.assertEqual(after.restored_refresh_tokens, 0)
        self.assertIsNone(self.refresh(after, pair.refresh_token))
        return after

    def test_not_json(self):
        after = self.damaged(b'{"zabbix_mcp_refresh_tokens":1}\nnot json\n')
        # and the server works on: a new sign-in is kept again
        pair = self.sign_in(after)
        self.assertIsNotNone(self.refresh(self.start(), pair.refresh_token))

    def test_another_format(self):
        self.damaged(b'{"zabbix_mcp_refresh_tokens":99}\n')

    def test_an_unknown_operation(self):
        self.damaged(b'{"zabbix_mcp_refresh_tokens":1}\n{"op":"grant","h":"' + b"a" * 64 + b'"}\n')

    def test_a_record_of_the_wrong_shape(self):
        for record in ({"c": "c", "s": "monitoring", "u": "a", "r": "admin"},
                       {"c": "c", "s": ["*"], "u": "a", "r": "admin", "e": "never"},
                       {"c": 5, "s": ["*"], "u": "a", "r": "admin"},
                       {"c": "c", "s": ["*"], "u": "a", "r": ["admin"]},
                       ["c"]):
            with self.subTest(str(record)[:40]):
                line = json.dumps({"op": "add", "h": "a" * 64, "t": record}).encode()
                self.damaged(b'{"zabbix_mcp_refresh_tokens":1}\n' + line + b"\n")

    def test_a_digest_that_is_none(self):
        line = json.dumps({"op": "add", "h": "zz", "t": {"c": "c", "s": [], "u": "a", "r": "admin"}}).encode()
        self.damaged(b'{"zabbix_mcp_refresh_tokens":1}\n' + line + b"\n")

    @unittest.skipUnless(hasattr(os, "symlink"), "needs symbolic links")
    def test_a_link_in_its_place_is_not_followed(self):
        target = self.path.with_name("elsewhere")
        target.write_text('{"zabbix_mcp_refresh_tokens":1}\n')
        os.symlink(target, self.path)
        with self.assertLogs("zabbix_mcp.oauth", level="WARNING"):
            provider = self.start()
        self.assertFalse(self.path.is_symlink(), "the start put a file of its own there")
        self.sign_in(provider)
        self.assertEqual(target.read_text(), '{"zabbix_mcp_refresh_tokens":1}\n', "nothing was written through it")

    def test_a_write_cut_off_by_a_crash_loses_only_itself(self):
        provider = self.start()
        pair = self.sign_in(provider)
        with open(self.path, "ab") as handle:
            handle.write(b'{"op":"use","h":"')       # no newline: the process died in the write
        after = self.start()
        self.assertEqual(after.restored_refresh_tokens, 1)
        self.assertIsNotNone(self.refresh(after, pair.refresh_token))

    def test_a_disk_that_cannot_be_written_keeps_the_server_working(self):
        provider = self.start()
        pair = self.sign_in(provider)
        with mock.patch.object(rf.os, "open", side_effect=OSError(28, "No space left on device")), \
                self.assertLogs("zabbix_mcp.oauth", level="WARNING") as logs:
            new = self.refresh(provider, pair.refresh_token)
        self.assertIsNotNone(new, "the refresh itself is answered")
        self.assertIn("could not write", "\n".join(logs.output))
        self.assertFalse(self.path.exists(), "a file that lacks the change is not left behind")
        # the next change writes the whole state again
        third = self.refresh(provider, new.refresh_token)
        self.assertIsNotNone(self.refresh(self.start(), third.refresh_token))


class TestTheFileStaysSmall(_Restarts):

    def test_a_long_run_of_refreshes_does_not_grow_it_without_end(self):
        provider = self.start()
        token = self.sign_in(provider).refresh_token
        with mock.patch.object(rf, "_SLACK_LINES", 20), \
                mock.patch.object(op, "_MAX_LIVE_REFRESH_TOKENS", 10):
            for _ in range(300):
                token = self.refresh(provider, token).refresh_token
            self.assertLess(len(self.lines()), 80)
        self.assertIsNotNone(self.refresh(self.start(), token))

    def test_a_start_rewrites_it_to_what_is_live(self):
        provider = self.start()
        token = self.sign_in(provider).refresh_token
        for _ in range(5):
            token = self.refresh(provider, token).refresh_token
        self.assertGreater(len(self.lines()), 12)
        self.start()
        ops = [entry.get("op") for entry in self.lines()]
        self.assertEqual(ops.count("add"), 1)
        self.assertEqual(ops.count("use"), 5)
        self.assertNotIn("del", ops)

    def test_many_removals_are_one_write(self):
        provider = self.start()
        for n in range(30):
            self.sign_in(provider, subject=f"user{n}")
        with mock.patch.object(rf.os, "fsync", wraps=os.fsync) as synced:
            self.assertEqual(provider.remove_client("c")["refresh tokens"], 30)
        self.assertLessEqual(synced.call_count, 2)
        self.assertEqual(self.start().restored_refresh_tokens, 0)


class TestTheOption(unittest.TestCase):

    def load(self, text: str):
        from zabbix_mcp.config import load_config
        with tempfile.TemporaryDirectory() as held:
            path = Path(held) / "config.toml"
            path.write_text('[server]\ntransport = "stdio"\n[zabbix.z]\nurl = "http://z"\napi_token = "t"\n' + text)
            return load_config(path)

    def test_on_unless_switched_off(self):
        self.assertTrue(self.load("").oauth.persist_refresh_tokens)
        self.assertTrue(self.load("[oauth]\n").oauth.persist_refresh_tokens)
        self.assertFalse(self.load("[oauth]\npersist_refresh_tokens = false\n").oauth.persist_refresh_tokens)

    def test_a_change_needs_a_restart(self):
        from zabbix_mcp import reload
        kind = reload.SETTINGS["oauth.persist_refresh_tokens"][0] if hasattr(reload, "SETTINGS") else None
        if kind is not None:
            self.assertEqual(kind, reload.RESTART)


if __name__ == "__main__":
    unittest.main()
