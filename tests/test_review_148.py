"""v1.48: what the second independent review of the release found."""
from __future__ import annotations

import hashlib
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from zabbix_mcp import server  # noqa: E402
from zabbix_mcp.config import _expand_tool_groups  # noqa: E402
from zabbix_mcp.token_store import TokenStore  # noqa: E402

GOOD = "good-token-0123456789abcdef"
REDIRECT = "http://127.0.0.1:8765/callback"


def _good() -> dict:
    return {"name": "good", "token_hash": "sha256:" + hashlib.sha256(GOOD.encode()).hexdigest(), "scopes": ["*"]}


class TestAStrayValueUnderTokensDoesNotDropTheTokens(unittest.TestCase):
    """`foo = "x"` under [tokens] raised in the callers ({k: dict(v)}) and the
    store stayed empty: at start that meant no authentication."""

    def load(self, section):
        store = TokenStore()
        store.load_from_config(section)
        return store

    def test_a_stray_scalar_beside_a_good_token(self):
        for stray in ("x", 5, [1, 2], True, None):
            with self.subTest(stray=stray):
                store = self.load({"foo": stray, "good": _good()})
                self.assertEqual(store.token_count, 1)
                self.assertIsNotNone(store.verify(GOOD))

    def test_a_section_that_is_no_table_loads_nothing_and_does_not_raise(self):
        for section in ("x", 5, ["a"], None):
            with self.subTest(section=section):
                self.assertEqual(self.load(section).token_count, 0)

    def test_a_reload_with_a_stray_value_still_revokes(self):
        store = self.load({"good": _good(), "other": {**_good(), "name": "other"}})
        store.load_from_config({"foo": "x", "good": _good()})
        self.assertEqual(store.token_count, 1)

    def test_the_callers_hand_over_the_section_as_it_is(self):
        root = Path(__file__).resolve().parent.parent / "src" / "zabbix_mcp"
        for rel in ("server.py", "admin/views/tokens.py", "admin/views/oauth_clients.py"):
            text = (root / rel).read_text()
            for line in text.splitlines():
                if "load_from_config(" in line and "token" in line:
                    self.assertNotIn("dict(v)", line, f"{rel}: {line.strip()}")


class TestSpacesAreStrippedForToolListsOnly(unittest.TestCase):

    def test_a_scope_with_a_space_still_selects_nothing(self):
        # a token with scopes = ["monitoring "] had no tool before; it must not get the group by an upgrade
        self.assertEqual(_expand_tool_groups(["monitoring "]), ["monitoring "])
        self.assertIn("host", _expand_tool_groups(["monitoring"]))


class TestAHandWrittenOAuthClient(unittest.TestCase):

    def test_without_a_scope_it_gets_the_ceiling_not_everything(self):
        ci = server._oauth_client_from_config("mine", {"redirect_uris": [REDIRECT]}, ["Monitoring", "", "extensions"])
        self.assertEqual(ci.scope, "monitoring extensions")

    def test_with_the_default_star_it_stays_without_a_scope_as_before(self):
        ci = server._oauth_client_from_config("mine", {"redirect_uris": [REDIRECT]}, ["*"])
        self.assertIsNone(ci.scope)

    def test_its_own_scope_is_kept(self):
        ci = server._oauth_client_from_config("mine", {"redirect_uris": [REDIRECT], "scope": "alerts"}, ["monitoring"])
        self.assertEqual(ci.scope, "alerts")


class TestARedirectIsItsOwnError(unittest.TestCase):

    def test_it_is_not_reported_as_an_unknown_outcome_and_not_sent_again(self):
        from zabbix_mcp import client as client_mod
        self.assertTrue(issubclass(client_mod.RedirectedError, ConnectionError))
        manager = client_mod.ClientManager.__new__(client_mod.ClientManager)
        manager._versions = {"main": "7.0.0"}
        manager._version_probe_failed = {}
        calls = []

        def call_with_session(server_name, method, params, token):
            calls.append(method)
            raise client_mod.RedirectedError("redirected")

        manager.call_with_session = call_with_session
        for method in ("host.get", "host.create"):
            with self.subTest(method=method):
                calls.clear()
                with self.assertRaises(client_mod.RedirectedError):
                    manager._call_as_caller("main", method, {}, "caller-token")
                self.assertEqual(calls, [method], "sent once")



class TestTheVersionProbeIsNotRepeatedWhileZabbixIsDown(unittest.TestCase):

    def test_a_failed_probe_is_remembered_for_a_while(self):
        from zabbix_mcp import client as client_mod
        manager = client_mod.ClientManager.__new__(client_mod.ClientManager)
        manager._versions = {}
        manager._version_probe_failed = {}
        calls = []

        def call_with_session(server_name, method, params, token):
            calls.append(method)
            if method == "apiinfo.version":
                raise ConnectionError("down")
            return []

        manager.call_with_session = call_with_session
        manager._call_as_caller("main", "host.get", {}, "caller-token")
        manager._call_as_caller("main", "host.get", {}, "caller-token")
        self.assertEqual(calls, ["apiinfo.version", "host.get", "host.get"])
        # after the pause it is asked again, and a success is kept
        manager._version_probe_failed["main"] -= 31
        manager.call_with_session = lambda s, m, p, t: "7.0.0" if m == "apiinfo.version" else []
        manager._call_as_caller("main", "host.get", {}, "caller-token")
        self.assertEqual(manager._versions, {"main": "7.0.0"})
        self.assertNotIn("main", manager._version_probe_failed)


if __name__ == "__main__":
    unittest.main()
