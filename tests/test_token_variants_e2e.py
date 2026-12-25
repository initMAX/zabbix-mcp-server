"""Every way a caller can be authenticated, against every setting of the
caller's own Zabbix token (v1.46): the combinations have to work, and none of
them may reach Zabbix under an identity the settings do not allow.

MCP side: a named token, the legacy single ``auth_token``, an OAuth access
token (operator and viewer), and a server without authentication.
Zabbix side: ``user_token`` off / allowed / required, with the installation
switch on and off. A real server process and a fake Zabbix that records the
token every request was signed with.
"""

from __future__ import annotations

import base64
import contextlib
import hashlib
import json
import os
import secrets
import subprocess
import sys
import tempfile
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from urllib.parse import parse_qs, urlencode, urlparse

sys.path.insert(0, os.path.dirname(__file__))

from fake_zabbix import FakeZabbix  # noqa: E402
from tests.test_oauth_e2e import (  # noqa: E402
    REPO_ROOT, _NoRedirectHandler, _free_port, _hash_password, _http_post_form, _http_post_json, _wait_for_health,
)

SHARED = "shared-token-" + "0" * 51
ALICE = "a" * 64
NAMED = "variants-named-token-0123456789abcdef"
NAMED_RO = "variants-readonly-token-0123456789abcd"
LEGACY = "variants-legacy-auth-token-0123456789"
PASSWORDS = {"operator": "Operator_Pass_2026!", "viewer": "Viewer_Pass_2026!"}


def _consent_token(page: str) -> str:
    """The value the consent page carries in a hidden field; Allow sends it back."""
    import re
    return re.search(r'name="consent_token" value="([^"]+)"', page).group(1)


def _rpc(body):
    if isinstance(body, dict):
        return body
    text = body if isinstance(body, str) else body.decode(errors="replace")
    for line in text.splitlines():
        if line.startswith("data: "):
            return json.loads(line[6:])
    return json.loads(text)


class _Stack:
    """A fake Zabbix and one server in front of it."""

    def __init__(self, *, mode: str, allow: bool, auth: str, zabbix_read_only: bool = False):
        self.zabbix = FakeZabbix({
            SHARED: {"tokenid": "1", "name": "mcp", "userid": "1", "expires_at": 0, "status": "0"},
            ALICE: {"tokenid": "2", "name": "alice", "userid": "2", "expires_at": 0, "status": "0"},
        })
        self.zabbix.hosts = {SHARED: [{"hostid": "1", "host": "shared-host"}], ALICE: [{"hostid": "2", "host": "alice-host"}]}
        self.port = _free_port()
        self.base = f"http://127.0.0.1:{self.port}"
        self.dir = tempfile.TemporaryDirectory(prefix="zmcp-variants-")
        server = [f'host = "127.0.0.1"', f"port = {self.port}", 'transport = "http"', 'log_level = "warning"',
                  f"allow_user_token = {'true' if allow else 'false'}"]
        extra = ""
        if auth == "legacy":
            server.append(f'auth_token = "{LEGACY}"')
        if auth == "oauth":
            server.append(f'public_url = "{self.base}"')
            extra += "".join(f'[admin.users.{role}1]\npassword_hash = "{_hash_password(pw)}"\nrole = "{role}"\n\n'
                             for role, pw in PASSWORDS.items()) + "[oauth]\nenabled = true\n\n"
        if auth == "named":
            for name, value, read_only in (("rw", NAMED, "false"), ("ro", NAMED_RO, "true")):
                extra += (f'[tokens.{name}]\nname = "{name}"\ntoken_hash = "sha256:{hashlib.sha256(value.encode()).hexdigest()}"\n'
                          f'scopes = ["*"]\nread_only = {read_only}\nallowed_servers = ["*"]\n\n')
        cfg = Path(self.dir.name) / "config.toml"
        cfg.write_text("[server]\n" + "\n".join(server) + "\n\n[admin]\nenabled = false\n\n" + extra
                       + f'[zabbix.main]\nurl = "{self.zabbix.url}"\napi_token = "{SHARED}"\n'
                         f"read_only = {'true' if zabbix_read_only else 'false'}\nuser_token = \"{mode}\"\n")
        env = os.environ.copy()
        env["PYTHONUNBUFFERED"] = "1"
        self.proc = subprocess.Popen(
            [sys.executable, "-c", "from zabbix_mcp.cli import main; main()", "--config", str(cfg)],
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, cwd=str(REPO_ROOT), env=env)
        try:
            _wait_for_health(f"{self.base}/health", timeout=30)
        except Exception:
            self.proc.terminate()
            out = self.proc.stdout.read().decode(errors="replace") if self.proc.stdout else ""
            self.stop()
            raise RuntimeError(f"server did not start:\n{out[-2000:]}")

    def stop(self):
        self.proc.terminate()
        with contextlib.suppress(Exception):
            self.proc.wait(timeout=8)
        if self.proc.stdout:
            self.proc.stdout.close()
        self.zabbix.stop()
        self.dir.cleanup()

    # -- MCP ---------------------------------------------------------------

    def oauth_access_token(self, role: str, scopes=("monitoring", "data_collection")) -> str:
        status, info, _ = _http_post_json(f"{self.base}/register", {
            "redirect_uris": ["http://localhost:8765/callback"], "client_name": f"variants {role}",
            "grant_types": ["authorization_code", "refresh_token"], "response_types": ["code"],
            "token_endpoint_auth_method": "none"})
        assert status in (200, 201), info
        verifier = secrets.token_urlsafe(64)[:64]
        challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
        qs = urlencode({"response_type": "code", "client_id": info["client_id"],
                        "redirect_uri": "http://localhost:8765/callback",
                        "code_challenge": challenge, "code_challenge_method": "S256", "state": "s"})
        try:
            urllib.request.build_opener(_NoRedirectHandler()).open(f"{self.base}/authorize?{qs}", timeout=5)
            raise AssertionError("no redirect to the login page")
        except urllib.error.HTTPError as exc:
            request_id = parse_qs(urlparse(exc.headers.get("Location")).query)["request_id"][0]
        status, body, _ = _http_post_form(f"{self.base}/oauth/login", {
            "request_id": request_id, "username": f"{role}1", "password": PASSWORDS[role]})
        assert status == 200, body[:200]
        status, body, headers = _http_post_form(
            f"{self.base}/oauth/login",
            [("request_id", request_id), ("step", "consent"), ("consent_token", _consent_token(body)), ("action", "allow")] + [("scope", s) for s in scopes])
        assert status == 302, body[:300]
        code = parse_qs(urlparse(headers.get("location") or headers.get("Location")).query)["code"][0]
        status, body, _ = _http_post_form(f"{self.base}/token", {
            "grant_type": "authorization_code", "client_id": info["client_id"], "code": code,
            "redirect_uri": "http://localhost:8765/callback", "code_verifier": verifier}, follow=True)
        return json.loads(body)["access_token"]

    def call(self, bearer: str | None, tool: str, arguments: dict, zabbix_token: str | None = None):
        """(is_error, text) of one tool call in a session of its own."""
        headers = {"Accept": "application/json, text/event-stream"}
        if bearer:
            headers["Authorization"] = f"Bearer {bearer}"
        if zabbix_token:
            headers["X-Zabbix-Token"] = zabbix_token
        status, body, got = _http_post_json(f"{self.base}/mcp", {
            "jsonrpc": "2.0", "id": 1, "method": "initialize",
            "params": {"protocolVersion": "2025-11-25", "capabilities": {},
                       "clientInfo": {"name": "variants", "version": "1"}}}, headers=headers)
        if status != 200:
            return True, f"HTTP {status}"
        headers["mcp-session-id"] = got.get("mcp-session-id") or got.get("Mcp-Session-Id")
        _http_post_json(f"{self.base}/mcp", {"jsonrpc": "2.0", "method": "notifications/initialized", "params": {}},
                        headers=headers)
        status, body, _ = _http_post_json(f"{self.base}/mcp", {
            "jsonrpc": "2.0", "id": 7, "method": "tools/call",
            "params": {"name": tool, "arguments": arguments}}, headers=headers)
        if status != 200:
            return True, f"HTTP {status}"
        answer = _rpc(body)
        if "error" in answer:
            return True, json.dumps(answer["error"])
        result = answer.get("result", {})
        return bool(result.get("isError")), "".join(c.get("text", "") for c in result.get("content", []))

    def signed(self, method: str = "host.get") -> list[str]:
        return [token for seen, token in self.zabbix.seen if seen == method]


class _Variants(unittest.TestCase):
    """One server per (auth, mode, allow); subclasses name the combination."""

    AUTH = "named"
    MODE = "allowed"
    ALLOW = True
    stack: _Stack

    @classmethod
    def setUpClass(cls):
        if cls is _Variants:
            raise unittest.SkipTest("base class")
        cls.stack = _Stack(mode=cls.MODE, allow=cls.ALLOW, auth=cls.AUTH)
        cls.bearers = cls._bearers()

    @classmethod
    def _bearers(cls) -> dict[str, str | None]:
        if cls.AUTH == "named":
            return {"named token": NAMED}
        if cls.AUTH == "legacy":
            return {"legacy auth_token": LEGACY}
        if cls.AUTH == "none":
            return {"no authentication": None}
        return {"OAuth operator": cls.stack.oauth_access_token("operator"),
                "OAuth viewer": cls.stack.oauth_access_token("viewer")}

    @classmethod
    def tearDownClass(cls):
        if getattr(cls, "stack", None) is not None:
            cls.stack.stop()

    def setUp(self):
        self.stack.zabbix.seen.clear()

    # what each combination must do with and without the caller's token
    def _expect(self, with_header: bool) -> str:
        if self.MODE == "off" or not self.ALLOW and self.MODE == "allowed":
            return "shared"
        if not self.ALLOW and self.MODE == "required":
            return "refused"
        if with_header:
            return "caller"
        return "refused" if self.MODE == "required" else "shared"

    def test_a_read_goes_out_under_the_identity_the_settings_say(self):
        for who, bearer in self.bearers.items():
            for with_header in (False, True):
                self.stack.zabbix.seen.clear()
                error, text = self.stack.call(bearer, "host_get", {"server": "main"}, ALICE if with_header else None)
                expected = self._expect(with_header)
                label = f"{who}, header={with_header}, mode={self.MODE}, allow={self.ALLOW}"
                if expected == "refused":
                    self.assertTrue(error, label)
                    self.assertEqual(self.stack.signed(), [], label + ": Zabbix must not be asked")
                    self.assertTrue("X-Zabbix-Token" in text or "allow_user_token" in text, label + ": " + text[:200])
                else:
                    self.assertFalse(error, label + ": " + text[:300])
                    self.assertEqual(self.stack.signed(), [ALICE if expected == "caller" else SHARED], label)
                    self.assertIn("alice-host" if expected == "caller" else "shared-host", text, label)

    def test_the_raw_call_and_an_extension_tool_follow_the_same_rule(self):
        for who, bearer in self.bearers.items():
            if "OAuth" in who:
                continue                      # scopes of the OAuth grant here do not include these tools
            for tool, arguments, method in (
                ("zabbix_raw_api_call", {"server": "main", "method": "host.get", "params": {}}, "host.get"),
                ("problem_active_get", {"server": "main"}, "problem.get"),
            ):
                for with_header in (False, True):
                    self.stack.zabbix.seen.clear()
                    error, text = self.stack.call(bearer, tool, arguments, ALICE if with_header else None)
                    expected = self._expect(with_header)
                    label = f"{who}, {tool}, header={with_header}"
                    used = {t for _m, t in self.stack.zabbix.seen}
                    if expected == "refused":
                        self.assertTrue(error, label)
                        self.assertEqual(used, set(), label)
                    else:
                        self.assertFalse(error, label + ": " + text[:300])
                        self.assertEqual(used, {ALICE if expected == "caller" else SHARED}, label)

    def test_the_health_check_never_uses_the_callers_token(self):
        for who, bearer in self.bearers.items():
            self.stack.zabbix.seen.clear()
            self.stack.zabbix.health_seen.clear()
            self.stack.call(bearer, "health_check", {}, ALICE)
            used = {t for _m, t in self.stack.zabbix.seen} | {t for _m, t in self.stack.zabbix.health_seen}
            self.assertNotIn(ALICE, used, who)


def _make(auth: str, mode: str, allow: bool):
    name = f"Test_{auth}_{mode}_{'on' if allow else 'off'}"
    return name, type(name, (_Variants,), {"AUTH": auth, "MODE": mode, "ALLOW": allow})


for _auth in ("named", "legacy", "none", "oauth"):
    for _mode, _allow in (("off", True), ("allowed", True), ("required", True), ("allowed", False), ("required", False)):
        _name, _cls = _make(_auth, _mode, _allow)
        globals()[_name] = _cls
del _name, _cls


class TestWritesUnderTheCallersToken(unittest.TestCase):
    """What the MCP side refuses stays refused; what it allows is signed by the caller."""

    @classmethod
    def setUpClass(cls):
        cls.stack = _Stack(mode="allowed", allow=True, auth="named")
        cls.read_only_zabbix = _Stack(mode="allowed", allow=True, auth="named", zabbix_read_only=True)

    @classmethod
    def tearDownClass(cls):
        cls.stack.stop()
        cls.read_only_zabbix.stop()

    def test_a_write_is_signed_by_the_caller(self):
        self.stack.zabbix.seen.clear()
        error, text = self.stack.call(NAMED, "host_delete", {"server": "main", "ids": ["10001"]}, ALICE)
        self.assertFalse(error, text)
        self.assertEqual(self.stack.signed("host.delete"), [ALICE])

    def test_a_read_only_mcp_token_cannot_write_whatever_zabbix_token_comes_with_it(self):
        self.stack.zabbix.seen.clear()
        error, text = self.stack.call(NAMED_RO, "host_delete", {"server": "main", "ids": ["10001"]}, ALICE)
        self.assertTrue(error)
        self.assertIn("read-only", text)
        self.assertEqual(self.stack.signed("host.delete"), [])

    def test_a_read_only_zabbix_server_entry_blocks_the_write_too(self):
        stack = self.read_only_zabbix
        stack.zabbix.seen.clear()
        error, text = stack.call(NAMED, "host_delete", {"server": "main", "ids": ["10001"]}, ALICE)
        self.assertTrue(error, text)
        self.assertEqual(stack.signed("host.delete"), [])

    def test_two_step_writes_run_under_the_token_of_the_confirming_request(self):
        self.stack.zabbix.seen.clear()
        error, text = self.stack.call(NAMED, "action_prepare",
                                      {"server": "main", "action": "maintenance.create",
                                       "params": {"name": "window"}}, ALICE)
        self.assertFalse(error, text)
        self.assertEqual(self.stack.signed("maintenance.create"), [], "prepare does not write")
        confirmation = json.loads(text[text.index("{"):])["confirmation_token"] if "{" in text else ""
        self.assertTrue(confirmation, text[:300])
        # confirmed WITHOUT the header: the write goes out under the shared token ...
        error, text = self.stack.call(NAMED, "action_confirm", {"confirmation_token": confirmation})
        self.assertFalse(error, text)
        self.assertEqual(self.stack.signed("maintenance.create"), [SHARED])
        # ... and confirmed WITH it, under the caller's
        self.stack.zabbix.seen.clear()
        _e, text = self.stack.call(NAMED, "action_prepare",
                                   {"server": "main", "action": "maintenance.create", "params": {"name": "w2"}})
        confirmation = json.loads(text[text.index("{"):])["confirmation_token"]
        error, text = self.stack.call(NAMED, "action_confirm", {"confirmation_token": confirmation}, ALICE)
        self.assertFalse(error, text)
        self.assertEqual(self.stack.signed("maintenance.create"), [ALICE])


if __name__ == "__main__":
    unittest.main()
