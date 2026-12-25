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

"""Issue #132 on a running server: sign in, stop the process, start it
again, and carry on with the refresh token - without a browser."""

from __future__ import annotations

import base64
import contextlib
import hashlib
import json
import os
import secrets
import signal
import stat
import subprocess
import sys
import tempfile
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from urllib.parse import parse_qs, urlencode, urlparse

sys.path.insert(0, str(Path(__file__).parent))
sys.path.insert(0, str(Path(__file__).parent.parent / "src"))

import test_oauth_e2e as e2e  # noqa: E402

REPO_ROOT = Path(__file__).parent.parent
CALLBACK = "http://localhost:8765/callback"


class _Server(unittest.TestCase):
    """A real server over a data directory that outlives the process."""

    persist = True

    def setUp(self):
        held = tempfile.TemporaryDirectory()
        self.addCleanup(held.cleanup)
        self.dir = Path(held.name)
        self.port = e2e._free_port()
        self.base = f"http://127.0.0.1:{self.port}"
        self.user, self.password = "oauth_e2e_user", "s3cret-Test-Pw!"
        (self.dir / "config.toml").write_text(f"""\
[server]
host = "127.0.0.1"
port = {self.port}
transport = "http"
public_url = "{self.base}"
log_level = "info"

[admin]
enabled = false

[admin.users.{self.user}]
password_hash = "{e2e._hash_password(self.password)}"
role = "admin"

[oauth]
enabled = true
persist_refresh_tokens = {"true" if self.persist else "false"}

[zabbix.placeholder]
url = "https://127.0.0.1:65535"
api_token = "fake-token-for-oauth-test"
read_only = true
verify_ssl = false
""")
        self.proc = None
        self.addCleanup(self.stop)
        self.start()

    def start(self) -> None:
        env = dict(os.environ, PYTHONUNBUFFERED="1", ZABBIX_MCP_DATA_DIR=str(self.dir))
        self.log = open(self.dir / "server.out", "ab")
        self.proc = subprocess.Popen(
            [sys.executable, "-c", "from zabbix_mcp.cli import main; main()", "--config", str(self.dir / "config.toml")],
            stdout=self.log, stderr=subprocess.STDOUT, cwd=str(REPO_ROOT), env=env)
        try:
            e2e._wait_for_health(f"{self.base}/health", timeout=30)
        except Exception:
            self.stop()
            raise RuntimeError("server did not start:\n" + (self.dir / "server.out").read_text()[-2000:])

    def stop(self, how: int = signal.SIGTERM) -> None:
        if self.proc is not None:
            self.proc.send_signal(how)
            with contextlib.suppress(Exception):
                self.proc.wait(timeout=40)
            if self.proc.poll() is None:
                self.proc.kill()
                self.proc.wait(timeout=10)
            self.proc = None
            self.log.close()

    def output(self) -> str:
        return (self.dir / "server.out").read_text(errors="replace")

    @property
    def file(self) -> Path:
        return self.dir / "state" / "oauth-refresh-tokens.jsonl"

    # -- what a client does ----------------------------------------------

    def sign_in(self) -> tuple[str, dict]:
        """Register a client and take a person through the browser steps; (client id, token pair)."""
        status, client, _ = e2e._http_post_json(f"{self.base}/register", {
            "redirect_uris": [CALLBACK], "client_name": "restart e2e",
            "grant_types": ["authorization_code", "refresh_token"], "response_types": ["code"],
            "token_endpoint_auth_method": "none"})
        self.assertIn(status, (200, 201), client)
        client_id = client["client_id"]
        verifier = secrets.token_urlsafe(64)[:64]
        challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
        query = urlencode({"response_type": "code", "client_id": client_id, "redirect_uri": CALLBACK,
                           "code_challenge": challenge, "code_challenge_method": "S256", "state": "s"})
        try:
            urllib.request.build_opener(e2e._NoRedirectHandler()).open(f"{self.base}/authorize?{query}", timeout=5)
            self.fail("/authorize did not redirect to the login")
        except urllib.error.HTTPError as redirect:
            request_id = parse_qs(urlparse(redirect.headers["Location"]).query)["request_id"][0]
        status, page, _ = e2e._http_post_form(f"{self.base}/oauth/login", {
            "request_id": request_id, "username": self.user, "password": self.password})
        self.assertEqual(status, 200, page[:200])
        status, _, headers = e2e._http_post_form(f"{self.base}/oauth/login", [
            ("request_id", request_id), ("step", "consent"), ("consent_token", e2e._consent_token(page)),
            ("action", "allow"), ("scope", "*")])
        self.assertEqual(status, 302)
        code = parse_qs(urlparse(headers.get("location") or headers.get("Location")).query)["code"][0]
        status, body, _ = e2e._http_post_form(f"{self.base}/token", {
            "grant_type": "authorization_code", "client_id": client_id, "code": code,
            "redirect_uri": CALLBACK, "code_verifier": verifier}, follow=True)
        return client_id, json.loads(body)

    def refresh(self, client_id: str, refresh_token: str) -> tuple[int, dict]:
        request = urllib.request.Request(
            f"{self.base}/token", method="POST",
            data=urlencode({"grant_type": "refresh_token", "client_id": client_id,
                            "refresh_token": refresh_token}).encode(),
            headers={"Content-Type": "application/x-www-form-urlencoded"})
        try:
            with urllib.request.urlopen(request, timeout=10) as answer:
                return answer.status, json.loads(answer.read())
        except urllib.error.HTTPError as refused:
            return refused.code, json.loads(refused.read() or b"{}")

    def initialize(self, access_token: str) -> int:
        status, _, _ = e2e._http_post_json(f"{self.base}/mcp", {
            "jsonrpc": "2.0", "id": 1, "method": "initialize",
            "params": {"protocolVersion": "2025-11-25", "capabilities": {},
                       "clientInfo": {"name": "e2e", "version": "1"}}},
            headers={"Authorization": f"Bearer {access_token}", "Accept": "application/json, text/event-stream"})
        return status


class TestASignInOutlivesARestartOfTheServer(_Server):

    def test_after_an_orderly_stop_and_after_a_kill(self):
        client_id, pair = self.sign_in()
        self.assertEqual(self.initialize(pair["access_token"]), 200)
        self.assertEqual(stat.S_IMODE(os.stat(self.file).st_mode), 0o600)
        self.assertNotIn(pair["refresh_token"], self.file.read_text())
        self.assertNotIn(pair["access_token"], self.file.read_text())

        for how in (signal.SIGTERM, signal.SIGKILL):
            with self.subTest(signal.Signals(how).name):
                self.stop(how)
                self.start()
                self.assertEqual(self.initialize(pair["access_token"]), 401,
                                 "the access token of before the restart is gone, as it should be")
                status, new = self.refresh(client_id, pair["refresh_token"])
                self.assertEqual(status, 200, new)
                self.assertNotEqual(new["refresh_token"], pair["refresh_token"])
                self.assertEqual(self.initialize(new["access_token"]), 200, "tools are back without a browser")
                pair = new
        self.assertIn("sign-in(s) kept over the restart", self.output())

        # a refresh token that was used before the restart still ends its family after it
        used = pair["refresh_token"]
        status, newest = self.refresh(client_id, used)
        self.assertEqual(status, 200)
        self.stop()
        self.start()
        self.assertEqual(self.refresh(client_id, used)[0], 400)
        self.assertEqual(self.refresh(client_id, newest["refresh_token"])[0], 400,
                         "the replay revoked the live token of the family")


class TestSwitchedOffARestartEndsTheSignIn(_Server):

    persist = False

    def test_as_before_and_without_a_file(self):
        client_id, pair = self.sign_in()
        self.assertFalse(self.file.exists())
        self.stop()
        self.start()
        self.assertEqual(self.refresh(client_id, pair["refresh_token"])[0], 400)

    def test_switching_it_off_deletes_the_file_of_an_earlier_run(self):
        self.stop()
        config = self.dir / "config.toml"
        config.write_text(config.read_text().replace("persist_refresh_tokens = false", "persist_refresh_tokens = true"))
        self.start()
        client_id, pair = self.sign_in()
        self.assertTrue(self.file.exists())
        self.stop()
        config.write_text(config.read_text().replace("persist_refresh_tokens = true", "persist_refresh_tokens = false"))
        self.start()
        self.assertFalse(self.file.exists())
        self.assertEqual(self.refresh(client_id, pair["refresh_token"])[0], 400)


if __name__ == "__main__":
    unittest.main()
