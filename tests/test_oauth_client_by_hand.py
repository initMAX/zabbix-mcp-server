#
# Zabbix MCP Server
# Copyright (C) 2026 initMAX s.r.o.
#
# This program is free software: you can redistribute it and/or modify it under
# the terms of the GNU Affero General Public License as published by the Free
# Software Foundation, version 3.
#

"""An ``[oauth_clients.<id>]`` block written by hand works as documented.

docs/OAUTH.md and the README send the operator who switched dynamic
registration off to write the block by hand, and show one with a name and
redirect URIs. That block was skipped at start ("client_id Field required"),
and with a client_id added the client was refused at /token ("Unsupported
auth method: None"), while the portal listed it as a client.
"""

import base64
import hashlib
import sys
import unittest
from urllib.parse import parse_qs, urlparse

sys.path.insert(0, "src")

from mcp.server.auth.routes import create_auth_routes  # noqa: E402
from mcp.server.auth.settings import ClientRegistrationOptions, RevocationOptions  # noqa: E402
from mcp.shared.auth import OAuthClientInformationFull  # noqa: E402
from pydantic import AnyHttpUrl  # noqa: E402
from starlette.applications import Starlette  # noqa: E402
from starlette.testclient import TestClient  # noqa: E402

from zabbix_mcp import server  # noqa: E402
from zabbix_mcp.oauth_provider import ZmcpOAuthProvider  # noqa: E402

REDIRECT = "https://chatgpt.com/connector/oauth/abc"
# the block of docs/OAUTH.md ("Per-client hardening")
DOC_BLOCK = {
    "client_name": "ChatGPT custom app",
    "redirect_uris": [REDIRECT],
    "allowed_ips": ["203.0.113.0/24"],
    "access_token_ttl_seconds": 900,
    "refresh_token_ttl_seconds": 86400,
}
VERIFIER = "v" * 50
CHALLENGE = base64.urlsafe_b64encode(hashlib.sha256(VERIFIER.encode()).digest()).rstrip(b"=").decode()


def _token_status(client_info):
    """authorize -> (consent granted) -> /token for *client_info*; the status and the answer."""
    provider = ZmcpOAuthProvider(public_url="https://mcp.example.com", token_store=None,
                                 registered_clients_loader=lambda: {"handmade": client_info})
    app = Starlette(routes=create_auth_routes(
        provider, AnyHttpUrl("https://mcp.example.com"),
        client_registration_options=ClientRegistrationOptions(enabled=False, valid_scopes=None, default_scopes=["*"]),
        revocation_options=RevocationOptions(enabled=True)))
    http = TestClient(app, base_url="https://mcp.example.com", follow_redirects=False)
    r = http.get("/authorize", params={
        "response_type": "code", "client_id": "handmade", "redirect_uri": REDIRECT,
        "code_challenge": CHALLENGE, "code_challenge_method": "S256", "state": "s"})
    request_id = parse_qs(urlparse(r.headers["location"]).query)["request_id"][0]
    back = provider.complete_pending(request_id, ["*"], subject="tomas", role="admin")
    code = parse_qs(urlparse(back).query)["code"][0]
    r = http.post("/token", data={"grant_type": "authorization_code", "client_id": "handmade", "code": code,
                                  "redirect_uri": REDIRECT, "code_verifier": VERIFIER})
    return r.status_code, r.json()


class TestBlockWrittenByHand(unittest.TestCase):
    def test_the_documented_block_loads(self):
        ci = server._oauth_client_from_config("handmade", DOC_BLOCK)
        self.assertEqual(ci.client_id, "handmade")
        self.assertEqual(ci.token_endpoint_auth_method, "none")
        self.assertEqual([str(u) for u in ci.redirect_uris], [REDIRECT])
        self.assertEqual(ci._allowed_ips, ["203.0.113.0/24"])
        self.assertEqual(ci._access_ttl, 900)
        self.assertEqual(ci._refresh_ttl, 86400)

    def test_the_documented_block_gets_a_token(self):
        block = {k: v for k, v in DOC_BLOCK.items() if k != "allowed_ips"}   # the test client has no such address
        status, answer = _token_status(server._oauth_client_from_config("handmade", block))
        self.assertEqual(status, 200, answer)
        self.assertEqual(answer["expires_in"], 900)

    def test_what_the_sdk_does_without_the_defaults(self):
        # the reason for both defaults; true of the SDK whatever this server does
        with self.assertRaises(Exception) as ctx:
            OAuthClientInformationFull.model_validate({"client_name": "x", "redirect_uris": [REDIRECT]})
        self.assertIn("client_id", str(ctx.exception))
        bare = OAuthClientInformationFull.model_validate({"client_id": "handmade", "redirect_uris": [REDIRECT]})
        status, answer = _token_status(bare)
        self.assertEqual(status, 401, answer)
        self.assertIn("Unsupported auth method", answer["error_description"])


class TestBlockTheServerWrote(unittest.TestCase):
    """What registration stored must load exactly as before."""

    def test_public_client_is_unchanged(self):
        stored = {"client_id": "5d8f", "client_name": "x", "redirect_uris": [REDIRECT], "scope": "*",
                  "token_endpoint_auth_method": "none", "grant_types": ["authorization_code", "refresh_token"],
                  "response_types": ["code"], "client_id_issued_at": 1796862303}
        ci = server._oauth_client_from_config("5d8f", stored)
        self.assertEqual(ci.model_dump(mode="json", exclude_none=True),
                         OAuthClientInformationFull.model_validate(stored).model_dump(mode="json", exclude_none=True))

    def test_confidential_client_keeps_its_method_and_secret(self):
        stored = {"client_id": "c1", "redirect_uris": [REDIRECT], "client_secret": "s3cr3t-of-the-test",
                  "token_endpoint_auth_method": "client_secret_post"}
        ci = server._oauth_client_from_config("c1", stored)
        self.assertEqual(ci.token_endpoint_auth_method, "client_secret_post")
        self.assertEqual(ci.client_secret, "s3cr3t-of-the-test")
        # a secret without a method is not turned into a public client: it gets
        # the method this server gives out at registration (a missing method
        # loaded and was then refused at /token with "Unsupported auth method: None")
        ci = server._oauth_client_from_config("c2", {"client_id": "c2", "redirect_uris": [REDIRECT],
                                                     "client_secret": "s3cr3t-of-the-test"})
        self.assertEqual(ci.token_endpoint_auth_method, "client_secret_post")
        self.assertEqual(ci.client_secret, "s3cr3t-of-the-test")

    def test_the_id_inside_the_block_wins(self):
        ci = server._oauth_client_from_config("table-name", {"client_id": "inner", "redirect_uris": [REDIRECT]})
        self.assertEqual(ci.client_id, "inner")

    def test_a_malformed_block_still_raises(self):
        for bad in ({"redirect_uris": "not a list"}, {"redirect_uris": 5}):
            with self.assertRaises(Exception):
                server._oauth_client_from_config("x", bad)


if __name__ == "__main__":
    unittest.main()
