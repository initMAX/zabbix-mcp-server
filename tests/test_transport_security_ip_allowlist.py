#
# Zabbix MCP Server
# Copyright (C) 2026 initMAX s.r.o.
#
# This program is free software: you can redistribute it and/or modify it under
# the terms of the GNU Affero General Public License as published by the Free
# Software Foundation, version 3.
#

"""``[server].allowed_hosts`` is a client IP allowlist, not a Host header list.

Issue #112: with an IP allowlist set, every request was answered with
"Invalid Host header: <server address>:<port>" (HTTP 421), because the
client addresses were copied into the SDK's Host allowlist.
"""

import asyncio
import unittest

from mcp.server.transport_security import TransportSecurityMiddleware
from starlette.requests import Request

from zabbix_mcp.config import AppConfig, ServerConfig
from zabbix_mcp.server import _build_transport_security


def _config(**server_kwargs) -> AppConfig:
    cfg = AppConfig.__new__(AppConfig)
    srv = ServerConfig(
        transport="http", host="0.0.0.0", port=8080,
        log_level="info", log_file=None,
        auth_token=None, rate_limit=300,
        **server_kwargs,
    )
    object.__setattr__(cfg, "server", srv)
    object.__setattr__(cfg, "zabbix_servers", {})
    return cfg


def _status(settings, host: str, origin: str | None = None) -> int | None:
    """HTTP status the SDK middleware answers with, None when let through."""
    headers = [(b"host", host.encode())]
    if origin is not None:
        headers.append((b"origin", origin.encode()))
    request = Request({
        "type": "http", "method": "GET", "path": "/mcp",
        "headers": headers, "query_string": b"",
    })
    response = asyncio.run(TransportSecurityMiddleware(settings).validate_request(request))
    return None if response is None else response.status_code


class TestIpAllowlistIsNotAHostAllowlist(unittest.TestCase):

    def test_ip_allowlist_alone_leaves_protection_to_the_sdk_default(self):
        cfg = _config(allowed_hosts=["10.0.0.0/24", "192.168.1.100"])
        self.assertIsNone(_build_transport_security(cfg, "0.0.0.0", 8080))

    def test_ip_allowlist_does_not_end_up_in_the_host_allowlist(self):
        cfg = _config(
            allowed_hosts=["10.0.0.0/24", "192.168.1.100"],
            public_url="https://mcp.example.com",
        )
        ts = _build_transport_security(cfg, "0.0.0.0", 8080)
        self.assertIsNotNone(ts)
        self.assertNotIn("10.0.0.0/24", ts.allowed_hosts)
        self.assertNotIn("192.168.1.100", ts.allowed_hosts)
        self.assertEqual(
            ts.allowed_hosts,
            ["mcp.example.com", "127.0.0.1:*", "localhost:*", "[::1]:*"],
        )

    def test_public_url_still_enables_the_checks(self):
        cfg = _config(public_url="https://mcp.example.com")
        ts = _build_transport_security(cfg, "0.0.0.0", 8080)
        self.assertEqual(_status(ts, "mcp.example.com"), None)
        self.assertEqual(_status(ts, "mcp.example.com", "https://mcp.example.com"), None)
        self.assertEqual(_status(ts, "attacker.example"), 421)
        self.assertEqual(_status(ts, "mcp.example.com", "https://attacker.example"), 403)

    def test_allowed_origins_alone_check_the_origin_and_not_the_host(self):
        # v1.44: on a server other machines reach, with no public_url, the
        # addresses clients use are not known. The Host check used to run
        # against localhost alone and refused them all (421).
        cfg = _config(allowed_origins=["https://app.example.com"])
        ts = _build_transport_security(cfg, "0.0.0.0", 8080)
        self.assertIsNotNone(ts)
        self.assertFalse(ts.enable_dns_rebinding_protection)
        self.assertEqual(ts.allowed_origins, ["https://app.example.com"])

    def test_allowed_origins_on_a_local_bind_keep_the_host_check(self):
        cfg = _config(allowed_origins=["https://app.example.com"])
        ts = _build_transport_security(cfg, "127.0.0.1", 8080)
        self.assertTrue(ts.enable_dns_rebinding_protection)
        self.assertEqual(_status(ts, "localhost:8080", "https://app.example.com"), None)
        self.assertEqual(_status(ts, "localhost:8080", "https://evil.example"), 403)
        self.assertEqual(_status(ts, "attacker.example", "https://app.example.com"), 421)


if __name__ == "__main__":
    unittest.main()
