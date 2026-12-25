#
# Zabbix MCP Server
# Copyright (C) 2026 initMAX s.r.o.
#
# This program is free software: you can redistribute it and/or modify it under
# the terms of the GNU Affero General Public License as published by the Free
# Software Foundation, version 3.
#

"""Which Host and Origin values ``public_url`` and ``cors_origins`` let in.

Found by the v1.44 review: the lists were more exact than any client is.
Every case goes through the SDK's own middleware, so the test says what a
request gets, not what a list contains.
"""

import asyncio
import unittest

from mcp.server.transport_security import TransportSecurityMiddleware
from starlette.requests import Request

from zabbix_mcp.config import AppConfig, ServerConfig
from zabbix_mcp.server import _build_transport_security, _url_host


def _settings(**server_kwargs):
    cfg = AppConfig.__new__(AppConfig)
    srv = ServerConfig(transport="http", host="0.0.0.0", port=8080, log_level="info",
                       log_file=None, auth_token=None, rate_limit=300, **server_kwargs)
    object.__setattr__(cfg, "server", srv)
    object.__setattr__(cfg, "zabbix_servers", {})
    return _build_transport_security(cfg, "0.0.0.0", 8080)


def _status(settings, host, origin=None):
    headers = [(b"host", host.encode())]
    if origin is not None:
        headers.append((b"origin", origin.encode()))
    request = Request({"type": "http", "method": "GET", "path": "/mcp",
                       "headers": headers, "query_string": b""})
    response = asyncio.run(TransportSecurityMiddleware(settings).validate_request(request))
    return 200 if response is None else response.status_code


class TestDefaultPort(unittest.TestCase):
    """A client leaves the default port out, however public_url is written."""

    def test_https_with_443_written_out(self):
        ts = _settings(public_url="https://mcp.example.com:443")
        self.assertEqual(_status(ts, "mcp.example.com"), 200)
        self.assertEqual(_status(ts, "mcp.example.com:443"), 200)
        self.assertEqual(_status(ts, "mcp.example.com", "https://mcp.example.com"), 200)
        self.assertEqual(_status(ts, "mcp.example.com:8443"), 421)

    def test_http_with_80_written_out(self):
        ts = _settings(public_url="http://mcp.example.com:80")
        self.assertEqual(_status(ts, "mcp.example.com"), 200)
        self.assertEqual(_status(ts, "mcp.example.com", "http://mcp.example.com"), 200)

    def test_without_a_port_only_the_default_one(self):
        ts = _settings(public_url="https://mcp.example.com")
        self.assertEqual(_status(ts, "mcp.example.com"), 200)
        self.assertEqual(_status(ts, "mcp.example.com:8080"), 421)
        self.assertEqual(_status(ts, "mcp.example.com", "http://mcp.example.com"), 403)

    def test_another_port_is_exact(self):
        ts = _settings(public_url="https://mcp.example.com:8443")
        self.assertEqual(_status(ts, "mcp.example.com:8443"), 200)
        self.assertEqual(_status(ts, "mcp.example.com"), 421)
        self.assertEqual(_status(ts, "mcp.example.com:8443", "https://mcp.example.com:8443"), 200)
        self.assertEqual(_status(ts, "mcp.example.com:8443", "https://mcp.example.com"), 403)

    def test_the_spelling_as_typed(self):
        ts = _settings(public_url="https://MCP.Example.com:443")
        for host in ("mcp.example.com", "MCP.Example.com", "MCP.Example.com:443"):
            self.assertEqual(_status(ts, host), 200, host)
        self.assertEqual(_status(ts, "mcp.example.com", "https://mcp.example.com"), 200)

    def test_the_wrong_scheme_default_port_is_not_dropped(self):
        # 80 is not the default of https: it has to be written
        ts = _settings(public_url="https://mcp.example.com:80")
        self.assertEqual(_status(ts, "mcp.example.com:80"), 200)
        self.assertEqual(_status(ts, "mcp.example.com"), 421)


class TestIpv6PublicUrl(unittest.TestCase):

    def test_the_brackets_stay(self):
        ts = _settings(public_url="https://[2001:db8::10]:8443")
        self.assertEqual(_status(ts, "[2001:db8::10]:8443"), 200)
        self.assertEqual(_status(ts, "[2001:db8::10]:8443", "https://[2001:db8::10]:8443"), 200)
        self.assertEqual(_status(ts, "[2001:db8::11]:8443"), 421)

    def test_url_host(self):
        self.assertEqual(_url_host("::1"), "[::1]")
        self.assertEqual(_url_host("::"), "[::]")
        self.assertEqual(_url_host("[::1]"), "[::1]")
        self.assertEqual(_url_host("10.1.2.3"), "10.1.2.3")
        self.assertEqual(_url_host("mcp.example.com"), "mcp.example.com")


class TestThisMachine(unittest.TestCase):
    """Localhost on any port: a published Docker port differs from the listen port."""

    def test_localhost_on_another_port(self):
        ts = _settings(public_url="https://mcp.example.com")
        for host in ("127.0.0.1:9000", "localhost:9000", "[::1]:9000", "127.0.0.1:8080"):
            self.assertEqual(_status(ts, host), 200, host)

    def test_a_name_that_only_starts_like_localhost_is_refused(self):
        ts = _settings(public_url="https://mcp.example.com")
        for host in ("localhost.attacker.example", "localhost.attacker.example:8080",
                     "127.0.0.1.attacker.example:8080", "attacker.example"):
            self.assertEqual(_status(ts, host), 421, host)

    def test_a_localhost_origin_is_not_let_in_by_that(self):
        ts = _settings(public_url="https://mcp.example.com")
        self.assertEqual(_status(ts, "mcp.example.com", "http://localhost:3000"), 403)


class TestAdditionalHosts(unittest.TestCase):
    """Addresses next to public_url: by IP inside the network, a container name."""

    def test_listed_addresses_are_served(self):
        ts = _settings(public_url="https://mcp.example.com",
                       additional_hosts=["10.1.2.3:8080", "zabbix-mcp", "[2001:db8::10]:8443"])
        for host in ("mcp.example.com", "10.1.2.3:8080", "zabbix-mcp", "zabbix-mcp:8080", "[2001:db8::10]:8443"):
            self.assertEqual(_status(ts, host), 200, host)
        for host in ("10.1.2.3:9999", "10.1.2.4:8080", "zabbix-mcp.attacker.example", "attacker.example"):
            self.assertEqual(_status(ts, host), 421, host)

    def test_they_do_not_widen_the_origin_check(self):
        ts = _settings(public_url="https://mcp.example.com", additional_hosts=["10.1.2.3:8080"])
        self.assertEqual(_status(ts, "10.1.2.3:8080", "http://10.1.2.3:8080"), 403)
        self.assertEqual(_status(ts, "10.1.2.3:8080", "https://mcp.example.com"), 200)

    def test_alone_they_switch_the_host_check_on(self):
        ts = _settings(additional_hosts=["10.1.2.3:8080"])
        self.assertTrue(ts.enable_dns_rebinding_protection)
        self.assertEqual(_status(ts, "10.1.2.3:8080"), 200)
        self.assertEqual(_status(ts, "attacker.example"), 421)

    def test_validation(self):
        from zabbix_mcp.config import validate_additional_host
        for good in ("10.1.2.3", "10.1.2.3:8080", "zabbix-mcp", "mcp.example.com:*", "[::1]:8080", "[2001:db8::1]"):
            self.assertIsNone(validate_additional_host(good), good)
        for bad in ("", "http://10.1.2.3", "10.1.2.3/mcp", "::1", "2001:db8::1:8080", "host:abc",
                    "host:0", "host:70000", "a b", "-x", "[::1", "[zz]:1", "host:", "*"):
            self.assertIsNotNone(validate_additional_host(bad), bad)


class TestOriginOnly(unittest.TestCase):
    """An Origin allowlist without a known public address: Origin is checked, Host is not."""

    def _status(self, path, origin=None, origins=("https://app.example.com", "https://office.example.com:*")):
        from zabbix_mcp.server import _OriginCheckMiddleware
        sent = []

        async def inner(scope, receive, send):
            await send({"type": "http.response.start", "status": 200, "headers": []})

        async def send(message):
            sent.append(message)

        headers = [(b"host", b"10.1.2.3:8080")] + ([(b"origin", origin.encode())] if origin else [])
        scope = {"type": "http", "path": path, "headers": headers}
        asyncio.run(_OriginCheckMiddleware(inner, list(origins))(scope, None, send))
        return sent[0]["status"]

    def test_a_request_without_an_origin_passes(self):
        self.assertEqual(self._status("/mcp"), 200)

    def test_listed_origins_pass(self):
        self.assertEqual(self._status("/mcp", "https://app.example.com"), 200)
        self.assertEqual(self._status("/mcp", "https://office.example.com:8443"), 200)

    def test_other_origins_are_refused_on_every_mcp_endpoint(self):
        for path in ("/mcp", "/sse", "/messages/", "/messages/abc"):
            for origin in ("https://evil.example", "https://app.example.com.evil.example",
                           "http://app.example.com", "https://office.example.com.evil.example:1", "null"):
                self.assertEqual(self._status(path, origin), 403, (path, origin))

    def test_the_same_verdict_as_the_sdk(self):
        from mcp.server.transport_security import TransportSecuritySettings
        origins = ["https://app.example.com", "https://office.example.com:*"]
        sdk = TransportSecurityMiddleware(TransportSecuritySettings(
            enable_dns_rebinding_protection=True, allowed_hosts=["h"], allowed_origins=origins))
        for origin in ("https://app.example.com", "https://app.example.com:443", "https://office.example.com:1",
                       "https://office.example.com", "https://evil.example", "x"):
            self.assertEqual(self._status("/mcp", origin, origins) == 200, sdk._validate_origin(origin), origin)

    def test_any_port_means_a_port_number(self):
        # the rule of MCP SDK 2.4; the older ones let an empty port through
        origins = ["https://office.example.com:*"]
        for origin in ("https://office.example.com:", "https://office.example.com:x",
                       "https://office.example.com:1:x", "https://office.example.com:\u0661"):
            self.assertEqual(self._status("/mcp", origin, origins), 403, origin)

    def test_letter_case_of_scheme_and_host_does_not_count(self):
        origins = ["https://App.example.com", "https://office.example.com:*"]
        self.assertEqual(self._status("/mcp", "HTTPS://app.EXAMPLE.com", origins), 200)
        self.assertEqual(self._status("/mcp", "https://OFFICE.example.com:8443", origins), 200)

    def test_other_paths_are_not_mcp_requests(self):
        self.assertEqual(self._status("/health", "https://evil.example"), 200)
        self.assertEqual(self._status("/oauth/login", "https://evil.example"), 200)

    def test_the_refusal_is_recorded(self):
        from zabbix_mcp import access_diagnostics as ad
        ad.diagnostics.reset()
        try:
            self._status("/mcp", "https://evil.example")
            self.assertEqual(ad.diagnostics.snapshot()["refused"][ad.ORIGIN][0]["value"], "https://evil.example")
        finally:
            ad.diagnostics.reset()

    def test_which_configs_get_it(self):
        ts = _settings(allowed_origins=["https://app.example.com"], cors_origins=["https://web.example.com", "*"])
        self.assertFalse(ts.enable_dns_rebinding_protection)
        self.assertEqual(ts.allowed_origins, ["https://app.example.com", "https://web.example.com"])
        self.assertTrue(_settings(allowed_origins=["https://a.example"], public_url="https://m.example").enable_dns_rebinding_protection)
        self.assertTrue(_settings(allowed_origins=["https://a.example"], additional_hosts=["10.1.2.3"]).enable_dns_rebinding_protection)


class TestCorsOriginsAreAllowedOrigins(unittest.TestCase):
    """CORS answered the preflight of such an origin and the request was then refused."""

    def test_a_cors_origin_passes_the_origin_check(self):
        ts = _settings(public_url="https://mcp.example.com", cors_origins=["https://app.example.com"])
        self.assertEqual(_status(ts, "mcp.example.com", "https://app.example.com"), 200)
        self.assertEqual(_status(ts, "mcp.example.com", "https://other.example.com"), 403)

    def test_the_wildcard_is_not_an_origin(self):
        ts = _settings(public_url="https://mcp.example.com", cors_origins=["*"])
        self.assertNotIn("*", ts.allowed_origins)
        self.assertEqual(_status(ts, "mcp.example.com", "https://anything.example"), 403)

    def test_cors_origins_alone_do_not_switch_the_check_on(self):
        self.assertIsNone(_settings(cors_origins=["https://app.example.com"]))


class TestCorsHeaders(unittest.TestCase):
    """What a browser MCP client sends in a preflight, and reads from the answer."""

    def _client(self):
        from types import SimpleNamespace
        from starlette.applications import Starlette
        from starlette.responses import PlainTextResponse
        from starlette.routing import Route
        from starlette.testclient import TestClient
        from zabbix_mcp.server import _wrap_http_app

        async def mcp(request):
            return PlainTextResponse("ok", headers={"Mcp-Session-Id": "abc"})

        app = Starlette(routes=[Route("/mcp", mcp, methods=["POST", "GET", "DELETE"])])
        wrapped = _wrap_http_app(app, SimpleNamespace(
            allowed_hosts=None, cors_origins=["https://app.example.com"], trusted_proxies=None))
        return TestClient(wrapped)

    def _preflight(self, headers):
        return self._client().options("/mcp", headers={
            "Origin": "https://app.example.com",
            "Access-Control-Request-Method": "POST",
            "Access-Control-Request-Headers": headers,
        })

    def test_the_headers_of_an_mcp_request_pass_the_preflight(self):
        for headers in ("authorization,content-type",
                        "authorization,content-type,mcp-protocol-version",
                        "authorization,content-type,mcp-session-id,mcp-protocol-version",
                        "content-type,last-event-id",
                        "authorization,content-type,mcp-method,mcp-name,accept"):
            self.assertEqual(self._preflight(headers).status_code, 200, headers)

    def test_an_unknown_header_is_still_refused(self):
        self.assertEqual(self._preflight("authorization,x-something-else").status_code, 400)

    def test_another_origin_is_still_refused(self):
        response = self._client().options("/mcp", headers={
            "Origin": "https://other.example.com",
            "Access-Control-Request-Method": "POST",
            "Access-Control-Request-Headers": "content-type",
        })
        self.assertEqual(response.status_code, 400)

    def test_the_session_id_can_be_read_by_the_page(self):
        response = self._client().post("/mcp", headers={"Origin": "https://app.example.com"})
        exposed = response.headers.get("access-control-expose-headers", "").lower()
        self.assertIn("mcp-session-id", exposed)


class TestAllowedHostsEntriesAreCheckedOnLoad(unittest.TestCase):

    def _load(self, line):
        import tempfile
        from pathlib import Path
        from zabbix_mcp.config import load_config
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "config.toml"
            path.write_text(f'[server]\n{line}\n[zabbix.a]\nurl = "https://z.example"\napi_token = "t"\n')
            return load_config(str(path))

    def test_a_name_is_refused_with_a_pointer_to_public_url(self):
        from zabbix_mcp.config import ConfigError
        with self.assertRaises(ConfigError) as ctx:
            self._load('allowed_hosts = ["mcp.example.com"]')
        self.assertIn("mcp.example.com", str(ctx.exception))
        self.assertIn("public_url", str(ctx.exception))

    def test_addresses_and_networks_load(self):
        cfg = self._load('allowed_hosts = ["127.0.0.1", "10.0.0.0/24", "10.0.0.7/24", "2001:db8::/32", "::1"]')
        self.assertEqual(len(cfg.server.allowed_hosts), 5)


class TestEmptyAuthToken(unittest.TestCase):
    """auth_token = "${VAR}" with VAR set but empty: no token, and over HTTP no start."""

    def _load(self, transport):
        import contextlib, io, os, tempfile
        from pathlib import Path
        from zabbix_mcp.config import load_config
        os.environ["ZMCP_TEST_EMPTY_TOKEN"] = ""
        err = io.StringIO()
        try:
            with tempfile.TemporaryDirectory() as tmp:
                path = Path(tmp) / "config.toml"
                path.write_text(f'[server]\ntransport = "{transport}"\nauth_token = "${{ZMCP_TEST_EMPTY_TOKEN}}"\n'
                                '[zabbix.a]\nurl = "https://z.example"\napi_token = "t"\n')
                with contextlib.redirect_stderr(err):
                    cfg = load_config(str(path))
        finally:
            del os.environ["ZMCP_TEST_EMPTY_TOKEN"]
        return cfg, err.getvalue()

    def test_http_is_refused(self):
        from zabbix_mcp.config import ConfigError
        with self.assertRaises(ConfigError) as ctx:
            self._load("http")
        self.assertIn("auth_token", str(ctx.exception))

    def test_stdio_has_no_endpoint_to_warn_about(self):
        self.assertEqual(self._load("stdio")[1], "")


class TestHealthProbeOfThisMachine(unittest.TestCase):
    """An IP allowlist without 127.0.0.1 must not make the container unhealthy."""

    def _status(self, path, client, scope_extra=None):
        from zabbix_mcp.server import _IPAllowlistMiddleware
        sent = []

        async def inner(scope, receive, send):
            await send({"type": "http.response.start", "status": 200, "headers": []})

        async def send(message):
            sent.append(message)

        scope = {"type": "http", "path": path, "client": client, "headers": []}
        scope.update(scope_extra or {})
        asyncio.run(_IPAllowlistMiddleware(inner, ["10.0.0.0/24"])(scope, None, send))
        return sent[0]["status"]

    def test_health_from_this_machine_is_answered(self):
        self.assertEqual(self._status("/health", ("127.0.0.1", 1)), 200)
        self.assertEqual(self._status("/health", ("::1", 1)), 200)

    def test_everything_else_from_this_machine_is_still_refused(self):
        for path in ("/mcp", "/health/", "/healthz", "/", "/sse", "/oauth/token"):
            self.assertEqual(self._status(path, ("127.0.0.1", 1)), 403, path)

    def test_health_from_elsewhere_is_still_refused(self):
        self.assertEqual(self._status("/health", ("192.168.1.7", 1)), 403)

    def test_health_forwarded_by_a_proxy_is_still_refused(self):
        from zabbix_mcp.config import FORWARDED_BY, UNVOUCHED
        self.assertEqual(self._status("/health", ("127.0.0.1", 1), {UNVOUCHED: True}), 403)
        self.assertEqual(self._status("/health", ("127.0.0.1", 1), {FORWARDED_BY: "127.0.0.1"}), 403)


class TestHealthcheckModule(unittest.TestCase):

    def test_a_closed_port_is_unhealthy(self):
        import socket
        from zabbix_mcp import healthcheck
        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
        s.close()
        healthy, detail = healthcheck.probe(port, timeout=1)
        self.assertFalse(healthy)
        self.assertIn(str(port), detail)

    def test_a_bad_port_argument(self):
        from zabbix_mcp import healthcheck
        self.assertEqual(healthcheck.main(["abc"]), 1)


if __name__ == "__main__":
    unittest.main()
