#
# Zabbix MCP Server
# Copyright (C) 2026 initMAX s.r.o.
#
# This program is free software: you can redistribute it and/or modify it under
# the terms of the GNU Affero General Public License as published by the Free
# Software Foundation, version 3.
#

"""A server on 0.0.0.0 serves clients that reach it by another address.

Issue #112: since v1.34 the bind address was not handed to the SDK, the SDK
took every server for a local one, and with no ``public_url`` it accepted
only localhost ``Host`` headers. A server listening on 0.0.0.0 answered
"421 Invalid Host header" to every client on another machine, while the
startup log said the protection was off.

Real server subprocesses, because the defect was in the wiring between
``run_server`` and the SDK app and no unit of ours had it.
"""

from __future__ import annotations

import http.client
import json
import socket
import ssl
import subprocess
import sys
import tempfile
import time
import unittest
import urllib.request
from pathlib import Path

BEARER = "e2e-bind-host-token-0123456789abcdef0123456789abcdef"
OTHER_ADDRESS = "10.1.2.3"   # how a client on the LAN would address the server

_INIT = {
    "jsonrpc": "2.0", "id": 1, "method": "initialize",
    "params": {"protocolVersion": "2025-06-18", "capabilities": {},
               "clientInfo": {"name": "bind-host-e2e", "version": "0"}},
}


def _free_port() -> int:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


class _Server:
    """One server subprocess with the given [server] settings."""

    def __init__(self, *, host: str, transport: str = "http", extra: str = "",
                 scheme: str = "http", health_host: str = "127.0.0.1") -> None:
        self.port = _free_port()
        cfg = f"""
[server]
transport = "{transport}"
host = "{host}"
port = {self.port}
auth_token = "{BEARER}"
{extra.replace("PORT", str(self.port))}

[zabbix.dev]
url = "https://zabbix-e2e.example.invalid"
api_token = "dummy"
"""
        self._cfg = tempfile.NamedTemporaryFile("w", suffix=".toml", delete=False)
        self._cfg.write(cfg)
        self._cfg.close()
        self._logpath = Path(tempfile.gettempdir()) / f"zmcp-bind-host-e2e-{self.port}.log"
        self._log = open(self._logpath, "w")
        self._proc = subprocess.Popen(
            [sys.executable, "-c", "from zabbix_mcp.cli import main; main()",
             "--config", self._cfg.name],
            cwd=tempfile.gettempdir(), stdout=self._log, stderr=subprocess.STDOUT,
        )
        deadline = time.time() + 25
        while True:
            try:
                with urllib.request.urlopen(
                        f"{scheme}://{health_host}:{self.port}/health", timeout=2,
                        context=ssl._create_unverified_context() if scheme == "https" else None) as r:
                    if r.status == 200:
                        break
            except Exception:
                if time.time() > deadline:
                    self.stop()
                    raise RuntimeError(f"server did not start, see {self._logpath}")
                time.sleep(0.3)

    def log(self) -> str:
        self._log.flush()
        return self._logpath.read_text()

    def stop(self) -> None:
        self._proc.terminate()
        try:
            self._proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            self._proc.kill()
        self._log.close()
        Path(self._cfg.name).unlink(missing_ok=True)
        self._logpath.unlink(missing_ok=True)

    def initialize(self, host_header: str, origin: str | None = None) -> int:
        """Status of an MCP initialize addressed to *host_header*."""
        headers = {
            "Host": host_header,
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
            "Authorization": f"Bearer {BEARER}",
        }
        if origin:
            headers["Origin"] = origin
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=15)
        try:
            conn.request("POST", "/mcp", body=json.dumps(_INIT), headers=headers)
            resp = conn.getresponse()
            resp.read()
            return resp.status
        finally:
            conn.close()

    def open_sse(self, host_header: str) -> int:
        """Status line of GET /sse addressed to *host_header* (the stream is not read)."""
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=15)
        try:
            conn.request("GET", "/sse", headers={
                "Host": host_header, "Accept": "text/event-stream",
                "Authorization": f"Bearer {BEARER}",
            })
            return conn.getresponse().status
        finally:
            conn.close()


class TestServerOnAllInterfaces(unittest.TestCase):
    """host = "0.0.0.0", nothing else set: the Docker and plain-LAN default."""

    @classmethod
    def setUpClass(cls):
        cls.srv = _Server(host="0.0.0.0")

    @classmethod
    def tearDownClass(cls):
        cls.srv.stop()

    def test_a_client_using_another_address_is_served(self):
        self.assertEqual(self.srv.initialize(f"{OTHER_ADDRESS}:{self.srv.port}"), 200)

    def test_a_client_using_a_name_is_served(self):
        self.assertEqual(self.srv.initialize("mcp.example.com"), 200)

    def test_localhost_is_served(self):
        self.assertEqual(self.srv.initialize(f"127.0.0.1:{self.srv.port}"), 200)

    def test_the_log_says_what_is_enforced(self):
        self.assertIn("DNS rebinding protection is OFF", self.srv.log())


class TestServerOnAllInterfacesWithPublicUrl(unittest.TestCase):
    """public_url switches the checks on, for the address it names."""

    @classmethod
    def setUpClass(cls):
        cls.srv = _Server(host="0.0.0.0", extra=f'public_url = "http://{OTHER_ADDRESS}:PORT"')

    @classmethod
    def tearDownClass(cls):
        cls.srv.stop()

    def test_the_public_address_is_served(self):
        self.assertEqual(self.srv.initialize(f"{OTHER_ADDRESS}:{self.srv.port}"), 200)

    def test_another_host_is_refused(self):
        self.assertEqual(self.srv.initialize("attacker.example"), 421)

    def test_another_origin_is_refused(self):
        self.assertEqual(
            self.srv.initialize(f"{OTHER_ADDRESS}:{self.srv.port}", origin="https://attacker.example"), 403)


class TestServerWithIpAllowlistOnly(unittest.TestCase):
    """An IP allowlist is about who the client is, not how it addresses us."""

    @classmethod
    def setUpClass(cls):
        cls.srv = _Server(host="0.0.0.0", extra='allowed_hosts = ["127.0.0.1"]')

    @classmethod
    def tearDownClass(cls):
        cls.srv.stop()

    def test_an_allowed_client_using_another_address_is_served(self):
        self.assertEqual(self.srv.initialize(f"{OTHER_ADDRESS}:{self.srv.port}"), 200)


class TestOriginAllowlistWithoutPublicUrl(unittest.TestCase):
    """Refused every client on another machine (421) until v1.44; the Origin is what is checked."""

    @classmethod
    def setUpClass(cls):
        cls.srv = _Server(host="0.0.0.0", extra='allowed_origins = ["https://app.example.com"]')

    @classmethod
    def tearDownClass(cls):
        cls.srv.stop()

    def test_a_client_using_another_address_is_served(self):
        self.assertEqual(self.srv.initialize(f"{OTHER_ADDRESS}:{self.srv.port}"), 200)

    def test_the_listed_origin_is_served(self):
        self.assertEqual(self.srv.initialize(f"{OTHER_ADDRESS}:{self.srv.port}", origin="https://app.example.com"), 200)

    def test_another_origin_is_refused(self):
        self.assertEqual(self.srv.initialize(f"{OTHER_ADDRESS}:{self.srv.port}", origin="https://attacker.example"), 403)
        self.assertEqual(self.srv.initialize(f"127.0.0.1:{self.srv.port}", origin="https://attacker.example"), 403)

    def test_the_log_says_what_is_enforced(self):
        self.assertIn("Origin check ENABLED", self.srv.log())


class TestAdditionalHosts(unittest.TestCase):
    """public_url for the outside, the address by IP for the inside."""

    @classmethod
    def setUpClass(cls):
        cls.srv = _Server(host="0.0.0.0", extra=(
            'public_url = "https://mcp.example.com"\n'
            f'additional_hosts = ["{OTHER_ADDRESS}:PORT", "zabbix-mcp"]'))

    @classmethod
    def tearDownClass(cls):
        cls.srv.stop()

    def test_every_listed_address_is_served(self):
        for host in ("mcp.example.com", f"{OTHER_ADDRESS}:{self.srv.port}", "zabbix-mcp:8080", f"localhost:{self.srv.port}"):
            self.assertEqual(self.srv.initialize(host), 200, host)

    def test_another_address_is_refused(self):
        self.assertEqual(self.srv.initialize("10.9.9.9:8080"), 421)


class TestLocalServerKeepsItsProtection(unittest.TestCase):
    """host = "127.0.0.1": the SDK's localhost-only checks stay, as before."""

    @classmethod
    def setUpClass(cls):
        cls.srv = _Server(host="127.0.0.1")

    @classmethod
    def tearDownClass(cls):
        cls.srv.stop()

    def test_localhost_is_served(self):
        self.assertEqual(self.srv.initialize(f"127.0.0.1:{self.srv.port}"), 200)

    def test_a_rebinding_host_is_refused(self):
        self.assertEqual(self.srv.initialize("attacker.example"), 421)

    def test_a_foreign_origin_is_refused(self):
        self.assertEqual(
            self.srv.initialize(f"127.0.0.1:{self.srv.port}", origin="https://attacker.example"), 403)

    def test_the_log_says_what_is_enforced(self):
        log = self.srv.log()
        self.assertIn("DNS rebinding protection ENABLED (host='127.0.0.1' is local)", log)
        self.assertNotIn("protection is OFF", log)


class TestSseTransport(unittest.TestCase):
    """The SSE app was built without any settings: public_url did not count."""

    def test_on_all_interfaces_another_address_is_served(self):
        srv = _Server(host="0.0.0.0", transport="sse")
        try:
            self.assertEqual(srv.open_sse(f"{OTHER_ADDRESS}:{srv.port}"), 200)
        finally:
            srv.stop()

    def test_public_url_is_honoured(self):
        srv = _Server(host="0.0.0.0", transport="sse", extra=f'public_url = "http://{OTHER_ADDRESS}:PORT"')
        try:
            self.assertEqual(srv.open_sse(f"{OTHER_ADDRESS}:{srv.port}"), 200)
            self.assertEqual(srv.open_sse("attacker.example"), 421)
        finally:
            srv.stop()


class TestHealthProbe(unittest.TestCase):
    """``python -m zabbix_mcp.healthcheck``: what the container healthcheck runs."""

    def test_plain_http(self):
        from zabbix_mcp import healthcheck
        srv = _Server(host="0.0.0.0")
        try:
            self.assertEqual(healthcheck.main([str(srv.port)]), 0)
        finally:
            srv.stop()

    def test_with_an_ip_allowlist_that_leaves_this_machine_out(self):
        from zabbix_mcp import healthcheck
        srv = _Server(host="0.0.0.0", extra='allowed_hosts = ["10.99.0.0/24"]')
        try:
            self.assertEqual(healthcheck.main([str(srv.port)]), 0)
            self.assertEqual(srv.initialize(f"127.0.0.1:{srv.port}"), 403)
        finally:
            srv.stop()

    def test_tls(self):
        import shutil
        from zabbix_mcp import healthcheck
        if not shutil.which("openssl"):
            self.skipTest("openssl not available")
        with tempfile.TemporaryDirectory() as tmp:
            cert, key = Path(tmp) / "c.pem", Path(tmp) / "k.pem"
            made = subprocess.run(
                ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                 "-subj", "/CN=mcp.example.com", "-keyout", str(key), "-out", str(cert)],
                capture_output=True)
            if made.returncode != 0:
                self.skipTest("openssl could not make a certificate")
            srv = _Server(host="0.0.0.0", scheme="https",
                          extra=f'tls_cert_file = "{cert}"\ntls_key_file = "{key}"')
            try:
                self.assertEqual(healthcheck.main([str(srv.port)]), 0)
            finally:
                srv.stop()


class TestIpv6Bind(unittest.TestCase):
    """host = "::1" with a token: the server URL was built as http://::1:port and refused."""

    def test_the_server_starts_and_answers(self):
        try:
            probe = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
            probe.bind(("::1", 0))
            probe.close()
        except OSError:
            self.skipTest("no IPv6 loopback here")
        srv = _Server(host="::1", health_host="[::1]")
        try:
            conn = http.client.HTTPConnection("::1", srv.port, timeout=15)
            conn.request("POST", "/mcp", body=json.dumps(_INIT), headers={
                "Content-Type": "application/json", "Accept": "application/json, text/event-stream",
                "Authorization": f"Bearer {BEARER}"})
            self.assertEqual(conn.getresponse().status, 200)
            conn.close()
            self.assertIn(f"http://[::1]:{srv.port}/mcp", srv.log())
        finally:
            srv.stop()


if __name__ == "__main__":
    unittest.main()
