"""The pre-start check of the OAuth issuer follows the SDK's rule.

v1.44 decided by the bind address: with ``--host 0.0.0.0`` (the shipped
compose file) and ``public_url = "http://localhost:8080"`` the server exited
with code 2 although the SDK accepts that issuer, and on 127.0.0.1 with
``public_url = "http://mcp.example.com"`` it still died of the SDK's traceback.
"""

import os
import socket
import subprocess
import sys
import tempfile
import time
import unittest
import urllib.request
from pathlib import Path

from pydantic import AnyHttpUrl

from zabbix_mcp import server

SRC = str(Path(server.__file__).resolve().parents[1])


def _sdk_accepts(url: str) -> bool:
    from mcp.server.auth.routes import validate_issuer_url
    try:
        validate_issuer_url(AnyHttpUrl(url))
    except ValueError:
        return False
    return True


class TestIssuerRule(unittest.TestCase):
    URLS = [
        "https://mcp.example.com", "https://10.1.2.3:8443", "https://[2001:db8::1]:8443",
        "http://localhost:8080", "http://127.0.0.1:8080", "http://[::1]:8080", "http://localhost",
        "http://mcp.example.com", "http://0.0.0.0:8080", "http://10.1.2.3:8080",
        "http://localhost.example.com:8080", "http://[2001:db8::1]:8080",
    ]

    def test_same_answer_as_the_sdk(self):
        for url in self.URLS:
            with self.subTest(url=url):
                self.assertEqual(server._oauth_issuer_accepted(url), _sdk_accepts(url))


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _start(host: str, public_url: str, port: int) -> tuple[str, str]:
    """("started" | "exit N", output) of a real server with OAuth on."""
    with tempfile.TemporaryDirectory(prefix="zmcp-issuer-") as d:
        cfg = Path(d) / "config.toml"
        cfg.write_text(f'''[server]
host = "{host}"
port = {port}
transport = "http"
public_url = "{public_url}"
log_level = "warning"
[admin]
enabled = false
[oauth]
enabled = true
[zabbix.placeholder]
url = "https://127.0.0.1:65535"
api_token = "fake"
verify_ssl = false
''')
        proc = subprocess.Popen(
            [sys.executable, "-c", "from zabbix_mcp.cli import main; main()", "--config", str(cfg)],
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, cwd=d,
            env=dict(os.environ, PYTHONPATH=SRC, PYTHONUNBUFFERED="1"),
        )
        try:
            deadline = time.time() + 40
            while time.time() < deadline:
                if proc.poll() is not None:
                    return f"exit {proc.returncode}", proc.stdout.read().decode(errors="replace")
                try:
                    with urllib.request.urlopen(f"http://127.0.0.1:{port}/health", timeout=2) as r:
                        if r.status == 200:
                            return "started", ""
                except Exception:  # noqa: BLE001
                    time.sleep(0.3)
            return "timeout", ""
        finally:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(10)
                except subprocess.TimeoutExpired:
                    proc.kill()
            proc.stdout.close()


class TestServerStart(unittest.TestCase):
    def test_all_interfaces_with_a_localhost_public_url_starts(self):
        port = _free_port()
        state, out = _start("0.0.0.0", f"http://localhost:{port}", port)
        self.assertEqual(state, "started", out[-600:])

    def test_local_bind_with_a_plain_http_public_name_is_explained(self):
        port = _free_port()
        state, out = _start("127.0.0.1", "http://mcp.example.com", port)
        self.assertEqual(state, "exit 2", out[-600:])
        self.assertIn("OAuth needs https", out)
        self.assertNotIn("Traceback", out)


if __name__ == "__main__":
    unittest.main()
