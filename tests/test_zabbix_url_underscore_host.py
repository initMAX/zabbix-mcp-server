#
# Zabbix MCP Server
# Copyright (C) 2026 initMAX s.r.o.
# Licensed under the GNU Affero General Public License v3.
# See LICENSE for details.
#

"""A Zabbix URL whose host name has an underscore.

``url = "http://zabbix_web:8080"`` is what a Zabbix frontend is called next
to this server in Docker Compose or Kubernetes. The name resolves there and
the HTTP client takes it, but the loader (and with it the portal's Add
Server form) refused the section: "has an invalid hostname 'zabbix_web'".
"""

from __future__ import annotations

import http.server
import json
import socket
import threading
import unittest
import urllib.request
from unittest import mock

from zabbix_mcp.config import ConfigError, _parse_zabbix_server


def _parse(url: str):
    return _parse_zabbix_server("lab", {"url": url, "api_token": "tok"})


class TestUnderscoreHost(unittest.TestCase):

    def test_names_with_an_underscore_load(self):
        for url in ("http://zabbix_web:8080", "http://zabbix_web", "https://zabbix_frontend.monitoring.svc/zabbix",
                    "http://stack_zabbix-web_1:8080/", "http://_internal.example.com"):
            with self.subTest(url):
                self.assertEqual(_parse(url).url, url.rstrip("/"))

    def test_what_was_refused_is_still_refused(self):
        for url in ("http://0.0.0.0.0.0.0", "http://host with spaces", "http://-bad.example.com",
                    "http://bad-.example.com", "http://a..b", "http://1.2.3", "http://exa$mple.com",
                    "http://", "ftp://zabbix_web"):
            with self.subTest(url):
                with self.assertRaises(ConfigError):
                    _parse(url)

    def test_the_http_client_reaches_such_a_name(self):
        """Why the refusal was wrong: with a resolver that knows the name, the request arrives."""

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_POST(self):       # noqa: N802
                self.rfile.read(int(self.headers.get("Content-Length") or 0))
                body = json.dumps({"jsonrpc": "2.0", "result": "7.0.0", "id": 1,
                                   "host": self.headers.get("Host")}).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):
                pass

        httpd = http.server.HTTPServer(("127.0.0.1", 0), Handler)
        port = httpd.server_address[1]
        threading.Thread(target=httpd.serve_forever, daemon=True).start()
        real = socket.getaddrinfo

        def resolver(host, *args, **kwargs):
            return real("127.0.0.1" if host == "zabbix_web" else host, *args, **kwargs)

        try:
            cfg = _parse(f"http://zabbix_web:{port}")
            req = urllib.request.Request(
                cfg.url + "/api_jsonrpc.php",
                data=json.dumps({"jsonrpc": "2.0", "method": "apiinfo.version", "params": {}, "id": 1}).encode(),
                headers={"Content-Type": "application/json-rpc"})
            with mock.patch("socket.getaddrinfo", resolver):
                opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
                with opener.open(req, timeout=10) as resp:
                    answer = json.loads(resp.read())
        finally:
            httpd.shutdown()
            httpd.server_close()
        self.assertEqual(answer["result"], "7.0.0")
        self.assertEqual(answer["host"], f"zabbix_web:{port}")


if __name__ == "__main__":
    unittest.main()
