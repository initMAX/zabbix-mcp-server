#
# Zabbix MCP Server
# Copyright (C) 2026 initMAX s.r.o.
#
# This program is free software: you can redistribute it and/or modify it under
# the terms of the GNU Affero General Public License as published by the Free
# Software Foundation, version 3.
#

"""A Zabbix API small enough for a test: the calls the health check and a
connecting client make, over a real socket.

``FakeZabbix(tokens={"good": {...}})`` listens on 127.0.0.1. A request with a
token it knows is answered, any other token gets Zabbix's own "Not
authorized." error. What the server does can be changed while it runs
(``mode``): "ok", "slow" (sleeps), "html" (answers like a web server that is
not Zabbix), "http500".
"""

from __future__ import annotations

import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


#: a valid 1x1 PNG
TINY_PNG = bytes.fromhex(
    "89504e470d0a1a0a0000000d49484452000000010000000108060000001f15c489"
    "0000000d49444154789c6360000002000001e221bc330000000049454e44ae426082")


class FakeZabbix:
    def __init__(self, tokens: dict[str, dict] | None = None, version: str = "7.0.5") -> None:
        #: token value -> {"tokenid", "name", "userid", "expires_at", "status"}
        self.tokens = tokens if tokens is not None else {
            "good-token": {"tokenid": "1", "name": "mcp", "userid": "1", "expires_at": 0, "status": "0"},
        }
        self.version = version
        self.mode = "ok"
        self.delay = 0.0
        #: answer this many requests with HTTP 503 first (a WAF having a moment)
        self.fail_next = 0
        #: methods answered with HTTP 503 once each
        self.fail_once: set[str] = set()
        self.calls: list[str] = []
        #: (method, the token the request was signed with), in order
        self.seen: list[tuple[str, str]] = []
        #: the same for the probes of the server's own health monitor (host.get for
        #: one host id): kept apart, because they arrive whenever the monitor runs
        #: and a test that counts the calls of a tool must not count them
        self.health_seen: list[tuple[str, str]] = []
        #: token value -> what host.get answers for it (default: nothing)
        self.hosts: dict[str, list] = {}
        self.lastaccess: dict[str, int] = {}
        #: method -> rows, or a callable(params) returning them, for any other method
        self.answers: dict[str, object] = {}
        #: (method, params) of every scripted method that was called
        self.asked: list[tuple[str, dict]] = []
        #: what chart2.php answers with: the bytes and their Content-Type
        self.chart: tuple[bytes, str] = (TINY_PNG, "image/png")
        #: query strings chart2.php was asked with
        self.chart_requests: list[str] = []
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):  # noqa: D401 - silence
                pass

            def _send(self, status: int, body: bytes, ctype: str = "application/json") -> None:
                self.send_response(status)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self):  # noqa: N802 - the frontend's chart2.php
                path, _sep, query = self.path.partition("?")
                if path.endswith("/chart2.php"):
                    outer.chart_requests.append(query)
                    body, ctype = outer.chart
                    return self._send(200, body, ctype)
                return self._send(404, b"not found", "text/plain")

            def do_POST(self):  # noqa: N802
                length = int(self.headers.get("Content-Length") or 0)
                request = json.loads(self.rfile.read(length) or b"{}")
                method = request.get("method", "")
                outer.calls.append(method)
                if method in outer.fail_once:
                    outer.fail_once.discard(method)
                    return self._send(503, b"try later", "text/plain")
                if outer.fail_next > 0:
                    outer.fail_next -= 1
                    return self._send(503, b"try later", "text/plain")
                if outer.mode == "slow":
                    time.sleep(outer.delay)
                if outer.mode == "html":
                    return self._send(200, b"<html>It works</html>", "text/html")
                if outer.mode == "http500":
                    return self._send(500, b"oops", "text/plain")
                token = (self.headers.get("Authorization") or "")[7:] or request.get("auth") or ""
                params = request.get("params") or {}
                if method == "host.get" and params == {"output": ["hostid"], "limit": 1}:
                    outer.health_seen.append((method, token))
                else:
                    outer.seen.append((method, token))

                def answer(result=None, error=None):
                    body = {"jsonrpc": "2.0", "id": request.get("id", 1)}
                    if error:
                        body["error"] = {"code": -32602, "message": error[0], "data": error[1]}
                    else:
                        body["result"] = result
                    self._send(200, json.dumps(body).encode())

                if method == "apiinfo.version":
                    return answer(outer.version)
                if method == "user.checkAuthentication":
                    info = outer.tokens.get(params.get("token", ""))
                    if not info:
                        return answer(error=("Invalid params.", "Not authorized."))
                    return answer({"userid": info["userid"], "username": "Admin", "type": 3})
                info = outer.tokens.get(token)
                if not info:
                    return answer(error=("Invalid params.", "Not authorized."))
                if info.get("expires_at") and int(info["expires_at"]) <= time.time():
                    return answer(error=("Application error.", "API token expired."))
                outer.lastaccess[info["tokenid"]] = int(time.time())
                if method == "host.get":
                    return answer(outer.hosts.get(token, []))
                if method == "token.get":
                    rows = []
                    for value in outer.tokens.values():
                        if params.get("userids") and value["userid"] not in params["userids"]:
                            continue
                        if params.get("tokenids") and value["tokenid"] not in params["tokenids"]:
                            continue
                        rows.append({
                            "tokenid": value["tokenid"], "name": value["name"], "userid": value["userid"],
                            "expires_at": str(value.get("expires_at", 0)), "status": value.get("status", "0"),
                            "lastaccess": str(outer.lastaccess.get(value["tokenid"], 0)),
                        })
                    return answer(rows)
                if method in outer.answers:
                    outer.asked.append((method, params))
                    scripted = outer.answers[method]
                    return answer(scripted(params) if callable(scripted) else scripted)
                if method in ("user.get", "settings.get"):
                    return answer([] if method == "user.get" else {})
                return answer([])

        self._httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self._httpd.daemon_threads = True
        self.port = self._httpd.server_address[1]
        self.url = f"http://127.0.0.1:{self.port}"
        self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._httpd.shutdown()
        self._httpd.server_close()
