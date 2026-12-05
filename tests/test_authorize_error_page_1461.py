"""A refused GET /authorize is a page in a browser, not raw JSON (v1.46.1).

With an unknown client_id or a redirect_uri that is not the client's the MCP
SDK has nowhere to redirect to and answers with a JSON body. A browser that
followed a sign-in link now gets the error page of the sign-in flow; a client
that did not ask for HTML still gets the SDK's JSON, and everything else is
passed through untouched.
"""

from __future__ import annotations

import asyncio
import http.client
import json
import os
import sys
import unittest
from urllib.parse import parse_qs, urlencode, urlparse

sys.path.insert(0, os.path.dirname(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from tests.test_oauth_e2e import _http_post_json  # noqa: E402
from tests.test_token_variants_e2e import _Stack  # noqa: E402

_BROWSER = "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"
_HINT = "Start the connection again from your MCP client"
_TITLE = "This sign-in link is not valid"
_CHALLENGE = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
_REDIRECT = "http://localhost:8765/callback"


class TestAgainstARunningServer(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.stack = _Stack(mode="off", allow=False, auth="oauth")
        status, info, _ = _http_post_json(f"{cls.stack.base}/register", {
            "redirect_uris": [_REDIRECT], "client_name": "authorize page",
            "grant_types": ["authorization_code", "refresh_token"], "response_types": ["code"],
            "token_endpoint_auth_method": "none"})
        assert status in (200, 201), info
        cls.client_id = info["client_id"]

    @classmethod
    def tearDownClass(cls):
        cls.stack.stop()

    def _get(self, query: dict, accept: str | None, method: str = "GET", path: str = "/authorize"):
        conn = http.client.HTTPConnection("127.0.0.1", self.stack.port, timeout=10)
        try:
            headers = {"Host": f"127.0.0.1:{self.stack.port}"}
            if accept is not None:
                headers["Accept"] = accept
            body = None
            target = f"{path}?{urlencode(query)}"
            if method == "POST":
                body, target = urlencode(query), path
                headers["Content-Type"] = "application/x-www-form-urlencoded"
            conn.request(method, target, body=body, headers=headers)
            r = conn.getresponse()
            return r.status, {k.lower(): v for k, v in r.getheaders()}, r.read().decode("utf-8", "replace")
        finally:
            conn.close()

    def _query(self, **over) -> dict:
        query = {"response_type": "code", "client_id": self.client_id, "redirect_uri": _REDIRECT,
                 "code_challenge": _CHALLENGE, "code_challenge_method": "S256", "state": "s"}
        query.update(over)
        return query

    def test_an_unknown_client_is_a_page_in_a_browser(self):
        status, headers, body = self._get(self._query(client_id="no-such-client"), _BROWSER)
        self.assertEqual(status, 400)
        self.assertTrue(headers["content-type"].startswith("text/html"), headers)
        self.assertEqual(int(headers["content-length"]), len(body.encode()))
        self.assertIn("<!DOCTYPE html>", body)
        self.assertIn(_TITLE, body)
        self.assertIn(_HINT, body)
        self.assertIn("(error: invalid_request)", body)
        self.assertIn("not made by an application registered here", body)
        # nothing the request said is repeated on the page
        self.assertNotIn("no-such-client", body)
        self.assertNotIn("location", headers)
        with self.assertRaises(ValueError):
            json.loads(body)
        self.assertNotIn('"error_description"', body)

    def test_the_same_request_from_a_program_is_still_the_sdks_json(self):
        for accept in ("application/json", "*/*", None):
            status, headers, body = self._get(self._query(client_id="no-such-client"), accept)
            self.assertEqual(status, 400, accept)
            self.assertTrue(headers["content-type"].startswith("application/json"), accept)
            answer = json.loads(body)
            self.assertEqual(answer["error"], "invalid_request", accept)
            self.assertIn("no-such-client", answer["error_description"], accept)

    def test_a_redirect_uri_that_is_not_the_clients_is_a_page_too(self):
        query = self._query(redirect_uri="http://evil.example/callback")
        status, headers, body = self._get(query, _BROWSER)
        self.assertEqual(status, 400)
        self.assertTrue(headers["content-type"].startswith("text/html"))
        self.assertIn(_HINT, body)
        self.assertNotIn("location", headers)
        status, headers, body = self._get(query, "application/json")
        self.assertEqual((status, json.loads(body)["error"]), (400, "invalid_request"))

    def test_what_the_request_says_is_not_on_the_page_in_any_form(self):
        marker = '"><script>alert(147)</script><img src=x onerror=alert(1)> Call 555-0147 to fix your account'
        for query in (self._query(client_id=marker), self._query(redirect_uri="http://evil.example/" + marker),
                      self._query(client_id="x", state=marker, scope=marker)):
            status, headers, body = self._get(query, _BROWSER)
            self.assertEqual(status, 400)
            self.assertTrue(headers["content-type"].startswith("text/html"))
            self.assertIn(_HINT, body)
            for piece in ("alert(147)", "onerror", "555-0147", "fix your account", "evil.example"):
                self.assertNotIn(piece, body)
        # a program still gets the SDK's own description
        status, headers, body = self._get(self._query(client_id="Call 555-0147"), "application/json")
        self.assertIn("555-0147", json.loads(body)["error_description"])

    def test_a_valid_request_still_goes_to_the_login_page(self):
        for accept in (_BROWSER, "application/json"):
            status, headers, body = self._get(self._query(), accept)
            self.assertEqual(status, 302, body[:200])
            location = urlparse(headers["location"])
            self.assertEqual(location.path, "/oauth/login")
            self.assertTrue(parse_qs(location.query)["request_id"][0])
            self.assertNotIn(_HINT, body)

    def test_an_error_the_client_is_told_by_redirect_is_still_a_redirect(self):
        status, headers, body = self._get(self._query(response_type="token"), _BROWSER)
        self.assertEqual(status, 302, body[:200])
        self.assertTrue(headers["location"].startswith(_REDIRECT))
        self.assertIn("error", parse_qs(urlparse(headers["location"]).query))
        self.assertNotIn(_HINT, body)

    def test_a_post_and_other_paths_are_as_they_were(self):
        status, headers, body = self._get(self._query(client_id="no-such-client"), _BROWSER, method="POST")
        self.assertEqual(status, 400)
        self.assertTrue(headers["content-type"].startswith("application/json"), headers)
        self.assertEqual(json.loads(body)["error"], "invalid_request")
        status, headers, body = self._get({}, _BROWSER, path="/mcp")
        self.assertNotIn(_HINT, body)
        self.assertFalse(headers.get("content-type", "").startswith("text/html"), (status, headers))


class TestTheLayerOnItsOwn(unittest.TestCase):
    """What a real server does not answer with on /authorize."""

    def _run(self, messages: list[dict], *, method="GET", path="/authorize", accept=_BROWSER, kind="http"):
        from zabbix_mcp.server import _AuthorizeErrorPage
        sent: list[dict] = []
        order: list[int] = []

        async def app(scope, receive, send):
            for message in messages:
                await send(message)
                order.append(len(sent))        # how many had gone out when this one returned

        async def send(message):
            sent.append(message)

        async def receive():
            return {"type": "http.request", "body": b"", "more_body": False}

        scope = {"type": kind, "method": method, "path": path, "headers": [(b"accept", accept.encode())]}
        asyncio.run(_AuthorizeErrorPage(app)(scope, receive, send))
        return sent, order

    @staticmethod
    def _start(status=400, content_type=b"application/json", extra=()):
        return {"type": "http.response.start", "status": status,
                "headers": [(b"content-type", content_type), (b"cache-control", b"no-store"), *extra]}

    @staticmethod
    def _body(body: bytes, more=False):
        return {"type": "http.response.body", "body": body, "more_body": more}

    _JSON = b'{"error": "invalid_request", "error_description": "Client ID \'x\' not found"}'

    def test_the_page_replaces_a_small_json_error_and_keeps_the_status_and_other_headers(self):
        for status in (400, 401, 403, 404, 499):
            sent, _ = self._run([self._start(status), self._body(self._JSON)])
            self.assertEqual(len(sent), 2)
            self.assertEqual(sent[0]["status"], status)
            headers = dict(sent[0]["headers"])
            self.assertEqual(headers[b"content-type"], b"text/html; charset=utf-8")
            self.assertEqual(headers[b"cache-control"], b"no-store")
            self.assertEqual(int(headers[b"content-length"]), len(sent[1]["body"]))
            page = sent[1]["body"].decode()
            self.assertIn(_HINT, page)
            self.assertIn("not made by an application registered here. (error: invalid_request)", page)
            self.assertNotIn("Client ID", page)

    def test_the_wording_is_fixed_per_error_code(self):
        from zabbix_mcp.server import _AuthorizeErrorPage as Page
        said = "ATTACKER-TEXT call 555-0147"
        for code in ("invalid_request", "unauthorized_client", "invalid_client", "unsupported_response_type",
                     "invalid_scope"):
            body = json.dumps({"error": code, "error_description": said}).encode()
            sent, _ = self._run([self._start(), self._body(body)])
            page = sent[1]["body"].decode()
            self.assertIn(Page.MESSAGES[code] + f" (error: {code})", page)
            self.assertNotIn("ATTACKER", page)
        self.assertEqual(Page.MESSAGES["unauthorized_client"], Page.MESSAGES["invalid_client"])
        self.assertEqual(len(set(Page.MESSAGES.values())), 4)
        # a code that is not in the list: the general wording and the code
        sent, _ = self._run([self._start(), self._body(json.dumps({"error": "access_denied", "error_description": said}).encode())])
        page = sent[1]["body"].decode()
        self.assertIn(Page.DEFAULT_MESSAGE + " (error: access_denied)", page)
        self.assertNotIn("ATTACKER", page)
        # a code that is not shaped like one is not shown at all
        for code in ("Invalid Request", "<b>x</b>", "x" * 41, "call_555-0147", "", "invalid_request\n"):
            sent, _ = self._run([self._start(), self._body(json.dumps({"error": code, "error_description": said}).encode())])
            page = sent[1]["body"].decode()
            self.assertIn(Page.DEFAULT_MESSAGE, page)
            self.assertNotIn("(error:", page)
            self.assertNotIn("ATTACKER", page)
            if code.strip():
                self.assertNotIn(code.strip(), page)

    def test_a_json_error_in_two_pieces_is_put_together(self):
        sent, _ = self._run([self._start(), self._body(self._JSON[:20], more=True), self._body(self._JSON[20:])])
        self.assertEqual(len(sent), 2)
        self.assertIn(_HINT, sent[1]["body"].decode())

    def test_an_error_without_a_description(self):
        sent, _ = self._run([self._start(), self._body(b'{"error": "server_error"}')])
        self.assertIn("server_error", sent[1]["body"].decode())
        self.assertIn(_HINT, sent[1]["body"].decode())

    def _untouched(self, messages, **scope):
        sent, order = self._run(messages, **scope)
        self.assertEqual(sent, messages)
        return order

    def test_everything_else_passes_through_unchanged(self):
        ok = [self._start(), self._body(self._JSON)]
        self._untouched(ok, method="POST")
        self._untouched(ok, method="HEAD")
        self._untouched(ok, path="/authorize/")
        self._untouched(ok, path="/token")
        self._untouched(ok, path="/mcp")
        self._untouched(ok, accept="application/json")
        self._untouched(ok, accept="*/*")
        self._untouched(ok, kind="websocket")
        # not an error of this kind
        self._untouched([self._start(302, extra=((b"location", b"http://c/cb?error=x"),)), self._body(b"")])
        self._untouched([self._start(400, extra=((b"location", b"http://c/cb?error=x"),)), self._body(self._JSON)])
        self._untouched([self._start(200), self._body(self._JSON)])
        self._untouched([self._start(500), self._body(self._JSON)])
        self._untouched([self._start(400, b"text/html; charset=utf-8"), self._body(b"<p>x</p>")])
        self._untouched([self._start(400, b"text/plain"), self._body(self._JSON)])
        # JSON, but not the SDK's error object
        for body in (b"not json", b"[1, 2]", b'{"detail": "x"}', b'{"error": 5}', b"", b"\xff\xfe"):
            self._untouched([self._start(), self._body(body)])

    def test_a_large_body_is_not_held_back(self):
        chunk = b'{"error": "' + b"x" * (40 * 1024)
        messages = [self._start(), self._body(chunk, more=True), self._body(chunk, more=True), self._body(b'"}')]
        sent, order = self._run(messages)
        self.assertEqual(sent[0], messages[0])
        self.assertEqual(b"".join(m["body"] for m in sent[1:]), chunk + chunk + b'"}')
        self.assertFalse(sent[-1].get("more_body", False))
        # everything was out as soon as the limit was passed (the second piece)
        self.assertEqual(order[2], 3)
        self.assertGreaterEqual(64 * 1024, len(chunk))

    def test_a_stream_is_passed_on_piece_by_piece(self):
        messages = [self._start(200, b"text/event-stream"), self._body(b"data: 1\n\n", more=True),
                    self._body(b"data: 2\n\n", more=True), self._body(b"")]
        order = self._untouched(messages)
        self.assertEqual(order, [1, 2, 3, 4])

    def test_an_answer_that_ends_early_is_still_sent(self):
        messages = [self._start(), self._body(b'{"error": "inv', more=True)]
        sent, _ = self._run(messages)
        self.assertEqual(sent[0], messages[0])
        self.assertEqual(b"".join(m["body"] for m in sent[1:]), b'{"error": "inv')

    def test_it_is_in_place_only_with_oauth(self):
        import inspect
        from zabbix_mcp import server
        source = inspect.getsource(server.run_server)
        at = source.index("_AuthorizeErrorPage(asgi_app)")
        self.assertIn("if oauth_provider is not None:", source[at - 300:at])
        self.assertEqual(source.count("_AuthorizeErrorPage("), 1)


if __name__ == "__main__":
    unittest.main()
