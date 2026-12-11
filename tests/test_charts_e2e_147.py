"""Chart links and problem_history_get end to end (v1.47, issue #121).

A real server process and a fake Zabbix that also plays the frontend
(chart2.php). What only the whole server shows: the link really serves the
picture, without a token and with the headers of a capability URL; the
switch in config.toml really closes it, at once; the tool catalog carries
the new tool and the new parameter; the severity default of config.toml
reaches the call Zabbix gets.
"""

from __future__ import annotations

import json
import os
import re
import sys
import time
import unittest
from pathlib import Path

sys.path.insert(0, os.path.dirname(__file__))

from fake_zabbix import TINY_PNG, FakeZabbix  # noqa: E402
from test_reload_e2e import TOKEN_ALL, _Server, _token_section, _zabbix_section  # noqa: E402
from test_user_token_e2e import _post, _session, _tool  # noqa: E402

NOW = int(time.time())
EVENTS = [
    {"eventid": "101", "objectid": "500", "clock": str(NOW - 7200), "name": "High CPU", "severity": "4",
     "acknowledged": "0", "r_eventid": "102", "hosts": [{"hostid": "10", "name": "web01"}]},
    {"eventid": "103", "objectid": "501", "clock": str(NOW - 600), "name": "Disk full", "severity": "5",
     "acknowledged": "1", "r_eventid": "0", "hosts": [{"hostid": "11", "name": "db01"}]},
]


def _zabbix() -> FakeZabbix:
    zabbix = FakeZabbix()

    def event_get(params):
        if "eventids" in params:
            return [{"eventid": "102", "clock": str(NOW - 3600), "userid": "0"}]
        return EVENTS

    zabbix.answers = {
        "event.get": event_get,
        "graph.get": [{"graphid": "42", "name": "CPU load", "hosts": [{"name": "web01"}]}],
    }
    return zabbix


def _payload(text: str) -> dict:
    """The JSON object of a tool answer (it follows a preamble line)."""
    return json.loads(text[text.index("{"):])


class _Case(unittest.TestCase):
    SERVER = ""
    BODY = ""

    @classmethod
    def setUpClass(cls):
        cls.zabbix = _zabbix()
        cls.server = _Server(
            _zabbix_section("main", cls.zabbix.url) + _zabbix_section("second", cls.zabbix.url)
            + cls.BODY.replace("ZABBIX", cls.zabbix.url) + _token_section("all", TOKEN_ALL),
            server=cls.SERVER.replace("PORT", "{port}"))
        cls.session = _session(cls.server)

    @classmethod
    def tearDownClass(cls):
        cls.server.stop()
        cls.zabbix.stop()

    def setUp(self):
        self.zabbix.seen.clear()
        self.zabbix.asked.clear()
        self.zabbix.chart_requests.clear()
        self.zabbix.chart = (TINY_PNG, "image/png")

    def tool(self, name: str, **arguments):
        return _tool(self.server, self.session, name, arguments)


class _LinksOn(_Case):

    @classmethod
    def setUpClass(cls):
        import tempfile
        cls.zabbix = _zabbix()
        cls._audit_dir = tempfile.mkdtemp(prefix="zmcp-charts-audit-")
        cls.audit = Path(cls._audit_dir) / "audit.log"
        cls._env = os.environ.get("ZABBIX_MCP_AUDIT_LOG")
        os.environ["ZABBIX_MCP_AUDIT_LOG"] = str(cls.audit)      # the server process inherits it
        # ... and the data directory: as root the default /etc/zabbix-mcp is
        # writable and the server would use that instead of its own directory
        cls.data = Path(cls._audit_dir) / "data"
        cls.data.mkdir()
        cls._env_data = os.environ.get("ZABBIX_MCP_DATA_DIR")
        os.environ["ZABBIX_MCP_DATA_DIR"] = str(cls.data)
        # the public address has to be known before the port is: written once the server is up
        cls.server = _Server(
            _zabbix_section("main", cls.zabbix.url) + _zabbix_section("second", cls.zabbix.url)
            + "\n[charts]\nlinks = true\nlink_ttl = 3600\nmax_charts = 3\n" + _token_section("all", TOKEN_ALL))
        cls.base = f"http://127.0.0.1:{cls.server.port}"
        cls.server.edit('log_level = "info"', f'log_level = "info"\npublic_url = "{cls.base}"')
        cls.server.reload()
        cls.session = _session(cls.server)

    @classmethod
    def tearDownClass(cls):
        import shutil
        super().tearDownClass()
        for name, before in (("ZABBIX_MCP_AUDIT_LOG", cls._env), ("ZABBIX_MCP_DATA_DIR", cls._env_data)):
            if before is None:
                os.environ.pop(name, None)
            else:
                os.environ[name] = before
        shutil.rmtree(cls._audit_dir, ignore_errors=True)


class TestAChartBehindALink(_LinksOn):

    def render(self, **arguments) -> dict:
        is_error, text = self.tool("graph_render", graphid="42", **arguments)
        self.assertFalse(is_error, text)
        return _payload(text)

    def fetch(self, url: str, **headers):
        self.assertTrue(url.startswith(self.base + "/charts/"), url)
        return self.server.get(url[len(self.base):], headers=headers or None)

    def test_the_default_is_still_the_picture(self):
        answer = self.render()
        # the picture itself travels as image content next to this text
        self.assertEqual(answer["image"], "attached to this result as image content")
        self.assertEqual(answer["mime_type"], "image/png")
        self.assertNotIn("url", answer)

    def test_a_link_serves_the_picture_without_a_token(self):
        answer = self.render(output="url", period="6h")
        self.assertNotIn("image", answer)
        self.assertNotIn("base64", json.dumps(answer))
        self.assertRegex(answer["url"], rf"^{re.escape(self.base)}/charts/[A-Za-z0-9_-]{{32}}\.png$")
        self.assertEqual((answer["graphid"], answer["period"], answer["mime_type"]), ("42", "6h", "image/png"))
        self.assertEqual(answer["expires_in_s"], 3600)
        self.assertIn("1 hour", answer["note"])
        status, body, headers = self.fetch(answer["url"])
        self.assertEqual(status, 200)
        self.assertEqual(body, TINY_PNG)
        self.assertEqual(headers["content-type"], "image/png")
        self.assertEqual(headers["x-content-type-options"], "nosniff")
        self.assertIn("no-store", headers["cache-control"])
        self.assertEqual(headers["referrer-policy"], "no-referrer")
        self.assertIn("from=now-6h", self.zabbix.chart_requests[-1])

    def test_the_chart_is_on_disk_with_who_rendered_it(self):
        answer = self.render(output="url")
        chart_id = answer["url"].rsplit("/", 1)[1][:-4]
        directory = self.data / "state" / "charts"
        self.assertEqual((directory / f"{chart_id}.png").read_bytes(), TINY_PNG)
        meta = json.loads((directory / f"{chart_id}.json").read_text())
        self.assertEqual((meta["server"], meta["graphid"], meta["name"], meta["host"]),
                         ("main", "42", "CPU load", "web01"))
        self.assertEqual((meta["created_by"], meta["created_kind"], meta["owner"]), ("all", "token", "all"))

    def test_storing_a_chart_is_in_the_audit_log_without_the_credential(self):
        answer = self.render(output="url")
        chart_id = answer["url"].rsplit("/", 1)[1][:-4]
        log = self.audit
        rows = [json.loads(line) for line in log.read_text().splitlines() if '"chart.stored"' in line]
        self.assertTrue(rows, "no chart.stored row")
        row = rows[-1]
        self.assertEqual((row["user"], row["target_type"], row["details"]["graphid"], row["details"]["server"]),
                         ("all", "chart", "42", "main"))
        self.assertEqual(row["details"]["expires"], 3600)
        self.assertNotIn(chart_id, log.read_text())

    def test_a_link_that_does_not_exist_is_a_404_that_says_nothing_else(self):
        for path in ("/charts/" + "a" * 32 + ".png", "/charts/short.png", "/charts/..%2f..%2fconfig.toml.png",
                     "/charts/" + "a" * 32 + ".json", "/charts/"):
            with self.subTest(path=path):
                status, body, _headers = self.server.get(path)
                self.assertEqual(status, 404)
                self.assertNotIn(b"api_token", body)

    def test_past_the_ceiling_the_oldest_link_stops_working(self):
        # max_charts = 3, and one caller alone in the store has all three
        answers = [self.render(output="url") for _ in range(4)]
        urls = [a["url"] for a in answers]
        self.assertEqual([self.fetch(url)[0] for url in urls], [404, 200, 200, 200])
        # the answer that cost an older link says so, the others do not
        # the answer that cost an older link says so (the store of this class
        # may hold charts of the tests before, so only the last one is certain)
        self.assertEqual(answers[3].get("replaced_links"), 1)
        self.assertIn("1 older chart link(s) stopped working (your own oldest)", answers[3]["note"])
        self.assertIn("the store holds 3 charts", answers[3]["note"])
        for answer in answers:
            self.assertEqual("replaced_links" in answer, "stopped working" in answer["note"])
        row = [json.loads(line) for line in self.audit.read_text().splitlines() if '"chart.stored"' in line][-1]
        self.assertEqual(row["details"]["replaced_links"], 1)

    def test_what_the_frontend_returns_instead_of_a_png_is_not_stored(self):
        self.zabbix.chart = (b"<html><script>alert(1)</script></html>", "image/png")
        is_error, text = self.tool("graph_render", graphid="42", output="url")
        self.assertTrue(is_error)
        self.assertIn("did not return a PNG", text)

    def test_the_catalog_has_the_parameter_and_the_new_tool(self):
        _status, _headers, body = _post(self.server, {"jsonrpc": "2.0", "id": 3, "method": "tools/list"},
                                         session=self.session)
        for line in body.splitlines():
            if line.startswith("data: "):
                body = line[6:]
        tools = {t["name"]: t for t in json.loads(body)["result"]["tools"]}
        output = tools["graph_render"]["inputSchema"]["properties"]["output"]
        self.assertIn("url", json.dumps(output))
        self.assertNotIn("output", tools["graph_render"]["inputSchema"].get("required", []))
        history = tools["problem_history_get"]
        self.assertTrue(history["annotations"]["readOnlyHint"])
        self.assertEqual(set(history["inputSchema"].get("required", [])), set())

    def test_switching_links_off_closes_every_link_at_once(self):
        url = self.render(output="url")["url"]
        self.assertEqual(self.fetch(url)[0], 200)
        self.server.edit("links = true", "links = false")
        try:
            self.server.reload()
            self.assertEqual(self.fetch(url)[0], 404)
            is_error, text = self.tool("graph_render", graphid="42", output="url")
            self.assertTrue(is_error)
            self.assertIn("switched off", text)
            self.assertIn("Settings", text)
            self.assertIn("image", self.render())
        finally:
            self.server.edit("links = false", "links = true")
            self.server.reload()
        self.assertEqual(self.fetch(url)[0], 200, "the file was kept; the link works again")


class TestLinksAreOffByDefault(_Case):

    def test_the_picture_works_and_a_link_is_refused(self):
        is_error, text = self.tool("graph_render", graphid="42")
        self.assertFalse(is_error, text)
        self.assertIn("attached to this result as image content", text)
        self.assertNotIn("base64", text)
        is_error, text = self.tool("graph_render", graphid="42", output="url")
        self.assertTrue(is_error)
        self.assertIn("[charts].links", text)
        self.assertFalse((Path(self.server.dir) / "state" / "charts").exists(), "nothing was written")

    def test_the_route_answers_404(self):
        self.assertEqual(self.server.get("/charts/" + "a" * 32 + ".png")[0], 404)


TOKEN_PROBLEMS = "e2e-charts-token-problems-0123456789abcdef"
TOKEN_EVENTS_TOO = "e2e-charts-token-events-too-0123456789abcdef"


class TestProblemHistoryEndToEnd(_Case):
    SERVER = 'problem_min_severity = "average"'
    BODY = ('\n[zabbix.loud]\nurl = "ZABBIX"\napi_token = "good-token"\nproblem_min_severity = "off"\n'
            + _token_section("problems", TOKEN_PROBLEMS).replace('scopes = ["*"]', 'scopes = ["problem"]')
            + _token_section("events_too", TOKEN_EVENTS_TOO).replace('scopes = ["*"]', 'scopes = ["problem", "event"]'))

    def test_it_reads_events_and_so_needs_the_scope_for_them(self):
        # it is event.get underneath, with who closed the problem: a token
        # that may read problems but not events does not get it this way
        narrow = _session(self.server, token=TOKEN_PROBLEMS)
        is_error, text = _tool(self.server, narrow, "problem_history_get", {}, token=TOKEN_PROBLEMS)
        self.assertTrue(is_error, text)
        self.assertIn("scope does not include ['event']", text)
        self.assertFalse([m for m, _p in self.zabbix.asked if m == "event.get"], "nothing was asked of Zabbix")
        is_error, text = _tool(self.server, narrow, "problem_active_get", {}, token=TOKEN_PROBLEMS)
        self.assertFalse(is_error, text)
        both = _session(self.server, token=TOKEN_EVENTS_TOO)
        is_error, text = _tool(self.server, both, "problem_history_get", {}, token=TOKEN_EVENTS_TOO)
        self.assertFalse(is_error, text)
        self.assertEqual(_payload(text)["count"], 2)

    def asked(self) -> dict:
        return [params for method, params in self.zabbix.asked
                if method == "event.get" and "eventids" not in params][-1]

    def test_resolved_and_open_problems_of_the_range(self):
        is_error, text = self.tool("problem_history_get", period="7d")
        self.assertFalse(is_error, text)
        answer = _payload(text)
        self.assertEqual((answer["count"], answer["resolved"], answer["unresolved"], answer["truncated"]),
                         (2, 1, 1, False))
        resolved, still_open = answer["problems"]
        self.assertEqual((resolved["status"], resolved["host"], resolved["duration_s"]), ("resolved", "web01", 3600))
        self.assertEqual(still_open["status"], "unresolved")
        params = self.asked()
        self.assertEqual((params["source"], params["object"], params["value"]), (0, 0, 1))
        self.assertAlmostEqual(params["time_till"] - params["time_from"], 7 * 86400, delta=2)

    def test_the_default_of_config_toml_reaches_zabbix(self):
        is_error, text = self.tool("problem_history_get")
        self.assertFalse(is_error, text)
        self.assertEqual(self.asked()["severities"], [3, 4, 5])
        self.assertIn("[server].problem_min_severity", _payload(text)["severities_from"])

    def test_a_server_can_switch_the_default_off_for_itself(self):
        is_error, text = self.tool("problem_history_get", server="loud")
        self.assertFalse(is_error, text)
        self.assertEqual(self.asked()["severities"], [2, 3, 4, 5])

    def test_the_call_overrides_the_default(self):
        is_error, text = self.tool("problem_history_get", severities=[0, 1, 2, 3, 4, 5], status="resolved")
        self.assertFalse(is_error, text)
        self.assertEqual(self.asked()["severities"], [0, 1, 2, 3, 4, 5])
        self.assertEqual([p["eventid"] for p in _payload(text)["problems"]], ["101"])

    def test_problem_active_get_takes_the_same_default(self):
        self.zabbix.answers["problem.get"] = []
        is_error, text = self.tool("problem_active_get")
        self.assertFalse(is_error, text)
        asked = [params for method, params in self.zabbix.asked if method == "problem.get"][-1]
        self.assertEqual(asked["severities"], [3, 4, 5])

    def test_a_refused_argument_is_an_error_of_the_tool(self):
        is_error, text = self.tool("problem_history_get", time_from=NOW, time_till=NOW - 60)
        self.assertTrue(is_error)
        self.assertIn("before", text)

    def test_a_live_change_of_the_default_applies_without_a_restart(self):
        self.server.edit('problem_min_severity = "average"', 'problem_min_severity = "disaster"')
        try:
            self.server.reload()
            self.tool("problem_history_get")
            self.assertEqual(self.asked()["severities"], [5])
        finally:
            self.server.edit('problem_min_severity = "disaster"', 'problem_min_severity = "average"')
            self.server.reload()


if __name__ == "__main__":
    unittest.main()
