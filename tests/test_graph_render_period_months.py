"""graph_render: a period in months must reach the Zabbix frontend as months.

The tool describes ``m`` as "months of 30 days" (and every other tool that
takes a period reads it so), but chart2.php got ``from=now-1m``, and ``m`` in
the frontend's relative time syntax is MINUTES (months are ``M``): a chart of
"the last month" showed the last minute.
"""
import json
import sys
import unittest
import urllib.parse
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from zabbix_mcp.api import extensions  # noqa: E402

PNG = b"\x89PNG\r\n\x1a\n" + b"\x00" * 32


class _Frontend:
    def __init__(self):
        self.urls = []

    def __call__(self, request, timeout=None, context=None):
        self.urls.append(request.full_url)
        return SimpleNamespace(read=lambda: PNG, headers={"Content-Type": "image/png"})


class _Manager:
    def caller_token(self, server):
        return None

    def get_server_config(self, server):
        return SimpleNamespace(url="https://zabbix.example.com", api_token="t", verify_ssl=True,
                               frontend_username="", frontend_password="")

    def _get_client(self, server):
        return SimpleNamespace()

    def call(self, server, method, params):
        return [{"graphid": "42"}]          # the check that the graph exists, before it is rendered


def _from_of(period):
    frontend = _Frontend()
    with mock.patch.object(extensions.urllib.request, "urlopen", frontend):
        answer = json.loads(extensions.graph_render(_Manager(), "main", graphid="42", period=period))
    assert "image" in answer, answer
    query = urllib.parse.parse_qs(urllib.parse.urlsplit(frontend.urls[0]).query)
    return query["from"][0], query["to"][0], answer


class TestThePeriodTheFrontendIsAskedFor(unittest.TestCase):

    def test_a_month_is_not_sent_as_a_minute(self):
        for period in ("1m", "3m", "1M"):
            with self.subTest(period=period):
                start, end, _ = _from_of(period)
                self.assertEqual(end, "now")
                days = int(period[:-1]) * 30
                self.assertEqual(start, f"now-{days}d", "m is months of 30 days, as the tool says")

    def test_hours_and_days_go_out_as_they_came(self):
        self.assertEqual(_from_of("1h")[0], "now-1h")
        self.assertEqual(_from_of("6H")[0], "now-6h")
        self.assertEqual(_from_of("7d")[0], "now-7d")
        self.assertEqual(_from_of("30D")[0], "now-30d")

    def test_blanks_the_schema_lets_through_do_not_break_the_address(self):
        self.assertEqual(_from_of(" 7d ")[0], "now-7d")

    def test_the_answer_names_the_period_as_it_was_asked(self):
        self.assertEqual(_from_of("1m")[2]["period"], "1m")

    def test_the_span_sent_is_the_span_every_other_tool_computes(self):
        units = {"h": 3600, "d": 86400}
        for period in ("1h", "36h", "7d", "1m", "2m"):
            with self.subTest(period=period):
                start = _from_of(period)[0]
                sent = int(start[4:-1]) * units[start[-1]]
                self.assertEqual(sent, extensions._parse_period(period))


if __name__ == "__main__":
    unittest.main()
