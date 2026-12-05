"""The report documents render what they are given (v1.46): no template text
in the output, a stated period, empty data said as such, and a custom copy of
a template works for every report type. HTML only, so no WeasyPrint needed."""

from __future__ import annotations

import os
import re
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from zabbix_mcp.reporting import engine as E  # noqa: E402

# as data_fetcher._ts_to_str writes them: the zone is part of each stamp
PERIOD = {"period_from": "2026-11-01 00:00 Europe/Prague", "period_to": "2026-12-01 00:00 Europe/Prague",
          "timezone": "Europe/Prague"}
PERIOD_TEXT = "2026-11-01 00:00 Europe/Prague - 2026-12-01 00:00 Europe/Prague"
HOSTS = [{"name": f"srv-{i}", "event_count": i, "availability_pct": 100 - i * 0.5} for i in range(1, 4)]
HOSTS[0]["availability_pct"] = 99.996
METRICS = [{"label": "CPU Usage", "rows": [{"endpoint": "srv-1", "avg": 140.0, "min": 1.0, "max": 99.0}]},
           {"label": "Memory Usage", "rows": []}]
IFACE = {"name": "eth0", "bandwidth_mbps": 1000.0, "cpu_avg": 12.5, "cpu_min": 1.0, "cpu_max": 50.0, "cpu_known": True}
NET = [{"name": "sw-1", "interfaces": [IFACE]},
       {"name": "sw-2", "interfaces": [dict(IFACE, cpu_avg=0.0, cpu_min=0.0, cpu_max=0.0, cpu_known=False)]},
       {"name": "sw-3", "interfaces": []}]
DAYS = list(range(1, 32))
MATRIX = [{"host": "bk-1", "statuses": {d: d % 5 != 0 for d in DAYS if d != 7}}]
DATA = {
    "availability": dict(PERIOD, hosts=HOSTS, total_events=6, availability_pct=99.996),
    "capacity_host": dict(PERIOD, hosts=HOSTS, metrics=METRICS),
    "capacity_network": dict(PERIOD, hosts=NET, cpu_rows=METRICS[0]["rows"]),
    "backup": dict(PERIOD, days=DAYS, backup_matrix=MATRIX, period_label=""),
}


def _engine(company: str = "ACME", subtitle: str = "Sub") -> E.ReportEngine:
    with mock.patch.object(E, "REPORTING_AVAILABLE", True):      # no WeasyPrint in the unit run
        return E.ReportEngine(logo_path=None, company_name=company, subtitle=subtitle)


def _html(report_type: str, data: dict, template: str | None = None, engine: E.ReportEngine | None = None) -> str:
    """What generate_report renders, as HTML."""
    eng = engine or _engine()
    captured: dict = {}

    def fake_pdf(template_file, context):
        captured["html"] = eng.render_html(template_file, context)
        return b"%PDF"
    with mock.patch.object(eng, "render_pdf", side_effect=fake_pdf):
        eng.generate_report(report_type, dict(data), **({"template": template} if template else {}))
    return captured["html"]


def _text(html: str) -> str:
    return re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", html))


class TestBuiltInReports(unittest.TestCase):

    def test_no_template_syntax_reaches_the_document(self):
        for report_type, data in DATA.items():
            text = _text(_html(report_type, data))
            for leftover in ('{ "', "{%", "%}", "{{", "}}", "|format", "| min"):
                self.assertNotIn(leftover, text, f"{report_type}: {leftover!r}")
            self.assertNotIn("None", text, report_type)

    def test_the_document_has_a_language_and_a_title(self):
        html = _html("availability", DATA["availability"])
        self.assertIn('<html lang="en">', html)
        self.assertRegex(html, r"<title>Availability Report - ACME</title>")

    def test_the_fetchers_really_write_the_zone_into_the_stamp(self):
        # the assumption the templates rest on (they printed the zone a second time)
        from zoneinfo import ZoneInfo
        from zabbix_mcp.reporting.data_fetcher import _ts_to_str
        self.assertEqual(_ts_to_str(1793487600, ZoneInfo("Europe/Prague")), "2026-11-01 00:00 Europe/Prague")

    def test_the_period_and_its_zone_are_stated_in_every_report(self):
        for report_type, data in DATA.items():
            text = _text(_html(report_type, data))
            self.assertIn(PERIOD_TEXT, text, report_type)
            self.assertNotIn("Europe/Prague Europe/Prague", text, f"{report_type}: the zone twice")

    def test_the_backup_report_has_a_period_without_a_label_and_uses_the_label_when_given(self):
        text = _text(_html("backup", DATA["backup"]))
        self.assertIn("ACME / Backup Report General", text)                # the title does not end in " / "
        labelled = _text(_html("backup", dict(DATA["backup"], period_label="November 2026")))
        self.assertIn("Backup Report / November 2026", labelled)
        self.assertIn(f"November 2026 ({PERIOD_TEXT})", labelled)

    def test_the_backup_report_is_landscape_and_explains_its_marks(self):
        html = _html("backup", DATA["backup"])
        self.assertIn("A4 landscape", html)
        text = _text(html)
        self.assertIn("backup OK", text)
        self.assertIn("no data for that day", text)

    def test_a_long_period_puts_the_month_on_a_second_line(self):
        days = [f"{d}.{m}." for m in (10, 11) for d in range(1, 31)]
        html = _html("backup", dict(DATA["backup"], days=days, backup_matrix=[{"host": "bk", "statuses": {}}]))
        self.assertRegex(html, r'<th scope="col">1<br><span[^>]*>10\.</span></th>')
        self.assertIn("day over month", _text(html))

    def test_a_title_without_a_company_does_not_start_with_a_slash(self):
        eng = _engine("", "")
        for report_type, data in DATA.items():
            html = _html(report_type, data, engine=eng)
            title = re.search(r"<h1>(.*?)</h1>", html, re.S).group(1).strip()
            self.assertFalse(title.startswith("/"), f"{report_type}: {title!r}")

    def test_just_under_a_hundred_percent_is_not_printed_as_a_hundred(self):
        text = _text(_html("availability", DATA["availability"]))
        self.assertIn("99.99%", text)
        self.assertNotIn("100.00%", text)

    def test_empty_data_is_said_not_drawn(self):
        self.assertIn("No hosts were found", _text(_html("availability", dict(DATA["availability"], hosts=[]))))
        capacity = _text(_html("capacity_host", DATA["capacity_host"]))
        self.assertIn("No data for this metric", capacity)                  # Memory Usage has no rows
        self.assertIn("2 of 3 hosts have no data", capacity)                # CPU Usage lists one of three
        self.assertIn("No hosts with backup data", _text(_html("backup", dict(DATA["backup"], backup_matrix=[]))))
        network = _text(_html("capacity_network", DATA["capacity_network"]))
        self.assertIn("n/a - no CPU data", network)
        self.assertIn("No interface with traffic data", network)

    def test_a_bar_stays_inside_its_track(self):
        html = _html("capacity_host", DATA["capacity_host"])
        widths = [float(w) for w in re.findall(r'class="bar-fill[^"]*"\s+style="width: ([0-9.]+)%', html)]
        self.assertTrue(widths)
        self.assertLessEqual(max(widths), 100.0)

    def test_header_cells_say_what_they_head(self):
        for report_type, data in DATA.items():
            html = _html(report_type, data)
            self.assertEqual(re.findall(r"<th(?![^>]*scope=)[ >]", html), [], report_type)

    def test_nothing_is_loaded_from_the_network(self):
        for path in (Path(E.TEMPLATE_DIR)).glob("*.html"):
            self.assertIsNone(re.search(r"""(src|href)=["']https?://|url\(\s*["']?https?://|@import""", path.read_text()), path.name)


class TestACopyOfATemplateForAnotherReportType(unittest.TestCase):
    """The showcase template names the data of every report type; a custom copy of
    it used for one type gets only that type's data and used to fail on the rest."""

    def test_the_showcase_copy_renders_for_every_report_type(self):
        with tempfile.TemporaryDirectory() as tmp:
            custom = Path(tmp)
            (custom / "mine.html").write_text((Path(E.TEMPLATE_DIR) / "showcase.html").read_text())
            with mock.patch.object(E, "CUSTOM_TEMPLATE_DIR", custom):
                eng = _engine("ACME", "")
                eng.reload_custom_templates({"mine": {"display_name": "Mine", "template_file": str(custom / "mine.html")}})
                for report_type, data in DATA.items():
                    text = _text(_html(report_type, data, template="mine", engine=eng))
                    self.assertIn("Showcase Report", text, report_type)
                    self.assertNotIn("{{", text, report_type)
                self.assertIn("Overall Availability", _text(_html("availability", DATA["availability"], template="mine", engine=eng)))
                self.assertNotIn("Overall Availability", _text(_html("backup", DATA["backup"], template="mine", engine=eng)))


if __name__ == "__main__":
    unittest.main()


class TestNetworkReportData(unittest.TestCase):
    """capacity_network: interface speed and names as Zabbix has them."""

    def _fetch(self, items, trend_max=125_000_000.0):
        from zabbix_mcp.reporting import data_fetcher

        class Manager:
            def call(self, server, method, params):
                if method == "host.get":
                    return [{"hostid": "1", "name": "sw-1", "host": "sw-1"}]
                if method == "item.get":
                    return items if "net.if" in str(params.get("search")) else []
                return []
        with mock.patch.object(data_fetcher, "_get_trend_stats", return_value={"avg": 1.0, "min": 0.0, "max": trend_max}), \
                mock.patch.object(data_fetcher, "_get_hosts", return_value=[{"hostid": "1", "name": "sw-1", "host": "sw-1"}]):
            return data_fetcher.fetch_capacity_network_data(
                Manager(), "main", {"hostgroupid": "2", "period_from": 0, "period_to": 3600})

    def test_items_in_bits_per_second_are_not_multiplied_by_eight(self):
        data = self._fetch([{"itemid": "10", "key_": 'net.if.in["eth0"]', "name": "in", "units": "bps"}])
        iface = data["hosts"][0]["interfaces"][0]
        self.assertEqual(iface["name"], "eth0")                       # the quotes are key syntax
        self.assertAlmostEqual(iface["bandwidth_mbps"], 125.0)        # it printed 1000.0

    def test_items_in_bytes_per_second_are(self):
        data = self._fetch([{"itemid": "10", "key_": "net.if.in[eth0]", "name": "in", "units": "Bps"}])
        self.assertAlmostEqual(data["hosts"][0]["interfaces"][0]["bandwidth_mbps"], 1000.0)

    def test_unknown_cpu_is_flagged_and_stays_a_number_for_custom_templates(self):
        data = self._fetch([{"itemid": "10", "key_": "net.if.in[eth0]", "name": "in", "units": "bps"}])
        iface = data["hosts"][0]["interfaces"][0]
        self.assertIs(iface["cpu_known"], False)
        self.assertEqual(iface["cpu_avg"], 0.0)


class TestOneReportIsOneCallForTheRateLimit(unittest.TestCase):

    def test_calls_made_inside_a_counted_tool_call_are_not_counted_again(self):
        from zabbix_mcp import client as C

        class Limiter:
            def __init__(self):
                self.checks = 0

            def check(self, who=None):
                self.checks += 1
        manager = C.ClientManager.__new__(C.ClientManager)
        manager._rate_limiter = Limiter()
        manager._config = type("Cfg", (), {"zabbix_servers": {}})()
        manager._get_client = lambda name: object()
        manager._do_call = lambda client, method, params: []
        manager.call("main", "host.get", {})
        self.assertEqual(manager._rate_limiter.checks, 1)
        token = C.rate_limit_counted.set(True)
        try:
            for _ in range(400):
                manager.call("main", "host.get", {})
        finally:
            C.rate_limit_counted.reset(token)
        self.assertEqual(manager._rate_limiter.checks, 1, "400 calls of one report were not counted one by one")
        manager.call("main", "host.get", {})
        self.assertEqual(manager._rate_limiter.checks, 2, "and the next ordinary call is counted again")


class TestThePdfKnowsItsPages(unittest.TestCase):

    def test_the_bytes_carry_a_page_count(self):
        pdf = E.PdfBytes(b"%PDF-1.7")
        pdf.pages = 3
        self.assertEqual((bytes(pdf), pdf.pages, isinstance(pdf, bytes)), (b"%PDF-1.7", 3, True))
        self.assertEqual(E.PdfBytes(b"x").pages, 0)
