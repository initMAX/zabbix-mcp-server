"""The Settings page and a value in config.toml it cannot read.

1. One value that is no number (written by hand while the portal runs) does
   not make the sections read after it show their defaults, and an untouched
   Save of those sections writes nothing.
2. The form the value belongs to is not saved: the refusal names the option.
3. What the loader accepts is shown as the loader reads it: a quoted or
   fractional lifetime, a default chart output with spaces and capitals, a
   quoted "false" for the usage statistics.
"""

from __future__ import annotations

import os
import sys
import unittest
from html.parser import HTMLParser
from unittest import mock

sys.path.insert(0, os.path.dirname(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from test_portal_forms_1461 import _Case  # noqa: E402

_MAIL = '''[reporting.email]
enabled = true
smtp_host = "mail.example.com"
smtp_port = 2525
smtp_user = "mcp"
smtp_password = "s3cret"
from_address = "mcp@example.com"
allowed_recipients = ["*@example.com"]
use_ssl = true
use_starttls = false
verify_tls = false
timeout = 120
'''

_OAUTH = '''[oauth]
dynamic_registration_enabled = false
default_scopes = ["monitoring"]
access_token_ttl_seconds = 600
[charts]
links = true
link_ttl = 0
max_charts = 50
default_output = "url"
'''


class _Forms(HTMLParser):
    """Every form of a page as a browser would submit it untouched."""

    def __init__(self, text: str) -> None:
        super().__init__(convert_charrefs=True)
        self.forms: dict[str, dict[str, str]] = {}
        self._form = None
        self._select = None
        self._textarea = None
        self.feed(text)

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "form":
            self._form = self.forms.setdefault(a.get("action", ""), {})
            return
        if self._form is None or "disabled" in a:
            return
        name = a.get("name")
        if tag == "input" and name:
            kind = a.get("type", "text")
            if kind in ("submit", "button", "file"):
                return
            if kind in ("checkbox", "radio"):
                if "checked" in a:
                    self._form.setdefault(name, a.get("value", "on"))
            else:
                self._form.setdefault(name, a.get("value", ""))
        elif tag == "textarea" and name:
            self._textarea = [name, ""]
        elif tag == "select" and name:
            self._select = [name, None, None]
        elif tag == "option" and self._select is not None:
            if self._select[2] is None:
                self._select[2] = a.get("value", "")
            if "selected" in a:
                self._select[1] = a.get("value", "")

    def handle_endtag(self, tag):
        if tag == "form":
            self._form = None
        elif tag == "textarea" and self._textarea and self._form is not None:
            self._form.setdefault(self._textarea[0], self._textarea[1])
            self._textarea = None
        elif tag == "select" and self._select and self._form is not None:
            name, picked, first = self._select
            self._form.setdefault(name, picked if picked is not None else (first or ""))
            self._select = None

    def handle_data(self, data):
        if self._textarea:
            self._textarea[1] += data


class _Settings(_Case):

    def append(self, text: str) -> None:
        """Edit config.toml by hand while the portal runs."""
        self.path.write_text(self.path.read_text() + text)

    def in_server(self, line: str) -> None:
        self.path.write_text(self.path.read_text().replace("[server]\n", f"[server]\n{line}\n", 1))

    def form(self, section: str) -> dict[str, str]:
        page = self.client().get("/settings")
        self.assertEqual(page.status_code, 200)
        return _Forms(page.text).forms[f"/settings/{section}"]

    def save_untouched(self, section: str):
        return self.client().post(f"/settings/{section}", data=self.form(section))


# 1 ---------------------------------------------------------------------------

class TestOneUnreadableValueDoesNotEmptyTheOtherSections(_Settings):

    def test_the_email_form_keeps_its_values_next_to_a_chart_limit_that_is_text(self):
        self.append(_MAIL + '[charts]\nmax_charts = "many"\n')
        form = self.form("report_email")
        self.assertEqual(form["smtp_host"], "mail.example.com")
        self.assertEqual(form["smtp_port"], "2525")
        self.assertEqual(form["from_address"], "mcp@example.com")
        self.assertEqual(form["allowed_recipients"], "*@example.com")
        self.assertIn("enabled", form)
        self.assertNotIn("verify_tls", form)

    def test_an_untouched_save_of_the_email_form_writes_nothing(self):
        self.append(_MAIL + '[charts]\nmax_charts = "many"\n')
        before = self.path.read_text()
        response = self.save_untouched("report_email")
        self.assertEqual(response.status_code, 303)
        self.assertEqual(self.path.read_text(), before)

    def test_the_oauth_and_chart_forms_keep_their_values_next_to_an_ai_timeout_that_is_text(self):
        self.append(_OAUTH + '[admin.ai]\ntimeout = "3 min"\n')
        oauth = self.form("oauth")
        self.assertEqual(oauth["default_scopes"], "monitoring")
        self.assertNotIn("dynamic_registration_enabled", oauth)
        self.assertEqual(oauth["access_token_ttl_seconds"], "600")
        charts = self.form("charts")
        self.assertIn("links", charts)
        self.assertEqual((charts["link_ttl"], charts["max_charts"], charts["default_output"]), ("0", "50", "url"))

    def test_an_untouched_save_of_the_oauth_and_chart_forms_keeps_what_is_stored(self):
        self.append(_OAUTH + '[admin.ai]\ntimeout = "3 min"\n')
        for section in ("oauth", "charts"):
            self.assertEqual(self.save_untouched(section).status_code, 303, section)
        doc = self.doc()
        self.assertEqual(list(doc["oauth"]["default_scopes"]), ["monitoring"])
        self.assertIs(bool(doc["oauth"]["dynamic_registration_enabled"]), False)
        self.assertEqual(doc["oauth"]["access_token_ttl_seconds"], 600)
        self.assertEqual({k: doc["charts"][k] for k in ("links", "link_ttl", "max_charts", "default_output")},
                         {"links": True, "link_ttl": 0, "max_charts": 50, "default_output": "url"})


# 2 ---------------------------------------------------------------------------

class TestTheFormOfAnUnreadableValueIsNotSaved(_Settings):

    def refused_naming(self, section: str, option: str) -> None:
        before = self.path.read_text()
        response = self.save_untouched(section)
        self.refused(response, option)
        self.assertEqual(self.path.read_text(), before)

    def test_a_chart_limit_that_is_text(self):
        self.append('[charts]\nlinks = true\nmax_charts = "many"\n')
        self.refused_naming("charts", "[charts].max_charts")

    def test_a_chart_lifetime_that_is_text(self):
        self.append('[charts]\nlink_ttl = "a day"\n')
        self.refused_naming("charts", "[charts].link_ttl")

    def test_an_ai_timeout_that_is_text(self):
        self.append('[admin.ai]\nprovider = "openai"\nmodel = "m"\nmax_tokens = 9000\ntimeout = "3 min"\n')
        self.refused_naming("admin_ai", "[admin.ai].timeout")

    def test_an_oauth_lifetime_that_is_text(self):
        self.append('[oauth]\ndefault_scopes = ["monitoring"]\naccess_token_ttl_seconds = "an hour"\n')
        self.refused_naming("oauth", "[oauth].access_token_ttl_seconds")

    def test_an_smtp_port_that_is_text(self):
        self.append(_MAIL.replace("smtp_port = 2525", 'smtp_port = "submission"'))
        self.refused_naming("report_email", "[reporting.email].smtp_port")

    def test_a_report_link_lifetime_that_is_text(self):
        self.append('[reporting]\nlink_max_reports = 7\nlink_ttl = "one hour"\n')
        self.refused_naming("report_delivery", "[reporting].link_ttl")

    def test_recipients_that_are_no_text_are_shown_not_dropped(self):
        self.append(_MAIL.replace('["*@example.com"]', "[1, 2]"))
        self.assertEqual(self.form("report_email")["allowed_recipients"], "1, 2")
        before = self.path.read_text()
        self.refused(self.save_untouched("report_email"), "is not an e-mail address")
        self.assertEqual(self.path.read_text(), before)

    def test_a_read_that_stops_for_another_reason_saves_no_form(self):
        self.append(_MAIL + _OAUTH)
        before = self.path.read_text()
        with mock.patch("zabbix_mcp.config.shown_min_severity", side_effect=RuntimeError("boom")):
            for section in ("report_email", "oauth", "charts", "server"):
                with self.subTest(section=section):
                    self.refused(self.save_untouched(section), "could not be read (boom)")
                    self.assertEqual(self.path.read_text(), before)

    def test_the_other_forms_are_still_saved(self):
        self.append('[charts]\nmax_charts = "many"\n')
        data = self.form("reporting")
        data["report_company"] = "Example"
        response = self.client().post("/settings/reporting", data=data)
        self.assertEqual(response.status_code, 303)
        self.assertEqual(self.doc()["server"]["report_company"], "Example")

    def test_a_file_that_is_readable_is_saved_as_before(self):
        self.append(_MAIL + _OAUTH)
        for section in ("server", "tls_access", "tools", "reporting", "report_delivery", "charts", "oauth",
                        "report_email", "admin", "admin_ai"):
            with self.subTest(section=section):
                self.assertEqual(self.save_untouched(section).status_code, 303)


# 3 ---------------------------------------------------------------------------

class TestWhatTheLoaderAcceptsIsShownAsItReadsIt(_Settings):

    def test_a_quoted_and_a_fractional_lifetime(self):
        for line, field, shown in (('access_token_ttl_seconds = "7200"', "access_token_ttl_seconds", "7200"),
                                   ("access_token_ttl_seconds = 7200.0", "access_token_ttl_seconds", "7200"),
                                   ('auth_code_ttl_seconds = "120"', "auth_code_ttl_seconds", "120"),
                                   ('refresh_token_ttl_seconds = "86400"', "refresh_token_ttl_seconds", "86400")):
            with self.subTest(line=line):
                stored = self.path.read_text()
                self.append(f"[oauth]\n{line}\n")
                try:
                    self.assertEqual(self.form("oauth")[field], shown)
                    self.assertEqual(self.save_untouched("oauth").status_code, 303)
                    self.assertEqual(self.doc()["oauth"][field], int(shown))
                finally:
                    self.path.write_text(stored)

    def test_a_default_chart_output_with_spaces_and_capitals(self):
        self.append('[charts]\ndefault_output = " URL "\n')
        self.assertEqual(self.form("charts")["default_output"], "url")
        self.assertEqual(self.save_untouched("charts").status_code, 303)
        self.assertEqual(self.doc()["charts"]["default_output"], "url")

    def test_a_chart_lifetime_of_zero_stays_zero(self):
        self.append('[charts]\nlink_ttl = 0\n')
        self.assertEqual(self.form("charts")["link_ttl"], "0")

    def test_usage_statistics_switched_off_in_quotes(self):
        for value in ('"false"', '"no"', "0", "false"):
            with self.subTest(value=value):
                stored = self.path.read_text()
                self.in_server(f"usage_stats = {value}")
                try:
                    self.assertNotIn("usage_stats", self.form("server"))
                    self.assertEqual(self.save_untouched("server").status_code, 303)
                    self.assertIs(self.doc()["server"]["usage_stats"], False)
                finally:
                    self.path.write_text(stored)

    def test_usage_statistics_on_and_not_set_stay_ticked(self):
        self.assertIn("usage_stats", self.form("server"))
        self.in_server('usage_stats = "true"')
        self.assertIn("usage_stats", self.form("server"))


if __name__ == "__main__":
    unittest.main()
