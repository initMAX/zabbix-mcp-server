"""Work a caller can make the server do, bounded (v1.51.1).

1. One entry of the audit log is bounded. The log is kept by total size, so
   a row of megabytes pushed the entries about everybody else out of it.
   ``report_generate`` wrote two such rows from what the caller sent: the
   report type of a refused call, and a host group id of any length.
2. The checks of a report template, of an uploaded SVG logo and the masking
   of credentials in what telemetry sends read their input in time that
   grows with its length, not with its square (or cube).
3. Rendering an operator's template and waiting for the AI provider happen in
   a worker thread, not on the event loop every page of the portal is
   answered from.

In process, through the whole middleware chain where a handler is involved.
"""

from __future__ import annotations

import asyncio
import json
import os
import sys
import tempfile
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

sys.path.insert(0, os.path.dirname(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from mcp.server.mcpserver.exceptions import ToolError  # noqa: E402

from test_reload_e2e import _password_hash  # noqa: E402
from test_secret_masking import _Zabbix  # noqa: E402

_CFG = '''[server]
transport = "http"
host = "127.0.0.1"
port = 8080
[admin]
enabled = true
port = 9090
[admin.users.boss]
password_hash = "{h}"
role = "admin"
[admin.users.oper]
password_hash = "{h}"
role = "operator"
[zabbix.a]
url = "https://zabbix.example.com"
api_token = "stored-zabbix-token"
'''

#: Generous: what is measured takes milliseconds when it is linear, and many
#: seconds on the same input when it is not.
_SECONDS = 2.0

_SVG = (b'<?xml version="1.0"?>\n<svg xmlns="http://www.w3.org/2000/svg" width="4" height="4">'
        b'<rect width="4" height="4"/></svg>')
_TEMPLATE = "<html><body><h1>{{ company }}</h1><p>{{ period_from }} - {{ period_to }}</p></body></html>"


def _timed(function, *args):
    started = time.perf_counter()
    result = function(*args)
    return result, time.perf_counter() - started


def _on_the_event_loop() -> bool:
    """True in the thread that runs the event loop, False in a worker thread."""
    try:
        asyncio.get_running_loop()
    except RuntimeError:
        return False
    return True


class _Audit(unittest.TestCase):
    """The audit log in a directory of the test."""

    def setUp(self):
        from zabbix_mcp.admin import audit_writer
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)
        self.audit = self.dir / "audit.log"
        patcher = mock.patch.object(audit_writer, "AUDIT_LOG_PATH", self.audit)
        patcher.start()
        self.addCleanup(patcher.stop)

    def audit_rows(self) -> list[dict]:
        if not self.audit.exists():
            return []
        return [json.loads(line) for line in self.audit.read_text().splitlines() if line.strip()]


# 1 ---------------------------------------------------------------------------

class TestOneAuditEntryIsBounded(_Audit):

    def test_a_text_of_megabytes_is_cut(self):
        from zabbix_mcp.admin.audit_writer import write_audit
        write_audit("report.refused", user="reader", target_type="report", target_id="x" * (2 * 1024 * 1024),
                    details={"reason": "y" * (2 * 1024 * 1024), "nested": {"list": ["z" * (1024 * 1024)]}})
        self.assertLess(self.audit.stat().st_size, 64 * 1024)
        row = self.audit_rows()[0]
        self.assertEqual((row["action"], row["user"], row["target_type"]), ("report.refused", "reader", "report"))
        self.assertTrue(row["target_id"].startswith("x" * 4096))
        self.assertIn("2097152 characters", row["target_id"])
        self.assertLess(len(row["details"]["reason"]), 4200)
        self.assertLess(len(row["details"]["nested"]["list"][0]), 4200)

    def test_an_entry_of_very_many_values_keeps_who_did_what(self):
        from zabbix_mcp.admin.audit_writer import write_audit
        write_audit("token_bulk_delete", user="boss", target_type="token", target_id="many",
                    details={"ids": [f"token-{n}" for n in range(200000)]}, ip="192.0.2.1")
        self.assertLess(self.audit.stat().st_size, 64 * 1024 + 1)
        row = self.audit_rows()[0]
        self.assertEqual((row["action"], row["user"], row["target_id"], row["ip"]),
                         ("token_bulk_delete", "boss", "many", "192.0.2.1"))
        self.assertIs(row["details"]["truncated"], True)

    def test_an_ordinary_entry_is_written_as_it_was(self):
        from zabbix_mcp.admin.audit_writer import write_audit
        details = {"server": "a", "ids": [f"t{n}" for n in range(500)], "reason": "r" * 200,
                   "nested": {"on": True, "count": 3, "none": None}}
        write_audit("token_bulk_delete", user="boss", target_type="token", target_id="t1", details=details,
                    ip="192.0.2.1")
        row = self.audit_rows()[0]
        self.assertEqual(row["details"], details)
        self.assertEqual((row["action"], row["user"], row["target_type"], row["target_id"], row["ip"]),
                         ("token_bulk_delete", "boss", "token", "t1", "192.0.2.1"))

    def test_the_page_shows_the_entry_that_was_cut(self):
        # a row over a megabyte is not read by the Audit Log page at all
        from zabbix_mcp.admin.audit_writer import write_audit
        from zabbix_mcp.admin.views import audit as audit_view
        write_audit("report.refused", user="reader", target_id="x" * (2 * 1024 * 1024))
        with mock.patch.object(audit_view, "_log_path", return_value=self.audit):
            actions = [json.loads(line)["action"] if isinstance(line, str) else line["action"]
                       for line in audit_view._audit_records()]
        self.assertEqual(actions, ["report.refused"])


class _Report(_Audit):
    """report_generate as a token calls it, with the data fetcher and the PDF replaced."""

    def setUp(self):
        super().setUp()
        from zabbix_mcp.reporting import data_fetcher, engine
        from zabbix_mcp.token_store import TokenInfo, current_token_info
        self.fetched: list[dict] = []

        def fetch(client_manager, server, params, tz=None):
            self.fetched.append(params)
            return {"hosts": []}

        for patcher in (mock.patch.object(engine, "REPORTING_AVAILABLE", True),
                        mock.patch.object(data_fetcher, "fetch_availability_data", fetch),
                        mock.patch.object(engine.ReportEngine, "generate_report",
                                          lambda self, *args, **kwargs: b"%PDF-1.4 a report")):
            patcher.start()
            self.addCleanup(patcher.stop)
        self.z = _Zabbix(self, {}, mask=False)
        token = current_token_info.set(TokenInfo(id="reader", name="Reader", token_hash="sha256:0", read_only=True))
        self.addCleanup(current_token_info.reset, token)

    def report(self, **arguments):
        return self.z.tool("report_generate", {"report_type": "availability", "hostgroupid": "2", **arguments})


class TestAReportRowHoldsNoTextOfAnyLength(_Report):

    def test_a_refused_report_stores_a_type_of_megabytes_as_a_short_one(self):
        with self.assertRaises(ToolError):
            self.report(report_type="A" * (1024 * 1024), save_to_file=True)
        row = self.audit_rows()[-1]
        self.assertEqual(row["action"], "report.refused")
        self.assertEqual(row["target_id"], "A" * 64)
        self.assertLess(self.audit.stat().st_size, 4096)

    def test_a_refused_report_still_names_its_type(self):
        with self.assertRaises(ToolError) as refused:
            self.report(save_to_file=True)
        self.assertIn("save_to_file", str(refused.exception))
        row = self.audit_rows()[-1]
        self.assertEqual((row["action"], row["user"], row["target_id"]), ("report.refused", "Reader", "availability"))
        self.assertIs(row["details"]["save_to_file"], True)

    def test_a_host_group_id_longer_than_an_id_is_refused_before_anything_is_read(self):
        for value in ("7" * (1024 * 1024), "0" * 20 + "2", " " * 4096 + "2"):
            with self.assertRaises(ToolError) as refused:
                self.report(hostgroupid=value)
            self.assertIn("hostgroupid", str(refused.exception))
        self.assertEqual(self.fetched, [])
        self.assertEqual(self.audit_rows(), [])

    def test_a_report_for_a_real_host_group_id_is_made_and_recorded(self):
        for value in ("2", "18446744073709551615"):
            self.report(hostgroupid=value)
            self.assertEqual(self.fetched[-1]["hostgroupid"], value)
            row = self.audit_rows()[-1]
            self.assertEqual((row["action"], row["user"], row["target_id"]), ("report.generated", "Reader", "availability"))
            self.assertEqual(row["details"]["hostgroupid"], value)

    def test_a_name_in_place_of_the_id_is_refused_as_before(self):
        with self.assertRaises(ToolError) as refused:
            self.report(hostgroupid="Linux servers")
        self.assertIn("numeric id", str(refused.exception))


# 2 ---------------------------------------------------------------------------

class TestTheTemplateMarkupCheckIsLinear(unittest.TestCase):

    def test_a_tag_that_opens_with_a_long_run_of_spaces(self):
        from zabbix_mcp.admin.template_markup import unsafe_markup
        for text in ("<" + " " * 20000, "<" + " \n\t" * 7000 + "x", "</" + " " * 20000):
            found, seconds = _timed(unsafe_markup, text)
            self.assertEqual(found, [])
            self.assertLess(seconds, _SECONDS)

    def test_elements_are_found_as_before(self):
        from zabbix_mcp.admin.template_markup import refusal, unsafe_markup
        for text, name in (("<script>x</script>", "<script>"), ("< script src=x>", "<script>"),
                           ("</ script>", "<script>"), ("< / iframe >", "<iframe>"),
                           ("<\n/\tBASE href='//x'>", "<base>"), ("<  /  object/>", "<object>"),
                           ("<" + " " * 5000 + "/" + " " * 5000 + "embed>", "<embed>"),
                           ("<p><embed", "<embed>")):
            self.assertEqual(unsafe_markup(text), [name], text[:40])
        for text in (_TEMPLATE, "<scripted>", "< based on>", "a < b / script", "<p>1 < 2</p>"):
            self.assertEqual(unsafe_markup(text), [], text)
            self.assertIsNone(refusal(text))


class TestTheSvgCheckIsLinear(unittest.TestCase):

    def test_a_file_of_opening_brackets(self):
        from zabbix_mcp.admin.views.uploads import _svg_problem
        for content in (b"<" * 40000, b"< x" * 14000, b"<a " + b" ona" * 10000):
            problem, seconds = _timed(_svg_problem, content)
            self.assertIn("not a valid SVG", problem)
            self.assertLess(seconds, _SECONDS)

    def test_style_elements_that_are_never_closed(self):
        from zabbix_mcp.admin.views.uploads import _without_active_style_blocks
        for text in ("<svg>" + "<style/>" * 30000 + "</svg>", "<style" * 40000,
                     "<style></style>" + "<style>" * 30000):
            result, seconds = _timed(_without_active_style_blocks, text)
            self.assertEqual(result, text)
            self.assertLess(seconds, _SECONDS)

    def test_event_handlers_are_found_as_before(self):
        from zabbix_mcp.admin.views.uploads import _svg_problem
        for content in (b'<svg xmlns="http://www.w3.org/2000/svg" onload="x()"/>',
                        b'<svg xmlns="http://www.w3.org/2000/svg"><g\nONCLICK = "x()"/></svg>',
                        b'<svg xmlns="http://www.w3.org/2000/svg"><g id="a"onfocus="x()"/></svg>',
                        b'<svg xmlns="http://www.w3.org/2000/svg" &#x6f;nload="x()"/>',
                        b'<svg xmlns="http://www.w3.org/2000/svg"><g title="&lt;" &#x6f;nload="x()"/></svg>',
                        b'<svg xmlns="http://www.w3.org/2000/svg"><g title="<" onload="x()"/></svg>'):
            self.assertIn("event handler", _svg_problem(content) or "", content)
        self.assertIsNone(_svg_problem(_SVG))
        self.assertIsNone(_svg_problem(b'<svg xmlns="http://www.w3.org/2000/svg"><text>once = twice</text></svg>'))

    def test_style_blocks_are_removed_as_before(self):
        from zabbix_mcp.admin.views.uploads import _without_active_style_blocks as clean
        plain = "<svg><style>rect{fill:red}</style><rect/></svg>"
        self.assertEqual(clean(plain), plain)
        self.assertEqual(clean("<svg><STYLE type='text/css'>a{b:Expression(1)}</Style><rect/></svg>"), "<svg><rect/></svg>")
        self.assertEqual(clean("<svg><style>a{}</style><style>b{c:url(JavaScript:x)}</style><style>d{}</style></svg>"),
                         "<svg><style>a{}</style><style>d{}</style></svg>")
        # one block is from its start to the first end, whatever is between
        self.assertEqual(clean("<style><style>expression(</style>kept</style>"), "kept</style>")
        self.assertEqual(clean("<style a='>'>expression(</style>"), "")
        self.assertEqual(clean(""), "")


class TestCredentialMaskingIsLinear(unittest.TestCase):

    def test_a_long_run_of_name_characters(self):
        from zabbix_mcp.telemetry import mask_text
        for text in ("key" * 600, "key" * 20000, "token-" * 10000 + "=,", ("key" * 10 + " ") * 2000,
                     "a" + " " * 60000 + "b", "x.y-z_" * 10000, "key" * 20000 + '"' + " " * 20000):
            masked, seconds = _timed(mask_text, text)
            self.assertEqual(masked, text)
            self.assertLess(seconds, _SECONDS)

    def test_a_long_argument_in_an_error_text(self):
        # what the span of a failed tool call is given: the error with the argument in it
        from zabbix_mcp.telemetry import _Cleaner
        cleaner = _Cleaner(lambda: ["production"], lambda: ["configured-secret"])
        name = "key" * 600
        text, seconds = _timed(cleaner.text, f"Unknown Zabbix server '{name}'", [name], True)
        self.assertLess(seconds, _SECONDS)
        self.assertNotIn("keykey", text)
        self.assertIn("Unknown Zabbix server", text)

    def test_credentials_are_masked_as_before(self):
        from zabbix_mcp.secret_mask import MASK
        from zabbix_mcp.telemetry import mask_text
        for text, masked in (
                ("password=hunter2 next", f"password={MASK} next"),
                ('{"api_token": "abc def", "name": "x"}', f'{{"api_token": {MASK}, "name": "x"}}'),
                ("X-Secret: value, other", f"X-Secret: {MASK}, other"),
                ("the my.long-prefixed_KEY.name = 'a b' stays", f"the my.long-prefixed_KEY.name = {MASK} stays"),
                ("keykeykey=1;token:2", f"keykeykey={MASK};token:{MASK}"),
                ("url?auth=abc&x=1", f"url?auth={MASK}"),
                ("Authorization:\n  xyz", f"Authorization:\n  {MASK}"),
                ("a" * 5000 + "_passwd=p", "a" * 5000 + f"_passwd={MASK}"),
        ):
            self.assertEqual(mask_text(text), masked, text[:60])
        for text in ("author=me", "key, token; secret", "the key is lost", "token=", "password = , x", "keys and tokens"):
            self.assertEqual(mask_text(text), text)


# 2 and 3, through the portal ----------------------------------------------------

class _Case(unittest.TestCase):

    def setUp(self):
        from starlette.testclient import TestClient
        from zabbix_mcp.admin import audit_writer
        from zabbix_mcp.admin.app import AdminApp
        from zabbix_mcp.admin.views import templates as views_templates
        from zabbix_mcp.admin.views import uploads as views_uploads
        from zabbix_mcp.config import load_config
        from zabbix_mcp.reporting import engine
        from zabbix_mcp.token_store import TokenStore
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        self.path = self.dir / "config.toml"
        self.path.write_text(_CFG.format(h=_password_hash("Portal-bounded-1511!")))
        self.custom = self.dir / "templates"
        self.custom.mkdir()
        self.assets = self.dir / "assets"
        self.audit = self.dir / "audit.log"
        self._patches = [
            mock.patch.object(views_templates, "CUSTOM_TEMPLATE_DIR", self.custom),
            mock.patch.object(engine, "CUSTOM_TEMPLATE_DIR", self.custom),
            mock.patch.object(views_uploads, "ASSETS_DIR", self.assets),
            mock.patch.object(audit_writer, "AUDIT_LOG_PATH", self.audit),
        ]
        for patch in self._patches:
            patch.start()
        config = load_config(str(self.path))
        manager = SimpleNamespace(server_names=["a"], skipped_servers={}, _versions={},
                                  get_server_config=lambda name: config.zabbix_servers[name],
                                  get_version=lambda name: "7.0.0")
        self.admin = AdminApp(config=config, config_path=str(self.path), client_manager=manager,
                              token_store=TokenStore(), oauth_provider=None)
        self.TestClient = TestClient

    def tearDown(self):
        for patch in self._patches:
            patch.stop()
        self.tmp.cleanup()

    def client(self, user: str = "oper", role: str = "operator"):
        token = self.admin.sessions.create_session(user, role, "testclient")
        client = self.TestClient(self.admin.app, follow_redirects=False)
        client.cookies.set("admin_session", token)
        client.headers["X-CSRF-Token"] = self.admin.sessions.validate_session(token).csrf_token
        return client

    def doc(self) -> dict:
        from zabbix_mcp.admin.config_writer import load_config_document
        return load_config_document(str(self.path))


class TestASavedTemplateIsCheckedInBoundedTime(_Case):

    def test_a_template_of_a_bracket_and_spaces_is_answered_at_once(self):
        started = time.perf_counter()
        r = self.client().post("/templates/create", data={"name": "spaces", "html_content": "<" + " " * 20000})
        self.assertLess(time.perf_counter() - started, _SECONDS + 3)
        self.assertEqual(r.status_code, 303, r.text[:300])
        self.assertEqual((self.custom / "spaces.html").read_text(), "<" + " " * 20000)

    def test_a_template_with_script_is_refused_as_before(self):
        r = self.client().post("/templates/create", data={"name": "bad", "html_content": "<p>x</p><  / script >"})
        self.assertEqual(r.status_code, 200)
        self.assertIn("may not contain markup that runs script", r.text)
        self.assertFalse((self.custom / "bad.html").exists())


class TestAnUploadedSvgIsCheckedInBoundedTime(_Case):

    def _upload(self, name: str, content: bytes):
        return self.client().post("/settings/upload/logo", files={"file": (name, content, "image/svg+xml")})

    def test_a_file_of_opening_brackets_is_refused_at_once(self):
        started = time.perf_counter()
        r = self._upload("logo.svg", b"<" * 40000)
        self.assertLess(time.perf_counter() - started, _SECONDS + 3)
        self.assertEqual(r.cookies.get("_flash_type"), "danger")
        self.assertFalse((self.assets / "logo.svg").exists())

    def test_a_picture_of_many_empty_style_elements_is_stored_at_once(self):
        content = (b'<svg xmlns="http://www.w3.org/2000/svg">' + b"<style/>" * 30000 + b"</svg>")
        started = time.perf_counter()
        r = self._upload("logo.svg", content)
        self.assertLess(time.perf_counter() - started, _SECONDS + 3)
        self.assertEqual(r.cookies.get("_flash_type"), "success", r.cookies.get("_flash"))
        self.assertEqual((self.assets / "logo.svg").read_bytes(), content)

    def test_a_plain_svg_is_stored_as_it_was_uploaded(self):
        content = (b'<svg xmlns="http://www.w3.org/2000/svg"><style>rect{fill:#c00}</style>'
                   b'<rect width="4" height="4"/></svg>')
        r = self._upload("logo.svg", content)
        self.assertEqual(r.cookies.get("_flash_type"), "success", r.cookies.get("_flash"))
        self.assertEqual((self.assets / "logo.svg").read_bytes(), content)

    def test_a_style_block_with_an_expression_is_taken_out_as_before(self):
        r = self._upload("logo.svg", b'<svg xmlns="http://www.w3.org/2000/svg"><style>a{b:expression(1)}</style>'
                                     b'<rect width="4" height="4"/></svg>')
        self.assertEqual(r.cookies.get("_flash_type"), "success", r.cookies.get("_flash"))
        self.assertEqual((self.assets / "logo.svg").read_bytes(),
                         b'<svg xmlns="http://www.w3.org/2000/svg"><rect width="4" height="4"/></svg>')

    def test_an_svg_with_an_event_handler_is_refused_as_before(self):
        r = self._upload("logo.svg", b'<svg xmlns="http://www.w3.org/2000/svg" onload="x()"/>')
        self.assertEqual(r.cookies.get("_flash_type"), "danger")
        self.assertFalse((self.assets / "logo.svg").exists())


# 3 ---------------------------------------------------------------------------

class TestATemplateIsRenderedOffTheEventLoop(_Case):
    """A render the operator's template decides the length of, and the wait
    for the AI provider, do not happen in the thread that answers every page."""

    def setUp(self):
        super().setUp()
        from zabbix_mcp.admin import ai_template, template_render
        self.previews: list[bool] = []
        self.validations: list[bool] = []
        self.generations: list[tuple[bool, dict]] = []
        render, validate = template_render.render_bounded, ai_template.validate_template

        def recording_render(html, context, *args, **kwargs):
            # the check before a save renders too: only the preview has this context
            if context.get("company") == "Sample Company":
                self.previews.append(_on_the_event_loop())
            return render(html, context, *args, **kwargs)

        def recording_validate(html):
            self.validations.append(_on_the_event_loop())
            return validate(html)

        def generate(config, user_request, **overrides):
            self.generations.append((_on_the_event_loop(), {"config": config, "request": user_request, **overrides}))
            if user_request == "fail":
                raise ai_template.AIProviderError("the provider did not answer")
            return SimpleNamespace(html=_TEMPLATE, provider="openai", model="m", elapsed_ms=5)

        for patch in (mock.patch.object(template_render, "render_bounded", recording_render),
                      mock.patch.object(ai_template, "validate_template", recording_validate),
                      mock.patch.object(ai_template, "generate_template", generate)):
            patch.start()
            self.addCleanup(patch.stop)

    def test_the_test_can_tell_the_event_loop_from_a_worker_thread(self):
        async def both():
            return _on_the_event_loop(), await asyncio.to_thread(_on_the_event_loop)
        self.assertEqual(asyncio.run(both()), (True, False))

    def test_a_preview_is_rendered_in_a_worker_thread(self):
        r = self.client().post("/templates/preview", data={"html_content": _TEMPLATE})
        self.assertEqual(r.status_code, 200)
        self.assertIn("<h1>Sample Company</h1>", r.text)
        self.assertEqual(self.previews, [False])

    def test_a_preview_that_fails_says_so_as_before(self):
        r = self.client().post("/templates/preview", data={"html_content": "{{ 1 / 0 }}"})
        self.assertEqual(self.previews, [False])
        self.assertNotIn("Sample Company", r.text)
        self.assertIn("division by zero", r.text)

    def test_a_new_template_is_checked_in_a_worker_thread_and_saved(self):
        r = self.client().post("/templates/create", data={"name": "monthly", "html_content": _TEMPLATE})
        self.assertEqual(r.status_code, 303, r.text[:300])
        self.assertEqual(self.validations, [False])
        self.assertEqual((self.custom / "monthly.html").read_text(), _TEMPLATE)
        self.assertIn("monthly", self.doc()["report_templates"])

    def test_a_new_template_that_does_not_render_is_refused_as_before(self):
        r = self.client().post("/templates/create", data={"name": "broken", "html_content": "{% for %}"})
        self.assertEqual(r.status_code, 200)
        self.assertIn("Template will not render", r.text)
        self.assertEqual(self.validations, [False])
        self.assertFalse((self.custom / "broken.html").exists())

    def test_an_edited_template_is_checked_in_a_worker_thread_and_saved(self):
        client = self.client()
        client.post("/templates/create", data={"name": "monthly", "html_content": _TEMPLATE})
        self.validations.clear()
        changed = _TEMPLATE.replace("<h1>", "<h1 class='t'>")
        r = client.post("/templates/monthly", data={"display_name": "monthly", "html_content": changed})
        self.assertEqual(r.status_code, 303, r.text[:300])
        self.assertEqual(self.validations, [False])
        self.assertEqual((self.custom / "monthly.html").read_text(), changed)
        self.validations.clear()
        r = client.post("/templates/monthly", data={"display_name": "monthly", "html_content": "{% for %}"})
        self.assertEqual(r.status_code, 200)
        self.assertEqual(self.validations, [False])
        self.assertEqual((self.custom / "monthly.html").read_text(), changed)

    def test_the_ai_provider_is_waited_for_in_a_worker_thread(self):
        r = self.client().post("/templates/generate", json={
            "request": "a monthly availability report", "provider": "openai", "api_key": "sk-own",
            "model": "m", "api_base": "https://ai.example.com/v1"})
        self.assertEqual(r.status_code, 200, r.text)
        self.assertEqual(r.json(), {"html": _TEMPLATE, "provider": "openai", "model": "m", "elapsed_ms": 5})
        (on_loop, given), = self.generations
        self.assertFalse(on_loop)
        self.assertIs(given["config"], self.admin.config)
        self.assertEqual({k: v for k, v in given.items() if k != "config"}, {
            "request": "a monthly availability report", "override_provider": "openai",
            "override_api_key": "sk-own", "override_model": "m",
            "override_api_base": "https://ai.example.com/v1"})

    def test_a_provider_error_is_answered_as_before(self):
        r = self.client().post("/templates/generate", json={"request": "fail"})
        self.assertEqual(r.status_code, 502)
        self.assertEqual(r.json(), {"error": "provider_error", "message": "the provider did not answer"})
        self.assertEqual([on_loop for on_loop, _given in self.generations], [False])


if __name__ == "__main__":
    unittest.main()
