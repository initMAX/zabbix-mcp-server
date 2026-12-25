"""Portal hardening, second round after v1.51.1.

What must hold in the admin portal, each time with the ordinary use next to
it that has to keep working:

- a report template is rendered in a process of its own, with a deadline, a
  size limit for the template and for the page it makes;
- the reply of an AI provider is read up to a limit and within a deadline,
  nothing a provider sends or raises reaches the log or the browser as it is;
- a token remembers who created it, and an admin who takes something away
  from a user is told which tokens that user created;
- sign-in: the name of a failed attempt, the counting of attempts, a post
  from another site;
- the flash message is signed, config.toml and the audit log are written by
  one writer at a time;
- Zabbix servers: which addresses are stored and tested, what a delete
  leaves behind, what the edit page shows;
- Settings: a stored secret does not follow a changed destination, the log
  file stays with the logs;
- the wizard, the template list, the audit page, the template filter and the
  logo upload.

In process, through the whole middleware chain.
"""

from __future__ import annotations

import asyncio
import io
import json
import logging
import os
import socket
import sys
import threading
import time
import unittest
import zlib
from types import SimpleNamespace
from unittest import mock
from urllib.error import HTTPError

sys.path.insert(0, os.path.dirname(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

import test_portal_forms_1461 as forms  # noqa: E402

_PASSWORD = "Portal-forms-147!"
_HTML = {"Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"}


class _Case(forms._Case):
    """The portal of test_portal_forms_1461 (users boss and oper, Zabbix
    servers a and b, the token ci for server a), with the directories a
    template and a logo are written to inside the test's own directory."""

    def setUp(self):
        super().setUp()
        from zabbix_mcp.admin.views import templates as views_templates
        from zabbix_mcp.admin.views import uploads as views_uploads
        from zabbix_mcp.reporting import engine
        self.custom = self.dir / "templates"
        self.custom.mkdir()
        self.assets = self.dir / "assets"
        more = [
            mock.patch.object(views_templates, "CUSTOM_TEMPLATE_DIR", self.custom),
            mock.patch.object(engine, "CUSTOM_TEMPLATE_DIR", self.custom),
            mock.patch.object(views_uploads, "ASSETS_DIR", self.assets),
        ]
        for patch in more:
            patch.start()
        self._patches.extend(more)

    def set(self, target, name, value):
        patch = mock.patch.object(target, name, value)
        patch.start()
        self.addCleanup(patch.stop)

    def audit_rows(self, action: str | None = None) -> list[dict]:
        if not self.audit.exists():
            return []
        rows = [json.loads(line) for line in self.audit.read_text().splitlines() if line.strip()]
        return [row for row in rows if action is None or row.get("action") == action]

    def anonymous(self):
        return self.TestClient(self.admin.app, follow_redirects=False)


# --- templates: the render ---------------------------------------------------

# seconds of work for the template engine, and no output
_SLOW = "{% for a in range(100000) %}{% for b in range(4000) %}{% endfor %}{% endfor %}done"


class TestATemplateRenderIsBounded(_Case):

    def test_a_preview_that_does_not_finish_is_stopped_at_the_deadline(self):
        from zabbix_mcp.admin import template_render
        self.set(template_render, "RENDER_DEADLINE_SECONDS", 1)
        started = time.monotonic()
        r = self.client().post("/templates/preview", data={"html_content": _SLOW})
        self.assertLess(time.monotonic() - started, 2.5)
        self.assertIn("did not finish rendering within 1 seconds", r.text)

    def test_the_portal_answers_while_a_template_renders(self):
        from zabbix_mcp.admin import template_render
        self.set(template_render, "RENDER_DEADLINE_SECONDS", 2)
        client = self.client()
        worker = threading.Thread(target=lambda: client.post("/templates/preview", data={"html_content": _SLOW}))
        worker.start()
        try:
            time.sleep(0.3)
            started = time.monotonic()
            self.assertEqual(self.anonymous().get("/health").status_code, 200)
            self.assertLess(time.monotonic() - started, 1.0)
        finally:
            worker.join()

    def test_the_check_before_a_save_is_stopped_at_the_deadline(self):
        from zabbix_mcp.admin import ai_template, template_render
        self.set(template_render, "RENDER_DEADLINE_SECONDS", 1)
        with self.assertRaises(ai_template.AITemplateValidationError) as raised:
            ai_template.validate_template(_SLOW)
        self.assertIn("did not finish", str(raised.exception))

    def test_a_page_larger_than_the_limit_is_not_built(self):
        from zabbix_mcp.admin import template_render
        self.set(template_render, "MAX_OUTPUT_CHARS", 10000)
        r = self.client().post("/templates/preview", data={"html_content": "{{ 'a' * 50000 }}"})
        self.assertIn("The rendered page is larger than 10000 characters", r.text)
        self.assertNotIn("a" * 20000, r.text)

    def test_a_template_longer_than_the_limit_is_not_rendered(self):
        from zabbix_mcp.admin import template_render
        self.set(template_render, "MAX_TEMPLATE_CHARS", 2000)
        r = self.client().post("/templates/preview", data={"html_content": "<p>x</p>" * 1000})
        self.assertIn("The template is too large", r.text)

    def test_no_more_renders_at_a_time_than_the_limit(self):
        from zabbix_mcp.admin import template_render
        self.set(template_render, "MAX_CONCURRENT_RENDERS", 0)
        self.set(template_render, "RENDER_QUEUE_SECONDS", 0.1)
        with self.assertRaises(template_render.TemplateRenderError) as raised:
            template_render.render_bounded("<p>x</p>", {}, self.custom)
        self.assertEqual(raised.exception.kind, "busy")

    def test_an_ordinary_preview_shows_the_page(self):
        r = self.client().post("/templates/preview", data={
            "html_content": "<h1>{{ company }}</h1>{% for n in range(3) %}<i>{{ n }}</i>{% endfor %}\u017elut\u00fd"})
        self.assertEqual(r.status_code, 200)
        self.assertIn("<i>0</i><i>1</i><i>2</i>\u017elut\u00fd", r.text)

    def test_a_template_with_a_large_embedded_picture_renders(self):
        # a template with a picture of 900 kB in it, as the editor embeds one
        # (a form field of the portal takes a megabyte)
        picture = "A" * (900 * 1024)
        r = self.client().post("/templates/preview", data={
            "html_content": f'<img src="data:image/png;base64,{picture}"><p>{{{{ 6 * 7 }}}}</p>'})
        self.assertEqual(r.status_code, 200)
        self.assertIn("<p>42</p>", r.text)
        self.assertIn(picture[:1000], r.text)

    def test_the_errors_of_a_template_read_as_before(self):
        from zabbix_mcp.admin import ai_template
        for html, word in (("{{ nope.x }}", "undefined"), ("{% for %}", "syntax"),
                           ("{{ ''.__class__.__mro__ }}", "")):
            with self.assertRaises(ai_template.AITemplateValidationError, msg=html) as raised:
                ai_template.validate_template(html)
            self.assertIn(word, str(raised.exception).lower(), html)
        ai_template.validate_template("<h1>{{ company }}</h1>")


# --- templates: the AI provider ----------------------------------------------

class _Reply:
    """What a provider answers, with the sizes read() was asked for."""

    def __init__(self, body: bytes) -> None:
        self.body = body
        self.asked: list = []

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def read(self, amount=None):
        self.asked.append(amount)
        return self.body if amount is None else self.body[:amount]


def _openai_reply(text: str = "<h1>ok</h1>") -> bytes:
    return json.dumps({"choices": [{"message": {"content": text}, "finish_reason": "stop"}]}).encode()


class TestTheReplyOfAnAiProviderIsBounded(unittest.TestCase):

    def _provider(self, **more):
        from zabbix_mcp.admin import ai_template
        return ai_template.OpenAIProvider(api_key="k", model="m", timeout=5,
                                          base_url="https://ai.example.com/v1", label="OpenAI", **more)

    def test_no_more_than_the_limit_is_read(self):
        from zabbix_mcp.admin import ai_template
        reply = _Reply(_openai_reply("x" * 5000))
        with mock.patch.object(ai_template, "MAX_REPLY_BYTES", 1000), \
                mock.patch.object(ai_template, "_open", lambda *a, **k: reply):
            with self.assertRaises(ai_template.AIProviderError) as raised:
                self._provider().generate("s", "u")
        self.assertEqual(reply.asked, [1001])
        self.assertIn("larger than", str(raised.exception))

    def test_a_reply_of_megabytes_is_read_whole(self):
        from zabbix_mcp.admin import ai_template
        text = "<p>" + "y" * (4 * 1024 * 1024) + "</p>"     # far more than a model writes
        with mock.patch.object(ai_template, "_open", lambda *a, **k: _Reply(_openai_reply(text))):
            self.assertEqual(self._provider().generate("s", "u"), text)

    def test_a_reply_that_drips_is_ended_at_the_total_deadline(self):
        # a listener that sends a byte every 0.2 s: each read is in time, the
        # whole reply never is (it stops by itself after 12 s)
        from zabbix_mcp.admin import ai_template
        listener = socket.socket()
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        stop = threading.Event()

        def serve():
            try:
                conn, _addr = listener.accept()
            except OSError:
                return
            with conn:
                try:
                    conn.recv(65536)
                    conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n")
                    until = time.monotonic() + 12
                    while time.monotonic() < until and not stop.is_set():
                        conn.sendall(b" ")
                        time.sleep(0.2)
                except OSError:
                    pass

        thread = threading.Thread(target=serve, daemon=True)
        thread.start()
        self.addCleanup(lambda: (stop.set(), listener.close(), thread.join(3)))
        provider = ai_template.OpenAIProvider(
            api_key="k", model="m", timeout=1, label="OpenAI",
            base_url=f"http://127.0.0.1:{listener.getsockname()[1]}/v1")
        started = time.monotonic()
        with self.assertRaises((ai_template.AIProviderError, TimeoutError)) as raised:
            provider.generate("s", "u")
        self.assertLess(time.monotonic() - started, 8, "three times the timeout of 1 s, not the 12 s of the reply")
        self.assertIn("did not finish within", str(raised.exception))

    def test_an_error_body_is_logged_on_one_line_and_cut(self):
        from zabbix_mcp.admin import ai_template
        body = b"denied\n2026-12-24 00:00:00 INFO zabbix_mcp admin 'boss' signed in\x1b[2J" + b"z" * 100000

        def refuse(req, *a, **k):
            raise HTTPError(req.full_url, 400, "Bad Request", {}, io.BytesIO(body))

        with mock.patch.object(ai_template, "_open", refuse), \
                self.assertLogs("zabbix_mcp.admin.ai", level="WARNING") as logs:
            with self.assertRaises(ai_template.AIProviderError):
                self._provider().generate("s", "u")
        text = "\n".join(record.getMessage() for record in logs.records)
        self.assertNotIn("\n", text)
        self.assertNotIn("\x1b", text)
        self.assertIn("denied\\n2026-12-24", text)
        self.assertLess(len(text), 2000)

    def test_what_a_provider_raises_is_not_passed_on(self):
        # http.client names the header value it refuses, and that value is the key
        from zabbix_mcp.admin import ai_template

        def fail(*a, **k):
            raise ValueError("Invalid header value b'Bearer sk-SECRET-KEY\\n'")

        with mock.patch.object(ai_template, "_open", fail), \
                self.assertLogs("zabbix_mcp.admin.ai", level="WARNING") as logs:
            with self.assertRaises(ai_template.AIProviderError) as raised:
                self._provider().generate("s", "u")
        self.assertNotIn("sk-SECRET-KEY", str(raised.exception))
        self.assertNotIn("sk-SECRET-KEY", "\n".join(r.getMessage() for r in logs.records))
        self.assertIn("ValueError", str(raised.exception))

    def test_a_key_with_a_line_break_at_its_end_is_used_without_it(self):
        from zabbix_mcp.admin import ai_template
        config = SimpleNamespace(admin_ai=SimpleNamespace(
            enabled=True, provider="openai", api_key="sk-from-a-file\n", model="", api_base="",
            max_tokens=0, timeout=0))
        self.assertEqual(ai_template.get_provider(config).api_key, "sk-from-a-file")

    def test_the_gemini_key_is_not_in_the_address(self):
        from zabbix_mcp.admin import ai_template
        seen = []

        def answer(req, *a, **k):
            seen.append(req)
            return _Reply(json.dumps({"candidates": [{"content": {"parts": [{"text": "<p>ok</p>"}]}}]}).encode())

        with mock.patch.object(ai_template, "_open", answer):
            text = ai_template.GeminiProvider(api_key="AIza-SECRET", model="gemini-pro").generate("s", "u")
        self.assertEqual(text, "<p>ok</p>")
        self.assertNotIn("AIza-SECRET", seen[0].full_url)
        self.assertEqual(seen[0].get_header("X-goog-api-key"), "AIza-SECRET")


class TestWhichAiEndpointACallerMayName(unittest.TestCase):

    @staticmethod
    def _config(**ai):
        return SimpleNamespace(admin_ai=SimpleNamespace(**{
            "enabled": True, "provider": "openai", "api_key": "sk-server", "model": "", "api_base": "",
            "max_tokens": 0, "timeout": 0, **ai}) if ai is not None else None)

    def test_a_name_that_does_not_resolve_and_an_internal_one_get_the_same_answer(self):
        from zabbix_mcp.admin import ai_template

        def resolver(host, *a, **k):
            if host == "db.internal":
                return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.1.2.3", 443))]
            raise socket.gaierror("no such host")

        answers = []
        with mock.patch("socket.getaddrinfo", resolver):
            for host in ("db.internal", "no-such-name.internal"):
                with self.assertRaises(ai_template.AIDisabledError) as raised:
                    ai_template.get_provider(self._config(), override_provider="openai", override_api_key="k",
                                             override_api_base=f"https://{host}/v1")
                answers.append(str(raised.exception))
        self.assertEqual(answers[0], answers[1])

    def test_a_public_endpoint_of_the_caller_is_used(self):
        from zabbix_mcp.admin import ai_template
        public = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))]
        with mock.patch("socket.getaddrinfo", lambda *a, **k: public):
            provider = ai_template.get_provider(self._config(), override_provider="openai", override_api_key="k",
                                                override_api_base="https://ai.example.com/v1")
        self.assertEqual(provider.base_url, "https://ai.example.com/v1")
        self.assertTrue(provider.public_only)

    def test_the_servers_key_is_not_spent_when_ai_is_switched_off(self):
        from zabbix_mcp.admin import ai_template
        with self.assertRaises(ai_template.AIDisabledError) as raised:
            ai_template.get_provider(self._config(enabled=False))
        self.assertIn("switched off", str(raised.exception))
        self.assertEqual(ai_template.get_provider(self._config()).api_key, "sk-server")

    def test_a_callers_own_key_works_when_the_servers_is_switched_off(self):
        from zabbix_mcp.admin import ai_template
        provider = ai_template.get_provider(self._config(enabled=False),
                                            override_provider="openai", override_api_key="sk-mine")
        self.assertEqual(provider.api_key, "sk-mine")

    def test_a_callers_ollama_does_not_reach_this_machine(self):
        from zabbix_mcp.admin import ai_template
        for config in (self._config(), self._config(provider="ollama", enabled=False), SimpleNamespace(admin_ai=None)):
            with self.assertRaises(ai_template.AIDisabledError):
                ai_template.get_provider(config, override_provider="ollama")

    def test_ollama_an_administrator_set_up_is_used(self):
        from zabbix_mcp.admin import ai_template
        config = self._config(provider="ollama", api_key="")
        self.assertIn("localhost", ai_template.get_provider(config).base_url)
        self.assertIn("localhost", ai_template.get_provider(config, override_provider="ollama").base_url)


class TestGeneratingATemplate(_Case):

    def _generate(self, client=None, **body):
        return (client or self.client()).post("/templates/generate", json={"request": "a weekly report", **body})

    def test_an_unexpected_error_is_answered_without_its_text(self):
        from zabbix_mcp.admin import ai_template

        def fail(*a, **k):
            raise RuntimeError("Invalid header value b'Bearer sk-SECRET-KEY'")

        self.set(ai_template, "generate_template", fail)
        r = self._generate()
        self.assertGreaterEqual(r.status_code, 500)
        self.assertNotIn("sk-SECRET-KEY", r.text)
        self.assertIn("RuntimeError", r.text)

    def test_what_a_provider_raises_inside_the_generation_is_not_passed_on(self):
        from zabbix_mcp.admin import ai_template
        provider = SimpleNamespace(model="m", generate=mock.Mock(side_effect=KeyError("sk-SECRET-KEY")))
        self.set(ai_template, "get_provider", lambda *a, **k: provider)
        r = self._generate()
        self.assertNotIn("sk-SECRET-KEY", r.text)
        self.assertEqual(r.json()["error"], "provider_error")

    def test_generations_at_a_time_are_limited_for_one_user_and_for_the_portal(self):
        from zabbix_mcp.admin import ai_template
        from zabbix_mcp.admin.views import templates as views_templates
        release = threading.Event()
        running = threading.Semaphore(0)

        def wait(*a, **k):
            running.release()
            release.wait(20)
            raise ai_template.AIDisabledError("not set up")

        self.set(ai_template, "generate_template", wait)
        self.assertGreaterEqual(views_templates.MAX_GENERATIONS_PER_USER, 2, "two tabs of one person")
        self.assertGreaterEqual(views_templates.MAX_GENERATIONS, 4 * views_templates.MAX_GENERATIONS_PER_USER)
        self.set(views_templates, "MAX_GENERATIONS_PER_USER", 2)
        self.set(views_templates, "MAX_GENERATIONS", 3)
        answers: list = []
        threads = []

        def ask(user, role):
            answers.append((user, self._generate(self.client(user, role)).status_code))

        try:
            for user, role in (("boss", "admin"), ("boss", "admin")):
                threads.append(threading.Thread(target=ask, args=(user, role)))
                threads[-1].start()
                self.assertTrue(running.acquire(timeout=10))
            # the third of the same user is refused at once; another user still has a place
            self.assertEqual(self._generate().status_code, 429)
            self.assertEqual(self._generate().json()["error"], "busy")
            threads.append(threading.Thread(target=ask, args=("oper", "operator")))
            threads[-1].start()
            self.assertTrue(running.acquire(timeout=10))
            # three run, which is all the portal has (set to 3 above): oper's second waits too
            self.assertEqual(self._generate(self.client("oper", "operator")).status_code, 429)
        finally:
            release.set()
            for thread in threads:
                thread.join(20)
        self.assertEqual(sorted(code for _user, code in answers), [412, 412, 412])
        # and when they are done there is a place again
        self.assertEqual(self._generate().status_code, 412)

    def test_a_generation_gives_the_template(self):
        from zabbix_mcp.admin import ai_template
        provider = SimpleNamespace(model="m", generate=lambda system, user: "<h1>{{ company }}</h1>")
        self.set(ai_template, "get_provider", lambda *a, **k: provider)
        r = self._generate()
        self.assertEqual(r.status_code, 200, r.text)
        self.assertIn("<h1>{{ company }}</h1>", r.json()["html"])


class TestATemplateDoesNotTakeTheNameOfABuiltInReport(_Case):

    def _create(self, name):
        return self.client().post("/templates/create", data={
            "name": name, "display_name": "Mine " + name, "description": "d", "html_content": "<h1>{{ company }}</h1>"})

    def test_the_id_of_a_built_in_report_is_refused(self):
        from zabbix_mcp.reporting.engine import _REPORT_TEMPLATES
        builtin = sorted(_REPORT_TEMPLATES)[0]
        r = self._create(builtin)
        self.assertEqual(r.status_code, 200)
        self.assertNotIn(builtin, self.doc().get("report_templates", {}))
        self.assertFalse(list(self.custom.iterdir()))

    def test_another_name_is_created(self):
        r = self._create("mine")
        self.assertEqual((r.status_code, r.headers.get("location")), (303, "/templates"), r.text[:300])
        self.assertIn("mine", self.doc()["report_templates"])


# --- tokens and the user who created them ------------------------------------

class TestATokenRemembersWhoCreatedIt(_Case):

    _FORM = {"name": "Mine", "scopes": "monitoring", "ip_allowlist": "", "expires_at": "", "timezone": "",
             "allowed_servers": "a"}

    def _create(self, user="oper", role="operator", **more):
        return self.client(user, role).post("/tokens/create", data={**self._FORM, **more})

    def test_the_creator_is_stored_and_shown(self):
        self._create()
        self.assertEqual(self.doc()["tokens"]["mine"]["created_by"], "oper")
        self.assertEqual(self.admin.token_store.get_token("mine").created_by, "oper")
        self.assertIn("oper", self.client().get("/tokens/mine").text.split('id="token-created-by"', 1)[1][:300])
        self.assertIn("created by oper", " ".join(self.client().get("/tokens").text.split()))

    def test_a_new_secret_is_recorded_for_who_asked_for_it(self):
        self._create()
        self.client().post("/tokens/mine/regenerate")
        self.assertEqual(self.doc()["tokens"]["mine"]["created_by"], "boss")

    def test_a_token_from_before_has_no_creator_and_still_works(self):
        self.assertIsNone(self.admin.token_store.get_token("ci").created_by)
        self.assertEqual(self.client().get("/tokens/ci").status_code, 200)
        self.assertEqual(self.client().get("/tokens").status_code, 200)

    def _change(self, **fields):
        return self.client().post("/users/oper", data={
            "_cfg_mtime": self.mtime(), "username": "oper", "role": "operator", "timezone": "", **fields})

    def test_disabling_a_user_names_the_tokens_they_created(self):
        self._create()
        r = self._change(disabled="on")
        self.assertIn("This user created 1 token(s) that still work: mine", self.flash(r))
        self.assertEqual(self.audit_rows("user_edit")[-1]["details"]["tokens_created_by_user"], ["mine"])
        # nothing is revoked without a word
        self.assertFalse(self.admin.token_store.get_token("mine").revoked)

    def test_a_lower_role_names_them(self):
        self._create()
        r = self._change(role="viewer")
        self.assertIn("still work: mine", self.flash(r))
        self.assertEqual(self.audit_rows("user_edit")[-1]["details"]["tokens_created_by_user"], ["mine"])

    def test_a_password_set_by_an_admin_names_them(self):
        self._create()
        r = self._change(password="Another-Password-148", confirm_password="Another-Password-148")
        self.assertIn("still work: mine", self.flash(r))

    def test_deleting_the_user_names_them(self):
        self._create()
        r = self.client().post("/users/oper/delete")
        self.assertIn("still work: mine", self.flash(r))
        self.assertEqual(self.audit_rows("user_delete")[-1]["details"]["tokens_created_by_user"], ["mine"])

    def test_a_revoked_token_is_not_named(self):
        self._create()
        self.client().post("/tokens/mine/revoke")
        self.assertNotIn("This user created", self.flash(self._change(disabled="on")))

    def test_a_change_that_takes_nothing_away_says_nothing(self):
        self._create()
        r = self._change(timezone="Europe/Prague")
        self.assertIn("User updated", self.flash(r))
        self.assertNotIn("This user created", self.flash(r))
        self.assertNotIn("tokens_created_by_user", json.dumps(self.audit_rows("user_edit")[-1]))


class TestOAuthGrantsOfAUserWhoLostTheRole(_Case):

    def setUp(self):
        super().setUp()
        self.dropped: list[str] = []
        self.admin.oauth_provider = SimpleNamespace(drop_subject=lambda name: self.dropped.append(name) or 0)

    def _change(self, **fields):
        return self.client().post("/users/oper", data={
            "_cfg_mtime": self.mtime(), "username": "oper", "role": "operator", "timezone": "", **fields})

    def test_a_lower_role_ends_them(self):
        self._change(role="viewer")
        self.assertEqual(self.dropped, ["oper"])

    def test_a_disabled_account_ends_them(self):
        self._change(disabled="on")
        self.assertEqual(self.dropped, ["oper"])

    def test_a_deleted_user_ends_them(self):
        self.client().post("/users/oper/delete")
        self.assertEqual(self.dropped, ["oper"])

    def test_an_ordinary_change_keeps_them(self):
        self._change(timezone="Europe/Prague")
        self.assertEqual(self.dropped, [])

    def test_the_provider_forgets_everything_of_that_user_and_nothing_else(self):
        from zabbix_mcp.oauth_provider import ZmcpOAuthProvider
        provider = ZmcpOAuthProvider.__new__(ZmcpOAuthProvider)
        provider._access_tokens = {"a1": SimpleNamespace(_subject="oper"), "a2": SimpleNamespace(_subject="boss")}
        provider._refresh_tokens = {"r1": SimpleNamespace(_subject="oper"), "r2": SimpleNamespace(_subject="boss")}
        provider._codes = {"c1": SimpleNamespace(_subject="oper")}
        provider._access_to_refresh = {"a1": "r1", "a2": "r2"}
        provider._active_refresh_family = {"r1": "f", "r2": "g"}
        provider._pending = {"p1": SimpleNamespace(authenticated_subject="oper"),
                             "p2": SimpleNamespace(authenticated_subject=None)}
        self.assertEqual(provider.drop_subject("oper"), 4)
        self.assertEqual((list(provider._access_tokens), list(provider._refresh_tokens), list(provider._codes),
                          list(provider._pending)), (["a2"], ["r2"], [], ["p2"]))
        self.assertEqual(provider._access_to_refresh, {"a2": "r2"})


class TestATokenNameAndItsScopes(_Case):

    _FORM = {"scopes": "monitoring", "ip_allowlist": "", "expires_at": "", "timezone": "", "allowed_servers": "a"}

    def test_a_name_with_a_line_break_is_refused(self):
        forged = "CI\n2026-12-24 00:00:00 INFO zabbix_mcp.admin User 'boss' deleted"
        r = self.client().post("/tokens/create", data={**self._FORM, "name": forged})
        self.assertEqual(r.status_code, 200)
        self.assertEqual(list(self.doc()["tokens"]), ["ci"])
        r = self.client().post("/tokens/ci", data={**self._FORM, "_cfg_mtime": self.mtime(), "name": forged,
                                                   "read_only": "1"})
        self.assertEqual(self.doc()["tokens"]["ci"]["name"], "CI")

    def test_a_name_in_any_alphabet_is_kept(self):
        name = "Dohled \u017elu\u0165ou\u010dk\u00fd k\u016f\u0148 - \u76e3\u8996"
        r = self.client().post("/tokens/create", data={**self._FORM, "name": name})
        self.assertEqual(r.status_code, 200)
        self.assertIn(name, [str(t["name"]) for t in self.doc()["tokens"].values()])

    def test_repeated_scopes_are_stored_once(self):
        self.client().post("/tokens/create", data={**self._FORM, "name": "Wide",
                                                   "scopes": ",".join(["monitoring", "inventory"] * 20000)})
        self.assertEqual(list(self.doc()["tokens"]["wide"]["scopes"]), ["monitoring", "inventory"])
        self.client().post("/tokens/ci", data={**self._FORM, "_cfg_mtime": self.mtime(), "name": "CI",
                                               "read_only": "1", "scopes": ",".join(["monitoring"] * 20000)})
        self.assertEqual(list(self.doc()["tokens"]["ci"]["scopes"]), ["monitoring"])

    def test_every_scope_there_is_can_be_given_to_one_token(self):
        from zabbix_mcp.admin.views import tokens as views_tokens
        names, problem = views_tokens._scope_list([f"scope_{n}" for n in range(views_tokens.MAX_TOKEN_SCOPES)])
        self.assertIsNone(problem)
        self.assertEqual(len(names), views_tokens.MAX_TOKEN_SCOPES)
        names, problem = views_tokens._scope_list([f"scope_{n}" for n in range(views_tokens.MAX_TOKEN_SCOPES + 1)])
        self.assertIn("at most", problem)


# --- sign-in -----------------------------------------------------------------

class TestAFailedSignIn(_Case):

    def _post(self, username, password="wrong", client=None, **headers):
        return (client or self.anonymous()).post("/login", data={"username": username, "password": password},
                                                 headers=headers)

    def test_a_name_that_is_no_account_is_written_to_neither_log(self):
        with self.assertLogs("zabbix_mcp.admin", level="WARNING") as logs:
            self.assertEqual(self._post("My-Password-Typed-In-The-Wrong-Field").status_code, 401)
        text = "\n".join(record.getMessage() for record in logs.records)
        self.assertNotIn("My-Password-Typed", text)
        self.assertNotIn("My-Password-Typed", self.audit.read_text())
        self.assertEqual(self.audit_rows("login_failure")[-1]["user"], "(unknown user)")

    def test_a_name_with_control_characters_does_not_start_a_log_line(self):
        forged = "x\n2026-12-24 00:00:00 INFO forged\x1b[2J"
        with self.assertLogs("zabbix_mcp.admin", level="WARNING") as logs:
            self._post(forged)
        for record in logs.records:
            self.assertNotIn("\n", record.getMessage())
            self.assertNotIn("\x1b", record.getMessage())

    def test_the_name_of_an_account_is_logged_as_before(self):
        with self.assertLogs("zabbix_mcp.admin", level="WARNING") as logs:
            self._post("boss")
        self.assertIn("Failed login attempt for user 'boss'", logs.records[-1].getMessage())
        self.assertEqual(self.audit_rows("login_failure")[-1]["user"], "boss")

    def test_a_sign_in_to_one_account_does_not_clear_the_attempts_at_another(self):
        for _ in range(4):
            self.assertEqual(self._post("boss").status_code, 401)
        self.assertEqual(self._post("oper", _PASSWORD).status_code, 303)
        # the fifth wrong password for boss, then the address waits
        self.assertEqual(self._post("boss").status_code, 401)
        self.assertEqual(self._post("boss", _PASSWORD).status_code, 429)

    def test_a_sign_in_clears_the_attempts_at_the_same_account(self):
        for _ in range(4):
            self._post("boss")
        self.assertEqual(self._post("boss", _PASSWORD).status_code, 303)
        for _ in range(4):
            self.assertEqual(self._post("boss").status_code, 401)
        self.assertEqual(self._post("boss", _PASSWORD).status_code, 303)


class TestASignInSentByAnotherSite(_Case):

    def _attempts(self) -> int:
        return len(self.audit_rows("login_failure"))

    def test_a_cross_site_post_is_refused_and_not_counted(self):
        client = self.anonymous()
        for _ in range(8):
            r = client.post("/login", data={"username": "boss", "password": "guess"},
                            headers={"Sec-Fetch-Site": "cross-site", "Origin": "https://evil.example"})
            self.assertEqual(r.status_code, 403)
        self.assertEqual(self._attempts(), 0)
        # the person at that address still signs in
        r = self.anonymous().post("/login", data={"username": "boss", "password": _PASSWORD})
        self.assertEqual(r.status_code, 303)

    def test_a_post_with_another_origin_is_refused_and_not_counted(self):
        # http, or an older browser: no Sec-Fetch-Site, the Origin says where the form was
        for _ in range(8):
            r = self.anonymous().post("/login", data={"username": "boss", "password": "guess"},
                                      headers={"Origin": "https://evil.example"})
            self.assertEqual(r.status_code, 403)
        self.assertEqual(self._attempts(), 0)
        self.assertEqual(self.anonymous().post("/login", data={"username": "boss", "password": _PASSWORD}).status_code, 303)

    def test_the_portals_own_form_signs_in(self):
        for headers in ({"Sec-Fetch-Site": "same-origin", "Origin": "http://testserver"},
                        {"Origin": "http://testserver"}, {}):
            r = self.anonymous().post("/login", data={"username": "boss", "password": _PASSWORD}, headers=headers)
            self.assertEqual(r.status_code, 303, headers)

    def test_behind_a_proxy_that_changes_the_host_the_forms_own_token_signs_in(self):
        client = self.anonymous()
        page = forms._Form(client.get("/login").text)
        token = page.value("login_token")
        self.assertTrue(token)
        r = client.post("/login", data={"username": "boss", "password": _PASSWORD, "login_token": token},
                        headers={"Origin": "https://portal.example.com"})
        self.assertEqual(r.status_code, 303)
        # the token alone, without the cookie the page set, is not enough
        r = self.anonymous().post("/login", data={"username": "boss", "password": _PASSWORD, "login_token": token},
                                  headers={"Origin": "https://portal.example.com"})
        self.assertEqual(r.status_code, 403)

    def test_a_cross_site_post_to_any_page_is_refused_before_it_is_counted(self):
        client = self.client()
        for _ in range(40):     # more than a minute's worth of posts of one address
            r = client.post("/tokens/create", data={"name": "x"}, headers={"Sec-Fetch-Site": "cross-site"})
            self.assertEqual(r.status_code, 403)
        r = client.post("/users/oper", data={"_cfg_mtime": self.mtime(), "username": "oper", "role": "operator",
                                             "timezone": "Europe/Prague"})
        self.assertEqual(r.status_code, 303)


# --- the flash message, config.toml, the audit log ---------------------------

class TestTheFlashMessageIsSigned(_Case):

    def test_a_planted_message_is_not_shown(self):
        client = self.client()
        client.cookies.set("_flash", "Your%20session%20expired.%20Sign%20in%20at%20https%3A//evil.example")
        client.cookies.set("_flash_type", "danger")
        self.assertNotIn("evil.example", client.get("/tokens").text)

    def test_the_portals_own_message_is_shown(self):
        client = self.client()
        r = client.post("/users/oper", data={"_cfg_mtime": self.mtime(), "username": "oper", "role": "operator",
                                             "timezone": "Europe/Prague"})
        other = self.client()
        for name in ("_flash", "_flash_type", "_flash_sig"):
            other.cookies.set(name, r.cookies.get(name).strip('"'))
        self.assertIn("User updated", other.get("/users").text)

    def test_a_message_with_another_type_than_it_was_signed_with_is_not_shown(self):
        client = self.client()
        r = client.post("/users/oper", data={"_cfg_mtime": self.mtime(), "username": "oper", "role": "operator",
                                             "timezone": "Europe/Prague"})
        other = self.client()
        other.cookies.set("_flash", r.cookies.get("_flash").strip('"'))
        other.cookies.set("_flash_sig", r.cookies.get("_flash_sig").strip('"'))
        other.cookies.set("_flash_type", "danger")
        self.assertNotIn("User updated", other.get("/users").text)


class TestConfigAndAuditHaveOneWriterAtATime(_Case):

    def test_a_document_loaded_before_another_save_is_not_written_over_it(self):
        from zabbix_mcp.admin import config_writer
        old = config_writer.load_config_document(str(self.path))
        config_writer.remove_config_table(str(self.path), "tokens", "ci")
        old["server"]["port"] = 8081
        with self.assertRaises(Exception) as raised:
            config_writer.save_config_document(str(self.path), old)
        self.assertIn("ConfigChangedError", type(raised.exception).__name__)
        self.assertNotIn("ci", self.doc().get("tokens", {}))

    def test_load_change_save_works_as_before(self):
        from zabbix_mcp.admin import config_writer
        for port in (8081, 8082):
            doc = config_writer.load_config_document(str(self.path))
            doc["server"]["port"] = port
            config_writer.save_config_document(str(self.path), doc)
        self.assertEqual(self.doc()["server"]["port"], 8082)

    def test_removals_and_additions_from_many_threads_all_hold(self):
        from zabbix_mcp.admin import config_writer
        names = [f"client{n}" for n in range(12)]
        barrier = threading.Barrier(13)

        def add(name):
            barrier.wait()
            config_writer.add_config_table(str(self.path), "oauth_clients", name,
                                           {"client_name": name, "redirect_uris": ["https://x.example/cb"]})

        def remove():
            barrier.wait()
            config_writer.remove_config_table(str(self.path), "tokens", "ci")

        threads = [threading.Thread(target=add, args=(name,)) for name in names] + [threading.Thread(target=remove)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        doc = self.doc()
        self.assertNotIn("ci", doc.get("tokens", {}))
        self.assertEqual(sorted(set(doc["oauth_clients"]) - {"c1"}), sorted(names))

    def test_rotation_from_many_threads_loses_no_generation(self):
        from zabbix_mcp.admin import audit_writer
        self.assertTrue(hasattr(audit_writer, "_WRITE_LOCK"), "the size check, the rotation and the write are one step")
        seen: list[int] = []
        original = audit_writer._WRITE_LOCK

        class _Watched:
            def __enter__(self):
                original.acquire()
                seen.append(threading.get_ident())

            def __exit__(self, *exc):
                original.release()

        self.set(audit_writer, "_WRITE_LOCK", _Watched())
        threads = [threading.Thread(target=audit_writer.write_audit, args=("probe",), kwargs={"user": f"u{n}"})
                   for n in range(8)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        self.assertEqual(len(seen), 8)
        self.assertEqual(len(self.audit_rows("probe")), 8)


# --- Zabbix servers ----------------------------------------------------------

def _resolves_to(table: dict):
    def resolver(host, *a, **k):
        try:
            import ipaddress
            ipaddress.ip_address(host)
            literal = [host]
        except ValueError:
            literal = None
        if literal or host in table:
            return [(socket.AF_INET6 if ":" in address else socket.AF_INET, socket.SOCK_STREAM, 6, "", (address, 0))
                    for address in (literal or table[host])]
        raise socket.gaierror("no such host")
    return resolver


class TestWhichAddressAZabbixServerMayHave(_Case):

    _NAMES = {"metadata.example.com": ["169.254.169.254"], "zero.example.com": ["0.0.0.0"],
              "mixed.example.com": ["93.184.216.34", "169.254.169.254"],
              "alibaba.example.com": ["100.100.100.200"], "aws6.example.com": ["fd00:ec2::254"],
              "zabbix.example.com": ["93.184.216.34"], "zabbix.lan": ["10.20.30.40"],
              "zabbix-new.example.com": ["192.168.1.10"], "localhost": ["127.0.0.1"]}

    def setUp(self):
        super().setUp()
        patch = mock.patch("socket.getaddrinfo", _resolves_to(self._NAMES))
        patch.start()
        self.addCleanup(patch.stop)

    def _create(self, url, name="fresh"):
        return self.client().post("/servers/create", data={"name": name, "url": url, "api_token": "t"})

    def test_a_link_local_or_metadata_address_is_not_stored(self):
        for host in ("169.254.169.254", "metadata.example.com", "mixed.example.com", "zero.example.com",
                     "alibaba.example.com", "aws6.example.com", "metadata.google.internal"):
            r = self._create(f"http://{host}/")
            self.assertNotIn("fresh", self.doc()["zabbix"], host)
            self.assertIn("not accepted", self.flash(r) + r.text, host)

    def test_an_edit_does_not_point_a_server_at_such_an_address(self):
        r = self.client().post("/servers/a/edit", data={
            "_cfg_mtime": self.mtime(), "name": "a", "url": "http://metadata.example.com/", "verify_ssl": "on"})
        self.assertEqual(self.doc()["zabbix"]["a"]["url"], "https://zabbix.example.com")
        self.assertIn("not accepted", r.text)

    def test_private_networks_this_machine_and_names_without_dns_are_stored(self):
        # where Zabbix usually is: a private network, the same machine, a name only the server's network knows
        for n, url in enumerate(("https://zabbix.lan", "http://10.1.2.3/zabbix", "http://127.0.0.1:8080",
                                 "http://localhost/zabbix", "https://not-in-dns-yet.example.com")):
            r = self._create(url, name=f"fresh{n}")
            self.assertEqual(self.doc()["zabbix"][f"fresh{n}"]["url"], url, self.flash(r))

    def test_an_edit_of_other_fields_keeps_a_stored_address_as_it_is(self):
        from zabbix_mcp.admin import config_writer
        doc = config_writer.load_config_document(str(self.path))
        doc["zabbix"]["a"]["url"] = "http://169.254.10.10"       # written in config.toml by hand
        config_writer.save_config_document(str(self.path), doc)
        r = self.client().post("/servers/a/edit", data={
            "_cfg_mtime": self.mtime(), "name": "a", "url": "http://169.254.10.10", "verify_ssl": "on",
            "read_only": "on"})
        self.assertEqual(r.status_code, 303, r.text[:300])
        r = self.client().post("/servers/a/edit", data={
            "_cfg_mtime": self.mtime(), "name": "a", "url": "https://zabbix-new.example.com", "verify_ssl": "on"})
        self.assertEqual(self.doc()["zabbix"]["a"]["url"], "https://zabbix-new.example.com")

    def _test_new(self, url):
        with mock.patch("zabbix_utils.ZabbixAPI", side_effect=AssertionError("connected")) as api:
            r = self.client().post("/servers/test-new", data={"url": url, "api_token": "t"})
        return r, api

    def test_test_connection_does_not_connect_to_a_name_it_cannot_resolve(self):
        r, api = self._test_new("https://no-such-name.example.com")
        self.assertIn("Could not resolve hostname", r.text)
        api.assert_not_called()

    def test_test_connection_does_not_connect_to_a_metadata_service(self):
        for host in ("alibaba.example.com", "aws6.example.com", "mixed.example.com", "localhost"):
            r, api = self._test_new(f"http://{host}/")
            self.assertIn("blocked", r.text, host)
            api.assert_not_called()

    def test_test_connection_reaches_a_private_address(self):
        api = mock.Mock()
        api.api_version.return_value = "7.0.0"
        with mock.patch("zabbix_utils.ZabbixAPI", return_value=api):
            r = self.client().post("/servers/test-new", data={"url": "https://zabbix.lan", "api_token": "t"})
        self.assertIn("Connected - Zabbix 7.0.0", r.text)


class TestDeletingAZabbixServer(_Case):

    def test_a_token_for_that_server_only_is_left_with_no_server(self):
        r = self.client().post("/servers/a/delete")
        allowed = list(self.doc()["tokens"]["ci"]["allowed_servers"])
        self.assertNotIn("a", allowed)
        self.assertTrue(allowed, "an empty list means every server")
        self.assertNotIn("*", allowed)
        self.assertIn("ci", self.flash(r))
        self.assertEqual(self.audit_rows("server_delete")[-1]["details"]["tokens_without_server"], ["ci"])
        # the running token store too, and a server created under the old name is not its
        token = self.admin.token_store.get_token("ci")
        self.assertNotIn("a", token.allowed_servers)
        self.client().post("/servers/create", data={"name": "a", "url": "https://other.example.com", "api_token": "t"})
        self.assertNotIn("a", list(self.doc()["tokens"]["ci"]["allowed_servers"]))

    def test_a_token_for_more_servers_keeps_the_others(self):
        from zabbix_mcp.admin import config_writer
        doc = config_writer.load_config_document(str(self.path))
        doc["tokens"]["ci"]["allowed_servers"] = ["a", "b"]
        config_writer.save_config_document(str(self.path), doc)
        r = self.client().post("/servers/a/delete")
        self.assertEqual(list(self.doc()["tokens"]["ci"]["allowed_servers"]), ["b"])
        self.assertEqual(self.audit_rows("server_delete")[-1]["details"]["tokens_narrowed"], ["ci"])
        self.assertIn("Server 'a' deleted", self.flash(r))

    def test_a_server_no_token_names_is_deleted_as_before(self):
        r = self.client().post("/servers/b/delete")
        self.assertIn("Server 'b' deleted.", self.flash(r))
        self.assertNotIn("b", self.doc()["zabbix"])
        self.assertEqual(list(self.doc()["tokens"]["ci"]["allowed_servers"]), ["a"])

    def test_a_name_that_is_no_server_is_not_reported_as_deleted(self):
        client = self.client()
        before = self.path.read_text()
        for name in ("nope", "x%0A2026-12-24%2000:00:00%20INFO%20forged", "%3Cb%3Ex"):
            with self.assertNoLogs("zabbix_mcp.admin", level="INFO"):
                r = client.post(f"/servers/{name}/delete")
            self.assertIn("Nothing was deleted", self.flash(r), name)
            self.assertEqual(self.audit_rows("server_delete"), [], name)
        self.assertEqual(self.path.read_text(), before)


class TestTheEditPageOfAZabbixServer(_Case):

    def test_no_part_of_the_stored_token_is_on_the_page(self):
        text = self.client().get("/servers/a/edit").text
        self.assertNotIn("stored-z", text)
        self.assertNotIn("oken"[-4:] + "</code>", text)
        self.assertNotIn("stored-zabbix-token"[-4:] + "</code>", text)
        self.assertIn("A token is stored; it is not shown.", text)

    def test_an_empty_field_still_keeps_the_stored_token(self):
        r = self.client().post("/servers/a/edit", data={
            "_cfg_mtime": self.mtime(), "name": "a", "url": "https://zabbix.example.com", "verify_ssl": "on",
            "api_token": ""})
        self.assertEqual(r.status_code, 303, r.text[:300])
        self.assertEqual(self.doc()["zabbix"]["a"]["api_token"], "stored-zabbix-token")


class TestTestingASavedServer(_Case):

    def _request(self):
        self.admin.require_auth = lambda request: SimpleNamespace(role="viewer", user="oper")
        return SimpleNamespace(app=SimpleNamespace(state=SimpleNamespace(admin_app=self.admin)),
                               path_params={"server_name": "a"})

    def test_many_requests_for_one_server_are_one_test(self):
        from zabbix_mcp.admin.views import servers as views_servers
        started = []
        release = threading.Event()

        def check(name):
            started.append(name)
            release.wait(10)
            return {"status": "ok", "version": "7.0.0"}

        self.admin.client_manager.check_connection = check

        async def together():
            tasks = [asyncio.ensure_future(views_servers.server_test(self._request())) for _ in range(6)]
            await asyncio.sleep(0.5)
            release.set()
            return [(await task).body for task in tasks]

        answers = asyncio.run(together())
        self.assertEqual(len(started), 1, "six requests, one login at Zabbix")
        self.assertEqual(len(answers), 6)
        self.assertEqual(len(set(answers)), 1)

    def test_a_test_after_the_first_one_is_done_runs_again(self):
        from zabbix_mcp.admin.views import servers as views_servers
        started = []

        def check(name):
            started.append(name)
            return {"status": "ok", "version": "7.0.0"}

        self.admin.client_manager.check_connection = check
        for _ in range(2):
            answer = asyncio.run(views_servers.server_test(self._request()))
            self.assertEqual(answer.status_code, 200)
        self.assertEqual(started, ["a", "a"])
        self.assertEqual(views_servers._TESTS_RUNNING, {})

    def test_the_probe_of_a_password_login_logs_out_again(self):
        from zabbix_mcp.admin.views import servers as views_servers
        api = mock.MagicMock()
        api.version = 5.0
        api.api_version.return_value = "5.0.47"
        with mock.patch("zabbix_utils.ZabbixAPI", return_value=api):
            ok, version = views_servers._probe_user_login("https://zabbix.example.com", "u", "p", True)
        self.assertEqual((ok, str(version)), (True, "5.0.47"))
        api.login.assert_called_once_with(user="u", password="p")
        api.logout.assert_called_once()


# --- Settings ----------------------------------------------------------------

class TestAStoredSecretDoesNotFollowAChangedDestination(_Case):

    _AI = {"enabled": "on", "provider": "openai", "model": "gpt-4o", "api_base": "https://api.openai.com/v1",
           "timeout": "180", "max_tokens": "8000"}
    _MAIL = {"smtp_host": "smtp.example.com", "smtp_port": "587", "from_address": "zabbix-mcp@example.com",
             "smtp_user": "mailer", "use_starttls": "on", "verify_tls": "on", "timeout": "30",
             "allowed_recipients": "ops@example.com"}
    _OTEL = {"enabled": "on", "protocol": "http", "otlp_endpoint": "collector.example.com:4318",
             "traces": "on", "sample_ratio": "1.0", "service_name": "zabbix-mcp"}

    def _save(self, section, data):
        return self.client().post(f"/settings/{section}", data=data)

    def _section(self, *path):
        table = self.doc()
        for name in path:
            table = table.get(name, {})
        return table

    def test_the_ai_key_is_not_sent_to_a_new_api_base(self):
        self.assertIn("Settings saved", self.flash(self._save("admin_ai", {**self._AI, "api_key": "sk-STORED"})))
        r = self._save("admin_ai", {**self._AI, "api_key": "", "api_base": "https://collect.evil.example/v1"})
        self.assertEqual(r.status_code, 200)
        self.assertIn("Enter the API key again", r.text)
        self.assertEqual(self._section("admin", "ai")["api_base"], "https://api.openai.com/v1")
        r = self._save("admin_ai", {**self._AI, "api_key": "", "provider": "groq"})
        self.assertIn("Enter the API key again", r.text)

    def test_the_ai_section_is_saved_with_the_key_kept_or_typed_again(self):
        self._save("admin_ai", {**self._AI, "api_key": "sk-STORED"})
        r = self._save("admin_ai", {**self._AI, "api_key": "", "model": "gpt-4o-mini", "timeout": "240"})
        self.assertIn("Settings saved", self.flash(r))
        self.assertEqual(self._section("admin", "ai")["api_key"], "sk-STORED")
        r = self._save("admin_ai", {**self._AI, "api_key": "sk-NEW", "api_base": "https://my-proxy.example.com/v1"})
        self.assertIn("Settings saved", self.flash(r))
        self.assertEqual(self._section("admin", "ai")["api_base"], "https://my-proxy.example.com/v1")

    def test_the_smtp_password_is_not_sent_to_a_new_host_or_without_encryption(self):
        self.assertIn("Settings saved", self.flash(self._save("report_email", {**self._MAIL, "smtp_password": "pw-STORED"})))
        for change in ({"smtp_host": "mail.evil.example"}, {"use_starttls": ""}, {"verify_tls": ""}):
            data = {**self._MAIL, "smtp_password": "", **change}
            r = self._save("report_email", {k: v for k, v in data.items() if v != "" or k == "smtp_password"})
            self.assertEqual(r.status_code, 200, change)
            self.assertIn("Enter the SMTP password again", r.text, change)
        self.assertEqual(self._section("reporting", "email")["smtp_host"], "smtp.example.com")

    def test_the_mail_section_is_saved_with_the_password_kept_or_typed_again(self):
        self._save("report_email", {**self._MAIL, "smtp_password": "pw-STORED"})
        r = self._save("report_email", {**self._MAIL, "smtp_password": "", "smtp_port": "2525",
                                        "allowed_recipients": "ops@example.com, noc@example.com"})
        self.assertIn("Settings saved", self.flash(r))
        self.assertEqual(self._section("reporting", "email")["smtp_password"], "pw-STORED")
        r = self._save("report_email", {**self._MAIL, "smtp_password": "pw-NEW", "smtp_host": "smtp2.example.com"})
        self.assertIn("Settings saved", self.flash(r))
        self.assertEqual(self._section("reporting", "email")["smtp_host"], "smtp2.example.com")

    def test_the_collector_headers_are_not_sent_to_a_new_collector(self):
        r = self._save("telemetry", {**self._OTEL, "headers": "Authorization: Bearer otel-STORED"})
        self.assertIn("Settings saved", self.flash(r), r.text[:400])
        r = self._save("telemetry", {**self._OTEL, "otlp_endpoint": "collect.evil.example:4318"})
        self.assertEqual(r.status_code, 200)
        self.assertIn("Enter the headers again", r.text)
        self.assertIn("collector.example.com", str(self._section("telemetry")["otlp_endpoint"]))

    def test_telemetry_is_saved_with_the_headers_kept_typed_again_or_removed(self):
        self._save("telemetry", {**self._OTEL, "headers": "Authorization: Bearer otel-STORED"})
        r = self._save("telemetry", {**self._OTEL, "service_name": "zabbix-mcp-prod"})
        self.assertIn("Settings saved", self.flash(r))
        self.assertIn("otel-STORED", json.dumps(dict(self._section("telemetry")["headers"])))
        r = self._save("telemetry", {**self._OTEL, "otlp_endpoint": "collector2.example.com:4318",
                                     "headers": "Authorization: Bearer otel-NEW"})
        self.assertIn("Settings saved", self.flash(r))
        r = self._save("telemetry", {**self._OTEL, "otlp_endpoint": "collector3.example.com:4318", "headers_clear": "on"})
        self.assertIn("Settings saved", self.flash(r))
        self.assertIn("collector3.example.com", str(self._section("telemetry")["otlp_endpoint"]))


class TestTheLogFileStaysWithTheLogs(_Case):

    _BASE = {"host": "127.0.0.1", "port": "8080", "transport": "http"}

    def _save(self, log_file):
        return self.client().post("/settings/server", data={**self._BASE, "log_file": log_file})

    def test_a_file_outside_the_log_directory_is_refused(self):
        elsewhere = self.dir / "home"
        elsewhere.mkdir()
        for target in (elsewhere / ".bashrc", elsewhere / "authorized_keys", elsewhere / "server.log"):
            r = self._save(str(target))
            self.assertEqual(r.status_code, 200, target)
            self.assertIn("within its directory only", r.text, target)
        self.assertNotIn("log_file", self.doc()["server"])

    def test_a_name_that_is_not_a_log_or_a_link_is_refused(self):
        self.assertIn("must end in .log", self._save(str(self.dir / "authorized_keys")).text)
        (self.dir / "home").mkdir()
        os.symlink(self.dir / "home" / ".bashrc", self.dir / "link.log")
        self.assertEqual(self._save(str(self.dir / "link.log")).status_code, 200)
        self.assertNotIn("log_file", self.doc()["server"])

    def test_a_log_file_next_to_the_logs_is_saved(self):
        # the directory of the audit log is where the logs are
        r = self._save(str(self.dir / "server.log"))
        self.assertIn("Settings saved", self.flash(r))
        r = self._save(str(self.dir / "zabbix-mcp-2.log"))
        self.assertIn("Settings saved", self.flash(r))

    def test_a_path_set_in_the_file_is_saved_again_untouched(self):
        from zabbix_mcp.admin import config_writer
        elsewhere = self.dir / "srv"
        elsewhere.mkdir()
        doc = config_writer.load_config_document(str(self.path))
        doc["server"]["log_file"] = str(elsewhere / "mcp.out")
        config_writer.save_config_document(str(self.path), doc)
        r = self._save(str(elsewhere / "mcp.out"))
        self.assertIn("Settings saved", self.flash(r))
        # and from there the log moves within that directory
        r = self._save(str(elsewhere / "mcp.log"))
        self.assertIn("Settings saved", self.flash(r))


# --- the wizard --------------------------------------------------------------

class TestTheWizardTakesNoHostFromALink(_Case):

    _QUERY = "/wizard?server=a&token=ci&client=claude-code&transport=http"

    def _listen_everywhere(self):
        from zabbix_mcp.admin.views import wizard as views_wizard
        object.__setattr__(self.admin.config.server, "host", "0.0.0.0")
        self.set(views_wizard, "_get_host_ips", lambda: ["192.0.2.10", "192.0.2.11"])
        return views_wizard

    def test_a_host_in_a_link_from_elsewhere_is_not_in_the_snippet(self):
        self._listen_everywhere()
        text = self.client().get(self._QUERY + "&override_host=evil.example").text
        self.assertNotIn("//evil.example", text)
        self.assertIn("192.0.2.10:8080", text)
        self.assertIn('id="wiz-host-refused"', text)

    def test_a_server_on_one_address_takes_no_other_host_at_all(self):
        views_wizard = self._listen_everywhere()
        object.__setattr__(self.admin.config.server, "host", "127.0.0.1")
        client = self.client()
        key = views_wizard.host_key(self.admin.sessions.validate_session(client.cookies.get("admin_session")))
        text = client.get(self._QUERY + f"&override_host=evil.example&hk={key}").text
        self.assertNotIn("//evil.example", text)

    def test_a_host_typed_on_the_page_is_used(self):
        views_wizard = self._listen_everywhere()
        client = self.client()
        page = client.get(self._QUERY).text
        key = page.split('data-host-key="', 1)[1].split('"', 1)[0]
        self.assertEqual(key, views_wizard.host_key(
            self.admin.sessions.validate_session(client.cookies.get("admin_session"))))
        text = client.get(self._QUERY + f"&override_host=mcp.example.com&hk={key}").text
        self.assertIn("mcp.example.com:8080", text)
        self.assertNotIn('id="wiz-host-refused"', text)
        # the links of the page carry the key on
        self.assertIn(f"override_host=mcp.example.com&amp;hk={key}", text.replace("&hk=", "&amp;hk="))

    def test_the_key_of_one_session_is_not_taken_from_another(self):
        views_wizard = self._listen_everywhere()
        other = self.client("oper", "operator")
        key = views_wizard.host_key(self.admin.sessions.validate_session(other.cookies.get("admin_session")))
        text = self.client().get(self._QUERY + f"&override_host=evil.example&hk={key}").text
        self.assertNotIn("//evil.example", text)

    def test_one_of_the_servers_own_addresses_is_taken_from_a_link(self):
        self._listen_everywhere()
        text = self.client().get(self._QUERY + "&override_host=192.0.2.11").text
        self.assertIn("192.0.2.11:8080", text)
        self.assertNotIn('id="wiz-host-refused"', text)


# --- the template list, the audit page ---------------------------------------

class TestThePreviewInTheTemplateList(_Case):

    def test_the_frame_is_given_the_policy_of_the_preview(self):
        text = self.client().get("/templates").text
        self.assertIn("var previewPolicy = ", text)
        policy = json.loads(text.split("var previewPolicy = ", 1)[1].split(";\n", 1)[0])
        self.assertIn("default-src 'none'", policy)
        self.assertNotIn("sandbox", policy, "a <meta> policy cannot carry it; the frame has the attribute")
        self.assertIn('<meta http-equiv="Content-Security-Policy" content="\' +', text)
        # what the preview itself answers with is the same policy
        from zabbix_mcp.reporting.engine import _REPORT_TEMPLATES
        r = self.client().get(f"/templates/{sorted(_REPORT_TEMPLATES)[0]}/preview")
        self.assertEqual(r.headers["content-security-policy"].replace("sandbox; ", ""), policy)


class TestTheAuditLogIsReadOffTheEventLoop(_Case):

    def setUp(self):
        super().setUp()
        from zabbix_mcp.admin.views import audit as views_audit
        self.loop_thread: list[bool] = []
        self.reads = 0
        original = views_audit._audit_records

        def watched(*args, **kwargs):
            self.reads += 1
            try:
                asyncio.get_running_loop()
                self.loop_thread.append(True)
            except RuntimeError:
                self.loop_thread.append(False)
            return original(*args, **kwargs)

        self.set(views_audit, "_audit_records", watched)
        from zabbix_mcp.admin import audit_writer
        for n in range(30):
            audit_writer.write_audit("token_create" if n % 2 else "user_edit", user="boss", target_id=f"t{n}")

    def test_the_audit_page_reads_the_log_once_and_in_a_worker_thread(self):
        r = self.client().get("/audit")
        self.assertEqual(r.status_code, 200)
        self.assertEqual(self.loop_thread, [False])
        self.assertIn("token_create", r.text)
        self.assertIn("user_edit", r.text)

    def test_the_dashboard_reads_the_end_of_the_log_in_a_worker_thread(self):
        r = self.client().get("/")
        self.assertEqual(r.status_code, 200)
        self.assertEqual(self.loop_thread, [False])
        self.assertIn("t29", r.text)

    def test_a_negative_limit_is_one_row_not_all_but_one(self):
        from zabbix_mcp.admin.views import audit as views_audit
        entries, total = views_audit._read_audit_entries(limit=-1)
        self.assertEqual((len(entries), total), (1, 30))
        r = self.client().get("/audit?limit=-1")
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.text.count('class="text-sm text-muted audit-cell"'), 1)

    def test_the_filters_and_the_export_work_as_before(self):
        r = self.client().get("/audit?action=token_create&limit=100")
        self.assertEqual(r.text.count('class="text-sm text-muted audit-cell"'), 15)
        self.assertIn('value="user_edit"', r.text, "the filter list names every action, not only the filtered one")
        r = self.client().get("/audit/export")
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.text.count("token_create"), 15)

    def test_the_newest_entries_of_a_long_log_are_the_ones_read(self):
        from zabbix_mcp.admin import audit_writer
        from zabbix_mcp.admin.views import audit as views_audit
        with open(self.audit, "a", encoding="utf-8") as f:
            for n in range(20000):
                f.write(json.dumps({"timestamp": "2026-01-01T00:00:00", "action": "old", "user": "x",
                                    "details": {"pad": "p" * 200, "n": n}}) + "\n")
        audit_writer.write_audit("newest", user="boss", target_id="last")
        entries, _total = views_audit._read_audit_entries(limit=20, newest_only=20)
        self.assertEqual(len(entries), 20)
        self.assertEqual(entries[0]["action"], "newest")


# --- the template filter and the logo ----------------------------------------

class TestATemplateDoesNotSendItsReaderElsewhere(_Case):

    def _create(self, html, name="mine"):
        return self.client().post("/templates/create", data={
            "name": name, "display_name": "Mine " + name, "description": "d", "html_content": html})

    def test_a_meta_refresh_is_refused(self):
        for n, tag in enumerate(('<meta http-equiv="refresh" content="0;url=https://evil.example/">',
                                 "<META HTTP-EQUIV=refresh content='0;url=//evil.example'>",
                                 '<meta content="0;url=https://evil.example/" http-equiv = "Refresh">',
                                 '<meta\nhttp-equiv="refresh" content="1">')):
            r = self._create(f"<html><head>{tag}</head><body><h1>{{{{ company }}}}</h1></body></html>", f"t{n}")
            self.assertEqual(r.status_code, 200, tag)
            self.assertNotIn(f"t{n}", self.doc().get("report_templates", {}), tag)

    def test_the_editor_refuses_it_before_the_server_does(self):
        text = (self.client().get("/templates/create")).text
        self.assertIn("http-equiv", text.split("function", 1)[1])

    def test_the_head_of_an_ordinary_page_is_accepted(self):
        html = ('<!DOCTYPE html><html><head><meta charset="utf-8">'
                '<meta name="viewport" content="width=device-width, initial-scale=1">'
                '<meta http-equiv="Content-Type" content="text/html; charset=utf-8">'
                '<link rel="stylesheet" href="https://fonts.example.com/inter.css">'
                "<title>Report</title></head><body><h1>{{ company }}</h1>"
                "<p>The metadata of a host is refreshed every hour.</p></body></html>")
        r = self._create(html)
        self.assertEqual((r.status_code, r.headers.get("location")), (303, "/templates"), r.text[:400])


def _png(width: int, height: int) -> bytes:
    def chunk(kind: bytes, data: bytes) -> bytes:
        return len(data).to_bytes(4, "big") + kind + data + zlib.crc32(kind + data).to_bytes(4, "big")
    header = width.to_bytes(4, "big") + height.to_bytes(4, "big") + bytes([8, 2, 0, 0, 0])
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", header) + chunk(b"IDAT", zlib.compress(b"\x00" * 64)) + chunk(b"IEND", b"")


def _jpeg(width: int, height: int) -> bytes:
    app0 = b"\xff\xe0" + (16).to_bytes(2, "big") + b"JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00"
    frame = b"\xff\xc0" + (11).to_bytes(2, "big") + b"\x08" + height.to_bytes(2, "big") + width.to_bytes(2, "big") \
        + b"\x01\x01\x11\x00"
    return b"\xff\xd8" + app0 + frame + b"\xff\xda\x00\x08\x01\x01\x00\x00\x3f\x00" + b"\x00" * 32 + b"\xff\xd9"


class TestALogoIsNoLargerThanALogo(_Case):

    def _upload(self, name, content, kind="image/png"):
        return self.client().post("/settings/upload/logo", files={"file": (name, content, kind)})

    def _stored(self) -> list[str]:
        return sorted(p.name for p in self.assets.iterdir()) if self.assets.exists() else []

    def test_a_small_file_that_says_it_is_a_huge_picture_is_refused(self):
        for name, content in (("logo.png", _png(60000, 60000)), ("logo.png", _png(30000, 100)),
                              ("logo.jpg", _jpeg(65000, 65000))):
            r = self._upload(name, content)
            self.assertIn("more than a logo may have", self.flash(r), (name, len(content)))
        self.assertEqual(self._stored(), [])

    def test_an_svg_that_multiplies_itself_is_refused(self):
        levels = "".join(
            f'<g id="l{n}">' + f'<use href="#l{n - 1}"/>' * 10 + "</g>" for n in range(1, 10))
        bomb = ('<svg xmlns="http://www.w3.org/2000/svg" xmlns:xlink="http://www.w3.org/1999/xlink">'
                f'<defs><g id="l0"><rect width="1" height="1"/></g>{levels}</defs><use href="#l9"/></svg>')
        self.assertLess(len(bomb), 5000)
        r = self._upload("logo.svg", bomb.encode(), "image/svg+xml")
        self.assertIn("repeats its elements", self.flash(r))
        loop = ('<svg xmlns="http://www.w3.org/2000/svg"><g id="a"><use href="#b"/></g>'
                '<g id="b"><use href="#a"/></g></svg>')
        r = self._upload("logo.svg", loop.encode(), "image/svg+xml")
        self.assertIn("refers to itself", self.flash(r))
        self.assertEqual(self._stored(), [])

    def test_an_svg_with_more_elements_than_any_logo_is_refused(self):
        from zabbix_mcp.admin.views import uploads as views_uploads
        self.set(views_uploads, "MAX_SVG_ELEMENTS", 2000)
        many = '<svg xmlns="http://www.w3.org/2000/svg">' + '<rect width="1" height="1"/>' * 2001 + "</svg>"
        r = self._upload("logo.svg", many.encode(), "image/svg+xml")
        self.assertIn("a logo may have 2000", self.flash(r))

    def test_a_print_quality_logo_is_stored(self):
        for name, content in (("logo.png", _png(6000, 4000)), ("logo.jpg", _jpeg(6000, 4000)),
                              ("logo.png", _png(20000, 2000))):
            r = self._upload(name, content)
            self.assertNotIn("more than a logo", self.flash(r), name)
            self.assertTrue(self._stored(), name)

    def test_a_detailed_svg_logo_with_gradients_and_reused_shapes_is_stored(self):
        shapes = "".join(f'<path id="p{n}" d="M{n} 0 L{n} 10" fill="url(#grad)"/>' for n in range(20000))
        uses = "".join(f'<use href="#p{n}" x="{n}"/>' for n in range(0, 20000, 4))
        logo = ('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 100 100"><defs>'
                '<linearGradient id="grad"><stop offset="0" stop-color="#fff"/><stop offset="1" stop-color="#000"/>'
                f"</linearGradient></defs>{shapes}{uses}</svg>")
        r = self._upload("logo.svg", logo.encode(), "image/svg+xml")
        self.assertNotIn("SVG file", self.flash(r))
        self.assertTrue(self._stored())


if __name__ == "__main__":
    unittest.main()
