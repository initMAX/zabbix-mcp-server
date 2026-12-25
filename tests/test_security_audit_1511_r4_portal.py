#
# Zabbix MCP Server
# Copyright (C) 2026 initMAX s.r.o.
# Licensed under the GNU Affero General Public License v3.
# See LICENSE for details.
#

"""Portal, installers, release workflow and recovery script: fourth round
before v1.51.1.

What must hold, each time with the ordinary use next to it that has to keep
working:

- a key somebody brings for a provider goes to that provider, not to the
  address the server has configured for another one;
- a request body is counted while a handler reads it and is not held before
  the session is looked at; without a session only a sign-in form is read;
- config.toml is never cut short by a save that failed: a full disk fails
  the save, a file that cannot be replaced is written in place and put back
  when that fails; what a form writes into the file has a length, and an
  upload does not leave the logo before it behind;
- a save does not write back what somebody changed in the file meanwhile;
- the certbot hook acts on the certificate request-tls was run for and on
  no other; root's installer does not copy, chown or write through a link in
  a directory the service account owns; text of config.toml does not act on
  root's terminal; an install without a token says so;
- the release jobs publish the commit whose version was checked;
- the recovery script has a budget for a whole run and prints what Zabbix
  sent as text;
- smaller things of the portal: a cookie with a sign outside ASCII, the
  password check and the wizard's address lookup off the event loop, the
  "Check Now" button, a share of the template renders for each user, the
  policy of the editor's preview, the name of a refused upload in the audit
  log, a template kept among the built-in ones.

The portal is driven in process through the whole middleware chain. The
shell functions are taken out of the scripts and run in bash on a temporary
directory with stand-ins for chown, chgrp, systemctl and date; nothing is
installed, started or changed on this machine.
"""

from __future__ import annotations

import asyncio
import contextlib
import errno
import io
import os
import re
import socket
import stat
import shutil
import subprocess
import sys
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

sys.path.insert(0, os.path.dirname(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

import test_restore_trigger_macros as trm  # noqa: E402
import test_security_audit_1511_r2_deploy as r2d  # noqa: E402
import test_security_audit_1511_r2_portal as r2p  # noqa: E402

REPO = r2d.REPO
INSTALL_SH = r2d.INSTALL_SH
INSTALL_USER_SH = r2d.INSTALL_USER_SH
PUBLISH_YML = r2d.PUBLISH_YML
r = r2d.r
_PASSWORD = "Portal-forms-147!"
ESC = "\x1b"


class _Portal(r2p._Case):
    """The portal of the second round's tests: users boss (admin) and oper
    (operator), templates and logos inside the test's own directory."""

    def raw(self, method: str, path: str, chunks: list[bytes], *, headers: dict | None = None,
            app=None) -> tuple[int, int, bytes]:
        """One request handed to the application chunk by chunk, with no
        Content-Length: the status, how many chunks were asked for, the body."""
        queue = [{"type": "http.request", "body": chunk, "more_body": index < len(chunks) - 1}
                 for index, chunk in enumerate(chunks)] or [{"type": "http.request", "body": b"", "more_body": False}]
        asked: list[int] = []
        sent: list[dict] = []

        async def receive():
            if queue:
                asked.append(1)
                return queue.pop(0)
            return {"type": "http.disconnect"}

        async def send(message):
            sent.append(message)

        raw_headers = [(b"host", b"testserver")] + [
            (name.lower().encode(), value.encode()) for name, value in (headers or {}).items()]
        scope = {"type": "http", "asgi": {"version": "3.0"}, "http_version": "1.1", "method": method,
                 "path": path, "raw_path": path.encode(), "query_string": b"", "root_path": "", "scheme": "http",
                 "headers": raw_headers, "client": ("203.0.113.9", 40000), "server": ("testserver", 80)}
        asyncio.run((app or self.admin.app)(scope, receive, send))
        status = next(m["status"] for m in sent if m["type"] == "http.response.start")
        body = b"".join(m.get("body", b"") for m in sent if m["type"] == "http.response.body")
        return status, len(asked), body

    def signed_in(self, user: str = "boss", role: str = "admin") -> dict:
        token = self.admin.sessions.create_session(user, role, "203.0.113.9")
        return {"Cookie": f"admin_session={token}",
                "X-CSRF-Token": self.admin.sessions.validate_session(token).csrf_token}


# --- #2: the key of a caller goes to the provider the caller chose ------------

class TestAKeyOfTheCallerGoesToItsOwnProvider(unittest.TestCase):

    @staticmethod
    def _config(**ai):
        return SimpleNamespace(admin_ai=SimpleNamespace(**{
            "enabled": True, "provider": "openai", "api_key": "sk-server", "model": "",
            "api_base": "http://llm-proxy.internal:4000/v1", "max_tokens": 0, "timeout": 0, **ai}))

    def test_another_provider_is_called_at_its_own_address(self):
        from zabbix_mcp.admin import ai_template
        for provider in ("mistral", "groq"):
            with self.subTest(provider):
                made = ai_template.get_provider(self._config(), override_provider=provider, override_api_key="sk-mine")
                self.assertEqual(made.api_key, "sk-mine")
                self.assertEqual(made.base_url, ai_template.PROVIDER_DEFAULTS[provider][0])
                self.assertNotIn("llm-proxy.internal", made.base_url)

    def test_openai_of_the_caller_does_not_go_to_the_address_of_a_configured_ollama(self):
        from zabbix_mcp.admin import ai_template
        config = self._config(provider="ollama", api_key="", api_base="http://10.0.0.5:11434/v1")
        made = ai_template.get_provider(config, override_provider="openai", override_api_key="sk-mine")
        self.assertEqual(made.base_url, "https://api.openai.com/v1")

    def test_a_provider_without_an_address_of_its_own_is_not_sent_to_the_configured_one(self):
        from zabbix_mcp.admin import ai_template
        # Azure has no default address: the caller has to name the deployment
        made = ai_template.get_provider(self._config(), override_provider="azure-openai", override_api_key="k")
        self.assertEqual(made.base_url, "")

    def test_a_local_provider_of_the_caller_is_still_refused(self):
        from zabbix_mcp.admin import ai_template
        with self.assertRaises(ai_template.AIDisabledError):
            ai_template.get_provider(self._config(), override_provider="ollama")

    def test_the_configured_provider_with_the_callers_key_uses_the_configured_address(self):
        from zabbix_mcp.admin import ai_template
        made = ai_template.get_provider(self._config(), override_provider="openai", override_api_key="sk-mine")
        self.assertEqual((made.api_key, made.base_url), ("sk-mine", "http://llm-proxy.internal:4000/v1"))
        self.assertFalse(made.public_only)

    def test_the_servers_own_key_uses_the_configured_address(self):
        from zabbix_mcp.admin import ai_template
        made = ai_template.get_provider(self._config())
        self.assertEqual((made.api_key, made.base_url), ("sk-server", "http://llm-proxy.internal:4000/v1"))

    def test_an_address_the_caller_names_is_used_for_any_provider(self):
        from zabbix_mcp.admin import ai_template
        public = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))]
        with mock.patch("socket.getaddrinfo", lambda *a, **k: public):
            made = ai_template.get_provider(self._config(), override_provider="mistral", override_api_key="k",
                                            override_api_base="https://ai.example.com/v1")
        self.assertEqual(made.base_url, "https://ai.example.com/v1")
        self.assertTrue(made.public_only)


# --- #8: the body of a request -------------------------------------------------

_CHUNK = b"a" * 16384


class TestABodyIsNotHeldBeforeTheSessionIsKnown(_Portal):

    def test_a_body_sent_without_a_session_is_not_read(self):
        # 3 MB to a page that takes 8 MB from a signed-in user: every chunk used
        # to be held before the handler said "sign in first"
        for path in ("/templates/preview", "/templates/create", "/settings/upload/logo", "/settings/server"):
            with self.subTest(path):
                status, asked, _ = self.raw("POST", path, [_CHUNK] * 60 if path == "/settings/server" else [_CHUNK] * 190)
                self.assertIn(status, (303, 401))
                self.assertLessEqual(asked, 2)

    def test_a_get_with_a_body_is_not_read_either(self):
        status, asked, _ = self.raw("GET", "/templates", [_CHUNK] * 190)
        self.assertEqual(status, 303)
        self.assertLessEqual(asked, 2)

    def test_without_a_session_a_handler_reads_a_sign_in_form_and_no_more(self):
        from zabbix_mcp.admin.app import _BodyLimitMiddleware
        seen = {}

        async def reader(scope, receive, send):
            data = b""
            while True:
                message = await receive()
                data += message.get("body", b"")
                if not message.get("more_body", False):
                    break
            seen["bytes"] = len(data)
            await send({"type": "http.response.start", "status": 200, "headers": []})
            await send({"type": "http.response.body", "body": b"ok"})

        reader.state = SimpleNamespace(admin_app=self.admin)
        limited = _BodyLimitMiddleware(reader)
        status, asked, body = self.raw("POST", "/settings/server", [_CHUNK] * 20, app=limited)
        self.assertEqual((status, body), (413, b"Request body too large"))
        self.assertNotIn("bytes", seen)
        self.assertLessEqual(asked, 6)                      # 64 KiB in chunks of 16 KiB, and the one over
        status, _, _ = self.raw("POST", "/settings/server", [_CHUNK] * 3, app=limited)
        self.assertEqual((status, seen["bytes"]), (200, 3 * len(_CHUNK)))
        # with a session the limit is the one of the route
        status, _, _ = self.raw("POST", "/settings/server", [_CHUNK] * 20, app=limited, headers=self.signed_in())
        self.assertEqual((status, seen["bytes"]), (200, 20 * len(_CHUNK)))

    def test_a_sign_in_form_that_does_not_end_is_stopped_at_its_limit(self):
        status, asked, _ = self.raw("POST", "/login", [_CHUNK] * 190,
                                    headers={"Content-Type": "application/x-www-form-urlencoded"})
        self.assertEqual(status, 413)
        self.assertLessEqual(asked, 6)

    def test_a_signed_in_user_is_stopped_at_the_limit_of_the_page(self):
        headers = {**self.signed_in(), "Content-Type": "application/x-www-form-urlencoded"}
        field = b"f=" + _CHUNK[:-3] + b"&"                  # many fields: one field takes a megabyte at most
        status, asked, body = self.raw("POST", "/templates/preview", [field] * 600, headers=headers)
        self.assertEqual((status, body), (413, b"Request body too large"))
        self.assertLessEqual(asked, 8 * 1024 * 1024 // len(_CHUNK) + 3)
        # a form of the settings pages: a megabyte
        status, asked, _ = self.raw("POST", "/settings/server", [field] * 200, headers=headers)
        self.assertEqual(status, 413)
        self.assertLessEqual(asked, 1024 * 1024 // len(_CHUNK) + 3)

    def test_a_declared_length_over_the_limit_is_refused_before_anything_is_read(self):
        status, asked, _ = self.raw("POST", "/login", [_CHUNK], headers={"Content-Length": str(5 * 1024 * 1024)})
        self.assertEqual((status, asked), (413, 0))

    def test_signing_in_still_works(self):
        r_ = self.anonymous().post("/login", data={"username": "boss", "password": _PASSWORD})
        self.assertEqual(r_.status_code, 303, r_.text[:300])
        self.assertIn("admin_session", r_.cookies)
        wrong = self.anonymous().post("/login", data={"username": "boss", "password": "no"})
        self.assertEqual(wrong.status_code, 401)

    def test_a_large_template_of_a_signed_in_user_is_previewed(self):
        picture = "A" * (900 * 1024)             # one form field takes a megabyte
        r_ = self.client().post("/templates/preview", data={
            "html_content": f'<img src="data:image/png;base64,{picture}"><p>{{{{ 6 * 7 }}}}</p>'})
        self.assertEqual(r_.status_code, 200)
        self.assertIn("<p>42</p>", r_.text)

    def test_a_chunked_form_of_a_signed_in_user_arrives_whole(self):
        headers = {**self.signed_in(), "Content-Type": "application/x-www-form-urlencoded"}
        body = b"html_content=" + b"%3Cp%3Ehello+%7B%7B+1+%2B+1+%7D%7D%3C%2Fp%3E"
        status, _, answer = self.raw("POST", "/templates/preview", [body[:7], body[7:20], body[20:]], headers=headers)
        self.assertEqual(status, 200)
        self.assertIn(b"<p>hello 2</p>", answer)


# --- #9: config.toml is not cut short -----------------------------------------

class TestAFailedSaveLeavesConfigAsItWas(_Portal):

    def _changed(self):
        from zabbix_mcp.admin import config_writer
        doc = config_writer.load_config_document(str(self.path))
        doc["server"]["report_company"] = "ACME " + "x" * 2000
        return config_writer, doc

    def _temp_files(self) -> list[str]:
        return [p.name for p in self.dir.iterdir() if p.name.startswith(".config_")]

    def test_a_full_disk_fails_the_save_and_the_file_is_untouched(self):
        for code in (errno.ENOSPC, errno.EDQUOT, errno.EFBIG, errno.EIO):
            with self.subTest(errno.errorcode[code]):
                config_writer, doc = self._changed()
                before = self.path.read_bytes()
                with mock.patch.object(config_writer.tempfile, "mkstemp", side_effect=OSError(code, os.strerror(code))):
                    with self.assertRaises(OSError) as stopped:
                        config_writer.save_config_document(str(self.path), doc)
                self.assertEqual(stopped.exception.errno, code)
                self.assertEqual(self.path.read_bytes(), before)

    def test_a_full_disk_while_the_temporary_file_is_written_does_the_same(self):
        config_writer, doc = self._changed()
        before = self.path.read_bytes()
        with mock.patch.object(config_writer.os, "fsync", side_effect=OSError(errno.ENOSPC, "No space left on device")):
            with self.assertRaises(OSError):
                config_writer.save_config_document(str(self.path), doc)
        self.assertEqual(self.path.read_bytes(), before)
        self.assertEqual(self._temp_files(), [])

    def test_a_file_that_cannot_be_replaced_is_written_in_place(self):
        # one bind-mounted file (EXDEV, EBUSY), a directory the service may not write to
        for where, code in (("rename", errno.EXDEV), ("rename", errno.EBUSY), ("mkstemp", errno.EACCES),
                            ("mkstemp", errno.EPERM), ("mkstemp", errno.EROFS)):
            with self.subTest(where=where, code=errno.errorcode[code]):
                config_writer, doc = self._changed()
                doc["server"]["report_subtitle"] = errno.errorcode[code]
                target = config_writer.os if where == "rename" else config_writer.tempfile
                with mock.patch.object(target, where, side_effect=OSError(code, os.strerror(code))):
                    config_writer.save_config_document(str(self.path), doc)
                saved = config_writer.load_config_document(str(self.path))
                self.assertEqual(saved["server"]["report_subtitle"], errno.errorcode[code])
                self.assertEqual(self._temp_files(), [])

    def test_a_shorter_document_written_in_place_leaves_no_tail(self):
        from zabbix_mcp.admin import config_writer
        self.path.write_text(self.path.read_text() + "\n# " + "tail " * 2000 + "\n")
        doc = config_writer.load_config_document(str(self.path))
        import tomlkit
        short = tomlkit.parse("\n".join(line for line in tomlkit.dumps(doc).splitlines() if "tail tail" not in line))
        with mock.patch.object(config_writer.os, "rename", side_effect=OSError(errno.EXDEV, "Cross-device link")):
            config_writer.save_config_document(str(self.path), short)
        self.assertNotIn("tail", self.path.read_text())
        config_writer.load_config_document(str(self.path))           # it parses

    def test_a_write_in_place_that_fails_puts_the_previous_content_back(self):
        config_writer, doc = self._changed()
        before = self.path.read_bytes()
        calls = []

        def fsync(fd):
            calls.append(fd)
            if len(calls) == 2:                 # 1: the temporary file, 2: config.toml in place, 3: put back
                raise OSError(errno.ENOSPC, "No space left on device")

        with mock.patch.object(config_writer.os, "rename", side_effect=OSError(errno.EXDEV, "Cross-device link")), \
                mock.patch.object(config_writer.os, "fsync", fsync), \
                self.assertLogs("zabbix_mcp.admin", level="ERROR"):
            with self.assertRaises(OSError) as stopped:
                config_writer.save_config_document(str(self.path), doc)
        self.assertEqual(stopped.exception.errno, errno.ENOSPC)
        self.assertEqual(self.path.read_bytes(), before)
        # and the portal goes on: the next save works
        config_writer, doc = self._changed()
        config_writer.save_config_document(str(self.path), doc)
        self.assertIn("ACME", self.path.read_text())

    def test_an_ordinary_save_replaces_the_file_and_keeps_its_mode(self):
        config_writer, doc = self._changed()
        os.chmod(self.path, 0o640)
        inode = self.path.stat().st_ino
        config_writer.save_config_document(str(self.path), doc)
        self.assertNotEqual(self.path.stat().st_ino, inode)
        self.assertEqual(stat.S_IMODE(self.path.stat().st_mode), 0o640)
        self.assertIn("ACME", self.path.read_text())


class TestWhatATemplateFormWritesIntoConfig(_Portal):

    def _create(self, **over):
        data = {"name": "big", "display_name": "Big one", "description": "about it", "html_content": "<p>x</p>"}
        data.update(over)
        return self.client(user="oper", role="operator").post("/templates/create", data=data)

    def test_a_description_of_a_megabyte_is_refused_and_nothing_is_written(self):
        before = self.path.read_bytes()
        r_ = self._create(description="d" * 900_000)           # what one form field takes
        self.assertEqual(r_.status_code, 200)
        self.assertIn("The description is 900000 characters long", r_.text)
        self.assertEqual(self.path.read_bytes(), before)
        self.assertEqual(list(self.custom.iterdir()), [])
        # the page does not send the megabytes back either
        self.assertLess(len(r_.text), 500_000)

    def test_a_display_name_of_kilobytes_is_refused(self):
        before = self.path.read_bytes()
        r_ = self._create(display_name="n" * 5000)
        self.assertIn("The display name is 5000 characters long", r_.text)
        self.assertEqual(self.path.read_bytes(), before)

    def test_the_number_of_custom_templates_has_an_end(self):
        from zabbix_mcp.admin.views import templates as views_templates
        self.set(views_templates, "MAX_CUSTOM_TEMPLATES", 1)
        self.assertEqual(self._create().status_code, 303)
        r_ = self._create(name="second", display_name="Second")
        self.assertIn("already has 1 custom templates", r_.text)
        self.assertEqual(sorted(self.doc()["report_templates"]), ["big"])

    def test_a_long_description_people_write_is_stored(self):
        text = "Weekly availability of the core routers, one page per site. " * 100       # 6000 characters
        r_ = self._create(description=text, display_name="Core routers, weekly availability per site")
        self.assertEqual(r_.status_code, 303, r_.text[:400])
        self.assertEqual(self.doc()["report_templates"]["big"]["description"], text.strip())

    def test_an_edit_is_held_to_the_same_lengths(self):
        self.assertEqual(self._create().status_code, 303)
        before = self.path.read_bytes()
        r_ = self.client().post("/templates/big", data={
            "display_name": "Big one", "description": "d" * 50_000, "html_content": "<p>y</p>"})
        self.assertIn("The description is 50000 characters long", r_.text)
        self.assertEqual(self.path.read_bytes(), before)
        ok = self.client().post("/templates/big", data={
            "display_name": "Big one", "description": "shorter", "html_content": "<p>y</p>"})
        self.assertEqual(ok.status_code, 303, ok.text[:400])
        self.assertEqual(self.doc()["report_templates"]["big"]["description"], "shorter")

    def test_a_long_text_already_in_the_file_does_not_block_an_edit_of_the_template(self):
        self.assertEqual(self._create().status_code, 303)
        import tomlkit
        doc = tomlkit.parse(self.path.read_text())
        doc["report_templates"]["big"]["description"] = "h" * 20_000          # written by hand
        self.path.write_text(tomlkit.dumps(doc))
        ok = self.client().post("/templates/big", data={
            "display_name": "Big one", "description": "h" * 20_000, "html_content": "<p>changed</p>"})
        self.assertEqual(ok.status_code, 303, ok.text[:400])
        self.assertEqual((self.custom / "big.html").read_text(), "<p>changed</p>")


class TestAnEditStaysOutOfTheBuiltInTemplates(_Portal):

    def test_a_template_kept_among_the_built_in_ones_is_saved_as_a_copy(self):
        from zabbix_mcp.admin.views import templates as views_templates
        shipped = self.dir / "shipped"
        shipped.mkdir()
        (shipped / "availability.html").write_text("<h1>shipped</h1>")
        self.set(views_templates, "TEMPLATE_DIR", shipped)
        # a relative template_file: the editor reads it from the built-in directory
        self.path.write_text(self.path.read_text() + '\n[report_templates.mine]\ndisplay_name = "Mine"\n'
                             'description = "d"\ntemplate_file = "availability.html"\n')
        r_ = self.client(user="oper", role="operator").post("/templates/mine", data={
            "display_name": "Mine", "description": "d", "html_content": "<h1>changed by an operator</h1>"})
        self.assertEqual(r_.status_code, 303, r_.text[:400])
        self.assertEqual((shipped / "availability.html").read_text(), "<h1>shipped</h1>")
        self.assertEqual((self.custom / "availability.html").read_text(), "<h1>changed by an operator</h1>")
        self.assertEqual(self.doc()["report_templates"]["mine"]["template_file"], str(self.custom / "availability.html"))

    def test_a_template_of_the_custom_directory_is_saved_where_it_is(self):
        client = self.client()
        self.assertEqual(client.post("/templates/create", data={
            "name": "own", "display_name": "Own", "description": "", "html_content": "<p>1</p>"}).status_code, 303)
        self.assertEqual(client.post("/templates/own", data={
            "display_name": "Own", "description": "", "html_content": "<p>2</p>"}).status_code, 303)
        self.assertEqual((self.custom / "own.html").read_text(), "<p>2</p>")
        self.assertEqual(self.doc()["report_templates"]["own"]["template_file"], str(self.custom / "own.html"))


class TestAnUploadDoesNotLeaveTheLogoBeforeItBehind(_Portal):

    def _upload(self, name, content=None, kind="image/png", user="oper", role="operator"):
        return self.client(user=user, role=role).post(
            "/settings/upload/logo", files={"file": (name, content or r2p._png(64, 64), kind)})

    def _stored(self) -> list[str]:
        return sorted(p.name for p in self.assets.iterdir()) if self.assets.exists() else []

    def test_twenty_uploads_under_new_names_leave_one_file(self):
        for number in range(20):
            self.assertIn("Logo uploaded", self.flash(self._upload(f"logo-{number}.png")))
        self.assertEqual(self._stored(), ["logo-19.png"])
        self.assertEqual(self.doc()["server"]["report_logo"], str(self.assets / "logo-19.png"))

    def test_an_upload_under_the_same_name_replaces_the_file(self):
        self._upload("logo.png", r2p._png(64, 64))
        second = r2p._png(128, 128)
        self.assertIn("Logo uploaded", self.flash(self._upload("logo.png", second)))
        self.assertEqual(self._stored(), ["logo.png"])
        self.assertEqual((self.assets / "logo.png").read_bytes(), second)

    def test_a_logo_kept_somewhere_else_is_not_removed(self):
        own = self.dir / "branding" / "company.png"
        own.parent.mkdir()
        own.write_bytes(r2p._png(64, 64))
        import tomlkit
        doc = tomlkit.parse(self.path.read_text())
        doc["server"]["report_logo"] = str(own)
        self.path.write_text(tomlkit.dumps(doc))
        self.assertIn("Logo uploaded", self.flash(self._upload("new.png")))
        self.assertTrue(own.exists())
        self.assertEqual(self._stored(), ["new.png"])

    def test_a_file_that_is_not_the_logo_stays_in_the_directory(self):
        self.assets.mkdir()
        (self.assets / "keep.txt").write_text("somebody's")
        self._upload("a.png")
        self._upload("b.png")
        self.assertEqual(self._stored(), ["b.png", "keep.txt"])

    def test_an_upload_config_does_not_take_leaves_no_file(self):
        from zabbix_mcp.admin.views import uploads as views_uploads
        self._upload("first.png")
        with mock.patch.object(views_uploads, "save_config_document", side_effect=OSError(errno.ENOSPC, "full")):
            said = self.flash(self._upload("second.png"))
        self.assertIn("Logo not uploaded", said)
        self.assertEqual(self._stored(), ["first.png"])
        self.assertEqual(self.doc()["server"]["report_logo"], str(self.assets / "first.png"))

    def test_the_name_of_a_refused_upload_is_short_in_the_audit_log(self):
        name = "A" * 3000 + ".exe"
        self._upload(name, b"MZ", "application/octet-stream")
        rows = self.audit_rows("upload_rejected")
        self.assertEqual(len(rows), 1)
        self.assertLessEqual(len(rows[0]["details"]["filename"]), 100)
        self.assertLess(len(self.audit.read_text()), 3000)
        # an ordinary name is logged as it is
        self._upload("report.exe", b"MZ", "application/octet-stream")
        self.assertEqual(self.audit_rows("upload_rejected")[-1]["details"]["filename"], "report.exe")


# --- #54: a change made outside the process ------------------------------------

class TestASaveDoesNotWriteBackWhatWasChangedMeanwhile(_Portal):

    def test_an_edit_by_hand_between_the_load_and_the_save_is_kept(self):
        from zabbix_mcp.admin import config_writer
        doc = config_writer.load_config_document(str(self.path))
        doc["server"]["report_company"] = "from the portal"
        by_hand = self.path.read_text().replace('[tokens.ci]', '# the token was taken away by hand\n[tokens.ci]')
        self.assertNotEqual(by_hand, self.path.read_text())
        self.path.write_text(by_hand)
        with self.assertRaises(config_writer.ConfigChangedError) as stopped:
            config_writer.save_config_document(str(self.path), doc)
        self.assertIn("changed outside the portal", str(stopped.exception))
        self.assertEqual(self.path.read_text(), by_hand)

    def test_the_same_request_repeated_is_saved(self):
        from zabbix_mcp.admin import config_writer
        self.path.write_text(self.path.read_text() + "\n# edited by hand\n")
        doc = config_writer.load_config_document(str(self.path))
        doc["server"]["report_company"] = "from the portal"
        config_writer.save_config_document(str(self.path), doc)
        # a document may be saved twice in a row (the token pages do)
        doc["server"]["report_company"] = "again"
        config_writer.save_config_document(str(self.path), doc)
        text = self.path.read_text()
        self.assertIn("# edited by hand", text)
        self.assertIn('report_company = "again"', text)

    def test_the_forms_of_the_portal_save_as_before(self):
        r_ = self.client().post("/templates/create", data={
            "name": "one", "display_name": "One", "description": "", "html_content": "<p>1</p>"})
        self.assertEqual(r_.status_code, 303)
        r_ = self.client().post("/templates/create", data={
            "name": "two", "display_name": "Two", "description": "", "html_content": "<p>2</p>"})
        self.assertEqual(r_.status_code, 303)
        self.assertEqual(sorted(self.doc()["report_templates"]), ["one", "two"])


# --- smaller things of the portal ---------------------------------------------

class TestACookieWithASignOutsideAscii(_Portal):

    def test_the_sign_in_page_is_shown_with_a_planted_flash_signature(self):
        r_ = self.anonymous().get("/login", headers={"Cookie": b"_flash=hello; _flash_type=info; _flash_sig=\xe9"})
        self.assertEqual(r_.status_code, 200)
        self.assertNotIn("hello", r_.text)                  # not written by this server: not shown

    def test_every_page_of_a_signed_in_user_is_shown_too(self):
        client = self.client()
        token = client.cookies.get("admin_session")
        r_ = self.TestClient(self.admin.app, follow_redirects=False).get(
            "/templates", headers={"Cookie": f"admin_session={token}; _flash=x; _flash_sig=".encode() + b"\xff\xfe"})
        self.assertEqual(r_.status_code, 200)

    def test_a_form_token_outside_ascii_is_a_wrong_token(self):
        client = self.client()
        r_ = client.post("/templates/preview", data={"html_content": "<p>x</p>"},
                         headers={"X-CSRF-Token": b"\xc3\xa9\xff"})
        self.assertEqual(r_.status_code, 403)

    def test_a_message_of_the_portal_is_still_shown(self):
        client = self.client()
        r_ = client.post("/templates/create", data={
            "name": "shown", "display_name": "Shown", "description": "", "html_content": "<p>1</p>"})
        self.assertEqual(r_.status_code, 303)
        page = client.get("/templates")
        self.assertIn("Template &#39;Shown&#39; created.", page.text.replace("'Shown'", "&#39;Shown&#39;"))


class TestThePasswordCheckIsOffTheEventLoop(_Portal):

    def _watch(self):
        from zabbix_mcp.admin import auth
        real, seen = auth.verify_password_timed, []

        def check(password, stored):
            try:
                asyncio.get_running_loop()
                seen.append("event loop")
            except RuntimeError:
                seen.append("worker thread")
            return real(password, stored)

        self.set(auth, "verify_password_timed", check)
        return seen

    def test_a_sign_in_is_checked_on_a_worker_thread(self):
        seen = self._watch()
        self.assertEqual(self.anonymous().post("/login", data={"username": "boss", "password": _PASSWORD}).status_code, 303)
        self.assertEqual(self.anonymous().post("/login", data={"username": "boss", "password": "x"}).status_code, 401)
        self.assertEqual(self.anonymous().post("/login", data={"username": "nobody", "password": "x"}).status_code, 401)
        self.assertEqual(seen, ["worker thread"] * 3)

    def test_with_too_many_sign_ins_waiting_the_next_one_is_told_to_come_back(self):
        from zabbix_mcp import oauth_login
        seen = self._watch()
        self.set(oauth_login, "_verify_in_flight", oauth_login._VERIFY_THREADS + oauth_login._MAX_VERIFY_WAITING)
        r_ = self.anonymous().post("/login", data={"username": "boss", "password": _PASSWORD})
        self.assertEqual(r_.status_code, 503)
        self.assertEqual(r_.headers.get("retry-after"), "10")
        self.assertNotIn("admin_session", r_.cookies)
        self.assertEqual(seen, [])
        self.assertEqual(self.audit_rows("login_failure"), [])          # no attempt was counted against anybody


class TestCheckNowAsksGitHubOnceAMinute(unittest.TestCase):

    def _checker(self):
        from zabbix_mcp.admin import update_check
        with mock.patch.object(update_check.UpdateChecker, "_load_cache", lambda self: None):
            checker = update_check.UpdateChecker()
        checker.enabled = True
        polls = []
        checker._check = lambda: polls.append(1)
        return update_check, checker, polls

    def test_the_button_pressed_in_a_loop_is_one_request(self):
        _, checker, polls = self._checker()
        answers = [checker.force_check() for _ in range(30)]
        self.assertEqual(len(polls), 1)
        self.assertTrue(all(answer["ok"] for answer in answers))
        self.assertIn("current", answers[-1])

    def test_a_minute_later_it_asks_again(self):
        update_check, checker, polls = self._checker()
        checker.force_check()
        checker._last_forced -= update_check.FORCE_INTERVAL_SECONDS + 1
        checker.force_check()
        self.assertEqual(len(polls), 2)


class TestEveryUserHasAShareOfTheRenders(_Portal):

    def test_a_user_whose_renders_fill_their_share_waits_and_the_others_do_not(self):
        from zabbix_mcp.admin import template_render
        self.assertEqual(template_render._owner_share(), 2)             # half of the four places
        self.set(template_render, "_of_owner", {"oper": 2})
        r_ = self.client(user="oper", role="operator").post("/templates/preview", data={"html_content": "<p>x</p>"})
        self.assertIn("Your earlier previews are still rendering", r_.text)
        other = self.client().post("/templates/preview", data={"html_content": "<p>{{ 2 + 3 }}</p>"})
        self.assertIn("<p>5</p>", other.text)
        # the check before a save counts as well
        saved = self.client(user="oper", role="operator").post("/templates/create", data={
            "name": "n", "display_name": "N", "description": "", "html_content": "<p>x</p>"})
        self.assertIn("Your earlier previews are still rendering", saved.text)
        self.assertEqual(template_render._of_owner, {"oper": 2})

    def test_a_place_is_given_back_after_a_render_and_after_a_refused_one(self):
        from zabbix_mcp.admin import template_render
        client = self.client(user="oper", role="operator")
        for html in ("<p>{{ 1 + 1 }}</p>", "{% for %}", "<p>{{ 3 + 3 }}</p>", "<p>ok</p>", "<p>ok</p>"):
            client.post("/templates/preview", data={"html_content": html})
        self.assertEqual(template_render._of_owner, {})
        self.assertEqual(template_render._running, 0)

    def test_a_render_nobody_is_named_for_takes_no_share(self):
        from zabbix_mcp.admin import template_render
        self.set(template_render, "_of_owner", {"oper": 2})
        self.assertEqual(template_render.render_bounded("<p>{{ 4 * 4 }}</p>", {}, self.custom), "<p>16</p>")


class TestThePreviewOfTheEditorHasThePolicyOfAPreview(_Portal):

    def test_the_editor_puts_the_policy_in_front_of_what_it_shows(self):
        page = self.client().get("/templates/create").text
        script = page[page.index("fetch('/templates/preview'"):]
        script = script[:script.index("preview-frame').srcdoc = rendered")]
        self.assertIn('<meta http-equiv="Content-Security-Policy" content="', script)
        self.assertIn("default-src \\u0027none\\u0027; img-src data:", script)
        self.assertNotIn("sandbox;", script)                # a <meta> policy cannot carry it; the frame has the attribute


class TestTheWizardLooksUpAddressesOffTheEventLoop(_Portal):

    def test_the_addresses_of_the_host_are_read_in_a_worker_thread(self):
        from zabbix_mcp.admin.views import wizard as views_wizard
        object.__setattr__(self.admin.config.server, "host", "0.0.0.0")
        seen = []

        def addresses():
            try:
                asyncio.get_running_loop()
                seen.append("event loop")
            except RuntimeError:
                seen.append("worker thread")
            return ["192.0.2.10"]

        self.set(views_wizard, "_get_host_ips", addresses)
        text = self.client().get("/wizard?server=a&token=ci&client=claude-code&transport=http").text
        self.assertIn("192.0.2.10:8080", text)
        self.assertEqual(set(seen), {"worker thread"})

    def test_a_host_key_outside_ascii_is_a_wrong_key(self):
        from zabbix_mcp.admin.views import wizard as views_wizard
        object.__setattr__(self.admin.config.server, "host", "0.0.0.0")
        self.set(views_wizard, "_get_host_ips", lambda: ["192.0.2.10"])
        r_ = self.client().get("/wizard?server=a&token=ci&client=claude-code&transport=http"
                               "&override_host=evil.example&hk=%C3%A9")
        self.assertEqual(r_.status_code, 200)
        self.assertNotIn("//evil.example", r_.text)


# --- the installers --------------------------------------------------------------

class _Shell(r2d._Shell):

    def setUp(self):
        super().setUp()
        self.le = self.tmp / "letsencrypt"
        self.vars += f'LETSENCRYPT_DIR="{self.le}"\n'

    def present(self, *names: str) -> list[str]:
        """Those of *names* the script has (a helper added by a fix is not there before it)."""
        text = self.script.read_text(encoding="utf-8")
        return [name for name in names if re.search(rf"(?m)^{re.escape(name)}\(\) \{{$", text)]

    def called(self) -> str:
        return self.calls.read_text() if self.calls.exists() else ""


class TestTheCertbotHookIsForOneCertificate(_Shell):
    """Finding 7: the hook made the private key of every renewed certificate readable by the service group."""

    HOST = "mcp.example.com"

    def setUp(self):
        super().setUp()
        for name in (self.HOST, "zabbix.example.com"):
            (self.le / "archive" / name).mkdir(parents=True)
            (self.le / "archive" / name / "privkey1.pem").write_text("key")
            (self.le / "live" / name).mkdir(parents=True)
        self.hook = self.le / "renewal-hooks" / "deploy" / "zabbix-mcp-server.sh"
        for name in ("chgrp", "systemctl"):
            self.stub(name)
        self.chmod = self.bin / "chmod"

    def write(self, hostname: str | None = None) -> subprocess.CompletedProcess:
        return self.run_bash(self.present("write_tls_hook"), f'write_tls_hook "{hostname or self.HOST}"')

    def renew(self, lineage: str | None) -> str:
        # chmod is watched from here on only: writing the hook uses the real one
        self.stub("chmod")
        self.calls.write_text("")
        env = dict(os.environ, PATH=f"{self.bin}:{os.environ['PATH']}", CALLS=str(self.calls))
        env.pop("RENEWED_LINEAGE", None)
        if lineage is not None:
            env["RENEWED_LINEAGE"] = lineage
        done = subprocess.run([r2d.BASH, str(self.hook)], capture_output=True, text=True, env=env, timeout=60)
        self.chmod.unlink()
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        return self.called()

    def test_the_renewal_of_another_certificate_changes_nothing_and_restarts_nothing(self):
        self.assertEqual(self.write().returncode, 0)
        for lineage in (f"{self.le}/live/zabbix.example.com", f"{self.le}/live/zabbix.example.com/",
                        f"{self.le}/live/{self.HOST}-0001", f"/elsewhere/live/{self.HOST}",
                        f"{self.le}/live/{self.HOST}/../zabbix.example.com"):
            with self.subTest(lineage):
                self.assertEqual(self.renew(lineage), "")

    def test_the_renewal_of_its_own_certificate_hands_over_that_key_and_restarts(self):
        self.assertEqual(self.write().returncode, 0)
        for lineage in (f"{self.le}/live/{self.HOST}", f"{self.le}/live/{self.HOST}/"):
            with self.subTest(lineage):
                calls = self.renew(lineage)
                self.assertIn(f"chgrp zabbix-mcp {self.le}/archive/{self.HOST}/privkey1.pem", calls)
                self.assertIn(f"chmod 0440 {self.le}/archive/{self.HOST}/privkey1.pem", calls)
                self.assertIn("systemctl reload-or-restart zabbix-mcp-server", calls)
                self.assertNotIn("zabbix.example.com", calls)

    def test_run_by_hand_it_restarts_and_touches_no_key(self):
        self.assertEqual(self.write().returncode, 0)
        calls = self.renew(None)
        self.assertIn("systemctl reload-or-restart zabbix-mcp-server", calls)
        self.assertNotIn("privkey", calls)

    def test_the_hook_is_still_the_one_uninstall_removes(self):
        self.write()
        self.assertIn("install.sh request-tls", self.hook.read_text())
        self.assertTrue(os.access(self.hook, os.X_OK))
        self.assertEqual(subprocess.run([r2d.BASH, "-n", str(self.hook)]).returncode, 0)

    def test_what_is_not_a_hostname_is_not_written_into_the_hook(self):
        for name in ('a.b$(touch "$TMPDIR/ran")', "a.b;id", "a b.c", '"x.y', "../../etc", "*.example.com"):
            with self.subTest(name):
                done = self.run_bash(self.present("write_tls_hook"), 'write_tls_hook "$BAD" || echo REFUSED',
                                     environ={"BAD": name})
                self.assertIn("REFUSED", done.stdout, done.stdout + done.stderr)
                self.assertFalse(self.hook.exists())
        self.assertFalse((self.tmp / "ran").exists())
        body = r2d._function(INSTALL_SH, "do_request_tls")
        self.assertIn('[[ ! "$hostname" =~ ^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?$ ]]', body)
        self.assertLess(body.index("[A-Za-z0-9.-]*"), body.index("certbot_args"))

    # -- an installation made before: the hook is corrected on update ---------

    OLD_HOOK = ('#!/usr/bin/env bash\n# Auto-installed by zabbix-mcp-server install.sh request-tls.\nset -e\n'
                'archive_dir="/etc/letsencrypt/archive/$(basename "$RENEWED_LINEAGE")"\n'
                'chgrp "zabbix-mcp" "$archive_dir"/privkey*.pem\n')

    def refresh(self) -> subprocess.CompletedProcess:
        return self.run_bash(self.present("write_tls_hook", "refresh_tls_hook"),
                             "if declare -F refresh_tls_hook >/dev/null; then refresh_tls_hook; fi")

    def old_install(self, link_to: str | None) -> None:
        self.hook.parent.mkdir(parents=True)
        self.hook.write_text(self.OLD_HOOK)
        (self.etc / "tls").mkdir()
        if link_to is not None:
            os.symlink(link_to, self.etc / "tls" / "privkey.pem")

    def test_an_update_rewrites_an_old_hook_for_the_certificate_in_use(self):
        self.old_install(f"{self.le}/live/{self.HOST}/privkey.pem")
        done = self.refresh()
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertIn(f"it now acts on the certificate of {self.HOST} only", done.stdout)
        self.assertEqual(self.renew(f"{self.le}/live/zabbix.example.com"), "")
        self.assertIn(f"archive/{self.HOST}/privkey1.pem", self.renew(f"{self.le}/live/{self.HOST}"))
        # the second update finds nothing to do
        text = self.hook.read_text()
        self.assertNotIn("rewritten", self.refresh().stdout)
        self.assertEqual(self.hook.read_text(), text)

    def test_an_old_hook_whose_certificate_cannot_be_told_is_left_and_named(self):
        for link in (None, "/somewhere/else/privkey.pem", f"{self.le}/live/a b/privkey.pem",
                     f"{self.le}/live/$(id)/privkey.pem", f"{self.le}/live/x.example/../y/privkey.pem"):
            with self.subTest(link):
                for path in (self.hook, self.etc / "tls" / "privkey.pem"):
                    if path.is_symlink() or path.exists():
                        path.unlink()
                for directory in (self.hook.parent, self.etc / "tls"):
                    if directory.exists():
                        directory.rmdir()
                self.old_install(link)
                done = self.refresh()
                self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
                self.assertIn("EVERY certificate", done.stdout)
                self.assertIn("request-tls --hostname", done.stdout)
                self.assertEqual(self.hook.read_text(), self.OLD_HOOK)

    def test_a_hook_that_is_not_this_servers_is_not_touched(self):
        self.hook.parent.mkdir(parents=True)
        self.hook.write_text("#!/bin/sh\n# somebody's own hook\n")
        done = self.refresh()
        self.assertEqual((done.returncode, done.stdout), (0, ""))
        self.assertEqual(self.hook.read_text(), "#!/bin/sh\n# somebody's own hook\n")

    def test_the_update_calls_it(self):
        self.assertIn("refresh_tls_hook", r2d._function(INSTALL_SH, "do_update"))


class TestRootDoesNotWriteThroughALinkOfTheServiceAccount(_Shell):
    """First run, findings 1 and 2: backups and chown/chmod/touch as root in a directory the service account owns."""

    STAMP = "20260101_000000"

    def setUp(self):
        super().setUp()
        self.config.write_text('[server]\ntransport = "http"\n# the config\n')
        self.stub("date", f"echo {self.STAMP}")
        self.victim = self.tmp / "root-owned-file"
        self.victim.write_text("root's own\n")

    def backup(self) -> subprocess.CompletedProcess:
        return self.run_bash(self.present("refuse_links", "copy_as_new", "backup_config"), "backup_config")

    def backups(self) -> list[Path]:
        return sorted(self.etc.glob("config.toml.bak.*"))

    def test_a_link_prepared_under_the_name_of_the_backup_is_not_written_through(self):
        os.symlink(self.victim, self.etc / f"config.toml.bak.{self.STAMP}")
        done = self.backup()
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertEqual(self.victim.read_text(), "root's own\n")
        made = [p for p in self.backups() if not p.is_symlink()]
        self.assertEqual(len(made), 1, done.stdout)
        self.assertEqual(made[0].read_text(), self.config.read_text())
        self.assertIn(str(made[0]), done.stdout)

    def test_a_file_prepared_under_that_name_does_not_receive_the_config(self):
        planted = self.etc / f"config.toml.bak.{self.STAMP}"
        planted.write_text("the service account's own file\n")
        planted.chmod(0o666)
        done = self.backup()
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertEqual(planted.read_text(), "the service account's own file\n")
        self.assertEqual(len(self.backups()), 2)

    def test_a_dangling_link_under_that_name_creates_nothing_elsewhere(self):
        os.symlink(self.tmp / "cron.d-entry", self.etc / f"config.toml.bak.{self.STAMP}")
        done = self.backup()
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertFalse((self.tmp / "cron.d-entry").exists())

    def test_a_config_that_is_a_link_stops_the_run_and_nothing_is_copied(self):
        secret = self.tmp / "shadow"
        secret.write_text("root:$6$secret\n")
        self.config.unlink()
        os.symlink(secret, self.config)
        done = self.backup()
        self.assertEqual(done.returncode, 1, done.stdout + done.stderr)
        self.assertIn("is a symbolic link", done.stdout)
        self.assertEqual(self.backups(), [])

    def test_the_backup_is_made_as_before_and_is_for_root_alone(self):
        self.config.chmod(0o644)
        done = self.backup()
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        made = self.backups()
        self.assertEqual([p.name for p in made], [f"config.toml.bak.{self.STAMP}"])
        self.assertEqual(made[0].read_text(), self.config.read_text())
        self.assertEqual(stat.S_IMODE(made[0].stat().st_mode), 0o600)
        self.assertIn(f"INFO Config backup: {made[0]}", done.stdout)

    def test_a_second_backup_in_the_same_second_does_not_lose_the_first(self):
        self.backup()
        first = self.backups()[0].read_text()
        self.config.write_text(self.config.read_text() + "# changed\n")
        self.backup()
        made = self.backups()
        self.assertEqual(len(made), 2)
        self.assertEqual(made[0].read_text(), first)
        self.assertIn("# changed", made[1].read_text())

    def test_a_link_to_a_fifo_under_the_name_of_the_backup_is_not_written_through(self):
        # noclobber alone writes through a link whose target is no regular
        # file (a device, a FIFO): the config went to wherever it pointed
        fifo = self.tmp / "pipe"
        os.mkfifo(fifo)
        os.symlink(fifo, self.etc / f"config.toml.bak.{self.STAMP}")
        reader = os.open(fifo, os.O_RDONLY | os.O_NONBLOCK)
        try:
            done = self.backup()
            self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
            try:
                leaked = os.read(reader, 4096)
            except BlockingIOError:
                leaked = b""
        finally:
            os.close(reader)
        self.assertEqual(leaked, b"", "the config was written through the link")
        made = [path for path in self.backups() if not path.is_symlink()]
        self.assertEqual(len(made), 1, self.backups())
        self.assertIn("# the config", made[0].read_text())
        self.assertEqual(made[0].stat().st_mode & 0o777, 0o600)
        self.assertEqual(list(self.etc.parent.glob(".zabbix-mcp-copy.*")), [])

    def test_without_a_place_for_the_backup_nothing_goes_on(self):
        for suffix in ("", ".1", ".2", ".3", ".4", ".5", ".6", ".7", ".8", ".9"):
            (self.etc / f"config.toml.bak.{self.STAMP}{suffix}").write_text("taken")
        done = self.run_bash(self.present("refuse_links", "copy_as_new", "backup_config"), "backup_config; echo WENT-ON")
        self.assertEqual(done.returncode, 1, done.stdout)
        self.assertNotIn("WENT-ON", done.stdout)

    def test_no_config_no_backup(self):
        self.config.unlink()
        done = self.backup()
        self.assertEqual((done.returncode, self.backups()), (0, []))

    # -- request-tls: the copy it goes back to ------------------------------

    def test_request_tls_keeps_its_copy_outside_the_directory_of_the_service_account(self):
        body = r2d._function(INSTALL_SH, "do_request_tls")
        self.assertNotIn('"$CONFIG_DIR/config.toml.pre-tls"', body)
        self.assertIn('pre_tls=$(mktemp "${TMPDIR:-/tmp}/zabbix-mcp-config-pre-tls.XXXXXX")', body)
        self.assertNotRegex(body, r"(?m)^\s*cp ")
        self.assertIn("O_NOFOLLOW", body)
        self.assertIn('refuse_links "$CONFIG_DIR/tls" "$CONFIG_DIR/config.toml"', body)

    # -- chown, chmod and touch ------------------------------------------------

    def test_what_lies_in_a_directory_of_the_service_account_is_chowned_without_following(self):
        script = INSTALL_SH.read_text()
        followed = [line.strip() for line in script.splitlines()
                    if re.match(r"\s*chown ", line) and "$SERVICE_USER:$SERVICE_USER" in line and " -h " not in line]
        # the two directories themselves lie in /etc and /var/log, which are root's
        self.assertEqual(followed, ['chown "$SERVICE_USER:$SERVICE_USER" "$LOG_DIR"',
                                    'chown "$SERVICE_USER:$SERVICE_USER" "$CONFIG_DIR"'])
        install = r2d._function(INSTALL_SH, "do_install")
        self.assertNotIn("touch ", install)
        self.assertIn('install -o "$SERVICE_USER" -g "$SERVICE_USER" -m 0640 /dev/null "$LOG_DIR/server.log"', install)
        self.assertIn('[[ -L "$CONFIG_DIR/tls" ]] || chmod 750 "$CONFIG_DIR/tls"', install)
        self.assertLess(install.index('refuse_links "$CONFIG_DIR/config.toml"'), install.index("config.example.toml"))
        update = r2d._function(INSTALL_SH, "do_update")
        self.assertLess(update.index('refuse_links "$CONFIG_DIR/config.toml"'), update.index("backup_config\n"))

    def test_refuse_links_stops_at_a_link_and_passes_everything_else(self):
        (self.etc / "tls").mkdir()
        os.symlink(self.tmp, self.etc / "assets")
        functions = self.present("refuse_links")
        self.assertEqual(functions, ["refuse_links"])
        passed = self.run_bash(functions, f'refuse_links "{self.etc}/tls" "{self.config}" "{self.etc}/missing"; echo PASSED')
        self.assertIn("PASSED", passed.stdout)
        stopped = self.run_bash(functions, f'refuse_links "{self.config}" "{self.etc}/assets"; echo PASSED')
        self.assertEqual(stopped.returncode, 1)
        self.assertNotIn("PASSED", stopped.stdout)
        self.assertIn(f"{self.etc}/assets is a symbolic link", stopped.stdout)

    # -- the move of the report templates ---------------------------------------

    def migrate(self) -> subprocess.CompletedProcess:
        self.old = self.tmp / "old-templates"
        self.old.mkdir(exist_ok=True)
        body = r2d._function(INSTALL_SH, "migrate_report_templates").replace(
            'local old_dir="/var/log/zabbix-mcp/templates"', f'local old_dir="{self.old}"')
        self.assertIn(str(self.old), body)
        return self.run_bash(self.present("refuse_links", "copy_as_new"), "migrate_report_templates",
                             prelude="chown() { :; }\n" + body)

    def test_templates_are_not_copied_through_a_link_in_place_of_the_directory(self):
        elsewhere = self.tmp / "cron.d"
        elsewhere.mkdir()
        os.symlink(elsewhere, self.etc / "templates")
        self.old = self.tmp / "old-templates"
        self.old.mkdir()
        (self.old / "a.html").write_text("<p>a</p>")
        done = self.migrate()
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertEqual(list(elsewhere.iterdir()), [])
        self.assertTrue((self.old / "a.html").exists())
        self.assertIn("is a symbolic link", done.stdout)

    def test_a_link_under_the_name_of_a_template_is_not_written_through(self):
        (self.etc / "templates").mkdir()
        os.symlink(self.tmp / "created-by-root", self.etc / "templates" / "a.html")
        os.symlink(self.victim, self.etc / "templates" / "b.html")
        self.old = self.tmp / "old-templates"
        self.old.mkdir()
        (self.old / "a.html").write_text("<p>a</p>")
        (self.old / "b.html").write_text("<p>b</p>")
        done = self.migrate()
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertFalse((self.tmp / "created-by-root").exists())
        self.assertEqual(self.victim.read_text(), "root's own\n")
        self.assertEqual(sorted(p.name for p in self.old.iterdir()), ["a.html", "b.html"])

    def test_templates_are_moved_as_before(self):
        self.old = self.tmp / "old-templates"
        self.old.mkdir()
        (self.old / "weekly.html").write_text("<p>weekly</p>")
        done = self.migrate()
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        moved = self.etc / "templates" / "weekly.html"
        self.assertEqual(moved.read_text(), "<p>weekly</p>")
        self.assertEqual(stat.S_IMODE(moved.stat().st_mode), 0o640)
        self.assertFalse(self.old.exists())
        self.assertIn("Migrated 1 report template(s)", done.stdout)

    # -- logrotate ---------------------------------------------------------------

    def test_the_log_is_rotated_as_the_owner_of_its_directory(self):
        rule = INSTALL_SH.read_text()
        block = rule[rule.index("/var/log/zabbix-mcp/server.log {"):rule.index("\nLOGROTATE\n")]
        self.assertRegex(block, r"(?m)^    su zabbix-mcp zabbix-mcp$")
        for kept in ("daily", "rotate 30", "compress", "delaycompress", "missingok", "notifempty", "copytruncate"):
            self.assertRegex(block, rf"(?m)^    {kept}$")


class TestTextOfConfigDoesNotActOnRootsTerminal(_Shell):
    """Finding 23: escape sequences of a value of config.toml reached root's terminal."""

    def test_the_reason_a_config_does_not_load_is_printed_without_control_characters(self):
        self.venv_python()
        self.config.write_text('[server]\ntransport = "x\\u001b[2J\\u001b]0;owned\\u0007y"\n'
                               '[zabbix.a]\nurl = "https://z.example"\napi_token = "t"\n')
        done = self.run_bash(["validate_config"], "validate_config || echo NOT-VALID")
        said = done.stdout + done.stderr
        self.assertIn("NOT-VALID", said)
        self.assertIn("Config validation FAILED", said)
        self.assertIn("Invalid transport", said)
        self.assertNotIn(ESC, said)
        self.assertNotIn("\x07", said)

    def test_a_valid_config_passes_as_before(self):
        self.venv_python()
        self.config.write_text('[server]\ntransport = "http"\nauth_token = "t0ken-of-this-test-1234567890"\n'
                               '[zabbix.a]\nurl = "https://z.example"\napi_token = "t"\n')
        done = self.run_bash(["validate_config"], "validate_config")
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertIn("Config validation passed", done.stdout)

    def test_the_host_read_from_config_carries_no_control_characters(self):
        self.config.write_text('[server]\nhost = "10.0.0.5\x1b[2J\x07"\n')
        done = self.run_bash(["_server_section", "get_configured_host"], "get_configured_host")
        self.assertEqual(done.stdout, "10.0.0.5[2J\n")
        self.config.write_text('[server]\nhost = "192.0.2.7"  # the address\n')
        done = self.run_bash(["_server_section", "get_configured_host"], "get_configured_host")
        self.assertEqual(done.stdout, "192.0.2.7\n")

    def test_the_banner_prints_the_host_as_text(self):
        self.venv_python()
        self.config.write_text(r2d.TestTheAdminPasswordHashIsNotAnArgument.MINIMAL)
        banner = ('chown() { :; }\nget_configured_host() { printf \'%s\\n\' \'203.0.113.5\\e[2J\\x07\'; }\n'
                  '_format_url() { echo "http://$1:$2"; }\n_get_host_ips() { :; }\n')
        done = self.run_bash(["_generate_password", "_hash_password", "setup_admin"], "setup_admin", prelude=banner)
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertIn("Admin Portal Credentials", done.stdout)
        self.assertIn("http://203.0.113.5\\e[2J\\x07:9090", done.stdout)       # the backslashes, as text
        self.assertNotIn(ESC + "[2J", done.stdout)
        self.assertNotIn("\x07", done.stdout)
        # the frame keeps its colour and its shape
        self.assertIn(ESC + "[1;32m", done.stdout)
        rows = [line for line in done.stdout.splitlines() if "║" in line]
        self.assertTrue(rows)
        plain = [re.sub(r"\x1b\[[0-9;]*m", "", row) for row in rows]
        self.assertEqual(len({len(row) for row in plain}), 1, plain)
        self.assertRegex(done.stdout, r"Password: \S{12,}")


class TestAUserModeInstallWithoutATokenSaysSo(_Shell):
    """First run, finding 4: install over an existing config and update left the endpoint open without a word."""

    script = INSTALL_USER_SH
    OPEN = '[server]\ntransport = "http"\nhost = "127.0.0.1"\n\n[zabbix.a]\nurl = "https://z.example"\napi_token = "t"\n'

    def setUp(self):
        super().setUp()
        self.checkout = self.tmp / "checkout"
        self.checkout.mkdir()
        self.config = self.checkout / "config.toml"
        self.venv_python(self.checkout / ".venv" / "bin")
        self.vars = (
            f'SCRIPT_DIR="{self.checkout}"; CONFIG_FILE="{self.config}"; LOG_DIR="{self.checkout}/logs"\n'
            f'VENV="{self.checkout}/.venv"; SERVICE_NAME="zabbix-mcp-server"; OS=Linux\n'
            'PLIST_LABEL="com.initmax.zabbix-mcp-server"; CLIENT_TOKEN=""\n'
        )
        self.steps = ('find_python() { :; }; setup_venv() { :; }; secure_file_modes() { :; }\n'
                      'service_install() { echo STARTED; }; service_restart() { echo RESTARTED; }\n')
        self.stub("git")

    def install(self) -> subprocess.CompletedProcess:
        return self.run_bash(self.present("setup_config", "setup_client_token", "warn_without_token", "do_install"),
                             "do_install", prelude=self.steps)

    def update(self) -> subprocess.CompletedProcess:
        return self.run_bash(self.present("warn_without_token", "do_update"), "do_update", prelude=self.steps)

    def test_an_install_over_a_config_without_a_token_warns(self):
        self.config.write_text(self.OPEN)
        done = self.install()
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertIn("WITHOUT", done.stdout)
        self.assertIn("every account of this", done.stdout)
        self.assertLess(done.stdout.index("WITHOUT"), done.stdout.index("STARTED"))
        self.assertEqual(self.config.read_text(), self.OPEN)            # the owner's file is not touched

    def test_an_update_of_such_an_install_warns_too(self):
        self.config.write_text(self.OPEN)
        done = self.update()
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertIn("WITHOUT", done.stdout)
        self.assertLess(done.stdout.index("WITHOUT"), done.stdout.index("RESTARTED"))
        self.assertEqual(self.config.read_text(), self.OPEN)

    def test_a_config_that_asks_its_clients_for_something_is_not_warned_about(self):
        token = '\n[tokens.local]\nname = "Local"\ntoken_hash = "sha256:' + "a" * 64 + '"\nscopes = ["*"]\n'
        for name, text in (
            ("a token", self.OPEN + token),
            ("auth_token", self.OPEN.replace('host = "127.0.0.1"', 'host = "127.0.0.1"\nauth_token = "${MCP_TOKEN}"')),
            ("oauth", self.OPEN + "\n[oauth]\nenabled = true\n"),
            ("stdio", self.OPEN.replace('"http"', '"stdio"')),
            ("no transport", self.OPEN.replace('transport = "http"\n', "")),
            ("not TOML", "mine\n"),
        ):
            with self.subTest(name):
                self.config.write_text(text)
                for done in (self.install(), self.update()):
                    self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
                    self.assertNotIn("WITHOUT", done.stdout)

    def test_a_token_table_that_holds_no_token_counts_as_none(self):
        self.config.write_text(self.OPEN + '\n[tokens.local]\nname = "no hash"\n\n[oauth]\nenabled = false\n')
        self.assertIn("WITHOUT", self.update().stdout)

    def test_a_new_install_still_gets_its_token_and_no_warning(self):
        import shutil
        shutil.copy(REPO / "config.example.toml", self.checkout / "config.example.toml")
        done = self.install()
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertRegex(done.stdout, r"zmcp_[0-9a-f]{64}")
        self.assertNotIn("WITHOUT", done.stdout)


class TestBothInstallersAreValidShell(unittest.TestCase):

    def test_bash_reads_them(self):
        for script in (INSTALL_SH, INSTALL_USER_SH):
            with self.subTest(script.name):
                done = subprocess.run([r2d.BASH, "-n", str(script)], capture_output=True, text=True)
                self.assertEqual(done.returncode, 0, done.stderr)

    @unittest.skipUnless(os.access("/bin/bash", os.X_OK), "no /bin/bash")
    def test_the_bash_of_the_system_reads_the_user_mode_installer(self):
        done = subprocess.run(["/bin/bash", "-n", str(INSTALL_USER_SH)], capture_output=True, text=True)
        self.assertEqual(done.returncode, 0, done.stderr)


# --- the release workflow ---------------------------------------------------------

class TestTheReleaseJobsPublishTheCommitThatWasChecked(unittest.TestCase):
    """Finding 46: the later jobs fetched the tag again, and a tag can be moved in between."""

    def jobs(self) -> dict[str, str]:
        text = PUBLISH_YML.read_text(encoding="utf-8").split("\njobs:\n", 1)[1]
        parts = re.split(r"(?m)^  ([a-z_-]+):\n", text)
        return dict(zip(parts[1::2], parts[2::2]))

    def test_the_image_job_hands_on_the_commit_it_checked(self):
        image = self.jobs()["image"]
        self.assertRegex(image, r"(?m)^      sha: \$\{\{ steps\.version\.outputs\.sha \}\}$")
        self.assertIn('echo "sha=$(git rev-parse HEAD)" >> "$GITHUB_OUTPUT"', image)
        # in the step that checks the version, so the commit is the checked one
        step = image[image.index("id: version"):image.index("docker/setup-qemu-action")]
        self.assertIn("sha=$(git rev-parse HEAD)", step)

    def test_the_two_publishing_jobs_stop_when_the_tag_names_another_commit(self):
        jobs = self.jobs()
        for name, first_publishing_word in (("pypi", "python -m build"), ("registry", "mcp-publisher")):
            with self.subTest(name):
                job = jobs[name]
                self.assertIn("CHECKED_SHA: ${{ needs.image.outputs.sha }}", job)
                self.assertIn('[ "$(git rev-parse HEAD)" = "${CHECKED_SHA}" ]', job)
                self.assertIn('[ -n "${CHECKED_SHA}" ]', job)
                check = job.index('[ "$(git rev-parse HEAD)" = "${CHECKED_SHA}" ]')
                self.assertLess(job.index("ref: refs/tags/${{ env.TAG }}"), check)
                self.assertLess(check, job.index(first_publishing_word))
                self.assertIn("exit 1", job[check:check + 200])

    def test_the_check_itself_tells_the_commits_apart(self):
        job = self.jobs()["pypi"]
        script = job[job.index("          set -euo pipefail\n          [ -n"):job.index("      - uses: actions/setup-python")]
        script = "\n".join(line[10:] for line in script.splitlines())
        if shutil.which("git") is None:
            self.skipTest("git is not installed here (the image the suite runs in has none)")
        held = __import__("tempfile").TemporaryDirectory()       # enterContext needs Python 3.11
        self.addCleanup(held.cleanup)
        repo = Path(held.name)
        git = ["git", "-c", "user.name=t", "-c", "user.email=t@example.com", "-C", str(repo)]
        subprocess.run([*git, "init", "-q"], check=True)
        subprocess.run([*git, "commit", "-q", "--allow-empty", "-m", "one"], check=True)
        head = subprocess.run([*git, "rev-parse", "HEAD"], check=True, capture_output=True, text=True).stdout.strip()
        for sha, status in ((head, 0), ("0" * 40, 1), ("", 1)):
            with self.subTest(sha[:8]):
                done = subprocess.run([r2d.BASH, "-c", script], cwd=repo, capture_output=True, text=True,
                                      env=dict(os.environ, CHECKED_SHA=sha, TAG="v9.9"))
                self.assertEqual(done.returncode, status, done.stdout + done.stderr)


# --- scripts/restore_trigger_macros.py ------------------------------------------

class TestTheRecoveryScriptHasABudgetForTheWholeRun(unittest.TestCase):
    """Finding 47: each limit held for one update or one expression; thousands of them were hours."""

    def setUp(self):
        r._new_run()
        self.addCleanup(r._new_run)

    @staticmethod
    def values(regex: str) -> r.MacroValues:
        return r.MacroValues([[{"hostid": "10", "macro": '{$M:regex:"%s"}' % regex, "value": "90", "type": "0"},
                               {"hostid": "10", "macro": "{$M}", "value": "50", "type": "0"}]])

    COSTLY = (".*error.*", "x" * 190 + " error")           # about eight million ways: allowed, one at a time

    def test_what_one_expression_costs_is_counted(self):
        regex, context = self.COSTLY
        self.assertEqual(self.values(regex).of('{$M:"%s"}' % context), {"90"})
        self.assertGreater(r._spent["regex"], 1_000_000)

    def test_after_the_budget_of_a_run_a_costly_expression_is_left_for_a_person(self):
        regex, context = self.COSTLY
        r._spent["regex"] = r._RUN_REGEX_WORK + 1
        self.assertIsNone(self.values(regex).of('{$M:"%s"}' % context))
        # what people write still resolves
        self.assertEqual(self.values(r"^eth\d+$").of('{$M:"eth12"}'), {"90"})
        self.assertEqual(self.values(r"^(/|/boot)$").of('{$M:"/var"}'), {"50"})
        self.assertEqual(self.values(r"^/(var|opt|home)/.*\.(log|txt)$").of('{$M:"/var/log/app/x.log"}'), {"90"})

    def test_a_new_run_starts_with_the_whole_budget(self):
        regex, context = self.COSTLY
        r._spent["regex"] = r._RUN_REGEX_WORK + 1
        r._spent["match"] = r._RUN_MATCH_WORK + 1
        lines: list[str] = []
        zabbix = trm.FakeZabbix([trm.audit(1, "1", "avg(/h/k,10m)>{$MAX}", "avg(/h/k,10m)>75")],
                                [trm.trigger("1", "avg(/h/k,10m)>75")],
                                macros=[{"hostid": "10", "macro": "{$MAX}", "value": "75", "type": "0"}])
        r.run(zabbix.call, "7.0.30", out=lines.append)
        self.assertLess(r._spent["regex"], r._RUN_REGEX_WORK)
        self.assertLess(r._spent["match"], r._RUN_MATCH_WORK)
        self.assertEqual(self.values(regex).of('{$M:"%s"}' % context), {"90"})

    def test_matching_updates_is_counted_and_an_ordinary_update_is_read_after_the_budget(self):
        self.assertEqual(r.macros_became_values("avg(/h/k,10m)>{$MAX}", "avg(/h/k,10m)>75"), [("{$MAX}", "75")])
        r._spent["match"] = r._RUN_MATCH_WORK + 1
        self.assertEqual(r.macros_became_values("avg(/h/k,10m)>{$MAX}", "avg(/h/k,10m)>75"), [("{$MAX}", "75")])
        long_old = " or ".join(f'last(/h/k{n})>{{$M{n}}} and find(/h/k,,"like","{{$T{n}}}")=1' for n in range(60))
        long_new = " or ".join(f'last(/h/k{n})>{n} and find(/h/k,,"like","text {n}")=1' for n in range(60))
        self.assertEqual(len(r.macros_became_values(long_old, long_new)), 120)

    def test_after_the_budget_an_update_made_to_be_costly_is_given_up_early(self):
        old = 'find(/h/k,,"like","' + "{$A}" * 30 + '")=1'
        new = 'find(/h/k,,"like","' + "a" * 400 + '")=2'
        self.assertIsNone(r.macros_became_values(old, new))
        whole = r._spent["match"]
        self.assertGreater(whole, r._MATCH_WORK_AFTER * 4)
        r._spent["match"] = r._RUN_MATCH_WORK + 1
        self.assertIsNone(r.macros_became_values(old, new))
        self.assertLess(r._spent["match"] - r._RUN_MATCH_WORK - 1, r._MATCH_WORK_AFTER * 2)

    def test_the_budgets_are_far_above_one_item(self):
        self.assertGreaterEqual(r._RUN_MATCH_WORK, 100 * r._MATCH_WORK)
        self.assertGreaterEqual(r._RUN_REGEX_WORK, 1000 * r._REGEX_WORK)
        self.assertGreaterEqual(r._MATCH_WORK_AFTER, 50_000)             # the cost of the largest ordinary expression


class TestTheRecoveryScriptPrintsWhatZabbixSentAsText(unittest.TestCase):
    """Finding 24: the last error and the id of a resource went to the terminal as they came."""

    def test_the_error_that_ends_the_run_is_one_line_of_text(self):
        said = io.StringIO()
        with mock.patch.object(r, "main", side_effect=RuntimeError("No permissions" + ESC + "[2J" + ESC + "]0;x\x07\nsecond line")), \
                contextlib.redirect_stderr(said):
            status = r._main()
        self.assertEqual(status, 2)
        text = said.getvalue()
        self.assertNotIn(ESC, text)
        self.assertNotIn("\x07", text)
        self.assertEqual(text.count("\n"), 1)
        self.assertIn("RuntimeError: No permissions\\x1b[2J", text)

    def test_an_id_that_is_no_id_is_printed_as_text(self):
        old, new = "avg(/h/k,10m)>{$MAX}", "avg(/h/k,10m)>75"
        lines: list[str] = []
        zabbix = trm.FakeZabbix([trm.audit(1, "7" + ESC + "[2J", old, new), trm.audit(2, "8\n  RESTORE     trigger 1", old, new),
                                 trm.audit(3, "2", old, new)],
                                [trm.trigger("2", new)],
                                macros=[{"hostid": "10", "macro": "{$MAX}", "value": "75", "type": "0"}])
        r.run(zabbix.call, "7.0.30", out=lines.append)
        listing = "\n".join(lines)
        self.assertNotIn(ESC, listing)
        self.assertIn("trigger 7\\x1b[2J", listing)                # the id, written out
        self.assertNotRegex(listing, r"(?m)^ +RESTORE +trigger 1")  # no line of its own making
        self.assertRegex(listing, r"(?m)^ +LOST +trigger 2 ")       # the real one is still listed


if __name__ == "__main__":
    unittest.main()
