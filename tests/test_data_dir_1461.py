"""The portal's data directories are not fixed to /etc/zabbix-mcp (v1.46.1).

Custom report templates, the logo, the TLS pair and the update-check cache
live under one base directory decided at start (zabbix_mcp.paths): the usual
/etc/zabbix-mcp when config.toml is there or it can be written, else the
directory of config.toml; ZABBIX_MCP_DATA_DIR names it outright. The path
checks compare against the directories in force and are no wider than before.

"/etc/zabbix-mcp" is a temporary directory here (paths.DEFAULT_BASE_DIR is
patched): nothing depends on the real one.
"""

from __future__ import annotations

import json
import os
import stat
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

sys.path.insert(0, os.path.dirname(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from test_reload_e2e import _password_hash  # noqa: E402

_CFG = '''[server]
transport = "http"
host = "127.0.0.1"
port = 8080
[admin]
enabled = true
port = 9090
[zabbix.a]
url = "https://zabbix.example.com"
api_token = "t"
[admin.users.boss]
password_hash = "{h}"
role = "admin"
'''

_PNG = b"\x89PNG\r\n\x1a\n" + b"\x00" * 32
_CERT = b"-----BEGIN CERTIFICATE-----\nMIIBszCCAVmgAwIBAgIUOQ==\n-----END CERTIFICATE-----\n"
_KEY = b"-----BEGIN PRIVATE KEY-----\nMIGHAgEAMBMGByqGSM49AgEG\n-----END PRIVATE KEY-----\n"

_ROOT = hasattr(os, "geteuid") and os.geteuid() == 0


def _modules():
    from zabbix_mcp import template_migration
    from zabbix_mcp.admin import update_check
    from zabbix_mcp.admin.views import templates as views_templates
    from zabbix_mcp.admin.views import uploads as views_uploads
    from zabbix_mcp.reporting import engine
    return engine, views_templates, views_uploads, update_check, template_migration


class _Dirs(unittest.TestCase):
    """A stand-in for /etc/zabbix-mcp and a configuration directory elsewhere."""

    def setUp(self):
        from zabbix_mcp import paths
        self.paths = paths
        # whatever an earlier test left behind: every test starts from the real default
        paths.DEFAULT_BASE_DIR = Path("/etc/zabbix-mcp")
        self.tmp = tempfile.TemporaryDirectory(prefix="zmcp-datadir-")
        root = Path(self.tmp.name).resolve()
        self.default = root / "etc-zabbix-mcp"
        self.default.mkdir()
        self.home = root / "home" / "cfg"
        self.home.mkdir(parents=True)
        self.config = self.home / "config.toml"
        self.config.write_text(_CFG.format(h=_password_hash("Data-dir-147!")))
        engine, views_templates, views_uploads, update_check, migration = _modules()
        self._saved = [
            (paths, "BASE_DIR", paths.BASE_DIR),
            (engine, "CUSTOM_TEMPLATE_DIR", engine.CUSTOM_TEMPLATE_DIR),
            (views_templates, "CUSTOM_TEMPLATE_DIR", views_templates.CUSTOM_TEMPLATE_DIR),
            (views_uploads, "ASSETS_DIR", views_uploads.ASSETS_DIR),
            (views_uploads, "TLS_DIR", views_uploads.TLS_DIR),
            (update_check, "CACHE_PATH", update_check.CACHE_PATH),
            (migration, "CURRENT_TEMPLATE_DIR", migration.CURRENT_TEMPLATE_DIR),
        ]
        self._patch = mock.patch.object(paths, "DEFAULT_BASE_DIR", self.default)
        self._patch.start()
        self._env = os.environ.pop(paths.ENV_VAR, None)

    def tearDown(self):
        try:
            self._patch.stop()
        except RuntimeError:
            # Python 3.10 and 3.11 raise for a patcher that is not started (a test
            # that stopped it and was then skipped); newer ones return quietly
            pass
        self.paths.DEFAULT_BASE_DIR = Path("/etc/zabbix-mcp")
        for module, name, value in self._saved:
            setattr(module, name, value)
        if self._env is not None:
            os.environ[self.paths.ENV_VAR] = self._env
        else:
            os.environ.pop(self.paths.ENV_VAR, None)
        for path in [self.default, *self.default.rglob("*")]:
            if path.is_dir() and not path.is_symlink():
                os.chmod(path, 0o755)
        self.tmp.cleanup()

    def engine(self):
        """The reporting module, usable without weasyprint (nothing here makes a PDF)."""
        engine = _modules()[0]
        patch = mock.patch.object(engine, "REPORTING_AVAILABLE", True)
        patch.start()
        self.addCleanup(patch.stop)
        return engine

    def read_only_default(self):
        if _ROOT:
            self.skipTest("root writes everywhere: a read-only directory cannot be simulated")
        os.chmod(self.default, 0o555)


class TestWhichDirectory(_Dirs):

    def test_the_config_directory_when_the_usual_one_cannot_be_written(self):
        self.read_only_default()
        self.assertEqual(self.paths.resolve_base_dir(self.config), self.home)
        self.assertEqual(self.paths.resolve_base_dir(str(self.config)), self.home)

    def test_the_config_directory_when_the_usual_one_is_missing_and_cannot_be_made(self):
        if _ROOT:
            self.skipTest("root writes everywhere")
        parent = Path(self.tmp.name).resolve() / "ro-parent"
        parent.mkdir()
        os.chmod(parent, 0o555)
        try:
            with mock.patch.object(self.paths, "DEFAULT_BASE_DIR", parent / "zabbix-mcp"):
                self.assertEqual(self.paths.resolve_base_dir(self.config), self.home)
        finally:
            os.chmod(parent, 0o755)

    def test_the_usual_one_when_it_can_be_written(self):
        self.assertEqual(self.paths.resolve_base_dir(self.config), self.default)

    def test_the_usual_one_when_it_is_missing_and_can_be_made(self):
        self.default.rmdir()
        self.assertEqual(self.paths.resolve_base_dir(self.config), self.default)

    def test_the_usual_one_when_the_config_lives_there_even_read_only(self):
        config = self.default / "config.toml"
        config.write_text("")
        self.read_only_default()
        self.assertEqual(self.paths.resolve_base_dir(config), self.default)

    def test_the_usual_one_when_only_its_data_directories_can_be_written(self):
        """The Docker image run with the config mounted elsewhere."""
        (self.default / "templates").mkdir()
        self.read_only_default()
        self.assertEqual(self.paths.resolve_base_dir(self.config), self.default)

    def test_the_usual_one_without_a_config_path(self):
        self.read_only_default()
        self.assertEqual(self.paths.resolve_base_dir(None), self.default)

    def test_the_environment_wins_over_both(self):
        elsewhere = Path(self.tmp.name).resolve() / "elsewhere"
        os.environ[self.paths.ENV_VAR] = str(elsewhere)
        self.assertEqual(self.paths.resolve_base_dir(self.config), elsewhere)
        self.assertEqual(self.paths.resolve_base_dir(self.default / "config.toml"), elsewhere)
        self.read_only_default()
        self.assertEqual(self.paths.resolve_base_dir(self.config), elsewhere)

    def test_configure_hands_the_directories_to_the_modules(self):
        engine, views_templates, views_uploads, update_check, migration = _modules()
        for base, config in ((self.default, self.config), (None, None)):
            if base is None:
                self.read_only_default()
                base = self.home
                config = self.config
            self.assertEqual(self.paths.configure(config), base)
            self.assertEqual(self.paths.BASE_DIR, base)
            self.assertEqual(engine.CUSTOM_TEMPLATE_DIR, base / "templates")
            self.assertEqual(views_templates.CUSTOM_TEMPLATE_DIR, base / "templates")
            self.assertEqual(migration.CURRENT_TEMPLATE_DIR, base / "templates")
            self.assertEqual(views_uploads.ASSETS_DIR, base / "assets")
            self.assertEqual(views_uploads.TLS_DIR, base / "tls")
            self.assertEqual(update_check.CACHE_PATH, base / "state" / "version-cache.json")

    def test_the_real_default_is_what_it_always_was(self):
        self._patch.stop()
        try:
            self.assertEqual(self.paths.DEFAULT_BASE_DIR, Path("/etc/zabbix-mcp"))
            with mock.patch.object(self.paths, "_default_usable", lambda default: True):
                base = self.paths.resolve_base_dir(self.config)
            self.assertEqual(str(base / "templates"), "/etc/zabbix-mcp/templates")
            self.assertEqual(str(base / "assets"), "/etc/zabbix-mcp/assets")
            self.assertEqual(str(base / "tls"), "/etc/zabbix-mcp/tls")
            self.assertEqual(str(base / "state" / "version-cache.json"), "/etc/zabbix-mcp/state/version-cache.json")
        finally:
            self._patch.start()


class _Portal(_Dirs):

    def portal(self):
        from starlette.testclient import TestClient
        from zabbix_mcp.admin import audit_writer
        from zabbix_mcp.admin.app import AdminApp
        from zabbix_mcp.config import load_config
        from zabbix_mcp.token_store import TokenStore
        patch = mock.patch.object(audit_writer, "AUDIT_LOG_PATH", Path(self.tmp.name) / "audit.log")
        patch.start()
        self.addCleanup(patch.stop)
        config = load_config(str(self.config))
        manager = SimpleNamespace(server_names=["a"], skipped_servers={}, _versions={},
                                  get_server_config=lambda name: config.zabbix_servers[name],
                                  get_version=lambda name: "7.0.0")
        self.admin = AdminApp(config=config, config_path=str(self.config), client_manager=manager,
                              token_store=TokenStore(), oauth_provider=None)
        token = self.admin.sessions.create_session("boss", "admin", "testclient")
        client = TestClient(self.admin.app, follow_redirects=False)
        client.cookies.set("admin_session", token)
        client.headers["X-CSRF-Token"] = self.admin.sessions.validate_session(token).csrf_token
        return client

    @staticmethod
    def flash(response) -> str:
        from urllib.parse import unquote
        return unquote(response.cookies.get("_flash", "").strip('"')).replace("\\054", ",")

    @staticmethod
    def unescaped(page: str) -> str:
        import html
        return html.unescape(page)

    def stored(self) -> dict:
        from zabbix_mcp.config import tomllib
        return tomllib.loads(self.config.read_text())

    def add_template(self, key: str, template_file: str) -> None:
        with self.config.open("a") as f:
            f.write(f'\n[report_templates.{key}]\ndisplay_name = "{key}"\ndescription = "d"\n'
                    f'template_file = {json.dumps(template_file)}\n')

    def use(self, client):
        """template create, logo, certificate, key, update-check cache."""
        from zabbix_mcp.admin.update_check import UpdateChecker
        r = client.post("/templates/create", data={"name": "mine", "display_name": "Mine", "description": "d",
                                                   "html_content": "<h1>{{ company }}</h1>"})
        self.assertEqual((r.status_code, r.headers.get("location")), (303, "/templates"), r.text[:300])
        for kind, name, content in (("logo", "logo.png", _PNG), ("tls_cert", "site.pem", _CERT),
                                    ("tls_key", "site.key", _KEY)):
            r = client.post(f"/settings/upload/{kind}", files={"file": (name, content, "application/octet-stream")})
            self.assertEqual(r.status_code, 303, kind)
        checker = UpdateChecker()
        checker.latest_version, checker.release_url, checker.last_checked = "9.9", "https://example.com/r", 1.0
        checker._save_cache()

    def assert_everything_under(self, base: Path):
        self.assertEqual((base / "templates" / "mine.html").read_text(), "<h1>{{ company }}</h1>")
        self.assertEqual((base / "assets" / "logo.png").read_bytes(), _PNG)
        self.assertEqual((base / "tls" / "cert.pem").read_bytes(), _CERT)
        self.assertEqual((base / "tls" / "key.pem").read_bytes(), _KEY)
        self.assertEqual(json.loads((base / "state" / "version-cache.json").read_text())["latest"], "9.9")
        stored = self.stored()
        self.assertEqual(stored["report_templates"]["mine"]["template_file"], str(base / "templates" / "mine.html"))
        self.assertEqual(stored["server"]["report_logo"], str(base / "assets" / "logo.png"))
        self.assertEqual(stored["server"]["tls_cert_file"], str(base / "tls" / "cert.pem"))
        self.assertEqual(stored["server"]["tls_key_file"], str(base / "tls" / "key.pem"))


class TestThePortalWritesUnderTheDirectoryInForce(_Portal):

    def test_under_the_config_directory_with_the_modes_of_the_installer(self):
        self.read_only_default()
        self.assertEqual(self.paths.configure(self.config), self.home)
        self.use(self.portal())
        self.assert_everything_under(self.home)
        self.assertEqual(sorted(p.name for p in self.default.iterdir()), [], "nothing in the usual directory")
        mode = lambda path: stat.S_IMODE(path.stat().st_mode)  # noqa: E731
        # next to config.toml the group is the primary group of whoever runs
        # the server, not the service group of the installer: owner only
        self.assertEqual(mode(self.home / "tls"), 0o700)
        self.assertEqual(mode(self.home / "templates"), 0o700)
        self.assertEqual(mode(self.home / "state"), 0o700)
        self.assertEqual(mode(self.home / "tls" / "key.pem"), 0o600)

    def test_a_template_made_there_is_one_the_engine_renders(self):
        engine = self.engine()
        self.read_only_default()
        self.paths.configure(self.config)
        self.use(self.portal())
        report = engine.ReportEngine()
        report.load_custom_templates(self.stored()["report_templates"])
        self.assertEqual(report._templates["mine"], "custom/mine.html")
        self.assertEqual(report._env.get_template("custom/mine.html").render(company="ACME"), "<h1>ACME</h1>")

    def test_in_the_usual_directory_when_it_can_be_written(self):
        self.assertEqual(self.paths.configure(self.config), self.default)
        self.use(self.portal())
        self.assert_everything_under(self.default)
        self.assertEqual(sorted(p.name for p in self.home.iterdir()), ["config.toml"])

    def test_an_existing_directory_keeps_its_mode(self):
        (self.default / "tls").mkdir(mode=0o700)
        os.chmod(self.default / "tls", 0o700)
        self.paths.configure(self.config)
        self.use(self.portal())
        self.assertEqual(stat.S_IMODE((self.default / "tls").stat().st_mode), 0o700)

    def test_where_the_environment_says(self):
        elsewhere = Path(self.tmp.name).resolve() / "elsewhere"
        os.environ[self.paths.ENV_VAR] = str(elsewhere)
        self.assertEqual(self.paths.configure(self.config), elsewhere)
        self.use(self.portal())
        self.assert_everything_under(elsewhere)

    def test_the_cache_is_read_back_from_there(self):
        from zabbix_mcp.admin.update_check import UpdateChecker
        self.read_only_default()
        self.paths.configure(self.config)
        (self.home / "state").mkdir()
        (self.home / "state" / "version-cache.json").write_text(
            json.dumps({"latest": "99.0", "release_url": "https://example.com/r", "last_checked": 5.0}))
        checker = UpdateChecker()
        checker._load_cache()
        self.assertEqual((checker.latest_version, checker.last_checked), ("99.0", 5.0))


class TestTheChecksAreNoWider(_Portal):
    """Only templates/ of the data directory is a template root: not the
    directory itself, not what a link or a ".." leads to."""

    SECRET = "TOP-SECRET-CONTENT-147"

    def setUp(self):
        super().setUp()
        self.read_only_default()
        self.paths.configure(self.config)
        self.templates = self.home / "templates"
        self.templates.mkdir()
        self.outside = Path(self.tmp.name).resolve() / "outside"
        self.outside.mkdir()
        (self.outside / "secret.html").write_text(self.SECRET)
        (self.home / "beside.html").write_text(self.SECRET)          # in the data directory, not in templates/
        os.symlink(self.outside / "secret.html", self.templates / "link.html")
        os.symlink(self.outside, self.templates / "dirlink")
        self.cases = {
            "dotdot": "../beside.html",
            "dotdot_abs": str(self.templates / ".." / "beside.html"),
            "deep": "../../../outside/secret.html",
            "absolute": str(self.outside / "secret.html"),
            "base": str(self.home / "beside.html"),
            "config": str(self.config),
            "link": str(self.templates / "link.html"),
            "link_rel": "link.html",
            "dirlink": str(self.templates / "dirlink" / "secret.html"),
            "dirlink_rel": "dirlink/secret.html",
        }
        for key, value in self.cases.items():
            self.add_template(key, value)

    def test_the_engine_never_renders_a_file_outside(self):
        import jinja2
        engine = self.engine()
        report = engine.ReportEngine()
        report.load_custom_templates(self.stored()["report_templates"])
        for key in self.cases:
            name = report._templates.get(key)
            if name is None:
                continue                                   # refused outright
            # an absolute path is taken by its file name inside templates/ only
            self.assertRegex(name, r"^custom/[^/]+$", key)
            try:
                text = report._env.get_template(name).render()
            except jinja2.TemplateNotFound:
                continue
            self.assertNotIn(self.SECRET, text, key)
            self.fail(f"{key}: {name} rendered")
        for key in ("dotdot", "deep", "link_rel", "dirlink_rel"):
            self.assertNotIn(key, report._templates, key)

    def test_the_views_neither_show_nor_change_a_file_outside(self):
        client = self.portal()
        before = self.config.read_text()
        # (a relative template_file is looked up in the built-in directory by
        # the views, as always: those cases belong to the engine test)
        for key in [k for k in self.cases if not k.endswith("_rel")]:
            r = client.get(f"/templates/{key}")
            self.assertEqual((r.status_code, r.headers.get("location")), (303, "/templates"), key)
            r = client.post(f"/templates/{key}", data={"display_name": key, "description": "d",
                                                       "html_content": "<p>overwritten</p>"})
            self.assertEqual(r.status_code, 303, key)
            r = client.get(f"/templates/{key}/preview")
            self.assertNotIn(self.SECRET, r.text, key)
        self.assertEqual(self.config.read_text(), before)
        self.assertEqual((self.outside / "secret.html").read_text(), self.SECRET)
        self.assertEqual((self.home / "beside.html").read_text(), self.SECRET)

    def test_a_delete_removes_the_entry_and_leaves_the_file(self):
        client = self.portal()
        for key in self.cases:
            r = client.post(f"/templates/{key}/delete")
            self.assertEqual(r.status_code, 303, key)
        r = client.post("/templates/bulk-delete", data={"ids": ",".join(self.cases)})
        self.assertIn(r.status_code, (303, 400))
        self.assertTrue(self.config.is_file())
        self.assertEqual((self.outside / "secret.html").read_text(), self.SECRET)
        self.assertEqual((self.home / "beside.html").read_text(), self.SECRET)
        self.assertNotIn("report_templates", self.stored())

    def test_an_upload_name_cannot_leave_its_directory(self):
        client = self.portal()
        for name in ("../../escaped.png", "/tmp/escaped.png", "..\\..\\escaped.png"):
            client.post("/settings/upload/logo", files={"file": (name, _PNG, "image/png")})
        written = sorted(p.relative_to(self.home).parts[0] for p in self.home.rglob("*escaped*"))
        self.assertTrue(written)
        self.assertEqual(set(written), {"assets"})
        self.assertEqual(list(Path(self.tmp.name).resolve().glob("escaped*")), [])


class TestAnEntryThatPointsIntoTheOldDirectory(_Portal):
    """config.toml moved to a user's directory with template_file still
    pointing at /etc/zabbix-mcp/templates: read from there, nothing more."""

    def setUp(self):
        super().setUp()
        (self.default / "templates").mkdir()
        (self.default / "templates" / "old.html").write_text("<p>old {{ company }}</p>")
        (self.default / "beside.html").write_text("SECRET-BESIDE")
        os.chmod(self.default / "templates", 0o555)
        self.read_only_default()
        if self.paths.resolve_base_dir(self.config) != self.home:
            self.skipTest("the stand-in directory is writable here")
        self.paths.configure(self.config)
        self.add_template("old", str(self.default / "templates" / "old.html"))
        self.add_template("beside", str(self.default / "beside.html"))
        self.add_template("up", str(self.default / "templates" / ".." / "beside.html"))

    def test_the_engine_renders_it_from_there(self):
        engine = self.engine()
        report = engine.ReportEngine()
        report.load_custom_templates(self.stored()["report_templates"])
        self.assertEqual(report._templates["old"], "legacy/old.html")
        self.assertEqual(report._env.get_template("legacy/old.html").render(company="ACME"), "<p>old ACME</p>")
        for key in ("beside", "up"):
            self.assertEqual(report._templates[key], "custom/beside.html", key)

    def test_the_portal_and_the_engine_show_the_same_file_when_both_hold_the_name(self):
        """The entry names the old file: that one, not a same-named file in the directory in force."""
        engine = self.engine()
        (self.home / "templates").mkdir()
        (self.home / "templates" / "old.html").write_text("<p>UNRELATED</p>")
        report = engine.ReportEngine()
        report.load_custom_templates(self.stored()["report_templates"])
        self.assertEqual(report._templates["old"], "legacy/old.html")
        rendered = report._env.get_template(report._templates["old"]).render(company="ACME")
        self.assertEqual(rendered, "<p>old ACME</p>")
        client = self.portal()
        page = client.get("/templates/old").text
        self.assertIn("old {{ company }}", self.unescaped(page))
        self.assertNotIn("UNRELATED", page)
        self.assertNotIn("UNRELATED", client.get("/templates/old/preview").text)

    def test_an_edit_is_saved_as_a_new_file_and_the_old_directory_is_not_written(self):
        # writable, so that only the code keeps it untouched
        os.chmod(self.default / "templates", 0o755)
        client = self.portal()
        r = client.post("/templates/old", data={"display_name": "Old one", "description": "d",
                                                "html_content": "<p>edited {{ company }}</p>"})
        self.assertEqual((r.status_code, r.headers.get("location")), (303, "/templates/old"))
        new = self.home / "templates" / "old.html"
        self.assertIn(str(new), self.flash(r))
        self.assertIn("does not write to", self.flash(r))
        self.assertEqual(new.read_text(), "<p>edited {{ company }}</p>")
        self.assertEqual((self.default / "templates" / "old.html").read_text(), "<p>old {{ company }}</p>")
        self.assertEqual(sorted(p.name for p in (self.default / "templates").iterdir()), ["old.html"])
        entry = self.stored()["report_templates"]["old"]
        self.assertEqual((entry["template_file"], entry["display_name"]), (str(new), "Old one"))
        # from now on it is an ordinary template of the directory in force
        self.assertIn("edited {{ company }}", self.unescaped(client.get("/templates/old").text))
        r = client.post("/templates/old", data={"display_name": "Old one", "description": "d",
                                                "html_content": "<p>again</p>"})
        self.assertEqual(self.flash(r), "Template saved.")
        self.assertEqual(new.read_text(), "<p>again</p>")
        engine = self.engine()
        report = engine.ReportEngine()
        report.load_custom_templates(self.stored()["report_templates"])
        self.assertEqual(report._templates["old"], "custom/old.html")
        self.assertEqual((self.default / "templates" / "old.html").read_text(), "<p>old {{ company }}</p>")

    def test_an_edit_is_refused_when_its_copy_would_replace_a_file(self):
        os.chmod(self.default / "templates", 0o755)
        (self.home / "templates").mkdir()
        (self.home / "templates" / "old.html").write_text("<p>UNRELATED</p>")
        before = self.config.read_text()
        r = self.portal().post("/templates/old", data={"display_name": "Old", "description": "d",
                                                       "html_content": "<p>edited</p>"})
        self.assertEqual(r.status_code, 200)
        self.assertIn("Not saved", r.text)
        self.assertIn("already exists", r.text)
        self.assertEqual((self.home / "templates" / "old.html").read_text(), "<p>UNRELATED</p>")
        self.assertEqual((self.default / "templates" / "old.html").read_text(), "<p>old {{ company }}</p>")
        self.assertEqual(self.config.read_text(), before)

    def test_a_copy_is_taken_back_when_config_toml_cannot_be_updated(self):
        from zabbix_mcp.admin.views import templates as views_templates
        os.chmod(self.default / "templates", 0o755)
        client = self.portal()
        with mock.patch.object(views_templates, "save_config_document", side_effect=OSError("disk full")):
            r = client.post("/templates/old", data={"display_name": "Old", "description": "d",
                                                    "html_content": "<p>edited</p>"})
        self.assertEqual(r.status_code, 200)
        self.assertIn("Not saved", r.text)
        self.assertFalse((self.home / "templates" / "old.html").exists())
        self.assertEqual((self.default / "templates" / "old.html").read_text(), "<p>old {{ company }}</p>")

    def test_the_portal_shows_it_and_does_not_delete_the_file(self):
        client = self.portal()
        r = client.get("/templates/old")
        self.assertEqual(r.status_code, 200)
        self.assertIn("old {{ company }}", self.unescaped(r.text))
        for key in ("beside", "up"):
            r = client.get(f"/templates/{key}")
            self.assertEqual((r.status_code, r.headers.get("location")), (303, "/templates"), key)
            self.assertNotIn("SECRET-BESIDE", client.get(f"/templates/{key}/preview").text, key)
        os.chmod(self.default / "templates", 0o755)
        os.chmod(self.default, 0o755)
        r = client.post("/templates/old/delete")
        self.assertEqual(r.status_code, 303)
        self.assertTrue((self.default / "templates" / "old.html").is_file())
        self.assertNotIn("old", self.stored().get("report_templates", {}))

    def test_no_old_directory_when_it_is_the_one_in_force(self):
        os.chmod(self.default, 0o755)
        self.paths.configure(self.default / "config.toml")
        self.assertIsNone(self.paths.legacy_templates_dir(self.paths.templates_dir()))


class TestItStaysWhereTheDataIs(_Dirs):
    """The directory must not change between two starts of one installation."""

    def test_data_next_to_config_toml_keeps_the_directory_when_the_usual_one_becomes_writable(self):
        self.read_only_default()
        self.assertEqual(self.paths.configure(self.config), self.home)
        (self.home / "templates").mkdir()
        (self.home / "templates" / "mine.html").write_text("<p>mine</p>")
        # /etc/zabbix-mcp made writable later, or the server started once as root
        os.chmod(self.default, 0o755)
        self.assertEqual(self.paths.resolve_base_dir(self.config), self.home)
        self.assertEqual(self.paths.configure(self.config), self.home)
        engine = _modules()[0]
        self.assertTrue((engine.CUSTOM_TEMPLATE_DIR / "mine.html").is_file())

    def test_any_of_the_four_directories_with_content_holds_it(self):
        for name in ("templates", "assets", "tls", "state"):
            self.assertEqual(self.paths.resolve_base_dir(self.config), self.default, name)
            (self.home / name).mkdir()
            self.assertEqual(self.paths.resolve_base_dir(self.config), self.default, f"{name}, empty")
            (self.home / name / "file").write_text("x")
            self.assertEqual(self.paths.resolve_base_dir(self.config), self.home, name)
            (self.home / name / "file").unlink()
            (self.home / name).rmdir()
        (self.home / "other").mkdir()
        (self.home / "other" / "file").write_text("x")
        (self.home / "templates").write_text("a file, not a directory")
        self.assertEqual(self.paths.resolve_base_dir(self.config), self.default)

    def test_the_override_set_and_unset_again(self):
        (self.home / "state").mkdir()
        (self.home / "state" / "version-cache.json").write_text("{}")
        elsewhere = Path(self.tmp.name).resolve() / "elsewhere"
        os.environ[self.paths.ENV_VAR] = str(elsewhere)
        self.assertEqual(self.paths.resolve_base_dir(self.config), elsewhere)      # the override still wins
        del os.environ[self.paths.ENV_VAR]
        self.assertEqual(self.paths.resolve_base_dir(self.config), self.home)

    def test_a_config_in_the_usual_directory_is_not_moved_by_anything(self):
        config = self.default / "config.toml"
        config.write_text("")
        (self.default / "templates").mkdir()
        (self.default / "templates" / "t.html").write_text("x")
        self.assertEqual(self.paths.resolve_base_dir(config), self.default)

    def test_every_start_logs_the_directory_and_why(self):
        with self.assertLogs("zabbix_mcp.paths", level="INFO") as logs:
            self.paths.configure(self.config)
        self.assertEqual(len(logs.records), 1)
        self.assertEqual(logs.records[0].levelname, "INFO")
        self.assertIn(f"Data directory: {self.default} (", logs.output[0])
        elsewhere = Path(self.tmp.name).resolve() / "elsewhere"
        os.environ[self.paths.ENV_VAR] = str(elsewhere)
        with self.assertLogs("zabbix_mcp.paths", level="INFO") as logs:
            self.paths.configure(self.config)
        self.assertEqual(len(logs.records), 1)
        self.assertIn(f"Data directory: {elsewhere} (set by ZABBIX_MCP_DATA_DIR)", logs.output[0])
        del os.environ[self.paths.ENV_VAR]
        self.read_only_default()
        with self.assertLogs("zabbix_mcp.paths", level="INFO") as logs:
            self.paths.configure(self.config)
        self.assertIn(f"Data directory: {self.home} (next to config.toml", logs.output[0])
        self.assertIn("cannot be written", logs.output[0])


class TestAnOverrideThatCannotBeUsed(_Dirs):

    def _ignored(self, value: str, word: str, expected: Path):
        os.environ[self.paths.ENV_VAR] = value
        with self.assertLogs("zabbix_mcp.paths", level="INFO") as logs:
            self.assertEqual(self.paths.configure(self.config), expected)
        warnings = [r for r in logs.records if r.levelname == "WARNING"]
        self.assertEqual(len(warnings), 1, logs.output)
        self.assertIn("ZABBIX_MCP_DATA_DIR", warnings[0].getMessage())
        self.assertIn("ignored", warnings[0].getMessage())
        self.assertIn(word, warnings[0].getMessage())
        infos = [r.getMessage() for r in logs.records if r.levelname == "INFO"]
        self.assertEqual(len(infos), 1)
        self.assertIn(f"Data directory: {expected} (", infos[0])
        self.assertNotIn("set by", infos[0])

    def test_a_relative_path(self):
        for value in ("data", "./data", "~/data", "../data"):
            self._ignored(value, "not an absolute path", self.default)

    def test_a_file(self):
        target = Path(self.tmp.name).resolve() / "a-file"
        target.write_text("x")
        self._ignored(str(target), "not a directory", self.default)

    def test_a_directory_that_cannot_be_written(self):
        if _ROOT:
            self.skipTest("root writes everywhere")
        target = Path(self.tmp.name).resolve() / "ro"
        target.mkdir()
        os.chmod(target, 0o555)
        try:
            self._ignored(str(target), "cannot be written", self.default)
            self._ignored(str(target / "deeper" / "still"), "cannot be created", self.default)
            # the normal rule applies, whatever it gives
            os.chmod(self.default, 0o555)
            self._ignored(str(target), "cannot be written", self.home)
        finally:
            os.chmod(target, 0o755)

    def test_one_that_can_be_made_is_used_without_a_warning(self):
        target = Path(self.tmp.name).resolve() / "new" / "deeper"
        os.environ[self.paths.ENV_VAR] = str(target)
        with self.assertLogs("zabbix_mcp.paths", level="INFO") as logs:
            self.assertEqual(self.paths.configure(self.config), target)
        self.assertEqual([r.levelname for r in logs.records], ["INFO"])


class TestAFileThatIsAlreadyThere(_Portal):
    """Next to a config.toml in somebody's directory, templates/ and assets/
    may hold files that are not the server's."""

    def setUp(self):
        super().setUp()
        self.read_only_default()
        self.paths.configure(self.config)

    def _create(self, client, name="index"):
        return client.post("/templates/create", data={"name": name, "display_name": name.title(), "description": "d",
                                                      "html_content": "<h1>{{ company }}</h1>"})

    def test_a_template_is_not_created_over_a_file(self):
        (self.home / "templates").mkdir()
        (self.home / "templates" / "index.html").write_text("SOMEBODY'S PAGE")
        client = self.portal()
        before = self.config.read_text()
        r = self._create(client)
        self.assertEqual(r.status_code, 200)
        self.assertIn("Not created", r.text)
        self.assertIn("already exists", r.text)
        self.assertEqual((self.home / "templates" / "index.html").read_text(), "SOMEBODY'S PAGE")
        self.assertEqual(self.config.read_text(), before)
        # a link is not followed either
        target = Path(self.tmp.name).resolve() / "linked.html"
        os.symlink(target, self.home / "templates" / "linked.html")
        r = self._create(client, "linked")
        self.assertIn("Not created", r.text)
        self.assertFalse(target.exists())
        # another name is fine, and the same one again is refused as a template
        r = self._create(client, "mine")
        self.assertEqual((r.status_code, r.headers.get("location")), (303, "/templates"))
        self.assertIn("already exists", self._create(client, "mine").text)

    def test_the_file_of_a_create_that_failed_is_not_left_behind(self):
        from zabbix_mcp.admin.views import templates as views_templates
        client = self.portal()
        with mock.patch.object(views_templates, "add_config_table", side_effect=OSError("disk full")):
            r = self._create(client, "mine")
        self.assertIn("Not created", r.text)
        self.assertFalse((self.home / "templates" / "mine.html").exists())
        r = self._create(client, "mine")
        self.assertEqual((r.status_code, r.headers.get("location")), (303, "/templates"))

    def _logo(self, client, name="photo.png", content=_PNG):
        return client.post("/settings/upload/logo", files={"file": (name, content, "image/png")})

    def test_a_logo_does_not_replace_a_file_that_is_not_the_logo(self):
        (self.home / "assets").mkdir()
        (self.home / "assets" / "photo.png").write_bytes(b"SOMEBODY'S PHOTO")
        client = self.portal()
        before = self.config.read_text()
        r = self._logo(client)
        self.assertEqual(r.status_code, 303)
        self.assertIn("Logo not uploaded", self.flash(r))
        self.assertIn("already exists", self.flash(r))
        self.assertEqual((self.home / "assets" / "photo.png").read_bytes(), b"SOMEBODY'S PHOTO")
        self.assertEqual(self.config.read_text(), before)
        # under another name it is stored, and the current logo can be replaced
        r = self._logo(client, "logo.png")
        self.assertIn("Logo uploaded", self.flash(r))
        newer = _PNG + b"\x00newer"
        r = self._logo(client, "logo.png", newer)
        self.assertIn("Logo uploaded", self.flash(r))
        self.assertEqual((self.home / "assets" / "logo.png").read_bytes(), newer)
        # the other file is still not the logo
        self.assertIn("Logo not uploaded", self.flash(self._logo(client)))
        self.assertEqual((self.home / "assets" / "photo.png").read_bytes(), b"SOMEBODY'S PHOTO")

    def test_in_the_usual_directory_a_logo_replaces_a_file_of_its_name_as_always(self):
        os.chmod(self.default, 0o755)
        self.assertEqual(self.paths.configure(self.config), self.default)
        (self.default / "assets").mkdir()
        (self.default / "assets" / "photo.png").write_bytes(b"AN OLDER LOGO")
        r = self._logo(self.portal())
        self.assertIn("Logo uploaded", self.flash(r))
        self.assertEqual((self.default / "assets" / "photo.png").read_bytes(), _PNG)


class TestTheCheckoutIgnoresTheDataDirectories(unittest.TestCase):
    """A user-mode install keeps config.toml, and so the data, in the repository root."""

    def test_git_and_docker_ignore_them(self):
        root = Path(__file__).resolve().parent.parent
        for name in (".gitignore", ".dockerignore"):
            lines = (root / name).read_text().splitlines()
            for entry in ("/templates/", "/assets/", "/tls/", "/state/"):
                self.assertIn(entry, lines, name)
        # anchored at the root: the package's own templates are not ignored
        self.assertTrue((root / "src" / "zabbix_mcp" / "reporting" / "templates" / "base.html").is_file())


class TestTheMigrationFromV116(_Dirs):

    def test_nothing_is_created_when_there_is_nothing_to_migrate(self):
        from zabbix_mcp import template_migration
        self.read_only_default()
        self.paths.configure(self.config)
        root = Path(self.tmp.name).resolve()
        (root / "empty-legacy").mkdir()
        for legacy in (root / "no-such-directory", root / "empty-legacy"):
            with mock.patch.object(template_migration, "LEGACY_TEMPLATE_DIR", legacy):
                template_migration.migrate_custom_templates(self.config)
            self.assertEqual(sorted(p.name for p in self.home.iterdir()), ["config.toml"], legacy.name)

    def test_templates_move_into_the_directory_in_force(self):
        from zabbix_mcp import template_migration
        self.read_only_default()
        self.paths.configure(self.config)
        legacy = Path(self.tmp.name).resolve() / "var-log-templates"
        legacy.mkdir()
        (legacy / "t.html").write_text("<p>t</p>")
        with self.config.open("a") as f:
            f.write(f'\n[report_templates.t]\ndisplay_name = "t"\ntemplate_file = "{legacy}/t.html"\n')
        with mock.patch.object(template_migration, "LEGACY_TEMPLATE_DIR", legacy):
            template_migration.migrate_custom_templates(self.config)
        self.assertEqual((self.home / "templates" / "t.html").read_text(), "<p>t</p>")
        from zabbix_mcp.config import tomllib
        stored = tomllib.loads(self.config.read_text())
        self.assertEqual(stored["report_templates"]["t"]["template_file"], str(self.home / "templates" / "t.html"))


if __name__ == "__main__":
    unittest.main()
