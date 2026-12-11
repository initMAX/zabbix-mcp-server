"""v1.47.1: Kilo in the client wizard, and the three findings of the code scanning."""
from __future__ import annotations

import io
import json
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stderr
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from zabbix_mcp.admin import wizard_clients  # noqa: E402
from zabbix_mcp.admin.views import wizard as wizard_view  # noqa: E402

try:
    import tomllib
except ModuleNotFoundError:  # Python 3.10
    import tomli as tomllib


def _kilo(token="tok-123", mode="bearer", zabbix=""):
    return wizard_view._render_snippet(wizard_clients.CLIENTS["kilo"], "prod", "http",
                                       "https://mcp.example.com/mcp", token if mode == "bearer" else "",
                                       mode, zabbix)


class TestKiloInTheWizard(unittest.TestCase):

    def test_there_are_twenty_clients_and_kilo_is_one(self):
        self.assertEqual(len(wizard_clients.CLIENTS), 20)
        self.assertEqual(wizard_clients.CLIENTS["kilo"]["checked"], "2026-12")

    def test_with_a_token_it_is_a_remote_entry_under_mcp_with_the_header(self):
        entry = json.loads(_kilo())["mcp"]["prod"]
        self.assertEqual(entry["type"], "remote")
        self.assertEqual(entry["url"], "https://mcp.example.com/mcp")
        self.assertEqual(entry["headers"], {"Authorization": "Bearer tok-123"})
        self.assertIs(entry["oauth"], False, "a header and a sign-in at once would have Kilo start the sign-in")

    def test_the_callers_zabbix_token_rides_along(self):
        entry = json.loads(_kilo(zabbix="<your Zabbix API token>"))["mcp"]["prod"]
        self.assertEqual(entry["headers"]["X-Zabbix-Token"], "<your Zabbix API token>")

    def test_with_oauth_there_is_no_header_and_sign_in_is_left_on(self):
        entry = json.loads(_kilo(mode="oauth"))["mcp"]["prod"]
        self.assertEqual(set(entry), {"type", "url", "enabled"})


class TestTheFirstPasswordStaysOutOfTheLog(unittest.TestCase):

    def run_bootstrap(self):
        from zabbix_mcp.admin_bootstrap import bootstrap_admin_if_needed
        fd, path = tempfile.mkstemp(suffix=".toml")
        with os.fdopen(fd, "w") as f:
            f.write('[zabbix.lab]\nurl = "http://zabbix.example.com"\napi_token = "tok"\n[admin]\nenabled = true\n')
        err = io.StringIO()
        try:
            with self.assertLogs("zabbix_mcp", level="DEBUG") as logs, redirect_stderr(err):
                bootstrap_admin_if_needed(path)
            with open(path, "rb") as f:
                doc = tomllib.load(f)
        finally:
            os.unlink(path)
        return err.getvalue(), "\n".join(r.getMessage() for r in logs.records), doc

    def test_it_is_on_standard_error_and_not_in_a_log_record(self):
        shown, logged, doc = self.run_bootstrap()
        self.assertIn("admin", doc["admin"]["users"])
        line = next(l for l in shown.splitlines() if "Password:" in l)
        password = line.split("Password:", 1)[1].strip()
        self.assertGreaterEqual(len(password), 12)
        self.assertNotIn(password, logged)
        self.assertNotIn("Password:", logged)

    def test_the_log_says_where_to_look(self):
        _, logged, _ = self.run_bootstrap()
        self.assertIn("standard error", logged)
        self.assertIn("docker logs", logged)


class TestARefusedOAuthClientIsNotQuoted(unittest.TestCase):

    def test_fields_and_reasons_but_no_values(self):
        from mcp.shared.auth import OAuthClientInformationFull
        from zabbix_mcp.server import _validation_summary
        try:
            OAuthClientInformationFull.model_validate(
                {"client_id": "abc", "client_secret": ["S3CRET-VALUE"], "redirect_uris": "not-a-list"})
        except Exception as exc:  # noqa: BLE001
            self.assertIn("S3CRET-VALUE", str(exc), "the error itself quotes the value: that is why it is not logged")
            summary = _validation_summary(exc)
        else:
            self.fail("the model accepted a secret that is a list")
        self.assertIn("client_secret", summary)
        self.assertIn("redirect_uris", summary)
        self.assertNotIn("S3CRET-VALUE", summary)
        self.assertNotIn("not-a-list", summary)

    def test_another_kind_of_error_is_named_by_its_type(self):
        from zabbix_mcp.server import _validation_summary
        self.assertEqual(_validation_summary(ValueError("the secret is hunter2")), "ValueError")


class TestWhichHostIsOpenAI(unittest.TestCase):

    def key(self, base_url):
        from zabbix_mcp.admin.ai_template import OpenAIProvider
        return OpenAIProvider(api_key="k", base_url=base_url)._token_key()

    def test_openai_itself(self):
        self.assertEqual(self.key("https://api.openai.com/v1"), "max_completion_tokens")
        self.assertEqual(self.key("https://API.OpenAI.com/v1"), "max_completion_tokens")

    def test_an_address_that_only_contains_the_name_is_not_openai(self):
        for url in ("https://proxy.example.com/api.openai.com/v1", "https://api.openai.com.example.net/v1",
                    "http://localhost:11434/v1", "not a url"):
            self.assertEqual(self.key(url), "max_tokens", url)



class TestTheRegistryEntryFollowsTheRelease(unittest.TestCase):
    """server.json is what the official MCP Registry publishes: the workflow
    refuses a release whose files disagree, this says so before the tag."""

    ROOT = Path(__file__).resolve().parent.parent

    def setUp(self):
        self.entry = json.loads((self.ROOT / "server.json").read_text())

    def test_it_names_the_version_of_the_package(self):
        from zabbix_mcp import __version__
        self.assertEqual(self.entry["version"], __version__)
        self.assertEqual(self.entry["packages"][0]["identifier"],
                         f"ghcr.io/initmax/zabbix-mcp-server:{__version__}")
        self.assertIn(f'version = "{__version__}"', (self.ROOT / "pyproject.toml").read_text())

    def test_the_gemini_extension_names_the_same_version(self):
        from zabbix_mcp import __version__
        manifest = json.loads((self.ROOT / "gemini-extension.json").read_text())
        self.assertEqual(manifest["version"], __version__)
        server = manifest["mcpServers"]["zabbix"]
        variables = {s["envVar"] for s in manifest["settings"]}
        self.assertEqual(server["httpUrl"], "${ZABBIX_MCP_URL}")
        self.assertEqual(server["headers"], {"Authorization": "Bearer ${ZABBIX_MCP_TOKEN}"})
        self.assertEqual(variables, {"ZABBIX_MCP_URL", "ZABBIX_MCP_TOKEN"})
        self.assertTrue(next(s for s in manifest["settings"] if s["envVar"] == "ZABBIX_MCP_TOKEN")["sensitive"])

    def test_the_image_carries_the_name_the_registry_checks(self):
        dockerfile = (self.ROOT / "Dockerfile").read_text()
        self.assertIn(f'LABEL io.modelcontextprotocol.server.name="{self.entry["name"]}"', dockerfile)

    def test_the_description_fits_the_registry(self):
        self.assertLessEqual(len(self.entry["description"]), 100)

    def test_the_arguments_are_the_ones_the_server_takes(self):
        package = self.entry["packages"][0]
        self.assertEqual(package["transport"], {"type": "stdio"})
        self.assertEqual([(a["name"], a["value"]) for a in package["packageArguments"]],
                         [("--config", "/etc/zabbix-mcp/config.toml"), ("--transport", "stdio")])
        # no file to mount: the image writes its config from these (env_config)
        self.assertNotIn("runtimeArguments", package)
        variables = {v["name"]: v for v in package["environmentVariables"]}
        self.assertTrue(variables["ZABBIX_URL"]["isRequired"])
        self.assertTrue(variables["ZABBIX_API_TOKEN"]["isRequired"] and variables["ZABBIX_API_TOKEN"]["isSecret"])
        self.assertNotIn("MCP_AUTH_TOKEN", variables, "stdio has no listener to protect")



class TestAnImportFileThatIsNotText(unittest.TestCase):
    """The descriptor of source_file was closed twice when the file was not
    UTF-8 (the caller saw "Bad file descriptor"), and leaked on another error."""

    def descriptors(self):
        return {int(n) for n in os.listdir("/dev/fd")} if os.path.isdir("/dev/fd") else None

    def test_it_is_refused_with_a_sentence_and_no_descriptor_is_left(self):
        from zabbix_mcp.server import _resolve_source_file
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "template.yaml")
            with open(path, "wb") as f:
                f.write(b"\xff\xfe\x00binary")
            before = self.descriptors()
            with self.assertRaises(ValueError) as ctx:
                _resolve_source_file({"source_file": path}, allowed_import_dirs=[tmp])
            self.assertEqual(str(ctx.exception), "source_file is not UTF-8 text.")
            self.assertNotIsInstance(ctx.exception, UnicodeDecodeError)
            if before is not None:
                self.assertEqual(self.descriptors(), before)

    def test_a_text_file_is_read_as_before(self):
        from zabbix_mcp.server import _resolve_source_file
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "template.yaml")
            with open(path, "w", encoding="utf-8") as f:
                f.write("zabbix_export: {}\n")
            before = self.descriptors()
            result = _resolve_source_file({"source_file": path}, allowed_import_dirs=[tmp])
            self.assertEqual((result["source"], result["format"]), ("zabbix_export: {}\n", "yaml"))
            if before is not None:
                self.assertEqual(self.descriptors(), before)


if __name__ == "__main__":
    unittest.main()
