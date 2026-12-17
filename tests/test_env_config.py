"""The first config.toml written from environment variables (a container with no file)."""
from __future__ import annotations

import os
import stat
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from zabbix_mcp import env_config  # noqa: E402
from zabbix_mcp.config import ConfigError, load_config  # noqa: E402

try:
    import tomllib
except ModuleNotFoundError:  # Python 3.10
    import tomli as tomllib

ENV = {"ZABBIX_URL": "https://zabbix.example.com", "ZABBIX_API_TOKEN": "zbx-secret-token",
       "MCP_AUTH_TOKEN": "mcp-secret-token-0123456789"}


class _Case(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = os.path.join(self.tmp.name, "config.toml")

    def write(self, **more):
        env = {**ENV, **more}
        return env_config.write_if_missing(self.path, {k: v for k, v in env.items() if v is not None})

    def doc(self):
        with open(self.path, "rb") as f:
            return tomllib.load(f)


class TestWhenItWrites(_Case):

    def test_no_file_and_the_variables_make_a_config(self):
        self.assertTrue(self.write())
        doc = self.doc()
        self.assertEqual(doc["zabbix"]["main"]["url"], "https://zabbix.example.com")
        self.assertEqual(doc["server"]["host"], "0.0.0.0")
        self.assertIs(doc["zabbix"]["main"]["read_only"], True)
        self.assertIs(doc["admin"]["enabled"], True)

    def test_an_existing_file_is_never_touched(self):
        Path(self.path).write_text("# mine\n")
        self.assertFalse(self.write())
        self.assertEqual(Path(self.path).read_text(), "# mine\n")

    def test_without_zabbix_url_nothing_happens(self):
        self.assertFalse(self.write(ZABBIX_URL=None))
        self.assertFalse(os.path.exists(self.path))

    def test_an_empty_zabbix_url_says_what_to_set(self):
        for value in ("", "  "):
            with self.subTest(value=value):
                with self.assertRaisesRegex(ConfigError, "ZABBIX_URL is empty.*ZABBIX_API_TOKEN.*MCP_AUTH_TOKEN"):
                    self.write(ZABBIX_URL=value)
                self.assertFalse(os.path.exists(self.path))

    def test_an_empty_zabbix_url_does_not_matter_when_there_is_a_file(self):
        Path(self.path).write_text("# mine\n")
        self.assertFalse(self.write(ZABBIX_URL=""))

    def test_the_file_is_for_its_owner_only(self):
        self.write()
        self.assertEqual(stat.S_IMODE(os.stat(self.path).st_mode), 0o600)


class TestSecretsStayInTheEnvironment(_Case):

    def test_neither_token_is_copied_into_the_file(self):
        self.write()
        text = Path(self.path).read_text()
        self.assertNotIn("zbx-secret-token", text)
        self.assertNotIn("mcp-secret-token", text)
        self.assertIn('api_token = "${ZABBIX_API_TOKEN}"', text)

    def test_the_mcp_token_is_stored_as_its_hash_and_needs_no_variable_later(self):
        import hashlib
        self.write()
        doc = self.doc()
        self.assertEqual(doc["tokens"]["env"]["token_hash"],
                         "sha256:" + hashlib.sha256(ENV["MCP_AUTH_TOKEN"].encode()).hexdigest())
        self.assertNotIn("auth_token", doc["server"], "a reference would stop the start once the variable is gone")
        self.assertIs(doc["server"]["require_auth"], True)

    def test_the_token_store_accepts_that_token_and_no_other(self):
        from zabbix_mcp.token_store import TokenStore
        self.write()
        store = TokenStore()
        store.load_from_config(self.doc()["tokens"])
        self.assertIsNotNone(store.verify(ENV["MCP_AUTH_TOKEN"]))
        self.assertIsNone(store.verify("something-else-0123456789"))

    def test_the_loader_reads_the_file_with_the_tokens_from_the_environment(self):
        self.write()
        old = {k: os.environ.get(k) for k in ENV}
        os.environ.update(ENV)
        try:
            config = load_config(self.path)
        finally:
            for k, v in old.items():
                if v is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = v
        server = config.zabbix_servers["main"]
        self.assertEqual(server.url, "https://zabbix.example.com")
        self.assertEqual(server.api_token, "zbx-secret-token")
        self.assertTrue(server.read_only)


class TestWhatIsRefused(_Case):

    def refused(self, **more):
        with self.assertRaises(ConfigError) as ctx:
            self.write(**more)
        self.assertFalse(os.path.exists(self.path), "nothing is written when the variables are refused")
        return str(ctx.exception)

    def test_no_api_token(self):
        self.assertIn("ZABBIX_API_TOKEN", self.refused(ZABBIX_API_TOKEN=None))

    def test_no_mcp_token_because_the_port_would_be_open(self):
        self.assertIn("MCP_AUTH_TOKEN", self.refused(MCP_AUTH_TOKEN=" "))

    def test_an_address_that_is_not_http(self):
        self.assertIn("ZABBIX_URL", self.refused(ZABBIX_URL="zabbix.example.com"))

    def test_a_switch_that_is_no_switch(self):
        self.assertIn("ZABBIX_READ_ONLY", self.refused(ZABBIX_READ_ONLY="maybe"))

    def test_a_server_name_that_would_break_the_section(self):
        self.assertIn("ZABBIX_SERVER_NAME", self.refused(ZABBIX_SERVER_NAME='x]\n[server'))
        self.assertIn("ZABBIX_SERVER_NAME", self.refused(ZABBIX_SERVER_NAME="\u00e9"))

    def test_what_the_loader_refuses_leaves_no_file_to_block_the_next_try(self):
        for bad in ({"MCP_PUBLIC_URL": "https://mcp.example.com/mcp"}, {"ZABBIX_URL": "https://"}):
            message = self.refused(**bad)
            self.assertIn("do not make a valid configuration", message)
            self.assertEqual(os.listdir(self.tmp.name), [], "no temporary file either")
        self.assertTrue(self.write(), "the corrected variables work at once")

    def test_a_dangling_symlink_is_left_alone(self):
        os.symlink(os.path.join(self.tmp.name, "nowhere"), self.path)
        self.assertFalse(self.write())

    def test_a_directory_that_cannot_be_written_says_what_to_mount(self):
        self.path = os.path.join(self.tmp.name, "missing-dir", "config.toml")
        with self.assertRaises(ConfigError) as ctx:
            self.write()
        self.assertIn("mount", str(ctx.exception))


class TestTheOptionalVariables(_Case):

    def test_name_writes_and_tls(self):
        self.write(ZABBIX_SERVER_NAME="prod-eu", ZABBIX_READ_ONLY="false", ZABBIX_VERIFY_SSL="0",
                   MCP_PUBLIC_URL="https://mcp.example.com")
        doc = self.doc()
        self.assertEqual(list(doc["zabbix"]), ["prod-eu"])
        self.assertIs(doc["zabbix"]["prod-eu"]["read_only"], False)
        self.assertIs(doc["zabbix"]["prod-eu"]["verify_ssl"], False)
        self.assertEqual(doc["server"]["public_url"], "https://mcp.example.com")

    def test_a_value_cannot_add_a_key_of_its_own(self):
        text = env_config.render({**ENV, "ZABBIX_URL": 'https://zabbix.example.com/"\nread_only = false\n#',
                                  "MCP_PUBLIC_URL": 'https://x.example.com"\nhost = "evil'})
        doc = tomllib.loads(text)
        self.assertIs(doc["zabbix"]["main"]["read_only"], True)
        self.assertEqual(doc["server"]["host"], "0.0.0.0")
        self.assertIn("\n", doc["zabbix"]["main"]["url"])


class TestStartedOverStdio(_Case):
    """--transport stdio: a client runs the image itself, there is no port."""

    def write_stdio(self, **more):
        env = {**ENV, **more}
        return env_config.write_if_missing(self.path, {k: v for k, v in env.items() if v is not None}, transport="stdio")

    def test_two_variables_are_enough(self):
        self.assertTrue(self.write_stdio(MCP_AUTH_TOKEN=None))
        doc = self.doc()
        self.assertEqual(doc["server"], {"transport": "stdio"})
        self.assertIs(doc["admin"]["enabled"], False)
        self.assertNotIn("tokens", doc)
        self.assertEqual(doc["zabbix"]["main"]["api_token"], "${ZABBIX_API_TOKEN}")
        self.assertIs(doc["zabbix"]["main"]["read_only"], True)

    def test_the_networked_file_still_needs_the_token(self):
        with self.assertRaises(ConfigError):
            self.write(MCP_AUTH_TOKEN=None)
        with self.assertRaises(ConfigError):
            env_config.write_if_missing(self.path, {k: v for k, v in ENV.items() if k != "MCP_AUTH_TOKEN"},
                                        transport="http")


if __name__ == "__main__":
    unittest.main()
