#
# Zabbix MCP Server
# Copyright (C) 2026 initMAX s.r.o.
# Licensed under the GNU Affero General Public License v3.
# See LICENSE for details.
#

"""deploy/install.sh: the commands and update steps that need no root and no
systemd, run for real against a throw-away directory tree.

The installer is copied with its three directories pointed at a temp dir and
the root check switched off; ``venv/bin/python`` there is a wrapper around the
interpreter running the tests. Nothing outside the temp dir is touched.

What is pinned here:

- ``generate-token <name>``: the documented form was refused as an unknown
  argument; a name with a quote or a backslash made config.toml unparsable.
- ``test-config`` on a broken config said nothing at all (``set -e`` ended
  the script on the failing command substitution, before the message).
- the update step that turns ``auth_token`` into ``[tokens.legacy]`` read the
  value with grep/sed: an inline comment or a ``=`` inside the token gave a
  hash of something else, and with a ``[tokens.*]`` table present the server
  no longer accepts ``auth_token`` itself - the client was locked out.
- ``port`` / ``host`` with an inline comment were not read (health check on
  the default port).
- an update that has to recreate a broken venv dropped PDF reporting.
"""

from __future__ import annotations

import hashlib
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import tomlkit

from zabbix_mcp.token_store import TokenStore

REPO = Path(__file__).resolve().parents[1]
INSTALL_SH = REPO / "deploy" / "install.sh"
BASH = shutil.which("bash")
MAIN_MARKER = 'COMMAND=""\nORIGINAL_ARGS=("$@")'

MINIMAL = (
    '[server]\n'
    'transport = "http"\n'
    'host = "127.0.0.1"\n'
    'port = 8080\n'
    '{extra}'
    '\n'
    '[zabbix.a]\n'
    'url = "http://127.0.0.1"\n'
    'api_token = "x"\n'
)


@unittest.skipUnless(BASH and os.name == "posix" and INSTALL_SH.is_file(),
                     "needs bash and deploy/install.sh")
class InstallScriptCase(unittest.TestCase):

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="zmcp-install-"))
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.opt, self.etc, self.log = (self.tmp / n for n in ("opt", "etc", "log"))
        for d in (self.opt / "venv" / "bin", self.etc, self.log):
            d.mkdir(parents=True)
        py = self.opt / "venv" / "bin" / "python"
        # A stand-in for the venv's python. The installer starts it in isolated
        # mode (-I), where a venv still finds its own packages; this one finds
        # the package through PYTHONPATH, which -I would leave out.
        py.write_text(f'#!/bin/sh\n[ "$1" = "-I" ] && shift\nexec "{sys.executable}" "$@"\n')
        py.chmod(py.stat().st_mode | stat.S_IXUSR)

        text = INSTALL_SH.read_text(encoding="utf-8")
        for var, d in (("INSTALL_DIR", self.opt), ("CONFIG_DIR", self.etc), ("LOG_DIR", self.log)):
            text, n = re.subn(rf'^{var}=.*$', f'{var}="{d}"', text, count=1, flags=re.M)
            self.assertEqual(n, 1, var)
        self.assertIn(MAIN_MARKER, text)
        self.funcs = self.tmp / "funcs.sh"
        self.funcs.write_text(text.split(MAIN_MARKER)[0], encoding="utf-8")
        text, n = re.subn(r'^need_root$', ':', text, flags=re.M)   # the tests are not root
        self.assertEqual(n, 1)
        self.script = self.tmp / "install.sh"
        self.script.write_text(text, encoding="utf-8")

        self.config = self.etc / "config.toml"
        # TMPDIR: the diagnostic of a recreated venv (mktemp) stays in the temp dir
        self.env = dict(os.environ, PYTHONPATH=str(REPO / "src"), LC_ALL="C", TMPDIR=str(self.tmp))

    def write_config(self, extra: str = "") -> None:
        self.config.write_text(MINIMAL.format(extra=extra), encoding="utf-8")

    def read_config(self) -> dict:
        return tomlkit.parse(self.config.read_text(encoding="utf-8")).unwrap()

    def run_script(self, *args: str) -> subprocess.CompletedProcess:
        return subprocess.run([BASH, str(self.script), *args], env=self.env, text=True,
                              capture_output=True, stdin=subprocess.DEVNULL, timeout=120)

    def run_funcs(self, body: str) -> subprocess.CompletedProcess:
        """The installer's functions, then *body* (set -e off, as inside ``||``)."""
        return subprocess.run([BASH, "-c", f'source "{self.funcs}"; set +e\n{body}'],
                              env=self.env, text=True, capture_output=True,
                              stdin=subprocess.DEVNULL, timeout=120)


class TestGenerateToken(InstallScriptCase):

    def test_name_is_taken_from_the_command_line(self):
        self.write_config()
        r = self.run_script("generate-token", "claude")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        entry = self.read_config()["tokens"]["claude"]
        self.assertEqual(entry["name"], "claude")
        raw = re.search(r"zmcp_[0-9a-f]{64}", r.stdout).group(0)
        self.assertEqual(entry["token_hash"], "sha256:" + hashlib.sha256(raw.encode()).hexdigest())

    def test_a_name_that_is_also_a_command_word_is_a_name(self):
        self.write_config()
        r = self.run_script("generate-token", "update")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("update", self.read_config()["tokens"])
        self.assertNotIn("=== Zabbix MCP Server - Update ===", r.stdout)

    def test_quote_and_backslash_in_the_name_keep_the_config_valid(self):
        self.write_config()
        name = 'night "ops" C:\\pc'
        r = self.run_script("generate-token", name)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        tokens = self.read_config()["tokens"]          # raises when the TOML is broken
        self.assertEqual([t["name"] for t in tokens.values()], [name])

    def test_other_commands_still_refuse_stray_words(self):
        r = self.run_script("update", "claude")
        self.assertEqual(r.returncode, 1)
        self.assertIn("Unknown argument: claude", r.stderr)


class TestTestConfig(InstallScriptCase):

    def test_broken_config_says_what_is_wrong(self):
        self.write_config()
        self.config.write_text(self.config.read_text().replace("port = 8080", "port = 99999999"))
        r = self.run_script("test-config")
        self.assertEqual(r.returncode, 1)
        self.assertIn("Config validation FAILED", r.stderr)
        self.assertIn("port", r.stderr)

    def test_toml_syntax_error_is_reported(self):
        self.config.write_text("[server\n")
        r = self.run_script("-T")
        self.assertEqual(r.returncode, 1)
        self.assertIn("TOML syntax error", r.stderr)

    def test_valid_config_passes(self):
        self.write_config()
        r = self.run_script("test-config")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("Config validation passed", r.stdout)


class TestLegacyTokenMigration(InstallScriptCase):
    """After the migration the client's token must still be accepted: the
    server takes ``auth_token`` itself only while there is no [tokens.*]."""

    def accepted_after_migration(self, line: str, token: str) -> bool:
        self.write_config(line + "\n")
        r = self.run_funcs("migrate_legacy_token")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        cfg = self.read_config()
        self.assertEqual(cfg["server"]["auth_token"], token)
        tokens = cfg.get("tokens") or {}
        if not tokens:
            return True            # nothing written: the server keeps using auth_token
        store = TokenStore()
        store.load_from_config(tokens)
        return store.verify(token) is not None

    def test_plain_token(self):
        self.assertTrue(self.accepted_after_migration('auth_token = "plainToken123"', "plainToken123"))
        self.assertTrue(self.read_config()["tokens"]["legacy"]["is_legacy"])

    def test_inline_comment(self):
        self.assertTrue(self.accepted_after_migration(
            'auth_token = "s3cretTokenValue"  # used by claude', "s3cretTokenValue"))

    def test_equals_sign_inside_the_token(self):
        self.assertTrue(self.accepted_after_migration('auth_token = "abc=def"', "abc=def"))

    def test_base64_padding(self):
        self.assertTrue(self.accepted_after_migration(
            'auth_token = "dGVzdHRva2VuMTIzNA=="', "dGVzdHRva2VuMTIzNA=="))

    def test_space_inside_the_token(self):
        self.assertTrue(self.accepted_after_migration('auth_token = "two words"', "two words"))

    def test_environment_reference_is_left_alone(self):
        self.write_config('auth_token = "${MCP_AUTH_TOKEN}"\n')
        r = self.run_funcs("migrate_legacy_token")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertNotIn("tokens", self.read_config())

    def test_existing_tokens_are_left_alone(self):
        self.write_config('auth_token = "plainToken123"\n')
        with self.config.open("a") as f:
            f.write('\n[tokens.ci]\nname = "ci"\ntoken_hash = "sha256:' + "0" * 64 + '"\n')
        before = self.config.read_text()
        self.run_funcs("migrate_legacy_token")
        self.assertEqual(self.config.read_text(), before)


class TestConfiguredPortAndHost(InstallScriptCase):

    def read(self, extra_port: str, extra_host: str) -> list[str]:
        self.config.write_text(f'[server]\n{extra_host}\n{extra_port}\n\n[admin]\nport = 9090\n')
        r = self.run_funcs("get_configured_port; get_configured_host")
        self.assertEqual(r.returncode, 0, r.stderr)
        return r.stdout.split()

    def test_plain_values(self):
        self.assertEqual(self.read('port = 8443', 'host = "0.0.0.0"'), ["8443", "0.0.0.0"])

    def test_inline_comments(self):
        self.assertEqual(self.read('port = 8443  # behind the proxy', 'host = "0.0.0.0"  # all interfaces'),
                         ["8443", "0.0.0.0"])

    def test_defaults_without_a_config(self):
        r = self.run_funcs("get_configured_port; get_configured_host")
        self.assertEqual(r.stdout.split(), ["8080", "127.0.0.1"])

    # "port" is a key of [admin] as well: only the one of [server] is the MCP port

    def read_file(self, text: str) -> list[str]:
        self.config.write_text(text)
        r = self.run_funcs("get_configured_port; get_configured_host")
        self.assertEqual(r.returncode, 0, r.stderr)
        return r.stdout.split()

    def test_the_portal_port_is_not_the_server_port(self):
        # [server] leaves the port at its default: the server listens on 8080
        self.assertEqual(self.read_file('[server]\ntransport = "http"\n\n[admin]\nenabled = false\nport = 9090\n'),
                         ["8080", "127.0.0.1"])

    def test_the_server_table_after_the_portal_table(self):
        self.assertEqual(self.read_file('[admin]\nport = 9090\n\n[server]\nhost = "0.0.0.0"\nport = 8443\n'),
                         ["8443", "0.0.0.0"])

    def test_a_table_header_with_a_comment_or_spaces(self):
        self.assertEqual(self.read_file('[ server ]  # the MCP port\n  port = 8443\n  host = "10.0.0.5"\n[admin]\nport = 9090\n'),
                         ["8443", "10.0.0.5"])

    def test_subtables_and_lookalike_tables_are_not_the_server_table(self):
        self.assertEqual(self.read_file('[server]\nport = 8443\n[server_extra]\nport = 1\nhost = "a"\n[zabbix.server]\nport = 2\n'),
                         ["8443", "127.0.0.1"])

    def test_without_awk_the_whole_file_is_read_as_before(self):
        self.config.write_text('[server]\nhost = "0.0.0.0"\nport = 8443\n[admin]\nport = 9090\n')
        tools = self.tmp / "tools"
        tools.mkdir()
        for name in ("grep", "head", "sed", "tr", "cat"):
            os.symlink(shutil.which(name), tools / name)
        r = subprocess.run([BASH, "-c", f'source "{self.funcs}"; set +e\nget_configured_port; get_configured_host'],
                           env=dict(self.env, PATH=str(tools)), text=True, capture_output=True, timeout=60)
        self.assertEqual(r.stdout.split(), ["8443", "0.0.0.0"], r.stderr)

    def test_the_loader_agrees(self):
        # what the server itself makes of the first of these files
        from zabbix_mcp.config import load_config
        self.config.write_text('[server]\ntransport = "http"\n\n[admin]\nenabled = false\nport = 9090\n\n'
                               '[zabbix.a]\nurl = "http://127.0.0.1"\napi_token = "x"\n')
        config = load_config(str(self.config))
        r = self.run_funcs("get_configured_port; get_configured_host")
        self.assertEqual(r.stdout.split(), [str(config.server.port), config.server.host])


class TestReportingSurvivesVenvRecreation(InstallScriptCase):
    """install_package with pip and venv creation replaced by recorders: only
    the decision whether the reporting extra is installed is under test."""

    STUBS = r'''
spin() {
    local msg="$1"; shift
    echo "SPIN: $msg"
    if [[ "$msg" == "Creating virtual environment" ]]; then
        mkdir -p "$INSTALL_DIR/venv/bin"
        printf '#!/bin/sh\nexit 1\n' > "$INSTALL_DIR/venv/bin/python"   # a new venv: no weasyprint
        chmod +x "$INSTALL_DIR/venv/bin/python"
    fi
    return 0
}
ln() { :; }
PYTHON_BIN=python3
'''

    def install_package(self, command: str, flag: str = "auto") -> str:
        r = self.run_funcs(f'{self.STUBS}\nCOMMAND={command}\nINSTALL_REPORTING={flag}\ninstall_package')
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        return r.stdout + r.stderr

    def break_venv(self, with_reporting: bool) -> None:
        (self.opt / "venv" / "bin" / "python").unlink()          # check_venv_health: missing
        site = self.opt / "venv" / "lib" / "python3.11" / "site-packages"
        (site / "jinja2").mkdir(parents=True)
        if with_reporting:
            (site / "weasyprint").mkdir()

    def test_update_recreating_the_venv_keeps_reporting(self):
        self.break_venv(with_reporting=True)
        out = self.install_package("update")
        self.assertIn("Recreating venv", out)
        self.assertIn("SPIN: Installing PDF reporting Python dependencies", out)

    def test_update_recreating_a_venv_without_reporting_does_not_add_it(self):
        self.break_venv(with_reporting=False)
        out = self.install_package("update")
        self.assertIn("Recreating venv", out)
        self.assertNotIn("PDF reporting Python dependencies", out)

    def test_without_reporting_flag_wins(self):
        self.break_venv(with_reporting=True)
        out = self.install_package("update", "false")
        self.assertNotIn("PDF reporting Python dependencies", out)

    def test_fresh_install_includes_reporting(self):
        shutil.rmtree(self.opt / "venv")
        out = self.install_package("install")
        self.assertIn("SPIN: Installing PDF reporting Python dependencies", out)


if __name__ == "__main__":
    unittest.main()
