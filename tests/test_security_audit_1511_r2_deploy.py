#
# Zabbix MCP Server
# Copyright (C) 2026 initMAX s.r.o.
# Licensed under the GNU Affero General Public License v3.
# See LICENSE for details.
#

"""What the configuration, the installers, the release workflow and the
recovery script must not let through (v1.51.1, second round).

- ``[server].auth_token`` that holds nothing after the environment is filled
  in started the HTTP endpoint without authentication, with a warning.
- ``[oauth].default_scopes`` written as text or as an empty list loaded as
  "no limit".
- A reverse proxy on the same host that is not listed and sends another
  forwarding header than ``X-Forwarded-For`` passed for a local client.
- The root installer handed the admin password hash over as an argument,
  wrote a diagnostic under a name in /tmp anybody could prepare, started
  Python with the current directory on the module path, printed text from
  the log with ``echo -e`` and took any line with "Configuration reload" in
  it for the answer to its reload.
- The user-mode installer started a listener every account of the machine
  could use.
- The PyPI job of the release workflow built whatever ref it was given.
- ``scripts/restore_trigger_macros.py`` took its secret from the command
  line only, could be made to run for hours by one trigger update or one
  macro definition, and printed names from Zabbix to the terminal as they
  came.

The shell functions are taken out of the scripts and run in bash on a
temporary directory with stand-ins for the service manager; nothing is
installed, started or signalled on this machine. What would run for hours
without the fix runs in a child process with a deadline.
"""

from __future__ import annotations

import asyncio
import contextlib
import io
import os
import random
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "src"))
sys.path.insert(0, str(REPO / "scripts"))

import restore_trigger_macros as r  # noqa: E402
from zabbix_mcp import config as config_module  # noqa: E402
from zabbix_mcp.config import ConfigError, load_config  # noqa: E402

INSTALL_SH = REPO / "deploy" / "install.sh"
INSTALL_USER_SH = REPO / "deploy" / "install-user.sh"
PUBLISH_YML = REPO / ".github" / "workflows" / "publish.yml"
BASH = shutil.which("bash")
_VAR = "ZMCP_R2_DEPLOY_TOKEN"


def _function(script: Path, name: str) -> str:
    text = script.read_text(encoding="utf-8")
    match = re.search(rf"(?m)^{re.escape(name)}\(\) \{{\n.*?^\}}\n", text, re.S)
    if not match:
        raise AssertionError(f"{script.name} has no function {name}()")
    return match.group(0)


def _helpers(script: Path) -> str:
    """The four one-line message helpers of *script*, as they are written there."""
    lines = [line for line in script.read_text(encoding="utf-8").splitlines()
             if re.match(r"(info|ok|warn|error)\(\) +\{", line)]
    assert len(lines) == 4, lines
    return "\n".join(lines) + "\n"


# --------------------------------------------------------------------------- #
# [server].auth_token that holds nothing
# --------------------------------------------------------------------------- #
class _Config(unittest.TestCase):

    ZABBIX = '[zabbix.a]\nurl = "https://z.example"\napi_token = "t"\n'

    def load(self, text: str, **environ: str):
        tmp = Path(tempfile.mkdtemp(prefix="zmcp-r2-deploy-"))
        self.addCleanup(shutil.rmtree, tmp, ignore_errors=True)
        path = tmp / "config.toml"
        path.write_text(text, encoding="utf-8")
        with mock.patch.dict(os.environ, environ), contextlib.redirect_stderr(io.StringIO()):
            return load_config(str(path))

    def refused(self, text: str, **environ: str) -> str:
        with self.assertRaises(ConfigError) as stopped:
            self.load(text, **environ)
        return str(stopped.exception)


class TestAnAuthTokenThatHoldsNothing(_Config):

    def server(self, transport: str, line: str, more: str = "") -> str:
        return f'[server]\ntransport = "{transport}"\n{line}\n{self.ZABBIX}{more}'

    def test_an_empty_variable_stops_the_start_over_http_and_sse(self):
        for transport in ("http", "sse"):
            with self.subTest(transport):
                said = self.refused(self.server(transport, 'auth_token = "${%s}"' % _VAR), **{_VAR: ""})
                self.assertIn("auth_token", said)
                self.assertIn("remove the auth_token line", said)

    def test_a_variable_of_blanks_and_a_text_of_blanks_are_refused_alike(self):
        self.refused(self.server("http", 'auth_token = "${%s}"' % _VAR), **{_VAR: "  \t "})
        self.refused(self.server("http", 'auth_token = "   "'))
        self.refused(self.server("http", 'auth_token = "${%s}${%s}"' % (_VAR, _VAR)), **{_VAR: ""})

    def test_an_empty_text_still_means_no_token_and_says_so(self):
        # written out as "none", like public_url = "": no variable was meant to fill it
        tmp = Path(tempfile.mkdtemp(prefix="zmcp-r2-deploy-"))
        self.addCleanup(shutil.rmtree, tmp, ignore_errors=True)
        (tmp / "config.toml").write_text(self.server("http", 'auth_token = ""'))
        said = io.StringIO()
        with contextlib.redirect_stderr(said):
            config = load_config(str(tmp / "config.toml"))
        self.assertIsNone(config.server.auth_token)
        self.assertIn("WITHOUT authentication", said.getvalue())
        config_module.refuse_blank_auth_token(config)

    TOKENS = '[tokens.legacy]\nname = "Legacy config.toml token"\ntoken_hash = "sha256:' + "a" * 64 + '"\nscopes = ["*"]\n'

    def test_with_a_token_in_the_file_the_leftover_line_does_not_stop_the_start(self):
        # what the migration of auth_token to [tokens.legacy] leaves once the variable is
        # taken out of .env: the endpoint asks for a token, so nothing is open
        with self.assertLogs("zabbix_mcp.config", level="WARNING") as logged:
            config = self.load(self.server("http", 'auth_token = "${%s}"' % _VAR, self.TOKENS), **{_VAR: ""})
        self.assertIsNone(config.server.auth_token)
        self.assertIn("Remove the auth_token line", "\n".join(logged.output))
        config_module.refuse_blank_auth_token(config)

    def test_with_oauth_on_it_does_not_stop_the_start_either(self):
        oauth = "[oauth]\nenabled = true\n"
        config = self.load(self.server("http", 'public_url = "https://mcp.example.com"\nauth_token = "${%s}"' % _VAR, oauth),
                           **{_VAR: ""})
        self.assertTrue(config.oauth.enabled)

    def test_a_token_section_that_holds_no_token_does_not_count(self):
        for tokens in ('[tokens.empty]\nname = "x"\n', '[tokens.bad]\ntoken_hash = ""\n'):
            with self.subTest(tokens):
                self.refused(self.server("http", 'auth_token = "${%s}"' % _VAR, tokens), **{_VAR: ""})

    def test_over_stdio_the_file_loads_and_there_is_no_token(self):
        config = self.load(self.server("stdio", 'auth_token = "${%s}"' % _VAR), **{_VAR: ""})
        self.assertIsNone(config.server.auth_token)

    def test_stdio_in_the_file_and_http_on_the_command_line_is_refused_too(self):
        config = self.load(self.server("stdio", 'auth_token = "${%s}"' % _VAR), **{_VAR: ""})
        with self.assertRaises(ConfigError):
            config_module.refuse_blank_auth_token(config)

    def test_the_command_line_does_not_start_the_server_then(self):
        from zabbix_mcp import cli
        tmp = Path(tempfile.mkdtemp(prefix="zmcp-r2-deploy-"))
        self.addCleanup(shutil.rmtree, tmp, ignore_errors=True)
        path = tmp / "config.toml"
        path.write_text(self.server("stdio", 'auth_token = "${%s}"' % _VAR), encoding="utf-8")
        said = io.StringIO()
        with mock.patch.dict(os.environ, {_VAR: ""}), mock.patch.object(cli, "run_server") as started, \
                mock.patch.object(cli, "configure_logging"), mock.patch("zabbix_mcp._signals.hold"), \
                mock.patch.object(sys, "argv", ["zabbix-mcp-server", "--config", str(path), "--transport", "http"]), \
                contextlib.redirect_stderr(said), self.assertRaises(SystemExit) as stopped:
            cli.main()
        self.assertEqual(stopped.exception.code, 1)
        started.assert_not_called()
        self.assertIn("auth_token", said.getvalue())

    def test_a_token_with_a_value_is_the_token(self):
        config = self.load(self.server("http", 'auth_token = "${%s}"' % _VAR), **{_VAR: "s3cret-value"})
        self.assertEqual(config.server.auth_token, "s3cret-value")
        config_module.refuse_blank_auth_token(config)          # nothing to refuse
        self.assertEqual(self.load(self.server("http", 'auth_token = "typed-in"')).server.auth_token, "typed-in")

    def test_no_auth_token_line_is_no_error(self):
        config = self.load(self.server("http", ""))
        self.assertIsNone(config.server.auth_token)
        config_module.refuse_blank_auth_token(config)

    def test_the_shipped_example_starts_under_the_shipped_compose_file(self):
        # docker-compose.yml always defines MCP_AUTH_TOKEN, empty unless .env sets it, and
        # the example config a default Docker start copies does not refer to it
        compose = (REPO / "docker-compose.yml").read_text(encoding="utf-8")
        self.assertIn("MCP_AUTH_TOKEN=${MCP_AUTH_TOKEN:-}", compose)
        example = (REPO / "config.example.toml").read_text(encoding="utf-8")
        self.assertNotRegex(example, r"(?m)^\s*auth_token\s*=")
        config = self.load(example, MCP_AUTH_TOKEN="")
        self.assertEqual(config.server.transport, "http")
        self.assertIsNone(config.server.auth_token)

    def test_the_example_with_the_docker_line_uncommented(self):
        example = (REPO / "config.example.toml").read_text(encoding="utf-8")
        line = '# auth_token = "${MCP_AUTH_TOKEN}"'
        self.assertEqual(example.count(line), 1)
        with_line = example.replace(line, line[2:])
        self.assertEqual(self.load(with_line, MCP_AUTH_TOKEN="from-dot-env").server.auth_token, "from-dot-env")
        self.assertIn("auth_token", self.refused(with_line, MCP_AUTH_TOKEN=""))


# --------------------------------------------------------------------------- #
# [oauth].default_scopes
# --------------------------------------------------------------------------- #
class TestTheScopesOfAClientThatRegistersItself(_Config):

    def oauth(self, line: str, enabled: bool = True) -> str:
        return (f'[server]\ntransport = "http"\npublic_url = "https://mcp.example.com"\n{self.ZABBIX}'
                f'[oauth]\nenabled = {"true" if enabled else "false"}\n{line}\n')

    def test_a_text_instead_of_a_list_is_refused(self):
        said = self.refused(self.oauth('default_scopes = "monitoring"'))
        self.assertIn("default_scopes", said)
        self.assertIn("list", said)

    def test_a_list_that_names_no_scope_is_refused(self):
        for value in ("[]", '[""]', '["", "  "]'):
            with self.subTest(value):
                self.assertIn("default_scopes", self.refused(self.oauth(f"default_scopes = {value}")))

    def test_what_is_not_a_scope_name_is_refused(self):
        for value in ("7", "true", "[1, 2]", '["monitoring", 3]', '{ a = "b" }'):
            with self.subTest(value):
                self.refused(self.oauth(f"default_scopes = {value}"))

    def test_a_list_of_scopes_is_the_ceiling(self):
        for value, loaded in (('["monitoring"]', ["monitoring"]),
                              ('["monitoring", "extensions"]', ["monitoring", "extensions"]),
                              ('["", "monitoring"]', ["", "monitoring"]),       # the blank is dropped where it is used
                              ('["*"]', ["*"])):
            with self.subTest(value):
                self.assertEqual(self.load(self.oauth(f"default_scopes = {value}")).oauth.default_scopes, loaded)

    def test_without_the_option_there_is_no_limit_as_before(self):
        self.assertEqual(self.load(self.oauth("")).oauth.default_scopes, ["*"])

    def test_every_group_at_once_is_far_under_any_limit(self):
        groups = sorted(config_module.TOOL_GROUPS)
        value = "[" + ", ".join(f'"{g}"' for g in groups) + "]"
        self.assertEqual(self.load(self.oauth(f"default_scopes = {value}")).oauth.default_scopes, groups)

    def test_with_oauth_off_a_file_that_loaded_before_still_loads(self):
        with self.assertLogs("zabbix_mcp.config", level="WARNING") as logged:
            config = self.load(self.oauth('default_scopes = "monitoring"', enabled=False))
        self.assertFalse(config.oauth.enabled)
        self.assertIn("default_scopes", "\n".join(logged.output))


# --------------------------------------------------------------------------- #
# a local proxy nobody listed
# --------------------------------------------------------------------------- #
class TestALocalProxyThatSendsAnotherHeader(unittest.TestCase):

    def through(self, headers: dict[str, str], *, peer: str = "127.0.0.1", trusted=(),
                allowed=("127.0.0.1/32", "::1/128")) -> tuple[int, str | None]:
        """(status, the client address the server works with) of one request through the
        middleware that resolves the client and the IP allowlist behind it."""
        from zabbix_mcp.server import _IPAllowlistMiddleware, _make_request_context_middleware
        from zabbix_mcp.token_store import current_client_ip
        seen: dict = {"ip": "not reached"}
        sent: list[dict] = []

        async def app(scope, receive, send):
            seen["ip"] = current_client_ip.get()
            await send({"type": "http.response.start", "status": 200, "headers": []})

        async def send(message):
            sent.append(message)

        scope = {"type": "http", "path": "/mcp", "client": (peer, 40000), "scheme": "http",
                 "headers": [(k.lower().encode(), v.encode()) for k, v in headers.items()]}
        chain = _make_request_context_middleware(_IPAllowlistMiddleware(app, list(allowed)), list(trusted))
        asyncio.run(chain(scope, None, send))
        return sent[0]["status"], seen["ip"]

    def test_any_forwarding_header_makes_the_client_unknown(self):
        for header, value in (("X-Forwarded-Proto", "https"), ("X-Forwarded-Host", "mcp.example.com"),
                              ("X-Real-IP", "203.0.113.9"), ("Forwarded", "for=203.0.113.9;proto=https"),
                              ("X-Forwarded-For", "203.0.113.9")):
            for peer in ("127.0.0.1", "::1"):
                with self.subTest(header=header, peer=peer):
                    status, ip = self.through({header: value}, peer=peer)
                    self.assertEqual(status, 403, "an allowlist with loopback in it let a forwarded client in")
                    self.assertEqual(ip, "not reached")

    def test_a_token_limited_to_addresses_does_not_see_such_a_client_as_local(self):
        # no server-wide allowlist: the address a token's allowed_ips is compared with
        status, ip = self.through({"X-Real-IP": "203.0.113.9"}, allowed=())
        self.assertEqual((status, ip), (200, None))

    def test_a_local_client_that_forwards_nobody_is_a_local_client(self):
        for headers in ({}, {"User-Agent": "mcp-client/1.0", "Accept": "application/json"}):
            self.assertEqual(self.through(headers), (200, "127.0.0.1"))
        self.assertEqual(self.through({}, peer="::1"), (200, "::1"))

    def test_a_listed_proxy_is_believed_as_before(self):
        status, ip = self.through({"X-Forwarded-For": "203.0.113.9", "X-Forwarded-Proto": "https"},
                                  trusted=("127.0.0.1",), allowed=("203.0.113.0/24",))
        self.assertEqual((status, ip), (200, "203.0.113.9"))

    def test_a_peer_that_is_not_local_is_judged_by_its_own_address(self):
        status, ip = self.through({"X-Real-IP": "127.0.0.1"}, peer="198.51.100.4", allowed=("198.51.100.0/24",))
        self.assertEqual((status, ip), (200, "198.51.100.4"))


# --------------------------------------------------------------------------- #
# the installers
# --------------------------------------------------------------------------- #
@unittest.skipUnless(BASH and os.name == "posix", "needs bash")
class _Shell(unittest.TestCase):

    script: Path = INSTALL_SH
    MESSAGES = 'info() { echo "INFO $*"; }; ok() { echo "OK $*"; }; warn() { echo "WARN $*"; }; error() { echo "ERROR $*"; }\n'

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="zmcp-r2-deploy-")).resolve()
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.bin = self.tmp / "bin"
        self.bin.mkdir()
        self.calls = self.tmp / "calls"
        self.opt, self.etc, self.log = (self.tmp / n for n in ("opt", "etc", "log"))
        for d in (self.opt / "venv" / "bin", self.etc, self.log):
            d.mkdir(parents=True)
        self.config = self.etc / "config.toml"
        self.argv = self.tmp / "python-argv"
        self.vars = (f'INSTALL_DIR="{self.opt}"; CONFIG_DIR="{self.etc}"; LOG_DIR="{self.log}"\n'
                     'SERVICE_NAME="zabbix-mcp-server"; SERVICE_USER="zabbix-mcp"\n')

    def stub(self, name: str, body: str = "") -> None:
        path = self.bin / name
        path.write_text(f'#!/bin/bash\necho "{name} $*" >> "$CALLS"\n{body}\n')
        path.chmod(0o755)

    def venv_python(self, directory: Path | None = None, *, record: bool = True) -> Path:
        """This interpreter under the name of the venv's python, started exactly as the
        script starts it; every argument it gets is written down."""
        path = (directory or self.opt / "venv" / "bin") / "python"
        path.parent.mkdir(parents=True, exist_ok=True)
        note = f'printf \'%s\\n\' "$@" >> "{self.argv}"\n' if record else ""
        path.write_text(f'#!/bin/sh\n{note}exec "{sys.executable}" "$@"\n')
        path.chmod(0o755)
        return path

    def run_bash(self, functions: list[str], body: str, *, prelude: str = "", messages: str | None = None,
                 stdin: str | None = None, cwd: Path | None = None, bash: str | None = None,
                 environ: dict | None = None) -> subprocess.CompletedProcess:
        text = ("set -euo pipefail\numask 022\n" + (self.MESSAGES if messages is None else messages)
                + self.vars + prelude + "\n"
                + "\n".join(_function(self.script, f) for f in functions) + "\n" + body)
        env = dict(os.environ, PATH=f"{self.bin}:{os.environ['PATH']}", CALLS=str(self.calls),
                   HOME=str(self.tmp / "home"), TMPDIR=str(self.tmp), **(environ or {}))
        env.pop("PYTHONPATH", None)
        return subprocess.run([bash or BASH, "-c", text], capture_output=True, text=True, env=env,
                              input=stdin, stdin=None if stdin is not None else subprocess.DEVNULL,
                              cwd=str(cwd or self.tmp), timeout=120)


class TestTheAdminPasswordHashIsNotAnArgument(_Shell):
    """Finding: the scrypt hash went to Python as sys.argv[2], readable in the process list."""

    MINIMAL = '[server]\ntransport = "http"\n\n[zabbix.a]\nurl = "http://127.0.0.1"\napi_token = "x"\n'
    BANNER = ('chown() { :; }\nget_configured_host() { echo 127.0.0.1; }\n_format_url() { echo "http://$1:$2"; }\n'
              '_get_host_ips() { :; }\n')

    def setUp(self):
        super().setUp()
        self.venv_python()
        self.config.write_text(self.MINIMAL)

    def stored_hash(self) -> str:
        import tomlkit
        return tomlkit.parse(self.config.read_text())["admin"]["users"]["admin"]["password_hash"]

    def assert_hash_stayed_out_of_the_arguments(self) -> str:
        stored = self.stored_hash()
        self.assertRegex(stored, r"^scrypt:16384:8:1\$[0-9a-f]{32}\$[0-9a-f]{64}$")
        arguments = self.argv.read_text()
        self.assertIn(str(self.config), arguments, "the stand-in did not see the call")
        self.assertNotIn(stored, arguments)
        self.assertNotIn("scrypt:", arguments.replace("print(f'scrypt:", ""))
        return stored

    def test_a_first_install_writes_the_hash_without_showing_it(self):
        done = self.run_bash(["_generate_password", "_hash_password", "setup_admin"], "setup_admin", prelude=self.BANNER)
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        stored = self.assert_hash_stayed_out_of_the_arguments()
        # the password the banner shows is the one the hash was made from
        from zabbix_mcp.admin.auth import verify_password
        shown = re.search(r"Password: (\S+)", done.stdout).group(1)
        self.assertTrue(verify_password(shown, stored))

    def test_set_admin_password_writes_the_hash_without_showing_it(self):
        done = self.run_bash(["_hash_password", "do_set_admin_password"], "do_set_admin_password",
                             stdin="Corr3ct-Horse-Battery\n")
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        stored = self.assert_hash_stayed_out_of_the_arguments()
        from zabbix_mcp.admin.auth import verify_password
        self.assertTrue(verify_password("Corr3ct-Horse-Battery", stored))
        self.assertFalse(verify_password("something else", stored))
        self.assertNotIn("Corr3ct-Horse-Battery", self.argv.read_text())

    def test_a_password_with_signs_the_shell_and_toml_care_about(self):
        password = "Pa$$w0rd \"quoted\" \\ 'single' ${HOME} 100%"
        done = self.run_bash(["_hash_password", "do_set_admin_password"], "do_set_admin_password", stdin=password + "\n")
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        from zabbix_mcp.admin.auth import verify_password
        self.assertTrue(verify_password(password, self.stored_hash()))
        self.assertEqual(load_config(str(self.config)).server.transport, "http")

    def test_the_rest_of_the_file_is_kept(self):
        self.config.write_text(self.MINIMAL + '\n[admin]\nenabled = true\nport = 9191\n\n[admin.users.eva]\n'
                               'password_hash = "scrypt:old"\nrole = "viewer"\n')
        self.argv.write_text("")
        done = self.run_bash(["_hash_password", "do_set_admin_password"], "do_set_admin_password",
                             stdin="Corr3ct-Horse-Battery\n")
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        import tomlkit
        doc = tomlkit.parse(self.config.read_text())
        self.assertEqual(doc["admin"]["port"], 9191)
        self.assertEqual(doc["admin"]["users"]["eva"]["password_hash"], "scrypt:old")
        self.assertTrue(str(doc["admin"]["users"]["admin"]["password_hash"]).startswith("scrypt:16384:"))


class TestTheDiagnosticOfABrokenVenv(_Shell):
    """Finding: root wrote /tmp/zabbix-mcp-broken-venv-<time>.txt, a name anybody could prepare as a link."""

    def install_package(self) -> subprocess.CompletedProcess:
        # the script as it is, with the name it used to write to moved into the temp dir
        body = _function(INSTALL_SH, "install_package").replace(
            '"/tmp/zabbix-mcp-broken-venv-', f'"{self.tmp}/zabbix-mcp-broken-venv-')
        stubs = ('check_venv_health() { return 1; }\nensure_venv_module() { :; }\n'
                 'spin() { shift; echo "SPIN $*"; return 0; }\nln() { :; }\n'
                 'PYTHON_BIN=python3; SCRIPT_DIR=/nowhere; COMMAND=update; INSTALL_REPORTING=false\n')
        text = "set -euo pipefail\n" + self.MESSAGES + self.vars + stubs + body + "install_package\n"
        env = dict(os.environ, PATH=f"{self.bin}:{os.environ['PATH']}", CALLS=str(self.calls), TMPDIR=str(self.tmp))
        return subprocess.run([BASH, "-c", text], capture_output=True, text=True, env=env,
                              stdin=subprocess.DEVNULL, timeout=60)

    def test_a_link_prepared_under_the_old_name_is_not_written_through(self):
        victim = self.tmp / "victim"
        victim.write_text("somebody else's file\n")
        now = int(time.time())
        for second in range(now - 2, now + 30):
            name = time.strftime("%Y%m%d_%H%M%S", time.localtime(second))
            (self.tmp / f"zabbix-mcp-broken-venv-{name}.txt").symlink_to(victim)
        done = self.install_package()
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertEqual(victim.read_text(), "somebody else's file\n")

    def test_the_diagnostic_is_still_saved_and_is_for_root_alone(self):
        (self.opt / "venv" / "bin" / "python").write_text("#!/bin/sh\necho Python 3.9.0\n")
        (self.opt / "venv" / "bin" / "python").chmod(0o755)
        done = self.install_package()
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        saved = re.search(r"OK Diagnostic saved to (\S+)", done.stdout)
        self.assertIsNotNone(saved, done.stdout)
        path = Path(saved.group(1))
        self.assertEqual(path.parent, self.tmp)
        self.assertFalse(path.is_symlink())
        self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
        text = path.read_text()
        self.assertIn("Captured by zabbix-mcp installer", text)
        self.assertIn("Python 3.9.0", text)
        self.assertFalse((self.opt / "venv").exists(), "the broken venv is removed as before")

    def test_the_name_is_made_by_mktemp(self):
        body = _function(INSTALL_SH, "install_package")
        self.assertRegex(body, r'diag=\$\(mktemp "\$\{TMPDIR:-/tmp\}/zabbix-mcp-broken-venv-[^"]*\.X{6,}"')
        self.assertNotRegex(body, r'diag="/tmp/')


class TestPythonDoesNotImportFromTheCurrentDirectory(_Shell):
    """Finding: 'python -c' put the directory the operator stood in first on the module path."""

    PLANTED = ("secrets", "string", "hashlib", "tomlkit", "tomllib", "tomli", "json", "ensurepip", "zabbix_mcp")

    def setUp(self):
        super().setUp()
        self.venv_python(record=False)
        self.cwd = self.tmp / "writable-by-another-account"
        self.cwd.mkdir()
        self.marker = self.tmp / "ran-as-root"
        for module in self.PLANTED:
            (self.cwd / f"{module}.py").write_text(
                f'open({str(self.marker)!r}, "a").write("{module}\\n")\nraise SystemExit("planted {module}")\n')

    def test_generating_and_hashing_a_password_does_not_run_a_planted_module(self):
        done = self.run_bash(["_generate_password", "_hash_password"],
                             'p=$(_generate_password); h=$(_hash_password "$p"); echo "len=${#p} hash=$h"', cwd=self.cwd)
        self.assertFalse(self.marker.exists(), f"imported from the current directory: {self.marker.read_text() if self.marker.exists() else ''}")
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertRegex(done.stdout, r"len=16 hash=scrypt:16384:8:1\$")

    def test_the_legacy_token_migration_does_not_run_a_planted_module(self):
        self.config.write_text('[server]\ntransport = "http"\nauth_token = "old-shared-token"\n')
        done = self.run_bash(["migrate_legacy_token"], "migrate_legacy_token", cwd=self.cwd)
        self.assertFalse(self.marker.exists())
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertIn("[tokens.legacy]", self.config.read_text())

    def test_the_venv_module_check_does_not_run_a_planted_module(self):
        done = self.run_bash(["ensure_venv_module"], f'PYTHON_BIN="{sys.executable}"; ensure_venv_module; echo "rc=$?"',
                             cwd=self.cwd)
        self.assertFalse(self.marker.exists())
        self.assertIn("rc=0", done.stdout, done.stdout + done.stderr)

    def test_every_python_the_installer_starts_is_isolated(self):
        text = INSTALL_SH.read_text(encoding="utf-8")
        started = re.findall(r'^.*"\$(?:INSTALL_DIR/venv/bin/python|PYTHON_BIN|py|tls_python)" +(?:-I +)?(?:-c|-m|-)[ \n].*$',
                             text, re.M)
        self.assertGreaterEqual(len(started), 19, "the pattern no longer finds the calls")
        for line in started:
            self.assertRegex(line, r'" -I (?:-c|-m|-)(?: |$)', line.strip())
        # and nothing starts Python with a script on the command line in another spelling
        self.assertNotRegex(text, r'(?m)^[^#\n]*\bpython[0-9.]* +-(?:c|m) ')

    def test_isolated_mode_still_finds_what_a_venv_holds(self):
        # the stand-in is a venv python of this checkout when the tests run from one
        probe = subprocess.run([sys.executable, "-I", "-c", "import tomlkit, hashlib, secrets; print('ok')"],
                               capture_output=True, text=True, cwd=str(self.cwd), timeout=60)
        self.assertEqual(probe.stdout.strip(), "ok", probe.stderr)
        self.assertFalse(self.marker.exists())


class TestWhatTheInstallerPrints(_Shell):
    """Finding: 'echo -e' turned backslash sequences in config values and log lines into escapes."""

    TEXT = r"host \e[2J\e[31m 10.0.0.1\nsecond line \x41 \101 \c gone"

    def printed(self, script: Path, helper: str) -> str:
        text = _helpers(script) + f"{helper} '{self.TEXT}' 2>&1\n"
        return subprocess.run([BASH, "-c", text], capture_output=True, text=True, timeout=30).stdout

    def test_the_text_is_printed_as_it_stands(self):
        for script in (INSTALL_SH, INSTALL_USER_SH):
            for helper in ("info", "ok", "warn", "error"):
                with self.subTest(script=script.name, helper=helper):
                    out = self.printed(script, helper)
                    self.assertTrue(out.endswith(f" {self.TEXT}\n"), repr(out))
                    self.assertEqual(out.count("\n"), 1)
                    self.assertEqual(out.count("\x1b"), 2, "only the colour of the prefix")

    def test_the_prefix_keeps_its_colour(self):
        for script in (INSTALL_SH, INSTALL_USER_SH):
            out = self.printed(script, "warn")
            self.assertTrue(out.startswith("\x1b[1;33m>>>\x1b[0m "), repr(out))

    def test_errors_still_go_to_standard_error(self):
        text = _helpers(INSTALL_SH) + "error 'to stderr'; info 'to stdout'\n"
        done = subprocess.run([BASH, "-c", text], capture_output=True, text=True, timeout=30)
        self.assertIn("to stderr", done.stderr)
        self.assertNotIn("to stderr", done.stdout)
        self.assertIn("to stdout", done.stdout)

    def test_a_long_message_with_percent_signs_and_several_words(self):
        text = _helpers(INSTALL_SH) + 'info "disk at 100%s, %d left" "second  word" third\n'
        out = subprocess.run([BASH, "-c", text], capture_output=True, text=True, timeout=30).stdout
        self.assertTrue(out.endswith(" disk at 100%s, %d left second  word third\n"), repr(out))


class TestTheAnswerToAReload(_Shell):
    """Finding: any log line with "Configuration reload" in it was the answer, and "failed" in it the verdict."""

    STAMP = "2026-12-01 10:00:00,123"
    REAL = "{stamp} [INFO] zabbix_mcp.reload: Configuration reload (SIGHUP): Applied: Rate limit (300 -> 100)."
    FORGED = ("{stamp} [WARNING] zabbix_mcp.admin.app: Admin login failed for user "
              "'x] zabbix_mcp.reload: Configuration reload (SIGHUP) failed \\e[2J' from 203.0.113.9")

    def reload(self, *lines: str, journal: str = "") -> subprocess.CompletedProcess:
        (self.opt / "venv" / "bin" / "python").write_text("#!/bin/bash\nexit 0\n")
        (self.opt / "venv" / "bin" / "python").chmod(0o755)
        log = self.log / "server.log"
        log.write_text("")
        arriving = self.tmp / "arriving"
        arriving.write_text("".join(line.format(stamp=self.STAMP) + "\n" for line in lines))
        self.stub("systemctl", f'case "$1" in is-active) exit 0;; reload) cat "{arriving}" >> "{log}"; exit 0;; esac')
        self.stub("sleep", "exit 0")
        self.stub("journalctl", f'printf "%s" {journal!r}' if journal else "exit 0")
        return self.run_bash(["signal_reload"], 'rc=0; signal_reload || rc=$?; echo "rc=$rc"')

    def test_a_line_somebody_else_wrote_is_not_the_answer(self):
        done = self.reload(self.FORGED)
        self.assertIn("rc=0", done.stdout, done.stdout + done.stderr)
        self.assertIn("no answer in the log yet", done.stdout)
        self.assertNotIn("ERROR", done.stdout)
        self.assertNotIn("x]", done.stdout)

    def test_a_forged_line_after_the_real_one_does_not_replace_it(self):
        done = self.reload(self.REAL, self.FORGED)
        self.assertIn("rc=0", done.stdout, done.stdout + done.stderr)
        self.assertIn("OK Configuration reload (SIGHUP): Applied: Rate limit (300 -> 100).", done.stdout)
        self.assertNotIn("ERROR", done.stdout)

    def test_the_reload_of_somebody_in_the_portal_is_not_this_one(self):
        done = self.reload("{stamp} [ERROR] zabbix_mcp.reload: Configuration reload (portal, eva) failed: Invalid port.")
        self.assertIn("no answer in the log yet", done.stdout)

    def test_what_the_server_made_of_it_is_printed_as_before(self):
        done = self.reload(self.REAL)
        self.assertIn("rc=0", done.stdout)
        self.assertIn("OK Configuration reload (SIGHUP): Applied: Rate limit (300 -> 100).", done.stdout)
        done = self.reload("{stamp} [INFO] zabbix_mcp.reload: Configuration reload (SIGHUP): nothing changed")
        self.assertIn("OK Configuration reload (SIGHUP): nothing changed", done.stdout)

    def test_a_refusal_and_a_pending_restart_are_told_apart_as_before(self):
        done = self.reload("{stamp} [ERROR] zabbix_mcp.reload: Configuration reload (SIGHUP) failed: Invalid port. "
                           "The running configuration is unchanged.")
        self.assertIn("rc=1", done.stdout)
        self.assertIn("ERROR Configuration reload (SIGHUP) failed: Invalid port.", done.stdout)
        done = self.reload("{stamp} [INFO] zabbix_mcp.reload: Configuration reload (SIGHUP): Waiting for a restart: Port (8080 -> 8443).")
        self.assertIn("rc=2", done.stdout)

    def test_a_value_with_the_word_failed_in_it_is_not_a_failure(self):
        done = self.reload("{stamp} [INFO] zabbix_mcp.reload: Configuration reload (SIGHUP): Applied: "
                           "Log file (/var/log/failed-jobs.log -> /var/log/zabbix-mcp/server.log).")
        self.assertIn("rc=0", done.stdout, done.stdout)
        self.assertNotIn("ERROR", done.stdout)

    def test_control_characters_of_a_value_do_not_reach_the_terminal(self):
        done = self.reload("{stamp} [INFO] zabbix_mcp.reload: Configuration reload (SIGHUP): Applied: "
                           "Public URL ( -> https://mcp.example.com\x1b[2J\x07).")
        self.assertIn("OK Configuration reload (SIGHUP): Applied: Public URL ( -> https://mcp.example.com[2J).", done.stdout)
        self.assertNotIn("\x1b", done.stdout)
        self.assertNotIn("\x07", done.stdout)

    def test_a_server_that_logs_to_the_journal_is_still_heard(self):
        answer = self.REAL.format(stamp=self.STAMP) + "\n"
        done = self.reload(journal=answer)
        self.assertIn("OK Configuration reload (SIGHUP): Applied: Rate limit (300 -> 100).", done.stdout, done.stdout + done.stderr)
        self.assertIn("-o cat", self.calls.read_text())

    def test_the_line_is_the_one_the_server_writes(self):
        # the format of the log and the text of the reload, as the pattern in the script expects them
        import inspect
        from zabbix_mcp import cli, reload
        self.assertIn('"%(asctime)s [%(levelname)s] %(name)s: %(message)s"', inspect.getsource(cli.configure_logging))
        self.assertIn('logger.info("Configuration reload (%s%s): %s"', inspect.getsource(reload))
        self.assertIn('logger.error("Configuration reload (%s) failed: %s.', inspect.getsource(reload))
        self.assertEqual(reload.logger.name, "zabbix_mcp.reload")
        from zabbix_mcp import server
        self.assertIn('reloader.apply(source="SIGHUP")', inspect.getsource(server))


class TestUserModeInstallHasAToken(_Shell):
    """Finding: the user-mode install listened on 127.0.0.1 with no token, open to every local account."""

    script = INSTALL_USER_SH

    def setUp(self):
        super().setUp()
        self.checkout = self.tmp / "checkout"
        self.checkout.mkdir()
        shutil.copy(REPO / "config.example.toml", self.checkout / "config.example.toml")
        self.config = self.checkout / "config.toml"
        self.logs = self.checkout / "logs"
        self.venv_python(self.checkout / ".venv" / "bin")
        self.vars = (
            f'SCRIPT_DIR="{self.checkout}"; CONFIG_FILE="{self.config}"; LOG_DIR="{self.logs}"\n'
            f'VENV="{self.checkout}/.venv"; SERVICE_NAME="zabbix-mcp-server"; OS=Linux\n'
            'PLIST_LABEL="com.initmax.zabbix-mcp-server"; CLIENT_TOKEN=""\n'
        )
        self.steps = ('find_python() { :; }; setup_venv() { :; }\n'
                      f'service_install() {{ echo "service_install tokens=$(grep -c "^\\[tokens\\." "{self.config}" || true)" >> "$CALLS"; }}\n')

    def install(self, bash: str | None = None) -> subprocess.CompletedProcess:
        return self.run_bash(["setup_config", "setup_client_token", "warn_without_token", "do_install"], "do_install",
                             prelude=self.steps, bash=bash)

    def token_of(self, done: subprocess.CompletedProcess) -> str:
        found = re.findall(r"zmcp_[0-9a-f]{64}", done.stdout)
        self.assertEqual(len(found), 1, done.stdout + done.stderr)
        return found[0]

    def assert_installed_with_a_token(self, done: subprocess.CompletedProcess) -> None:
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        token = self.token_of(done)
        # the file the server will read: it loads, and the token printed is the one it accepts
        loaded = load_config(str(self.config))
        self.assertEqual((loaded.server.transport, loaded.server.host), ("http", "127.0.0.1"))
        import tomlkit
        from zabbix_mcp.token_store import TokenStore
        store = TokenStore()
        store.load_from_config(tomlkit.parse(self.config.read_text()).unwrap()["tokens"])
        self.assertEqual(store.token_count, 1)
        accepted = store.verify(token, "127.0.0.1")
        self.assertIsNotNone(accepted)
        self.assertEqual((accepted.scopes, accepted.read_only), (["*"], False))
        self.assertIsNone(store.verify("zmcp_" + "0" * 64, "127.0.0.1"))
        # only the hash is in the file, nothing of the token was an argument, and the file is private
        self.assertNotIn(token, self.config.read_text())
        self.assertNotIn(token, self.argv.read_text())
        self.assertEqual(stat.S_IMODE(self.config.stat().st_mode), 0o600)
        # the service starts after the token is in place
        self.assertIn("service_install tokens=1", self.calls.read_text())

    def test_a_new_install_gets_a_token_and_shows_it_once(self):
        self.assert_installed_with_a_token(self.install())

    @unittest.skipUnless(os.access("/bin/bash", os.X_OK), "no /bin/bash")
    def test_the_same_with_the_bash_of_the_system(self):
        # macOS ships bash 3.2, which is what "#!/usr/bin/env bash" finds there
        self.assert_installed_with_a_token(self.install(bash="/bin/bash"))

    def test_the_rest_of_the_new_config_is_the_example(self):
        self.install()
        example = (REPO / "config.example.toml").read_text()
        written = self.config.read_text()
        head = written.split("\n# The MCP token of this installation")[0]
        self.assertEqual(head, example.replace('log_file = "/var/log/zabbix-mcp/server.log"',
                                               f'log_file = "{self.logs}/server.log"'))

    def test_an_existing_config_is_not_given_a_token(self):
        self.config.write_text("mine\n")
        done = self.install()
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertEqual(self.config.read_text(), "mine\n")
        self.assertNotIn("zmcp_", done.stdout)
        self.assertIn("service_install tokens=0", self.calls.read_text())

    def test_without_the_token_nothing_is_started(self):
        python = self.checkout / ".venv" / "bin" / "python"
        python.write_text("#!/bin/sh\nexit 3\n")
        done = self.install()
        self.assertEqual(done.returncode, 1, done.stdout + done.stderr)
        self.assertIn("Could not write the MCP token", done.stdout)
        self.assertFalse(self.config.exists(), "a config without a token must not be left for the next run to keep")
        self.assertFalse(self.calls.exists() and "service_install" in self.calls.read_text())

    def test_an_update_does_not_add_a_token(self):
        body = _function(INSTALL_USER_SH, "do_update")
        self.assertNotIn("setup_client_token", body)
        self.assertNotIn("setup_config", body)


# --------------------------------------------------------------------------- #
# the release workflow
# --------------------------------------------------------------------------- #
class TestTheReleaseWorkflow(unittest.TestCase):
    """Finding: the PyPI job built any ref given to a run started by hand, and did not wait for
    the job that checks the tag against pyproject.toml."""

    def jobs(self) -> dict[str, str]:
        text = PUBLISH_YML.read_text(encoding="utf-8").split("\njobs:\n", 1)[1]
        parts = re.split(r"(?m)^  ([a-z_-]+):\n", text)
        return dict(zip(parts[1::2], parts[2::2]))

    def test_the_package_waits_for_the_version_check(self):
        jobs = self.jobs()
        self.assertEqual(set(jobs), {"image", "pypi", "registry"})
        self.assertRegex(jobs["pypi"], r"(?m)^    needs: image$")
        self.assertRegex(jobs["registry"], r"(?m)^    needs: image$")
        self.assertIn("pyproject.toml is not at", jobs["image"])

    def test_every_job_checks_out_a_tag_and_nothing_else(self):
        for name, job in self.jobs().items():
            with self.subTest(name):
                refs = re.findall(r"(?m)^ +ref: (.+)$", job)
                self.assertEqual(refs, ["refs/tags/${{ env.TAG }}"])

    def test_the_package_job_is_still_off_until_switched_on_and_keeps_its_environment(self):
        job = self.jobs()["pypi"]
        self.assertRegex(job, r"(?m)^    if: vars\.PYPI_PUBLISH == 'true'$")
        self.assertRegex(job, r"(?m)^    environment: pypi$")
        self.assertRegex(job, r"(?m)^      id-token: write$")
        self.assertIn("python -m build", job)

    def test_the_tag_still_comes_from_the_release_or_the_input(self):
        self.assertIn("TAG: ${{ github.event.release.tag_name || inputs.tag }}", PUBLISH_YML.read_text(encoding="utf-8"))


# --------------------------------------------------------------------------- #
# scripts/restore_trigger_macros.py
# --------------------------------------------------------------------------- #
def _child(code: str, *, timeout: int = 60, environ: dict | None = None) -> subprocess.CompletedProcess:
    """Run *code* with the script importable, in a process of its own: what used to run for
    hours is ended at *timeout* and fails the test instead of stopping the whole run."""
    prelude = (f"import sys\nsys.path[:0] = [{str(REPO)!r}, {str(REPO / 'src')!r}, {str(REPO / 'scripts')!r}]\n"
               "import restore_trigger_macros as r\n")
    env = dict(os.environ, **(environ or {}))
    try:
        return subprocess.run([sys.executable, "-c", prelude + code], capture_output=True, text=True,
                              timeout=timeout, env=env, cwd=str(REPO))
    except subprocess.TimeoutExpired:
        raise AssertionError(f"still running after {timeout} seconds") from None


def _reference(old: str, new: str) -> list[str] | None:
    """What stands in the place of each macro, by the one pattern the script built through
    v1.51: the answer the place-by-place matching has to give as well."""
    macros = r._macros_with_position(old)
    shapes = {"top": f"(?:{r._QUOTED}|{r._NUMBER.pattern})", "brackets": f"(?:{r._QUOTED}|{r._IN_BRACKETS.pattern})",
              "string": r._IN_STRING.pattern}
    pattern, position = "", 0
    for macro, where in macros:
        kept = re.escape(macro.group(0))
        pattern += re.escape(old[position:macro.start()]) + "(" + kept + "|(?!" + kept + ")" + shapes[where] + ")"
        position = macro.end()
    pattern += re.escape(old[position:])
    found = re.fullmatch(pattern, new, re.S)
    return list(found.groups()) if found else None


class TestMacrosSideBySide(unittest.TestCase):
    """Finding: one pattern for the whole expression tried every way to share a text out
    among macros that stand next to each other."""

    def test_thirty_macros_in_one_string_are_answered_at_once(self):
        done = _child(
            "import time\n"
            "old = 'find(/h/k,,\"like\",\"' + '{$A}' * 30 + '\")=1'\n"
            "new = 'find(/h/k,,\"like\",\"' + 'x' * 400 + '\")=2'\n"
            "started = time.monotonic()\n"
            "print(r.macros_became_values(old, new), time.monotonic() - started < 10)\n", timeout=40)
        self.assertEqual(done.stdout.strip(), "None True", done.stdout + done.stderr)

    def test_the_same_inside_the_brackets_of_an_item_key(self):
        done = _child(
            "old = 'last(/h/net.if.in[' + '{$A}' * 40 + '])>0'\n"
            "new = 'last(/h/net.if.in[' + 'eth' * 300 + '])>1'\n"
            "print(r.macros_became_values(old, new))\n", timeout=40)
        self.assertEqual(done.stdout.strip(), "None", done.stdout + done.stderr)

    def test_such_an_update_is_left_for_review_and_the_triggers_after_it_are_still_handled(self):
        done = _child(
            "from tests.test_restore_trigger_macros import FakeZabbix, audit, trigger\n"
            "old = 'find(/h/k,,\"like\",\"' + '{$A}' * 30 + '\")=1'\n"
            "new = 'find(/h/k,,\"like\",\"' + 'x' * 400 + '\")=2'\n"
            "good_old, good_new = 'avg(/h/k,10m)>{$MAX}', 'avg(/h/k,10m)>75'\n"
            "zabbix = FakeZabbix([audit(1, '1', old, new), audit(2, '2', good_old, good_new)],\n"
            "                    [trigger('1', new), trigger('2', good_new)],\n"
            "                    macros=[{'hostid': '10', 'macro': '{$MAX}', 'value': '75', 'type': '0'}])\n"
            "lines = []\n"
            "left = r.run(zabbix.call, '7.0.30', restore=True, out=lines.append)\n"
            "print(left, zabbix.written)\n"
            "print('\\n'.join(lines))\n", timeout=60)
        self.assertEqual(done.returncode, 0, done.stderr)
        first, listing = done.stdout.split("\n", 1)
        self.assertEqual(first, "1 [('trigger.update', {'triggerid': '2', 'expression': 'avg(/h/k,10m)>{$MAX}'})]")
        self.assertRegex(listing, r"REVIEW +trigger 1 ")
        self.assertRegex(listing, r"RESTORE +trigger 2 ")
        self.assertIn("1 restored, 1 left", listing)

    def test_the_answers_are_the_ones_the_single_pattern_gave(self):
        rnd = random.Random(1511)
        macros = ["{$A}", "{$B}", '{$C:"x y"}', "{$D:ctx}", '{$E:"q\\"r"}']
        literals = ["last(/h/k)", ">", " and ", "(", ")", "[", "]", ",", '"', "a", "1", ".", "5", "-", "\\", " ",
                    "K", "e", "m", '\\"', "x"]
        values = ["75", "-1.5K", "1e3", ".5", '"up"', '""', "abc", "", "a b", "1", 'x\\"y', "5m", "12", "1.", "{$A}",
                  "aa", '"a,b"', "1.5e3K"]
        compared = matched = 0
        while compared < 20000:
            parts = [rnd.choice(macros) if rnd.random() < 0.3 else rnd.choice(literals) for _ in range(rnd.randint(1, 10))]
            old = "".join(parts)
            found = r._macros_with_position(old)
            if not found or len(found) > 5:      # the single pattern is quick up to here
                continue
            new = "".join(rnd.choice(values) if part in macros and rnd.random() < 0.8
                          else rnd.choice(literals) if rnd.random() < 0.05 else part for part in parts)
            compared += 1
            expected = _reference(old, new)
            self.assertEqual(r._values_in_place(old, new, found), expected, (old, new))
            matched += expected is not None
        self.assertGreater(matched, 5000, "the comparison was mostly about expressions that do not match")

    def test_a_long_expression_with_a_hundred_macros_costs_a_fraction_of_the_limit(self):
        # far more than a real trigger holds: each macro in a string or a parameter of its own
        pieces_old, pieces_new, pairs = [], [], []
        for n in range(120):
            if n % 2:
                pieces_old.append(f'find(/host{n}/log[/var/log/app{n}.log],,"like","{{$PATTERN{n}}}")=1')
                pieces_new.append(f'find(/host{n}/log[/var/log/app{n}.log],,"like","error {n} (fatal)")=1')
                pairs.append((f"{{$PATTERN{n}}}", f"error {n} (fatal)"))
            else:
                pieces_old.append(f"avg(/host{n}/system.cpu.util[,user],{{$PERIOD{n}}})>{{$MAX{n}}}")
                pieces_new.append(f"avg(/host{n}/system.cpu.util[,user],{n + 1}m)>{n}.5")
                pairs += [(f"{{$PERIOD{n}}}", f"{n + 1}m"), (f"{{$MAX{n}}}", f"{n}.5")]
        old, new = " or ".join(pieces_old), " or ".join(pieces_new)
        self.assertGreater(len(old), 7000)
        spent = []
        real = r._value_ends

        def counting(where, text, start, spend):
            def note(units):
                spent.append(units)
                spend(units)
            return real(where, text, start, note)

        with mock.patch.object(r, "_value_ends", counting):
            self.assertEqual(r.macros_became_values(old, new), pairs)
        self.assertLess(sum(spent) + len(pairs), r._MATCH_WORK // 100)

    def test_side_by_side_macros_that_do_match_are_still_read(self):
        old = 'find(/h/k,,"like","{$A}{$B}{$C}")=1'
        self.assertEqual(r.macros_became_values(old, 'find(/h/k,,"like","abc")=1'),
                         [("{$A}", "abc"), ("{$B}", ""), ("{$C}", "")])
        self.assertEqual(r.macros_became_values('last(/h/web.page.get["{$S}://{$H}:{$P}/x"])=0',
                                                'last(/h/web.page.get["http://127.0.0.1:80/x"])=0'),
                         [("{$S}", "http"), ("{$H}", "127.0.0.1"), ("{$P}", "80")])


class TestARegularExpressionContextSomebodyDefined(unittest.TestCase):
    """Finding: a macro {$M:regex:"a*a*a*...b"} was matched against the context with no bound."""

    EVIL = ("a*" * 25 + "b", "(a|aa)" * 30 + "b", "(?:a|a)" * 30 + "$", "a?" * 30 + "a{30}b", ".*" * 12 + "b")

    def test_a_pattern_with_too_many_ways_to_match_is_not_evaluated(self):
        for regex in self.EVIL:
            with self.subTest(regex[:24]):
                self.assertTrue(r._reads_alike(regex), "the earlier check lets this one through")
                done = _child(
                    f"values = r.MacroValues([[{{'hostid': '10', 'macro': '{{$M:regex:\"{regex}\"}}', 'value': '1', 'type': '0'}}]])\n"
                    "print(values.of('{$M:\"' + 'a' * 120 + '\"}'))\n", timeout=40)
                self.assertEqual(done.stdout.strip(), "None", done.stdout + done.stderr)

    def test_the_trigger_is_left_for_review_and_the_ones_after_it_are_still_handled(self):
        done = _child(
            "from tests.test_restore_trigger_macros import FakeZabbix, audit, trigger\n"
            "context = 'a' * 120\n"
            "old = 'last(/h/k)>{$M:\"' + context + '\"} and last(/h/k)>0'\n"
            "new = 'last(/h/k)>1 and last(/h/k)>0'\n"
            "good_old, good_new = 'avg(/h/k,10m)>{$MAX}', 'avg(/h/k,10m)>75'\n"
            "zabbix = FakeZabbix([audit(1, '1', old, new), audit(2, '2', good_old, good_new)],\n"
            "                    [trigger('1', new), trigger('2', good_new, hostid='20')],\n"
            "                    macros=[{'hostid': '10', 'macro': '{$M:regex:\"' + 'a*' * 25 + 'b\"}', 'value': '1', 'type': '0'},\n"
            "                            {'hostid': '20', 'macro': '{$MAX}', 'value': '75', 'type': '0'}])\n"
            "lines = []\n"
            "left = r.run(zabbix.call, '7.0.30', restore=True, out=lines.append)\n"
            "print(left, zabbix.written)\n"
            "print('\\n'.join(lines))\n", timeout=60)
        self.assertEqual(done.returncode, 0, done.stderr)
        first, listing = done.stdout.split("\n", 1)
        self.assertEqual(first, "1 [('trigger.update', {'triggerid': '2', 'expression': 'avg(/h/k,10m)>{$MAX}'})]")
        self.assertRegex(listing, r"REVIEW +trigger 1 ")
        self.assertRegex(listing, r"RESTORE +trigger 2 ")

    def values(self, regex: str, value: str = "90") -> r.MacroValues:
        return r.MacroValues([[{"hostid": "10", "macro": '{$M:regex:"%s"}' % regex, "value": value, "type": "0"},
                               {"hostid": "10", "macro": "{$M}", "value": "50", "type": "0"}]])

    def test_the_patterns_people_write_are_evaluated_as_before(self):
        for regex, context, value in (
            (r"^(/|/boot)$", "/boot", {"90"}), (r"^(/|/boot)$", "/var", {"50"}),
            (r"^eth\d+$", "eth12", {"90"}), (r"^C:$", "C:", {"90"}), (r".*", "anything at all", {"90"}),
            (r"^/(var|opt|home)/.*\.(log|txt)$", "/var/log/app/" + "sub/" * 10 + "x.log", {"90"}),
            (r"^(sda|sdb|sdc|sdd|sde|sdf|sdg|sdh|nvme0n1|nvme1n1|dm-0|dm-1)$", "nvme1n1", {"90"}),
            (r"^(?:tmpfs|overlay|squashfs)$", "ext4", {"50"}),
            (r"^[A-Za-z0-9_.+*?|-]{1,40}$", "disk_1.2+3", {"90"}),
        ):
            with self.subTest(regex=regex, context=context):
                self.assertEqual(self.values(regex).of('{$M:"%s"}' % context), value)

    def test_a_long_context_under_a_simple_pattern_is_far_under_the_limit(self):
        context = "/srv/" + "data/" * 39 + "error.log"                  # 209 signs, the most a macro can hold
        self.assertGreater(len(context), 200)
        self.assertLess(r._ways_to_match(".*error.*", len(context)) * 10, r._REGEX_WORK)
        self.assertLess(r._ways_to_match(r"^/(var|opt|srv)/.*\.(log|txt)$", len(context)) * 100, r._REGEX_WORK)
        self.assertEqual(self.values(".*error.*").of('{$M:"%s"}' % context), {"90"})
        self.assertEqual(self.values(r"^/(var|opt|srv)/.*\.(log|txt)$").of('{$M:"%s"}' % context), {"90"})

    def test_whatever_is_let_through_comes_back_quickly(self):
        # the worst the bound lets through: as many repetitions as it allows on as long a text as it allows
        slow = []
        for shape in ("a*", "(a|aa)", "(?:a|ab|b)", "[ab]*"):
            for repetitions in (1, 2, 3, 4, 6, 12, 17, 24):
                regex = shape * repetitions + "b"
                length = 0
                while length < 600 and r._ways_to_match(regex, length + 1) <= r._REGEX_WORK:
                    length += 1
                if length:
                    slow.append((regex, length))
        self.assertGreater(len(slow), 20)
        code = "import re, time\nworst = 0\n"
        for regex, length in slow:
            code += f"started = time.monotonic(); re.search({regex!r}, 'a' * {length}); worst = max(worst, time.monotonic() - started)\n"
        code += "print(worst < 15)\n"
        self.assertEqual(_child(code, timeout=170).stdout.strip(), "True")


class TestWhatTheScriptPrints(unittest.TestCase):
    """Finding: trigger names and expressions went to the operator's terminal as Zabbix gave them."""

    def listing(self, name: str, old: str, new: str, **kwargs) -> str:
        from tests.test_restore_trigger_macros import FakeZabbix, audit, trigger
        zabbix = FakeZabbix([audit(1, "1", old, new, **kwargs)], [trigger("1", new, name=name)],
                            macros=[{"hostid": "10", "macro": "{$MAX}", "value": "75", "type": "0"}])
        lines: list[str] = []
        r.run(zabbix.call, "7.0.30", out=lines.append)
        return "\n".join(lines)

    def test_a_trigger_name_cannot_add_lines_or_send_escapes(self):
        text = self.listing("CPU\x1b[2K\r\n0 restored, 0 left\x07", "avg(/h/k,10m)>{$MAX}", "avg(/h/k,10m)>75")
        self.assertNotRegex(text, r"[\x00-\x09\x0b-\x1f\x7f]")
        self.assertNotRegex(text, r"(?m)^0 restored, 0 left")
        self.assertIn(r"'CPU\x1b[2K\r\n0 restored, 0 left\x07'", text)
        self.assertRegex(text, r"(?m)^0 restored, 1 left")

    def test_an_expression_cannot_either(self):
        old = 'find(/h/k,,"like","{$MAX}\x1b[1A\x1b[2K")=1 and last(/h/k)>{$MAX}'
        new = 'find(/h/k,,"like","75\x1b[1A\x1b[2K")=1 and last(/h/k)>75'
        text = self.listing("disk", old, new)
        self.assertNotIn("\x1b", text)
        self.assertIn(r'now:    find(/h/k,,"like","75\x1b[1A\x1b[2K")=1', text)
        self.assertIn(r'before: find(/h/k,,"like","{$MAX}\x1b[1A\x1b[2K")=1', text)

    def test_signs_that_turn_the_reading_direction_are_written_out(self):
        text = self.listing("free \u202eecaps\u202c on /", "avg(/h/k,10m)>{$MAX}", "avg(/h/k,10m)>75")
        self.assertNotIn("\u202e", text)
        self.assertIn(r"free \u202eecaps\u202c on /", text)

    def test_a_user_name_from_the_audit_log_cannot_either(self):
        text = self.listing("disk", "avg(/h/k,10m)>{$MAX}", "avg(/h/k,10m)>75", user="eve\x1b[2J\nmcp")
        from tests.test_restore_trigger_macros import FakeZabbix, audit, trigger
        zabbix = FakeZabbix([audit(1, "1", "avg(/h/k,10m)>{$MAX}", "avg(/h/k,10m)>75", user="eve\x1b[2J\nroot")],
                            [trigger("1", "avg(/h/k,10m)>75")])
        lines: list[str] = []
        r.run(zabbix.call, "7.0.30", user="mcp", out=lines.append)
        said = "\n".join(lines)
        self.assertNotIn("\x1b", text + said)
        self.assertIn(r"eve\x1b[2J\nroot", said)

    def test_ordinary_names_and_expressions_are_printed_as_they_are(self):
        name = "Využití disku / je příliš vysoké (>{$MAX} %) on 東京-01 \\ C:\\"
        old = 'find(/h/vfs.fs.size["C:\\\\",pused],,"regexp","^{$MAX}\\\\d+$")=1'
        new = 'find(/h/vfs.fs.size["C:\\\\",pused],,"regexp","^75\\\\d+$")=1'
        text = self.listing(name, old, new)
        self.assertIn(f"'{name}'", text)
        self.assertIn(f"now:    {new}", text)
        self.assertIn(f"before: {old}", text)

    def test_a_name_of_the_longest_kind_is_cut_as_before(self):
        text = self.listing("n" * 255, "avg(/h/k,10m)>{$MAX}", "avg(/h/k,10m)>75")
        self.assertIn("'" + "n" * 70 + "'", text)


class TestTheSecretOfTheScript(unittest.TestCase):
    """Finding: the API token or the password could only be given on the command line."""

    def started_with(self, argv: list[str], environ: dict, *, terminal: str | None = None):
        """The (url, token, user, password) the script logs in with, or the exit status when it does not."""
        import audit_get_contracts_live
        seen: list[tuple] = []

        class Api:
            version = "7.0.30"

            def __init__(self, url, token, user, password):
                seen.append((url, token, user, password))

            def call(self, method, params):
                return []

        asked: list[str] = []

        def getpass(prompt):
            asked.append(prompt)
            return terminal or ""

        stdin = mock.Mock()
        stdin.isatty.return_value = terminal is not None
        clean = {k: v for k, v in os.environ.items() if k not in ("ZABBIX_API_TOKEN", "ZABBIX_PASSWORD")}
        with mock.patch.dict(os.environ, {**clean, **environ}, clear=True), \
                mock.patch.object(audit_get_contracts_live, "Api", Api), mock.patch("getpass.getpass", getpass), \
                mock.patch.object(sys, "stdin", stdin), \
                contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()) as said:
            status = r.main(argv)
        self.said, self.asked = said.getvalue(), asked
        return seen[0] if seen else status

    def test_the_token_is_taken_from_the_environment(self):
        self.assertEqual(self.started_with(["https://z.example", "--user", "mcp"], {"ZABBIX_API_TOKEN": "t0ken"}),
                         ("https://z.example", "t0ken", None, None))
        self.assertEqual(self.asked, [])

    def test_a_password_is_taken_from_the_environment(self):
        self.assertEqual(self.started_with(["https://z.example", "--login", "Admin"], {"ZABBIX_PASSWORD": "pw"}),
                         ("https://z.example", None, "Admin", "pw"))

    def test_what_is_not_in_the_environment_is_asked_for_without_echo(self):
        self.assertEqual(self.started_with(["https://z.example"], {}, terminal="typed"),
                         ("https://z.example", "typed", None, None))
        self.assertEqual(self.asked, ["Zabbix API token: "])
        self.assertEqual(self.started_with(["https://z.example", "--login", "Admin"], {}, terminal="typed"),
                         ("https://z.example", None, "Admin", "typed"))
        self.assertEqual(self.asked, ["Password of Admin: "])

    def test_with_nothing_to_go_by_it_stops_and_says_what_to_set(self):
        self.assertEqual(self.started_with(["https://z.example"], {}), 2)
        self.assertIn("ZABBIX_API_TOKEN", self.said)
        self.assertEqual(self.started_with(["https://z.example", "--login", "Admin"], {"ZABBIX_API_TOKEN": "t"}), 2)
        self.assertIn("ZABBIX_PASSWORD", self.said)

    def test_the_calls_people_have_in_their_notes_still_work(self):
        self.assertEqual(self.started_with(["https://z.example", "t0ken", "--user", "mcp"], {}),
                         ("https://z.example", "t0ken", None, None))
        self.assertEqual(self.started_with(["https://z.example", "Admin", "pw", "--days", "31"], {"ZABBIX_API_TOKEN": "other"}),
                         ("https://z.example", None, "Admin", "pw"))

    def test_the_documented_way_keeps_the_secret_off_the_command_line(self):
        readme = (REPO / "scripts" / "README.md").read_text(encoding="utf-8")
        section = readme.split("## `restore_trigger_macros.py`", 1)[1].split("\n## ", 1)[0]
        commands = re.findall(r"(?m)^python3 scripts/restore_trigger_macros\.py .*$", section)
        self.assertGreaterEqual(len(commands), 3)
        for command in commands:
            self.assertNotRegex(command, r"<api-token>|<password>", command)
        self.assertIn("ZABBIX_API_TOKEN", section)
        self.assertIn("ZABBIX_PASSWORD", section)


if __name__ == "__main__":
    unittest.main()
