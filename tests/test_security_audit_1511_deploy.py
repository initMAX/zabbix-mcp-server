#
# Zabbix MCP Server
# Copyright (C) 2026 initMAX s.r.o.
# Licensed under the GNU Affero General Public License v3.
# See LICENSE for details.
#

"""Who on the host can read what an installation leaves behind (v1.51.1).

- The user-mode installer created ``config.toml`` and ``logs/`` with the
  umask of the shell: the Zabbix API token, the portal's password hashes and
  the standard error of the service (where the password of the first
  administrator is printed) were readable by every account of the machine.
- The root installer left ``/var/log/zabbix-mcp`` 0755 and ``server.log`` /
  ``audit.log`` 0644, and its unit had no ``UMask``. ``server.log`` holds the
  id of every stored report, which is all a download link needs.
The functions are taken out of the scripts and run in bash on a temporary
directory, with stand-ins for the service manager: nothing on this machine
is installed, started or signalled. What cannot be run that way (the unit
file, the order of the steps) is read as text.
"""

from __future__ import annotations

import asyncio
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "src"))
INSTALL_SH = REPO / "deploy" / "install.sh"
INSTALL_USER_SH = REPO / "deploy" / "install-user.sh"
BASH = shutil.which("bash")


def _function(script: Path, name: str) -> str:
    text = script.read_text(encoding="utf-8")
    match = re.search(rf"(?m)^{re.escape(name)}\(\) \{{\n.*?^\}}\n", text, re.S)
    if not match:
        raise AssertionError(f"{script.name} has no function {name}()")
    return match.group(0)


def _mode(path: Path) -> str:
    return oct(stat.S_IMODE(path.stat().st_mode))


@unittest.skipUnless(BASH and os.name == "posix", "needs bash")
class _Case(unittest.TestCase):

    script: Path

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="zmcp-1511-deploy-"))
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.bin = self.tmp / "bin"
        self.bin.mkdir()
        self.calls = self.tmp / "calls"

    def stub(self, name: str, body: str = "") -> None:
        path = self.bin / name
        path.write_text(f'#!/bin/bash\necho "{name} $*" >> "$CALLS"\n{body}\n')
        path.chmod(0o755)

    def run_bash(self, functions: list[str], body: str, prelude: str = "") -> subprocess.CompletedProcess:
        # the umask of an ordinary shell, and set -e as in the scripts
        text = (
            "set -euo pipefail\numask 022\n"
            'info() { echo "INFO $*"; }; ok() { echo "OK $*"; }; warn() { echo "WARN $*"; }; error() { echo "ERROR $*"; }\n'
            + prelude + "\n"
            + "\n".join(_function(self.script, f) for f in functions) + "\n" + body
        )
        env = dict(os.environ, PATH=f"{self.bin}:{os.environ['PATH']}", CALLS=str(self.calls),
                   HOME=str(self.tmp / "home"))
        return subprocess.run([BASH, "-c", text], capture_output=True, text=True, env=env,
                              stdin=subprocess.DEVNULL, timeout=60)


class _UserMode(_Case):

    script = INSTALL_USER_SH

    def setUp(self):
        super().setUp()
        self.checkout = self.tmp / "checkout"
        self.checkout.mkdir()
        self.config = self.checkout / "config.toml"
        self.logs = self.checkout / "logs"
        (self.checkout / "config.example.toml").write_text(
            '[server]\nlog_file = "/var/log/zabbix-mcp/server.log"\n')
        (self.checkout / "config.example.toml").chmod(0o644)
        self.vars = (
            f'SCRIPT_DIR="{self.checkout}"; CONFIG_FILE="{self.config}"; LOG_DIR="{self.logs}"\n'
            f'VENV="{self.checkout}/.venv"; SERVICE_NAME="zabbix-mcp-server"\n'
            'PLIST_LABEL="com.initmax.zabbix-mcp-server"\n'
            'PLIST_FILE="$HOME/Library/LaunchAgents/${PLIST_LABEL}.plist"\n'
            'SYSTEMD_UNIT_FILE="$HOME/.config/systemd/user/${SERVICE_NAME}.service"\n'
        )

    def run_user(self, functions: list[str], body: str) -> subprocess.CompletedProcess:
        done = self.run_bash(functions, body, prelude=self.vars)
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        return done


class TestUserModeConfig(_UserMode):
    """Finding: config.toml of the user-mode install took its mode from the umask."""

    def test_a_new_config_is_readable_by_its_owner_only(self):
        self.run_user(["setup_config"], "setup_config")
        self.assertEqual(_mode(self.config), "0o600")

    def test_the_new_config_is_the_example_with_the_log_in_the_checkout(self):
        self.run_user(["setup_config"], "setup_config")
        self.assertEqual(self.config.read_text(), f'[server]\nlog_file = "{self.logs}/server.log"\n')
        self.assertFalse((self.checkout / "config.toml.bak").exists())

    def test_an_existing_config_is_kept_as_it_is_by_setup_config(self):
        self.config.write_text("mine\n")
        self.run_user(["setup_config"], "setup_config")
        self.assertEqual(self.config.read_text(), "mine\n")

    def test_an_update_closes_a_config_an_earlier_version_left_open(self):
        self.config.write_text("mine\n")
        self.config.chmod(0o644)
        self.run_user(["secure_file_modes"], "secure_file_modes")
        self.assertEqual(_mode(self.config), "0o600")
        self.assertEqual(self.config.read_text(), "mine\n")


class TestUserModeLogs(_UserMode):
    """Finding: logs/server.log receives the first admin password and was 0644 in a 0755 directory."""

    def _old_install(self) -> None:
        self.logs.mkdir(mode=0o755)
        self.logs.chmod(0o755)
        for name in ("server.log", "audit.log", "audit.log.1"):
            (self.logs / name).write_text("Password: generated\n")
            (self.logs / name).chmod(0o644)

    def test_logs_of_an_earlier_version_are_closed(self):
        self._old_install()
        self.run_user(["secure_file_modes"], "secure_file_modes")
        self.assertEqual(_mode(self.logs), "0o700")
        for name in ("server.log", "audit.log", "audit.log.1"):
            self.assertEqual(_mode(self.logs / name), "0o600", name)
            self.assertEqual((self.logs / name).read_text(), "Password: generated\n")

    def test_nothing_to_tighten_is_not_an_error(self):
        # no config.toml, no logs directory: a checkout that was never installed
        done = self.run_user(["secure_file_modes"], "secure_file_modes; echo reached")
        self.assertIn("reached", done.stdout)
        self.assertFalse(self.logs.exists())
        self.assertFalse(self.config.exists())

    def test_an_empty_logs_directory_is_not_an_error(self):
        self.logs.mkdir()
        done = self.run_user(["secure_file_modes"], "secure_file_modes; echo reached")
        self.assertIn("reached", done.stdout)
        self.assertEqual(_mode(self.logs), "0o700")

    def test_a_link_in_the_logs_directory_is_not_followed(self):
        self._old_install()
        outside = self.tmp / "outside"
        outside.write_text("x")
        outside.chmod(0o644)
        (self.logs / "link.log").symlink_to(outside)
        self.run_user(["secure_file_modes"], "secure_file_modes")
        self.assertEqual(_mode(outside), "0o644")

    def _installed(self, function: str, manager: str) -> str:
        # the stand-in for the service manager notes what the log looks like
        # at the moment the service would start
        note = (f'if [[ -e "{self.logs}/server.log" ]]; then '
                f'echo "log-mode $(ls -ld "{self.logs}/server.log" | cut -c1-10)" >> "$CALLS"; '
                f'echo "dir-mode $(ls -ld "{self.logs}" | cut -c1-10)" >> "$CALLS"; '
                'else echo "log-missing" >> "$CALLS"; fi')
        self.stub(manager, note)
        self.stub("loginctl")
        self.run_user(["secure_file_modes", function], function)
        return self.calls.read_text()

    def test_systemd_user_service_starts_with_a_private_log_already_in_place(self):
        calls = self._installed("install_systemd_user", "systemctl")
        self.assertIn("systemctl --user enable --now zabbix-mcp-server", calls)
        self.assertNotIn("log-missing", calls)
        self.assertIn("log-mode -rw-------", calls)
        self.assertIn("dir-mode drwx------", calls)
        self.assertEqual(_mode(self.logs / "server.log"), "0o600")

    def test_launch_agent_starts_with_a_private_log_already_in_place(self):
        calls = self._installed("install_launchd", "launchctl")
        self.assertIn("launchctl bootstrap", calls)
        self.assertNotIn("log-missing", calls)
        self.assertIn("log-mode -rw-------", calls)
        self.assertIn("dir-mode drwx------", calls)

    def test_the_service_still_logs_to_the_same_file(self):
        self._installed("install_systemd_user", "systemctl")
        unit = (self.tmp / "home/.config/systemd/user/zabbix-mcp-server.service").read_text()
        self.assertIn(f"StandardError=append:{self.logs}/server.log", unit)
        self.assertIn(f"ExecStart={self.checkout}/.venv/bin/zabbix-mcp-server --config {self.config}", unit)

    def test_an_update_tightens_before_it_restarts(self):
        self._old_install()
        self.config.write_text("mine\n")
        self.config.chmod(0o644)
        (self.checkout / ".venv/bin").mkdir(parents=True)
        version = self.checkout / ".venv/bin/zabbix-mcp-server"
        version.write_text("#!/bin/bash\necho 1.51\n")
        version.chmod(0o755)
        self.stub("git")
        body = (
            "find_python() { :; }; setup_venv() { :; }\n"
            f'service_restart() {{ echo "restart $(ls -ld "{self.logs}/server.log" | cut -c1-10)" >> "$CALLS"; }}\n'
            "do_update\n"
        )
        self.run_user(["secure_file_modes", "warn_without_token", "do_update"], body)
        self.assertIn("restart -rw-------", self.calls.read_text())
        self.assertEqual(_mode(self.config), "0o600")
        self.assertEqual(_mode(self.logs), "0o700")

    def test_an_update_without_config_and_logs_still_restarts(self):
        (self.checkout / ".venv/bin").mkdir(parents=True)
        self.stub("git")
        body = (
            "find_python() { :; }; setup_venv() { :; }\n"
            'service_restart() { echo "restart" >> "$CALLS"; }\n'
            "do_update\n"
        )
        self.run_user(["secure_file_modes", "warn_without_token", "do_update"], body)
        self.assertIn("restart", self.calls.read_text())


class TestRootInstallLogs(_Case):
    """Finding: /var/log/zabbix-mcp was 0755 with server.log and audit.log 0644."""

    script = INSTALL_SH

    def setUp(self):
        super().setUp()
        self.log = self.tmp / "log"

    def _secure(self, tail: str = "") -> subprocess.CompletedProcess:
        done = self.run_bash(["secure_log_modes"], f"secure_log_modes{tail}", prelude=f'LOG_DIR="{self.log}"')
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        return done

    def _logs(self, dir_mode: int, file_mode: int) -> list[Path]:
        self.log.mkdir()
        self.log.chmod(dir_mode)
        files = [self.log / n for n in ("server.log", "server.log.1", "server.log.2.gz", "audit.log", "audit.log.1")]
        for f in files:
            f.write_text("Report stored: id=abc\n")
            f.chmod(file_mode)
        return files

    def test_other_accounts_lose_access_to_the_directory_and_every_log(self):
        files = self._logs(0o755, 0o644)
        self._secure()
        self.assertEqual(_mode(self.log), "0o750")
        for f in files:
            self.assertEqual(_mode(f), "0o640", f.name)
            self.assertEqual(f.read_text(), "Report stored: id=abc\n")

    def test_the_owner_keeps_writing_and_the_group_keeps_reading(self):
        files = self._logs(0o775, 0o664)
        self._secure()
        self.assertEqual(_mode(self.log), "0o770")
        self.assertEqual(_mode(files[0]), "0o660")
        with open(files[0], "a") as f:      # the service user is the owner
            f.write("next line\n")

    def test_a_stricter_mode_set_by_the_operator_is_not_widened(self):
        files = self._logs(0o700, 0o600)
        self._secure()
        self.assertEqual(_mode(self.log), "0o700")
        self.assertEqual(_mode(files[0]), "0o600")

    def test_a_missing_log_directory_is_not_an_error(self):
        done = self._secure("; echo reached")
        self.assertIn("reached", done.stdout)
        self.assertFalse(self.log.exists())

    def test_an_empty_log_directory_is_not_an_error(self):
        self.log.mkdir()
        self.log.chmod(0o755)
        done = self._secure("; echo reached")
        self.assertIn("reached", done.stdout)
        self.assertEqual(_mode(self.log), "0o750")

    def test_ownership_is_not_touched(self):
        body = _function(INSTALL_SH, "secure_log_modes")
        self.assertNotIn("chown", body)
        self.assertNotIn("chgrp", body)

    def test_a_fresh_install_restricts_the_log_it_has_just_created(self):
        body = _function(INSTALL_SH, "do_install")
        created = body.index('chown -h "$SERVICE_USER:$SERVICE_USER" "$LOG_DIR/server.log"')
        self.assertIn("secure_log_modes", body[created:body.index("install_package")])

    def test_an_update_restricts_existing_logs_before_the_restart(self):
        body = _function(INSTALL_SH, "do_update")
        self.assertIn("secure_log_modes", body)
        self.assertLess(body.index("secure_log_modes"), body.index("systemctl restart"))
        # after the step that may create a missing directory
        self.assertLess(body.index("check_permissions"), body.index("secure_log_modes"))

    def _unit(self) -> str:
        text = INSTALL_SH.read_text(encoding="utf-8")
        match = re.search(r"<<'UNIT'\n(\[Unit\]\nDescription=Zabbix MCP Server\n.*?)^UNIT$", text, re.S | re.M)
        self.assertIsNotNone(match)
        return match.group(1)

    def test_files_the_service_creates_are_not_for_other_accounts(self):
        service = self._unit().split("[Service]")[1].split("[Install]")[0]
        self.assertRegex(service, r"(?m)^UMask=0027$")

    def test_the_unit_still_runs_as_the_service_user_with_its_writable_paths(self):
        unit = self._unit()
        for line in ("User=zabbix-mcp", "Group=zabbix-mcp", "ReadWritePaths=/var/log/zabbix-mcp /etc/zabbix-mcp",
                     "ExecReload=/bin/kill -HUP $MAINPID"):
            self.assertIn(line, unit)


if __name__ == "__main__":
    unittest.main()
