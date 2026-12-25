#
# Zabbix MCP Server
# Copyright (C) 2026 initMAX s.r.o.
# Licensed under the GNU Affero General Public License v3.
# See LICENSE for details.
#

"""deploy/install.sh, what v1.45 added: the functions are taken out of the
script and run in bash with stand-ins for the system commands, so nothing
on this machine is installed, reloaded or signalled.

- ``ensure_venv_module``: a stock Debian 12 has Python without ensurepip;
  ``python -m venv`` failed half-way after the user and the directories had
  been created (found by a fresh install on a real Debian 12 server).
- ``_get_install_cmd``: openSUSE / SLES had no automatic Python install.
- ``signal_reload``: ``install.sh reload`` and ``generate-token`` ask the
  running server to reload; on a unit from before v1.45 that must fail
  without touching the process.
"""

from __future__ import annotations

import os
import re
import shutil
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path

INSTALL_SH = Path(__file__).resolve().parents[1] / "deploy" / "install.sh"
BASH = shutil.which("bash")


def _function(name: str) -> str:
    text = INSTALL_SH.read_text()
    match = re.search(rf"(?m)^{re.escape(name)}\(\) \{{\n.*?^\}}\n", text, re.S)
    assert match, name
    return match.group(0)


@unittest.skipUnless(BASH and os.name == "posix", "needs bash")
class _Case(unittest.TestCase):

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="zmcp-inst145-"))
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.bin = self.tmp / "bin"
        self.bin.mkdir()

    def stub(self, name: str, body: str) -> Path:
        path = self.bin / name
        path.write_text("#!/bin/bash\n" + body + "\n")
        path.chmod(path.stat().st_mode | stat.S_IEXEC)
        return path

    def run_bash(self, functions: list[str], script: str, path_only_stubs: bool = False) -> subprocess.CompletedProcess:
        prelude = (
            'spin() { shift; "$@"; }\n'
            'info() { echo "INFO $*"; }; ok() { echo "OK $*"; }; warn() { echo "WARN $*"; }; error() { echo "ERROR $*"; }\n'
            f'INSTALL_DIR="{self.tmp}/opt"; LOG_DIR="{self.tmp}/log"; SERVICE_NAME="zabbix-mcp-server"\n'
        )
        env = dict(os.environ, PATH=str(self.bin) if path_only_stubs else f"{self.bin}:{os.environ['PATH']}",
                   CALLS=str(self.tmp / "calls"))
        body = prelude + "\n".join(_function(f) for f in functions) + "\n" + script
        return subprocess.run([BASH, "-c", body], capture_output=True, text=True, env=env, timeout=60)

    def calls(self) -> str:
        path = self.tmp / "calls"
        return path.read_text() if path.exists() else ""


class TestVenvModule(_Case):

    def _python(self) -> Path:
        # "python" whose ensurepip appears once the package is "installed"
        return self.stub("python3.11", f'''
[[ "$1" == "-I" ]] && shift      # the installer starts Python in isolated mode
if [[ "$1" == "-c" && "$2" == "import ensurepip" ]]; then [[ -f "{self.tmp}/venv-installed" ]]; exit $?; fi
if [[ "$1" == "-c" ]]; then echo "3.11"; exit 0; fi
exit 0''')

    def test_nothing_is_installed_when_the_module_is_there(self):
        (self.tmp / "venv-installed").write_text("")
        self.stub("apt-get", 'echo "apt-get $*" >> "$CALLS"')
        done = self.run_bash(["ensure_venv_module"], f'PYTHON_BIN="{self._python()}"; ensure_venv_module; echo "rc=$?"')
        self.assertIn("rc=0", done.stdout)
        self.assertEqual(self.calls(), "")

    def test_the_package_of_this_python_is_installed_on_debian_and_ubuntu(self):
        self.stub("apt-get", f'echo "apt-get $*" >> "$CALLS"; [[ "$*" == *python3.11-venv* ]] && touch "{self.tmp}/venv-installed"; exit 0')
        done = self.run_bash(["ensure_venv_module"], f'PYTHON_BIN="{self._python()}"; ensure_venv_module; echo "rc=$?"')
        self.assertIn("rc=0", done.stdout, done.stdout + done.stderr)
        self.assertIn("apt-get install -y python3.11-venv", self.calls())

    def test_when_it_cannot_be_installed_the_installer_stops_before_creating_anything(self):
        self.stub("apt-get", 'echo "apt-get $*" >> "$CALLS"; exit 100')
        done = self.run_bash(["ensure_venv_module"],
                             f'PYTHON_BIN="{self._python()}"; ensure_venv_module; echo "went on"')
        self.assertEqual(done.returncode, 1)
        self.assertNotIn("went on", done.stdout)
        self.assertIn("sudo apt-get install python3.11-venv", done.stdout)

    def test_the_call_comes_before_the_venv_is_created(self):
        text = INSTALL_SH.read_text()
        self.assertLess(text.index("        ensure_venv_module\n"),
                        text.index('spin "Creating virtual environment"'))


class TestPythonOnSuse(_Case):

    @unittest.skipIf(os.path.exists("/etc/redhat-release") or os.path.exists("/etc/debian_version"),
                     "this machine is a Red Hat or Debian family system: that branch comes first")
    def test_zypper_installs_python_311(self):
        self.stub("zypper", "exit 0")
        done = self.run_bash(["_get_install_cmd"], "_get_install_cmd")
        self.assertEqual(done.stdout.strip(), "zypper --non-interactive install python311 python311-pip")

    def test_the_manual_instructions_name_the_package(self):
        self.assertIn("sudo zypper install python311 python311-pip", INSTALL_SH.read_text())


class TestSignalReload(_Case):

    def _prepare(self, systemctl: str, log: str = "") -> None:
        python = self.tmp / "opt" / "venv" / "bin"
        python.mkdir(parents=True)
        (python / "python").write_text("#!/bin/bash\nexit 0\n")
        (python / "python").chmod(0o755)
        (self.tmp / "log").mkdir()
        (self.tmp / "log" / "server.log").write_text("")
        self.stub("systemctl", f'echo "systemctl $*" >> "$CALLS"\n{systemctl}')
        self.stub("sleep", "exit 0")
        self.stub("journalctl", "exit 0")
        self.log_line = log

    def _run(self) -> subprocess.CompletedProcess:
        return self.run_bash(["signal_reload"], 'signal_reload; echo "rc=$?"')

    def test_a_unit_without_reload_fails_without_a_signal(self):
        # 'systemctl reload' on a unit file from before v1.45: "Job type reload is not applicable"
        self._prepare('case "$1" in is-active) exit 0;; reload) exit 1;; esac')
        done = self._run()
        self.assertIn("rc=1", done.stdout)
        self.assertIn("a unit file from before v1.45", done.stdout)
        self.assertNotIn("kill", self.calls())
        self.assertNotIn("kill", _function("signal_reload").replace("--kill", ""),
                         "the function never signals a process itself")

    def test_a_server_that_is_not_running(self):
        self._prepare('case "$1" in is-active) exit 3;; esac')
        done = self._run()
        self.assertIn("rc=1", done.stdout)
        self.assertIn("is not running", done.stdout)
        self.assertNotIn("systemctl reload", self.calls())

    def test_an_installation_older_than_1_45_is_told_to_update(self):
        self._prepare("exit 0")
        (self.tmp / "opt" / "venv" / "bin" / "python").write_text("#!/bin/bash\nexit 1\n")     # no zabbix_mcp.reload
        done = self._run()
        self.assertIn("rc=1", done.stdout)
        self.assertIn("older than v1.45", done.stdout)
        self.assertNotIn("systemctl reload", self.calls())

    def _reloading(self, line: str) -> subprocess.CompletedProcess:
        log = self.tmp / "log" / "server.log"
        self._prepare(f'case "$1" in is-active) exit 0;; reload) echo "2026-12-01 10:00:00,000 [INFO] zabbix_mcp.reload: {line}" >> "{log}"; exit 0;; esac')
        return self._run()

    def test_what_the_server_made_of_it_is_printed(self):
        done = self._reloading("Configuration reload (SIGHUP): Applied: Rate limit (300 -> 100).")
        self.assertIn("rc=0", done.stdout)
        self.assertIn("OK Configuration reload (SIGHUP): Applied: Rate limit (300 -> 100).", done.stdout)

    def test_something_waiting_for_a_restart_is_pointed_out(self):
        done = self._reloading("Configuration reload (SIGHUP): Waiting for a restart: Port (8080 -> 8443).")
        self.assertIn("rc=2", done.stdout)
        self.assertIn("systemctl restart zabbix-mcp-server", done.stdout)

    def test_a_reload_the_server_refused_is_an_error(self):
        done = self._reloading("Configuration reload (SIGHUP) failed: Invalid port. The running configuration is unchanged.")
        self.assertIn("rc=1", done.stdout)
        self.assertIn("ERROR Configuration reload (SIGHUP) failed", done.stdout)


class TestUnit(unittest.TestCase):

    def test_both_units_reload_by_sighup(self):
        self.assertIn("ExecReload=/bin/kill -HUP $MAINPID", INSTALL_SH.read_text())
        user = (INSTALL_SH.parent / "install-user.sh").read_text()
        self.assertIn("ExecReload=/bin/kill -HUP \\$MAINPID", user)

    def test_reload_is_a_command_and_in_the_help(self):
        text = INSTALL_SH.read_text()
        self.assertIn("|request-tls|reload)", text)
        self.assertRegex(text, r"(?m)^  reload\s+Apply config\.toml to the running server")


if __name__ == "__main__":
    unittest.main()
