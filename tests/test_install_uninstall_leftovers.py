#
# Zabbix MCP Server
# Copyright (C) 2026 initMAX s.r.o.
# Licensed under the GNU Affero General Public License v3.
# See LICENSE for details.
#

"""deploy/install.sh uninstall: what it left behind outside its directories.

"Complete removal of the server and all its data" removed /opt/zabbix-mcp,
/etc/zabbix-mcp and /var/log/zabbix-mcp. It left:

- the generated reports (the unit's StateDirectory, /var/lib/zabbix-mcp/reports);
- the certbot hook of ``request-tls``, which restarts the unit name
  ``zabbix-mcp-server`` after every renewal - with this server gone that is
  the MCP server packaged with Zabbix 8.0, or a failing hook;
- the Let's Encrypt directories and private keys in the group of the service
  user, which is deleted a few lines later: the number of the group stays on
  the keys for whichever group gets it next.

The functions of the installer are run for real against a throw-away tree;
``chgrp`` is a recorder (the tests are not root).
"""

from __future__ import annotations

import grp
import os
import re
import shutil
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
INSTALL_SH = REPO / "deploy" / "install.sh"
BASH = shutil.which("bash")
HOOK_MARK = "# Auto-installed by zabbix-mcp-server install.sh request-tls."


def _text() -> str:
    return INSTALL_SH.read_text(encoding="utf-8")


def _function(name: str) -> str:
    match = re.search(rf"(?m)^{re.escape(name)}\(\) \{{\n.*?^\}}\n", _text(), re.S)
    assert match, f"install.sh has no function {name}"
    return match.group(0)


@unittest.skipUnless(BASH and os.name == "posix" and INSTALL_SH.is_file(), "needs bash and deploy/install.sh")
class TestUninstallLeftovers(unittest.TestCase):

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="zmcp-uninst-"))
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.state = self.tmp / "var-lib" / "zabbix-mcp"
        self.le = self.tmp / "letsencrypt"
        (self.tmp / "bin").mkdir()
        recorder = self.tmp / "bin" / "chgrp"
        recorder.write_text('#!/bin/bash\necho "chgrp $*" >> "$CALLS"\n')
        recorder.chmod(recorder.stat().st_mode | stat.S_IEXEC)

        # a tree as request-tls leaves it: directories 0710 and keys 0440 in the service group
        for d in ("live/mcp.example.com", "archive/mcp.example.com", "archive/other.example.com",
                  "renewal-hooks/deploy"):
            (self.le / d).mkdir(parents=True)
        self.key = self.le / "archive" / "mcp.example.com" / "privkey1.pem"
        self.cert = self.le / "archive" / "mcp.example.com" / "fullchain1.pem"
        for f in (self.key, self.cert):
            f.write_text("x")
        self.key.chmod(0o440)
        self.cert.chmod(0o644)
        for d in ("live", "archive"):
            (self.le / d).chmod(0o710)
        self.hook = self.le / "renewal-hooks" / "deploy" / "zabbix-mcp-server.sh"
        # the group the files of the tree are in stands for the service group
        self.group = grp.getgrgid(self.key.stat().st_gid).gr_name

    def _uninstall_steps(self, service_group: str | None = None) -> subprocess.CompletedProcess:
        """The steps do_uninstall runs between the log directory and the user."""
        uninstall = _function("do_uninstall")
        steps = [name for name in ("remove_report_dir", "remove_tls_grants") if re.search(rf"^\s*{name}$", uninstall, re.M)]
        body = (
            'info() { echo "INFO $*"; }; ok() { echo "OK $*"; }; warn() { echo "WARN $*"; }; error() { echo "ERROR $*"; }\n'
            f'set -euo pipefail\nSTATE_DIR="{self.state}"; LETSENCRYPT_DIR="{self.le}"; '
            f'SERVICE_USER="{service_group or self.group}"; SERVICE_NAME="zabbix-mcp-server"\n'
            + "".join(_function(name) for name in steps)
            + "\n".join(steps) + '\necho "done"\n'
        )
        env = dict(os.environ, PATH=f"{self.tmp}/bin:{os.environ['PATH']}", CALLS=str(self.tmp / "calls"))
        done = subprocess.run([BASH, "-c", body], capture_output=True, text=True, env=env, timeout=60)
        self.assertIn("done", done.stdout, done.stderr)
        return done

    def _calls(self) -> list[str]:
        path = self.tmp / "calls"
        return path.read_text().splitlines() if path.exists() else []

    @staticmethod
    def _mode(path: Path) -> int:
        return stat.S_IMODE(path.stat().st_mode)

    def test_the_generated_reports_are_removed(self):
        (self.state / "reports").mkdir(parents=True)
        (self.state / "reports" / "zabbix-availability-42.pdf").write_text("%PDF")
        self._uninstall_steps()
        self.assertFalse((self.state / "reports").exists(), "the PDF reports stayed on the host")
        self.assertFalse(self.state.exists(), "the empty parent goes too")

    def test_other_content_of_the_state_directory_is_kept(self):
        (self.state / "reports").mkdir(parents=True)
        (self.state / "somebody-elses").mkdir()
        self._uninstall_steps()
        self.assertFalse((self.state / "reports").exists())
        self.assertTrue((self.state / "somebody-elses").is_dir())

    def test_the_renewal_hook_of_request_tls_is_removed(self):
        self.hook.write_text(f"#!/usr/bin/env bash\n{HOOK_MARK}\nsystemctl reload-or-restart zabbix-mcp-server\n")
        self._uninstall_steps()
        self.assertFalse(self.hook.exists(), "the hook would restart the unit name after every renewal")

    def test_a_hook_of_that_name_that_is_not_ours_is_kept(self):
        self.hook.write_text("#!/bin/sh\n# the hook of the zabbix-mcp-server package\n")
        self._uninstall_steps()
        self.assertTrue(self.hook.exists())

    def test_the_hook_marker_is_the_one_request_tls_writes(self):
        self.assertIn(HOOK_MARK, _function("write_tls_hook"))
        self.assertIn('write_tls_hook "$hostname"', _function("do_request_tls"))

    def test_private_keys_and_directories_leave_the_service_group(self):
        self._uninstall_steps()
        calls = self._calls()
        for path in (self.le / "live", self.le / "archive", self.key):
            self.assertIn(f"chgrp 0 {path}", calls, "still in the group that is deleted with the user")
        self.assertEqual(self._mode(self.key), 0o600)
        self.assertEqual(self._mode(self.le / "live"), 0o700)
        self.assertEqual(self._mode(self.le / "archive"), 0o700)
        # nothing else is touched: the certificate, the lineage directories
        self.assertEqual(self._mode(self.cert), 0o644)
        self.assertEqual(len(calls), 3, calls)
        self.assertTrue(self.cert.exists() and self.key.exists(), "the certificates are kept")

    def test_keys_that_were_never_handed_over_are_left_alone(self):
        # a group of another name: nothing here belongs to the service group
        other = next(g.gr_name for g in grp.getgrall() if g.gr_name != self.group)
        self._uninstall_steps(service_group=other)
        self.assertEqual(self._calls(), [])
        self.assertEqual(self._mode(self.key), 0o440)
        self.assertEqual(self._mode(self.le / "live"), 0o710)

    def test_a_service_group_that_is_already_gone(self):
        # a second uninstall after a partial one: find cannot look the name up
        done = self._uninstall_steps(service_group="zmcp-no-such-group")
        self.assertEqual(self._calls(), [])
        self.assertEqual(self._mode(self.key), 0o440)
        self.assertEqual(done.stdout.strip(), "done")

    def test_a_host_without_reports_and_without_letsencrypt(self):
        shutil.rmtree(self.le)
        done = self._uninstall_steps()
        self.assertEqual(done.stdout.strip(), "done")

    def test_uninstall_names_the_reports_before_asking(self):
        self.assertIn("$STATE_DIR/reports", _function("do_uninstall").split("Are you sure?")[0])

    def test_the_state_directory_is_the_one_of_the_unit(self):
        text = _text()
        self.assertIn("StateDirectory=zabbix-mcp/reports", text)
        self.assertRegex(text, r'(?m)^STATE_DIR="/var/lib/zabbix-mcp"$')
        # the user and its group go last
        uninstall = _function("do_uninstall")
        self.assertLess(uninstall.index("remove_tls_grants"), uninstall.index("userdel"))


if __name__ == "__main__":
    unittest.main()
