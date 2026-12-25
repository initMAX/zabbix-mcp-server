"""The installer creates the directory for what the server keeps over a restart.

Found by an update of a real server to v1.51.2: on an installation whose
/etc/zabbix-mcp belongs to root the service account could not create
``state/``, so sign-ins, report links and tasks were kept in memory only,
with nothing but warnings in the log. ``ensure_state_dir`` runs at an
install and at every update.
"""

from __future__ import annotations

import os
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))

import test_install_script_145 as _harness  # noqa: E402

INSTALL_SH = _harness.INSTALL_SH


class TestTheStateDirectory(_harness._Case):

    def setUp(self):
        super().setUp()
        self.etc = self.tmp / "etc"
        self.etc.mkdir()
        # root's commands, recorded; "install -d" makes the directory
        self.stub("install", 'echo "install $*" >> "$CALLS"; for last; do :; done; mkdir -p "$last"')
        self.stub("chown", 'echo "chown $*" >> "$CALLS"')

    def run_it(self):
        return self.run_bash(["ensure_state_dir"],
                             f'CONFIG_DIR="{self.etc}"; SERVICE_USER="zabbix-mcp"; ensure_state_dir; echo "rc=$?"')

    def test_it_is_created_for_the_service_account(self):
        done = self.run_it()
        self.assertIn("rc=0", done.stdout, done.stdout + done.stderr)
        self.assertTrue((self.etc / "state").is_dir())
        self.assertIn(f"install -d -o zabbix-mcp -g zabbix-mcp -m 0750 {self.etc}/state", self.calls())

    def test_one_that_exists_is_handed_over_and_keeps_its_content(self):
        state = self.etc / "state"
        state.mkdir(mode=0o755)
        (state / "version-cache.json").write_text("{}")
        done = self.run_it()
        self.assertIn("rc=0", done.stdout, done.stdout + done.stderr)
        self.assertIn(f"chown -h zabbix-mcp:zabbix-mcp {state}", self.calls())
        self.assertNotIn("install ", self.calls())
        self.assertEqual(state.stat().st_mode & 0o777, 0o750)
        self.assertEqual((state / "version-cache.json").read_text(), "{}")

    def test_nothing_is_created_or_changed_behind_a_link(self):
        elsewhere = self.tmp / "elsewhere"
        elsewhere.mkdir(mode=0o755)
        (self.etc / "state").symlink_to(elsewhere)
        done = self.run_it()
        self.assertIn("rc=0", done.stdout)
        self.assertIn("WARN", done.stdout)
        self.assertEqual(self.calls(), "")
        self.assertEqual(elsewhere.stat().st_mode & 0o777, 0o755)

    def test_a_file_of_that_name_is_reported_and_left(self):
        (self.etc / "state").write_text("not a directory")
        done = self.run_it()
        self.assertIn("rc=0", done.stdout)
        self.assertIn("WARN", done.stdout)
        self.assertEqual(self.calls(), "")


class TestItRunsAtAnInstallAndAtAnUpdate(unittest.TestCase):

    def test_both_paths_call_it_before_the_configuration_is_checked(self):
        text = INSTALL_SH.read_text()
        for name in ("do_install", "do_update"):
            body = _harness._function(name)
            self.assertIn("    ensure_state_dir\n", body, name)
            self.assertLess(body.index("    ensure_state_dir\n"), body.index("validate_config || exit 1"), name)
        self.assertEqual(text.count("\nensure_state_dir() {\n"), 1)


def load_tests(loader, standard, pattern):
    suite = unittest.TestSuite()
    for case in (TestTheStateDirectory, TestItRunsAtAnInstallAndAtAnUpdate):
        suite.addTests(loader.loadTestsFromTestCase(case))
    return suite


if __name__ == "__main__":
    unittest.main()
