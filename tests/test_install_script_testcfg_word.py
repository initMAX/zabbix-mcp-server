#
# Zabbix MCP Server
# Copyright (C) 2026 initMAX s.r.o.
#
# This program is free software: you can redistribute it and/or modify it under
# the terms of the GNU Affero General Public License as published by the Free
# Software Foundation, version 3.
#

"""install.sh: after generate-token the word "test-config" is the token's name.

v1.45 made every command word after generate-token / request-tls that command's
argument, but "test-config" had a case branch of its own above that guard and
still switched the command. The flags -T / --test-config stay flags.
"""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from test_install_script import InstallScriptCase  # noqa: E402


class TestTestConfigWord(InstallScriptCase):

    def test_test_config_after_generate_token_is_a_name(self):
        self.write_config()
        r = self.run_script("generate-token", "test-config")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual([t["name"] for t in self.read_config()["tokens"].values()], ["test-config"])

    def test_test_config_alone_is_still_the_command(self):
        self.write_config()
        r = self.run_script("test-config")
        self.assertNotIn("tokens", self.read_config())
        self.assertNotIn("Unknown argument", r.stdout + r.stderr)

    def test_flag_still_selects_test_config(self):
        self.write_config()
        r = self.run_script("-T")
        self.assertNotIn("tokens", self.read_config())
        self.assertNotIn("Unknown argument", r.stdout + r.stderr)


if __name__ == "__main__":
    unittest.main()
