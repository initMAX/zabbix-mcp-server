#
# Zabbix MCP Server
# Copyright (C) 2026 initMAX s.r.o.
# Licensed under the GNU Affero General Public License v3.
# See LICENSE for details.
#

"""deploy/install.sh: the health check after an update asks the address the
server listens on.

``check_health`` always asked ``127.0.0.1``. A server bound to one address
(``host = "192.0.2.10"``, ``"::1"``) or to ``"::"`` does not answer there, so
``install.sh update`` waited a minute and ended with "Update installed, but
the server does not answer" and exit 1 while the server was up. The same end
for a server with TLS whose ``tls_cert_file`` is written in single quotes: only
a double-quoted value was taken for TLS, and the check asked over http.

The function is run for real, as ``do_update`` calls it, with a ``curl`` that
answers on one address only.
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

REPO = Path(__file__).resolve().parents[1]
INSTALL_SH = REPO / "deploy" / "install.sh"
BASH = shutil.which("bash")


def _function(name: str) -> str:
    text = INSTALL_SH.read_text(encoding="utf-8")
    match = re.search(rf"(?m)^{re.escape(name)}\(\) \{{\n.*?^\}}\n", text, re.S)
    assert match, name
    return match.group(0)


def _functions_until(last: str) -> str:
    """All function definitions of the installer from its top to *last*, included."""
    text = INSTALL_SH.read_text(encoding="utf-8")
    end = text.index(_function(last)) + len(_function(last))
    return "".join(m.group(0) for m in re.finditer(r"(?m)^[A-Za-z_][A-Za-z0-9_]*\(\) \{\n.*?^\}\n", text[:end], re.S))


@unittest.skipUnless(BASH and os.name == "posix" and INSTALL_SH.is_file(), "needs bash and deploy/install.sh")
class TestHealthCheckHost(unittest.TestCase):

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="zmcp-health-"))
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        (self.tmp / "bin").mkdir()
        (self.tmp / "etc").mkdir()
        # curl: the last argument is the URL; it answers only on $LISTENS
        self._stub("curl", 'url="${@: -1}"; echo "$* " >> "$CALLS"; [[ "$url" == "$LISTENS" ]]')
        self._stub("sleep", "exit 0")

    def _stub(self, name: str, body: str) -> None:
        path = self.tmp / "bin" / name
        path.write_text("#!/bin/bash\n" + body + "\n")
        path.chmod(path.stat().st_mode | stat.S_IEXEC)

    def _check(self, server_lines: str, listens: str) -> subprocess.CompletedProcess:
        (self.tmp / "etc" / "config.toml").write_text(
            "[server]\n" + server_lines + '\n[zabbix.a]\nurl = "http://127.0.0.1"\napi_token = "x"\n')
        body = (
            'info() { echo "INFO $*"; }; ok() { echo "OK $*"; }; warn() { :; }; error() { echo "ERROR $*"; }\n'
            f'CONFIG_DIR="{self.tmp}/etc"; LOG_DIR="{self.tmp}/log"; DEFAULT_PORT=8080\n'
            # every function up to the health check: whatever helpers the readers of config.toml use
            + _functions_until("check_health")
            # exactly the call of do_update
            + 'rc=0; check_health "$(get_configured_port)" "$(get_configured_host)" || rc=$?; echo "rc=$rc"\n'
        )
        env = dict(os.environ, PATH=f"{self.tmp}/bin:{os.environ['PATH']}",
                   CALLS=str(self.tmp / "calls"), LISTENS=listens)
        return subprocess.run([BASH, "-c", body], capture_output=True, text=True, env=env, timeout=120)

    def _asked(self) -> set[str]:
        path = self.tmp / "calls"
        return {line.split()[-1] for line in path.read_text().splitlines()} if path.exists() else set()

    def _assert_healthy(self, server_lines: str, listens: str) -> None:
        done = self._check(server_lines, listens)
        self.assertIn("rc=0", done.stdout, f"asked {sorted(self._asked())}, the server listens on {listens}\n{done.stdout}")
        self.assertIn("Health check passed", done.stdout)
        self.assertEqual(self._asked(), {listens})

    def test_a_server_bound_to_one_ipv4_address(self):
        self._assert_healthy('host = "192.0.2.10"\nport = 8080', "http://192.0.2.10:8080/health")

    def test_a_server_bound_to_ipv6_loopback(self):
        self._assert_healthy('host = "::1"\nport = 8443', "http://[::1]:8443/health")

    def test_a_server_bound_to_all_ipv6_addresses(self):
        self._assert_healthy('host = "::"\nport = 8080', "http://[::1]:8080/health")

    def test_a_server_bound_to_one_ipv6_address(self):
        self._assert_healthy('host = "2001:db8::10"\nport = 8080', "http://[2001:db8::10]:8080/health")

    def test_a_server_bound_to_a_host_name(self):
        self._assert_healthy('host = "mcp.internal"\nport = 8080', "http://mcp.internal:8080/health")

    def test_a_bound_address_with_tls(self):
        self._assert_healthy('host = "192.0.2.10"\nport = 8443\ntls_cert_file = "/etc/zabbix-mcp/tls/server.crt"',
                             "https://192.0.2.10:8443/health")
        self.assertIn(" -k ", (self.tmp / "calls").read_text())

    def test_a_certificate_path_in_single_quotes_is_tls_too(self):
        # a TOML literal string: the server speaks TLS, the check asked over http
        self._assert_healthy("host = \"0.0.0.0\"\nport = 8443\ntls_cert_file = '/etc/zabbix-mcp/tls/server.crt'",
                             "https://127.0.0.1:8443/health")

    def test_an_empty_or_commented_certificate_path_is_not_tls(self):
        self._assert_healthy('host = "0.0.0.0"\nport = 8080\ntls_cert_file = ""\n# tls_cert_file = "/x.crt"',
                             "http://127.0.0.1:8080/health")

    # --- unchanged: these asked 127.0.0.1 and still do ---

    def test_all_interfaces_is_asked_on_loopback(self):
        self._assert_healthy('host = "0.0.0.0"\nport = 8080', "http://127.0.0.1:8080/health")

    def test_the_default_host_is_asked_on_loopback(self):
        self._assert_healthy('host = "127.0.0.1"\nport = 8080', "http://127.0.0.1:8080/health")

    def test_no_host_line_is_asked_on_loopback(self):
        self._assert_healthy('port = 9000', "http://127.0.0.1:9000/health")

    def test_a_server_that_is_down_is_still_a_failure(self):
        done = self._check('host = "192.0.2.10"\nport = 8080', "http://nowhere/")
        self.assertIn("rc=1", done.stdout)
        self.assertIn("Health check failed after 30 attempts", done.stdout)


if __name__ == "__main__":
    unittest.main()
