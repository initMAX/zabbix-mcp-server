#
# Zabbix MCP Server
# Copyright (C) 2026 initMAX s.r.o.
#
# This program is free software: you can redistribute it and/or modify it under
# the terms of the GNU Affero General Public License as published by the Free
# Software Foundation, version 3.
#
# This program is distributed in the hope that it will be useful, but WITHOUT
# ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or FITNESS
# FOR A PARTICULAR PURPOSE. See the GNU Affero General Public License for more
# details.
#
# You should have received a copy of the GNU Affero General Public License
# along with this program. If not, see <https://www.gnu.org/licenses/>.
#

"""Container health probe: ``python -m zabbix_mcp.healthcheck [port]``.

Asks ``/health`` on this machine, over http and then over https: with
``tls_cert_file`` set the server speaks TLS, and the plain-http probe of the
image marked a healthy container unhealthy for good. The certificate is
issued for the public name, not for 127.0.0.1, and this is a probe of our own
process, so it is not verified.

Port: the argument, else ``MCP_PORT``, else 8080. Exit 0 when either scheme
answers 200, 1 otherwise.
"""

from __future__ import annotations

import os
import ssl
import sys
import urllib.request


def probe(port: int, timeout: float = 4.0) -> tuple[bool, str]:
    """``(healthy, detail)`` for the server on 127.0.0.1:*port*."""
    detail = ""
    for scheme in ("http", "https"):
        url = f"{scheme}://127.0.0.1:{port}/health"
        try:
            kwargs = {"timeout": timeout}
            if scheme == "https":
                kwargs["context"] = ssl._create_unverified_context()
            with urllib.request.urlopen(url, **kwargs) as response:
                if response.status == 200:
                    return True, url
                detail = f"{url}: HTTP {response.status}"
        except Exception as exc:  # noqa: BLE001 - any failure is "not healthy"
            detail = f"{url}: {exc}"
    return False, detail


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    raw = args[0] if args else os.environ.get("MCP_PORT") or "8080"
    try:
        port = int(raw)
    except ValueError:
        print(f"healthcheck: '{raw}' is not a port", file=sys.stderr)
        return 1
    healthy, detail = probe(port)
    if not healthy:
        print(f"healthcheck: {detail}", file=sys.stderr)
    return 0 if healthy else 1


if __name__ == "__main__":
    sys.exit(main())
