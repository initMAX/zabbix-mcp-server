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

"""Allow running as python -m zabbix_mcp."""

# before the server and its libraries are imported: a reload that comes while
# the process starts must not end it (zabbix_mcp._signals)
from zabbix_mcp import _signals

_signals.hold()

from zabbix_mcp.cli import main  # noqa: E402


def run() -> None:
    """The console script: the same as ``python -m zabbix_mcp``."""
    main()


if __name__ == "__main__":
    main()
