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

"""Text somebody else wrote, made fit for one line of the server log.

The server log is plain text, one record per line. A name typed into a form,
or the reply of a remote endpoint, that carries a line break would start a
record of its own there, with whatever time, level and message its author
chose. Every such text goes through :func:`log_safe` before it is logged.
"""

from __future__ import annotations

import re

# C0 and C1 control characters (line breaks and ESC among them), DEL, and the
# two Unicode line separators a viewer may break a line at.
_CONTROL = re.compile("[\x00-\x1f\x7f-\x9f\u2028\u2029]")


def _escaped(match: "re.Match[str]") -> str:
    char = match.group(0)
    if char == "\n":
        return "\\n"
    if char == "\r":
        return "\\r"
    if char == "\t":
        return "\\t"
    code = ord(char)
    return f"\\x{code:02x}" if code < 0x100 else f"\\u{code:04x}"


def has_control_characters(text: object) -> bool:
    """Whether *text* holds a character that would break or disguise a log line."""
    return bool(_CONTROL.search(str(text)))


#: Characters of one such text that reach the log; the rest is cut ("...").
MAX_LOG_TEXT_CHARS = 500


def log_safe(text: object, limit: int | None = None) -> str:
    """*text* on one line: control characters written as escapes, cut to
    *limit* characters (``MAX_LOG_TEXT_CHARS`` without one)."""
    value = str(text)
    if limit is None:
        limit = MAX_LOG_TEXT_CHARS
    if len(value) > limit:
        value = value[:limit] + "..."
    return _CONTROL.sub(_escaped, value)
