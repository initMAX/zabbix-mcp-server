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

"""Text that goes into the server log stays on the line it was written to.

A log line is built from text the server did not write: a method name out of
a tool call, a path, a version string a Zabbix server answered with, a header.
A line break in such text started a new line in ``server.log`` that looked
like one the server wrote, with any time, level and logger name. The
formatter here is the one place every line passes, so the text is made
harmless there and no call site has to remember it: a line break and every
other control character is written as its escape (``\\n``, ``\\x1b``).

``one_line`` is the same rule as a function, for text that is stored or shown
somewhere else than the log.
"""

from __future__ import annotations

import logging
import re
import traceback

#: a longer message is cut; a traceback is not (its size is Python's, not a client's)
MAX_MESSAGE_CHARS = 64 * 1024

# Every control character except the tab, the Unicode line and paragraph
# separators (a viewer breaks the line there as well), and the characters
# that change the direction of the text after them, which can make a line
# read as something else than it says.
_UNSAFE_RE = re.compile(
    "[\x00-\x08\x0a-\x1f\x7f-\x9f\u2028\u2029\u202a-\u202e\u2066-\u2069]")
_SHORT = {"\n": "\\n", "\r": "\\r"}


def _escape(match: "re.Match[str]") -> str:
    char = match.group(0)
    if char in _SHORT:
        return _SHORT[char]
    code = ord(char)
    return f"\\x{code:02x}" if code < 0x100 else f"\\u{code:04x}"


def one_line(text: object, limit: int | None = None) -> str:
    """*text* with nothing in it that ends the line or steers a terminal.

    The characters are escaped, not dropped: what was sent stays readable.
    With *limit*, a longer text is cut and says by how much.
    """
    value = text if isinstance(text, str) else str(text)
    if limit is not None and len(value) > limit:
        value = f"{value[:limit]}... [{len(value) - limit} more characters]"
    return _UNSAFE_RE.sub(_escape, value)


def _is_frame(chunk: str) -> bool:
    """A piece of a traceback that Python laid out itself: a frame with its
    source line, the header, or the sentence between two chained exceptions."""
    stripped = chunk.lstrip("\n")
    return (stripped.startswith('  File "')
            or stripped.startswith("Traceback (most recent call last):")
            or stripped.startswith("The above exception was the direct cause")
            or stripped.startswith("During handling of the above exception")
            or stripped.startswith("  [Previous line repeated"))


def traceback_text(exc_info) -> str:
    """The traceback of *exc_info* with the exception messages on one line each.

    The frames keep the lines Python gives them. The message of an exception
    is where text from outside ends up (``ValueError("Invalid API method
    format: '<what the client sent>'")``), so a line break in it is escaped.
    """
    pieces: list[str] = []
    for chunk in traceback.TracebackException(*exc_info).format():
        body = chunk[:-1] if chunk.endswith("\n") else chunk
        if _is_frame(body):
            pieces.extend(one_line(line) for line in body.split("\n"))
        else:
            pieces.append(one_line(body))
    return "\n".join(pieces)


class OneLineFormatter(logging.Formatter):
    """``logging.Formatter`` whose record cannot start a line of its own."""

    def format(self, record: logging.LogRecord) -> str:
        # another handler may have stored the traceback as the plain formatter
        # lays it out; this one writes its own
        record.exc_text = None
        return super().format(record)

    def formatMessage(self, record: logging.LogRecord) -> str:
        record.message = one_line(record.message, MAX_MESSAGE_CHARS)
        return super().formatMessage(record)

    def formatException(self, ei) -> str:
        try:
            return traceback_text(ei)
        except Exception:  # noqa: BLE001 - a formatter must not fail the line it writes
            return "\n".join("    " + one_line(line) for line in super().formatException(ei).split("\n"))

    def formatStack(self, stack_info: str) -> str:
        return "\n".join(one_line(line) for line in str(stack_info).split("\n"))
