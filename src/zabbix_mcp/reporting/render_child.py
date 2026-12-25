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

"""The process one report is rendered in.

``zabbix_mcp.reporting.engine._render_apart`` starts it, hands it the
template name and the data on standard input (from the server, so trusted)
and ends it at the deadline. The answer goes to standard output: one line of
JSON (``status``: ok, limit, error or unavailable), then the PDF.
"""

from __future__ import annotations

import json
import os
import pickle
import sys


def _limit_resources(limits: dict) -> None:
    """A ceiling of the operating system on top of the deadline of the server:
    processor time in any case, memory where the address space limit is
    reliable (Linux). Where a limit cannot be set the deadline alone holds."""
    try:
        import resource
    except ImportError:
        return
    from zabbix_mcp.reporting import engine
    try:
        seconds = int(limits.get("RENDER_DEADLINE_S", engine.RENDER_DEADLINE_S)) + 60
        resource.setrlimit(resource.RLIMIT_CPU, (seconds, seconds))
    except (ValueError, OSError):
        pass  # not permitted here: the server ends the process at the deadline
    if sys.platform.startswith("linux"):
        try:
            size = int(limits.get("RENDER_PROCESS_MEMORY_BYTES", engine.RENDER_PROCESS_MEMORY_BYTES))
            resource.setrlimit(resource.RLIMIT_AS, (size, size))
        except (ValueError, OSError):
            pass  # not permitted here: the deadline and the size of the HTML still bound the render


def main() -> None:
    # The answer has a channel of its own: whatever a library prints goes
    # where standard error goes, never into the PDF.
    answer = os.fdopen(os.dup(sys.stdout.fileno()), "wb")
    os.dup2(sys.stderr.fileno(), sys.stdout.fileno())

    def reply(head: dict, body: bytes = b"") -> None:
        answer.write(json.dumps(head).encode("utf-8") + b"\n" + body)
        answer.flush()

    spec = pickle.load(sys.stdin.buffer)
    try:
        from zabbix_mcp.reporting import ReportLimitError, engine
        if not engine.REPORTING_AVAILABLE:
            raise ImportError("jinja2 or weasyprint cannot be loaded")
    except Exception as exc:  # noqa: BLE001 - reported to the server, which renders itself
        reply({"status": "unavailable", "message": f"{type(exc).__name__}: {exc}"[:500]})
        return
    _limit_resources(spec.get("limits") or {})
    try:
        pdf = engine.render_spec(spec)
    except ReportLimitError as exc:
        reply({"status": "limit", "message": str(exc)[:1000]})
    except BaseException as exc:  # noqa: BLE001 - a template error, or the memory limit
        reply({"status": "error", "type": type(exc).__name__, "message": str(exc)[:2000]})
    else:
        reply({"status": "ok", "pages": int(getattr(pdf, "pages", 0) or 0)}, bytes(pdf))


if __name__ == "__main__":
    main()
