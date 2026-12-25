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

"""Short-lived store backing ``zabbix://reports/<id>`` resource links.

The point of a resource link is that the PDF does **not** travel through
the model's context: the tool answers with a pointer, and the client
fetches the bytes over ``resources/read`` only if the user actually
wants the document. That needs somewhere to park the payload between
the two calls - this module, with the same guard rails as the task
store: a TTL so nothing lingers, and a cap so a runaway client cannot
pin memory.
"""

from __future__ import annotations

import logging
import threading
import time
import uuid

from zabbix_mcp import reporting as _reporting
from zabbix_mcp.reporting import ReportLimitError

logger = logging.getLogger("zabbix_mcp.reporting.store")

DEFAULT_TTL_S = 3600          # 1 hour: long enough to click, short enough to forget
MAX_REPORTS = 20              # ~20 x a few hundred kB worst case
URI_PREFIX = "zabbix://reports/"


class ReportStore:
    """In-memory, TTL-bounded store of generated PDFs."""

    def __init__(self, ttl_s: int = DEFAULT_TTL_S, max_reports: int = MAX_REPORTS) -> None:
        self._ttl_s = ttl_s
        self._max = max_reports
        self._lock = threading.Lock()
        # report_id -> (pdf_bytes, filename, expires_at_monotonic)
        self._items: dict[str, tuple[bytes, str, float]] = {}
        # report_id -> the caller it was generated for ("" when there is none)
        self._owners: dict[str, str] = {}

    def set_limits(self, ttl_s: int, max_reports: int) -> None:
        """New limits after a configuration reload. Reports already stored keep
        the lifetime they were given; a smaller ceiling applies at the next one."""
        with self._lock:
            self._ttl_s = ttl_s
            self._max = max_reports

    def _sweep_locked(self) -> None:
        now = time.monotonic()
        for rid in [r for r, (_, _, exp) in self._items.items() if exp <= now]:
            self._drop_locked(rid)

    def _drop_locked(self, rid: str) -> None:
        del self._items[rid]
        self._owners.pop(rid, None)

    def _oldest_locked(self, rids: list[str]) -> str:
        return min(rids, key=lambda r: self._items[r][2])

    def put(self, pdf_bytes: bytes, filename: str, owner: str = "") -> str:
        """Store *pdf_bytes* and return the report id. *owner* is the caller
        the report was generated for; see the share below."""
        if len(pdf_bytes) > _reporting.MAX_PDF_BYTES:
            raise ReportLimitError(
                f"The report is {len(pdf_bytes) // (1024 * 1024)} MiB, above the "
                f"{_reporting.MAX_PDF_BYTES // (1024 * 1024)} MiB a report may be. Ask for a shorter period "
                "or a smaller host group.")
        owner = str(owner or "")
        with self._lock:
            self._sweep_locked()
            # Where several callers have reports here, one of them holds at
            # most half of the store: filling it up then costs that caller
            # its own oldest links, not everybody else's (the same rule as
            # for chart links). A caller that is alone has all of it.
            own = [r for r in self._items if owner and self._owners.get(r) == owner]
            shared = len(own) < len(self._items)
            share = max(1, self._max // 2) if shared and self._max >= 2 else self._max
            if owner and own and len(own) >= share:
                self._drop_locked(self._oldest_locked(own))
            # Oldest-out rather than refusing: a stale report nobody
            # fetched matters less than the one just generated. Room is made
            # at the expense of whoever holds the most.
            while len(self._items) >= self._max:
                held: dict[str, int] = {}
                for r in self._items:
                    who = self._owners.get(r, "")
                    held[who] = held.get(who, 0) + 1
                biggest = max(held.values())
                self._drop_locked(self._oldest_locked(
                    [r for r in self._items if held[self._owners.get(r, "")] == biggest]))
            rid = uuid.uuid4().hex
            self._items[rid] = (pdf_bytes, filename, time.monotonic() + self._ttl_s)
            self._owners[rid] = owner
            # only the start of the id: the id is all it takes to download the report
            logger.info("Stored report %s... (%s, %d bytes), ttl %ds",
                        rid[:8], filename, len(pdf_bytes), self._ttl_s)
            return rid

    def get(self, report_id: str) -> tuple[bytes, str] | None:
        """Return (pdf_bytes, filename) or None when unknown/expired."""
        with self._lock:
            self._sweep_locked()
            item = self._items.get(report_id)
            return (item[0], item[1]) if item else None

    def uri(self, report_id: str) -> str:
        return f"{URI_PREFIX}{report_id}"

    def __len__(self) -> int:
        with self._lock:
            self._sweep_locked()
            return len(self._items)
