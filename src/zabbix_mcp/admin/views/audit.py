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

"""Audit log viewer + CSV export."""

from __future__ import annotations

import asyncio
import csv
import io
import json
import logging
import re
from pathlib import Path

from starlette.requests import Request
from starlette.responses import RedirectResponse, Response, StreamingResponse


def _utc_offset(seconds: int) -> str:
    hours, minutes = divmod(abs(seconds) // 60, 60)
    return f"UTC{'+' if seconds >= 0 else '-'}{hours:02d}:{minutes:02d}"


def server_tz_label(now: float | None = None) -> str:
    """Which clock the portal's own timestamps are written by, for the notes
    next to them: "server time, UTC", "server time, UTC+05:30 (IST)" or, in a
    zone with summer time, "server time, currently UTC+01:00 (CET)".

    The audit log (time.strftime in audit_writer), the health, access and
    reload times of the dashboard and the usage page (datetime.fromtimestamp)
    are all the local time of this process: its TZ, not [server].timezone,
    which is the zone of Zabbix data. Every row keeps the offset of its own
    date, so where the offset changes over the year the label says that the
    offset it names is today's. An abbreviation that is only an offset
    ("+04") is left out.
    """
    import time
    now = time.time() if now is None else now
    local = time.localtime(now)
    offset = int(local.tm_gmtoff or 0)
    name = time.strftime("%Z", local)
    try:
        # winter and summer of this year: two offsets = a zone with summer time
        seasons = {int(time.localtime(time.mktime((local.tm_year, month, 1, 12, 0, 0, 0, 0, -1))).tm_gmtoff or 0)
                   for month in (1, 7)}
    except (OverflowError, ValueError, OSError):
        seasons = {offset}
    changes = len(seasons | {offset}) > 1
    if not changes and offset == 0 and name in ("UTC", "GMT", ""):
        return "server time, UTC"
    label = f"server time, {'currently ' if changes else ''}{_utc_offset(offset)}"
    if name and name[0] not in "+-":
        label += f" ({name})"
    return label

logger = logging.getLogger("zabbix_mcp.admin")

from zabbix_mcp.admin import audit_writer


def _log_path() -> Path:
    """Where the audit log is (``audit_writer.configure`` decides at start)."""
    return Path(audit_writer.AUDIT_LOG_PATH)


_SORT_KEYS = {
    "timestamp": ("timestamp", ""),
    "action": ("action", ""),
    "user": ("user", ""),
    "target": ("target_id", ""),
    "ip": ("ip", ""),
}


# How many entries one page view reads at most: the newest ones. The log
# itself is capped by the writer (50 MB a file, two older ones kept).
_MAX_ENTRIES_READ = 50000
#: rows in one CSV export
_EXPORT_MAX_ROWS = 10000
#: one entry is a line; anything longer is not one of ours and is skipped
#: (a single line of hundreds of megabytes would otherwise be held in memory)
_MAX_LINE_BYTES = 1024 * 1024
# audit.log.1, audit.log.2.gz (the writer, logrotate) and audit.log-20261201[.gz] (logrotate dateext)
_ROTATED_RE = re.compile(r"^(?:\.(\d+)|-(\d{8}(?:-\d+)?))(\.gz)?$")


def _audit_files() -> list[Path]:
    """audit.log and what was rotated away from it, newest first.

    The writer rotates by size (audit.log.1, .2). Installers before v1.45
    also had logrotate take the file every night (audit.log.1, .2.gz ...
    with copytruncate), which is why the page was empty on most mornings:
    only audit.log was read. Those files are read too now, so the history
    they hold is back on the page. A symbolic link is not followed: the
    files of this log are regular files, and a link in the log directory
    would have the portal read whatever it points at.
    """
    current = _log_path()
    numbered: list[tuple[int, Path]] = []
    dated: list[tuple[str, Path]] = []
    try:
        for path in current.parent.glob(current.name + "*"):
            match = _ROTATED_RE.match(path.name[len(current.name):])
            if not match or path.is_symlink() or not path.is_file():
                continue
            if match.group(1):
                numbered.append((int(match.group(1)), path))
            else:
                dated.append((match.group(2), path))
    except OSError:
        pass  # the directory cannot be listed: only what was found so far is shown
    files = [path for _n, path in sorted(numbered)] + [path for _d, path in sorted(dated, reverse=True)]
    if current.exists() and not current.is_symlink() and current.is_file():
        files.insert(0, current)
    return files


def _audit_records(max_records: int | None = None):
    """The newest entries of the audit log, at most *max_records*
    (``_MAX_ENTRIES_READ`` for the Audit Log page).

    With a smaller number (the dashboard shows 20) only the end of a file is
    read: the whole log, 50 MB a file, was read on every page view.

    Files are taken newest first and of each file the LAST lines are kept:
    a file is written oldest line first, so stopping after a number of lines
    from its start (as this did at first) showed the oldest 50,000 entries
    of a long log and none of the new ones - the page stood still until the
    file was rotated.
    """
    import collections
    import gzip
    remaining = max(1, min(int(max_records or _MAX_ENTRIES_READ), _MAX_ENTRIES_READ))
    # the writer cuts an entry at MAX_AUDIT_ENTRY_CHARS: so many bytes from the
    # end of a file hold at least the entries asked for, when it has them
    window = remaining * (audit_writer.MAX_AUDIT_ENTRY_CHARS + 1024) if remaining < _MAX_ENTRIES_READ else 0
    for path in _audit_files():
        if remaining <= 0:
            return
        tail: collections.deque = collections.deque(maxlen=remaining)
        try:
            opener = gzip.open if path.suffix == ".gz" else open
            with opener(path, "rt", encoding="utf-8", errors="replace") as f:
                if window and path.suffix != ".gz":
                    size = path.stat().st_size
                    if size > window:
                        f.seek(size - window)
                        f.readline()        # the rest of the line the window starts in
                while True:
                    line = f.readline(_MAX_LINE_BYTES + 1)
                    if not line:
                        break
                    if len(line) > _MAX_LINE_BYTES and not line.endswith("\n"):
                        # not an entry: skip the rest of this over-long line
                        while True:
                            more = f.readline(_MAX_LINE_BYTES)
                            if not more or more.endswith("\n"):
                                break
                        continue
                    if line.strip():
                        tail.append(line)
        except Exception as e:  # noqa: BLE001 - one unreadable file does not hide the others
            logger.error("Failed to read audit log %s: %s", path, e)
        # newest line first, like the files: the whole stream is then in the
        # order the entries were written, backwards (see _read_audit_entries)
        for line in reversed(tail):
            try:
                entry = json.loads(line)
            except json.JSONDecodeError:
                continue
            if isinstance(entry, dict):
                remaining -= 1
                yield entry


def _read_audit_entries(
    limit: int = 200,
    offset: int = 0,
    action_filter: str | None = None,
    search: str | None = None,
    date_from: str | None = None,
    date_to: str | None = None,
    sort_by: str = "timestamp",
    sort_order: str = "desc",
    action_types: set | None = None,
    newest_only: int | None = None,
) -> tuple[list[dict], int]:
    """Read audit log entries with filtering, sorting, pagination.

    Returns ``(entries, total_after_filter)``. Total count is what the
    UI uses to decide whether to show "Load more". Sort defaults to
    newest first because that's what an operator wants 95% of the
    time.

    *action_types*, when given, is filled with the actions of every entry
    read, filtered out or not (the page's filter list): the log is then read
    once, not a second time for the list. *newest_only* reads no more than
    that many of the newest entries (the dashboard).
    """
    entries = []
    needle = search.lower() if search else None
    limit = max(1, int(limit))      # limit=-1 returned all entries but the last one
    for entry in (_audit_records(newest_only) if newest_only else _audit_records()):
        if action_types is not None:
            action_types.add(str(entry.get("action", "")))
        if action_filter and entry.get("action", "") != action_filter:
            continue
        if needle and needle not in json.dumps(entry, ensure_ascii=False).lower():
            continue
        if date_from and entry.get("timestamp", "") < date_from:
            continue
        if date_to and entry.get("timestamp", "") > date_to + " 23:59:59":
            continue
        entries.append(entry)

    field, default = _SORT_KEYS.get(sort_by, _SORT_KEYS["timestamp"])
    reverse = sort_order != "asc"
    # The sort is stable and the stamp has whole seconds: entries of the same
    # second (a model's burst of tool calls) keep the order they have here.
    # They arrive newest first; for an ascending view that is turned around.
    if not reverse:
        entries.reverse()
    entries.sort(key=lambda e: str(e.get(field, default) or default), reverse=reverse)
    total = len(entries)
    return entries[offset:offset + limit], total



def _csv_cell(value) -> str:
    """A cell a spreadsheet shows as text. The audit log holds what anybody typed
    (a user name at a failed login): "=HYPERLINK(...)" would be a live formula."""
    text = "" if value is None else str(value)
    if text[:1] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + text
    return text

async def audit_view(request: Request) -> Response:
    admin_app = request.app.state.admin_app
    session = admin_app.require_auth(request)
    if not session:
        return RedirectResponse("/login", status_code=303)

    action_filter = request.query_params.get("action")
    try:
        # 1 to 10000: a negative number was taken as "all but the last"
        limit = max(1, min(int(request.query_params.get("limit", "50")), 10000))
    except (ValueError, TypeError):
        limit = 50
    try:
        offset = max(int(request.query_params.get("offset", "0")), 0)
    except (ValueError, TypeError):
        offset = 0
    search = request.query_params.get("search")
    date_from = request.query_params.get("date_from")
    date_to = request.query_params.get("date_to")
    sort_by = request.query_params.get("sort", "timestamp")
    sort_order = request.query_params.get("order", "desc")
    if sort_by not in _SORT_KEYS:
        sort_by = "timestamp"
    if sort_order not in ("asc", "desc"):
        sort_order = "desc"

    # In a worker thread, and the log read once (the action types for the filter
    # dropdown are collected on the way): reading and parsing up to 50,000
    # entries on the event loop, twice, kept every other page waiting, and
    # any signed-in user can ask for this page as often as they like.
    action_types: set = set()
    entries, total = await asyncio.to_thread(
        _read_audit_entries,
        limit=limit, offset=offset,
        action_filter=action_filter, search=search,
        date_from=date_from, date_to=date_to,
        sort_by=sort_by, sort_order=sort_order,
        action_types=action_types,
    )
    action_types.discard("")

    ctx = {
        "active": "audit",
        "server_tz": server_tz_label(),
        "entries": entries,
        "total_entries": total,
        "offset": offset,
        "limit": limit,
        "next_offset": offset + limit if (offset + limit) < total else None,
        "has_more": (offset + limit) < total,
        "sort_by": sort_by,
        "sort_order": sort_order,
        "action_types": sorted(action_types),
        "current_filter": action_filter,
        "filters": {
            "date_from": request.query_params.get("date_from", ""),
            "date_to": request.query_params.get("date_to", ""),
            "action": action_filter or "",
            "search": request.query_params.get("search", ""),
        },
    }
    # When called via htmx (filter / sort change / load more), return
    # only the table partial so it can be swapped into #audit-table
    # without nesting the entire page inside itself - reported
    # 2026-04-17 with screenshots showing the page rendered twice.
    # A history restore (Back / Forward after the cached page is gone) is an
    # htmx request too, but it replaces the whole page: it gets the page.
    is_htmx = (request.headers.get("HX-Request") == "true"
               and request.headers.get("HX-History-Restore-Request") != "true")
    template = "audit_table_partial.html" if is_htmx else "audit.html"
    return admin_app.render(template, request, ctx)


async def audit_export(request: Request) -> Response:
    """Export audit log as CSV."""
    admin_app = request.app.state.admin_app
    session = admin_app.require_auth(request)
    if not session:
        return RedirectResponse("/login", status_code=303)

    # the rows the page shows: the same filters and order, not the whole log
    sort_by = request.query_params.get("sort", "timestamp")
    sort_order = request.query_params.get("order", "desc")
    entries, _ = await asyncio.to_thread(
        _read_audit_entries,
        limit=_EXPORT_MAX_ROWS,
        action_filter=request.query_params.get("action") or None,
        search=request.query_params.get("search") or None,
        date_from=request.query_params.get("date_from") or None,
        date_to=request.query_params.get("date_to") or None,
        sort_by=sort_by if sort_by in _SORT_KEYS else "timestamp",
        sort_order=sort_order if sort_order in ("asc", "desc") else "desc",
    )

    output = io.StringIO()
    # QUOTE_ALL is mandatory because details fields can contain
    # commas, quotes, and newlines that would otherwise produce
    # invalid CSV. csv.writer handles the escaping automatically
    # (doubles internal quotes, wraps every field in quotes).
    writer = csv.writer(output, quoting=csv.QUOTE_ALL, lineterminator="\n")
    writer.writerow(["Timestamp", "Action", "User", "Target Type", "Target ID", "Details", "IP"])

    for entry in entries:
        writer.writerow([_csv_cell(v) for v in (
            entry.get("timestamp", ""),
            entry.get("action", ""),
            entry.get("user", ""),
            entry.get("target_type", ""),
            entry.get("target_id", ""),
            json.dumps(entry.get("details", {})) if entry.get("details") else "",
            entry.get("ip", ""),
        )])

    output.seek(0)
    return StreamingResponse(
        iter([output.getvalue()]),
        media_type="text/csv",
        headers={"Content-Disposition": "attachment; filename=audit_log.csv"},
    )
