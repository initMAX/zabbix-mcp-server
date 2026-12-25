#
# Zabbix MCP Server
# Copyright (C) 2026 initMAX s.r.o.
#
# This program is free software: you can redistribute it and/or modify
# it under the terms of the GNU Affero General Public License as published by
# the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU Affero General Public License for more details.
#
# You should have received a copy of the GNU Affero General Public License
# along with this program.  If not, see <https://www.gnu.org/licenses/>.
#

"""Request statistics per MCP token (issue #116).

Every tool call is counted for the caller it came from (an MCP token, an
OAuth client, or nobody on a server without authentication) and the tool it
went to: how many, how many failed, how long they took. The counts are kept
per hour, so a trend can be drawn and a period can be asked for, and the
last few hundred calls are kept one by one for "what just happened".

What is stored is a name or an id, never a token value, and never the
arguments or the answer of a call.

The counts live in memory and are written to one small JSON file per day
(next to the audit log) so they survive a restart; files older than the
retention are deleted. A directory that cannot be written leaves the
statistics in memory only: nothing about a tool call depends on them.
"""

from __future__ import annotations

import json
import logging
import os
import re
import threading
import time
from collections import deque
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)

#: caller id of a call made without authentication
ANONYMOUS = "-"
ANONYMOUS_LABEL = "(no authentication)"
#: tool name recorded for a call to a tool that does not exist
UNKNOWN_TOOL = "(unknown tool)"

RECENT_CALLS = 500
FLUSH_SECONDS = 30.0
#: how many different callers are kept per day; a caller beyond that is counted as "(other)"
MAX_CALLERS = 2000
#: the longest name of a portal user written next to an OAuth client (subject_of)
SUBJECT_MAX_CHARS = 120
OTHER = "(other)"

_FILE_RE = re.compile(r"^usage-(\d{4}-\d{2}-\d{2})\.json$")
#: what an id or a name cannot hold: control characters (one line) and "|",
#: which separates hour, caller and tool in a bucket key. Anything else stays:
#: a token name is what the operator typed ("Přehled Tomáš"), and two ids that
#: differ in one character ("ci+prod", "ci#prod") must not become one caller. The
#: page escapes HTML, the CSV export guards formulas (admin/views/usage.py).
_SAFE_ID = re.compile(r"[\x00-\x1f\x7f-\x9f|\u2028\u2029]")


def _day(ts: float) -> str:
    return time.strftime("%Y-%m-%d", time.gmtime(ts))


def _hour_start(day: str, hour: int) -> int:
    import calendar
    return calendar.timegm(time.strptime(day, "%Y-%m-%d")) + hour * 3600


def clean_id(value: Any, limit: int = 120) -> str:
    """An id or a name as it is stored: one line, bounded, no control characters."""
    text = _SAFE_ID.sub("_", str(value or "")).strip()
    return text[:limit] or ANONYMOUS


class UsageStats:
    """Counts of tool calls per caller, tool and hour."""

    def __init__(self, directory: str | os.PathLike | None, retention_days: int = 30, enabled: bool = True) -> None:
        self.directory = Path(directory) if directory else None
        self.retention_days = max(1, int(retention_days))
        self.enabled = enabled
        self._lock = threading.Lock()
        #: day -> "HH|caller|tool" -> [calls, errors, total_ms, max_ms]
        self._days: dict[str, dict[str, list[int]]] = {}
        #: caller id -> {"label", "kind", "last": unix time}
        self._callers: dict[str, dict[str, Any]] = {}
        self._recent: deque[tuple[float, str, str, bool, int]] = deque(maxlen=RECENT_CALLS)
        self._dirty: set[str] = set()
        self._callers_dirty = False
        self._writable = True
        #: False when another server instance holds the directory: this one then
        #: counts in memory only, so the two do not overwrite each other's files
        self._owner = True
        self._lock_file: Any = None
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self.started_at = time.time()
        if self.directory is not None:
            self._claim()
            if self._owner:
                self._load()

    # -- recording --------------------------------------------------------

    def record(self, caller: str, label: str, kind: str, tool: str, ok: bool, seconds: float,
               now: float | None = None) -> None:
        """One tool call. Never raises: statistics must not fail a call."""
        if not self.enabled:
            return
        try:
            now = time.time() if now is None else now
            ms = max(0, int(seconds * 1000))
            caller = clean_id(caller)
            tool = clean_id(tool, 80)
            day = _day(now)
            hour = time.gmtime(now).tm_hour
            with self._lock:
                if caller not in self._callers and len(self._callers) >= MAX_CALLERS:
                    caller, label, kind = OTHER, OTHER, "other"
                label = clean_id(label, 160)
                info = self._callers.get(caller)
                if info is None or info.get("label") != label or info.get("kind") != kind:
                    self._callers[caller] = {"label": label, "kind": kind, "last": now}
                    self._callers_dirty = True
                else:
                    info["last"] = now
                    self._callers_dirty = True
                bucket = self._days.setdefault(day, {}).setdefault(f"{hour:02d}|{caller}|{tool}", [0, 0, 0, 0])
                bucket[0] += 1
                if not ok:
                    bucket[1] += 1
                bucket[2] += ms
                if ms > bucket[3]:
                    bucket[3] = ms
                self._dirty.add(day)
                self._recent.append((now, caller, tool, ok, ms))
        except Exception:  # noqa: BLE001
            logger.debug("Usage statistics: a call was not counted", exc_info=True)

    # -- reading ----------------------------------------------------------

    def callers(self) -> dict[str, dict[str, Any]]:
        with self._lock:
            return {cid: dict(info) for cid, info in self._callers.items()}

    def recent(self, limit: int = 100, caller: str | None = None, tool: str | None = None) -> list[dict[str, Any]]:
        with self._lock:
            rows = list(self._recent)
            labels = {cid: info.get("label", cid) for cid, info in self._callers.items()}
        out = []
        for ts, cid, name, ok, ms in reversed(rows):
            if caller and cid != caller:
                continue
            if tool and name != tool:
                continue
            out.append({"time": ts, "caller": cid, "label": labels.get(cid, cid), "tool": name, "ok": ok, "ms": ms})
            if len(out) >= limit:
                break
        return out

    def rows(self, since: float, until: float, caller: str | None = None, tool: str | None = None) -> list[dict[str, Any]]:
        """The hourly counts between *since* and *until*, one row per hour, caller and tool."""
        out: list[dict[str, Any]] = []
        first, last = _day(since), _day(until)
        with self._lock:
            days = {day: dict(buckets) for day, buckets in self._days.items() if first <= day <= last}
            labels = {cid: info.get("label", cid) for cid, info in self._callers.items()}
        first_day, last_day = _day(since), _day(until)
        middle = f"|{caller}|" if caller else None
        for day in sorted(days):
            if day < first_day or day > last_day:
                continue
            day_start = _hour_start(day, 0)
            for key, (calls, errors, total_ms, max_ms) in days[day].items():
                if middle is not None and middle not in key:
                    continue
                hour, cid, name = key.split("|", 2)
                start = day_start + int(hour) * 3600
                if start + 3600 <= since or start > until:
                    continue
                if caller and cid != caller:
                    continue
                if tool and name != tool:
                    continue
                out.append({"start": start, "caller": cid, "label": labels.get(cid, cid), "tool": name,
                            "calls": calls, "errors": errors, "total_ms": total_ms, "max_ms": max_ms})
        out.sort(key=lambda r: (r["start"], r["label"], r["tool"]))
        return out

    def summary(self, since: float, until: float, caller: str | None = None, tool: str | None = None) -> dict[str, Any]:
        """Totals, a table per caller, a table per tool and a series over time."""
        rows = self.rows(since, until, caller, tool)
        callers = self.callers()

        def blank() -> dict[str, Any]:
            return {"calls": 0, "errors": 0, "total_ms": 0, "max_ms": 0}

        def add(target: dict[str, Any], row: dict[str, Any]) -> None:
            target["calls"] += row["calls"]
            target["errors"] += row["errors"]
            target["total_ms"] += row["total_ms"]
            target["max_ms"] = max(target["max_ms"], row["max_ms"])

        def finish(entry: dict[str, Any]) -> dict[str, Any]:
            calls = entry["calls"]
            entry["ok"] = calls - entry["errors"]
            entry["avg_ms"] = int(round(entry["total_ms"] / calls)) if calls else 0
            entry["error_pct"] = round(100.0 * entry["errors"] / calls, 1) if calls else 0.0
            return entry

        total = blank()
        by_caller: dict[str, dict[str, Any]] = {}
        by_tool: dict[str, dict[str, Any]] = {}
        hourly = (until - since) <= 49 * 3600
        step = 3600 if hourly else 86400
        series: dict[int, dict[str, Any]] = {}
        offset = _local_offset() if not hourly else 0
        for row in rows:
            add(total, row)
            add(by_caller.setdefault(row["caller"], dict(blank(), caller=row["caller"], label=row["label"])), row)
            add(by_tool.setdefault(row["tool"], dict(blank(), tool=row["tool"])), row)
            # a day is the day of this machine's clock, as everywhere in the portal
            slot = row["start"] if hourly else ((row["start"] + offset) // 86400) * 86400 - offset
            add(series.setdefault(slot, dict(blank(), start=slot)), row)
        for cid, entry in by_caller.items():
            info = callers.get(cid, {})
            entry["kind"] = info.get("kind", "")
            entry["last"] = info.get("last")
        # every slot of the period, the empty ones included: a gap is a finding
        first = (int(since) // 3600) * 3600 if hourly else ((int(since) + offset) // 86400) * 86400 - offset
        # at most 1000 slots, and the latest ones: a long custom period keeps its recent part
        last = (int(until) // 3600) * 3600 if hourly else ((int(until) + offset) // 86400) * 86400 - offset
        first = max(first, last - 999 * step)
        slots = []
        slot = first
        while slot <= until and len(slots) < 1000:
            slots.append(finish(series.get(slot) or dict(blank(), start=slot)))
            slot += step
        return {
            "total": finish(total),
            "by_caller": sorted((finish(e) for e in by_caller.values()), key=lambda e: -e["calls"]),
            "by_tool": sorted((finish(e) for e in by_tool.values()), key=lambda e: -e["calls"]),
            "series": slots,
            "hourly": hourly,
            "rows": rows,
        }

    def known_tools(self) -> list[str]:
        with self._lock:
            return sorted({key.split("|", 2)[2] for buckets in self._days.values() for key in buckets})

    # -- persistence ------------------------------------------------------

    def start(self) -> None:
        """Write what was counted to disk every FLUSH_SECONDS, in a daemon thread."""
        if self._thread is not None or self.directory is None:
            return
        self._thread = threading.Thread(target=self._run, name="zabbix-mcp-usage", daemon=True)
        self._thread.start()
        import atexit
        atexit.register(self.flush)

    def stop(self) -> None:
        self._stop.set()

    def close(self) -> None:
        """Write what is left and give the directory up (another instance may take it)."""
        self.stop()
        self.flush()
        if self._lock_file is not None:
            try:
                self._lock_file.close()
            except OSError:
                pass  # best effort: the lock goes away with the process in any case
            self._lock_file = None

    def _run(self) -> None:
        while not self._stop.wait(FLUSH_SECONDS):
            self.flush()

    def configure(self, *, enabled: bool, retention_days: int) -> None:
        """Settings after a configuration reload."""
        self.enabled = enabled
        self.retention_days = max(1, int(retention_days))

    def flush(self) -> None:
        """Write the days that changed; drop the days beyond the retention."""
        if self.directory is None or not self._owner:
            # Nothing is written (no directory, or another server instance
            # writes it), but what is kept in memory is still pruned: without
            # that it grew for the life of the process, and after MAX_CALLERS
            # ids every new caller was counted as "(other)".
            try:
                self._prune_memory()
            except Exception:  # noqa: BLE001
                logger.exception("Usage statistics: prune failed")
            return
        dirty: dict[str, dict[str, list[int]]] = {}
        callers = None
        try:
            cutoff = _day(time.time() - self.retention_days * 86400)
            with self._lock:
                for day in [d for d in self._days if d < cutoff]:
                    del self._days[day]
                    self._dirty.discard(day)
                dirty = {day: dict(self._days[day]) for day in self._dirty if day in self._days}
                self._dirty.clear()
                callers = None
                if self._callers_dirty:
                    # a caller not seen within the retention has no counts left either
                    limit = time.time() - self.retention_days * 86400
                    for cid in [c for c, info in self._callers.items() if (info.get("last") or 0) < limit]:
                        del self._callers[cid]
                    callers = {cid: dict(info) for cid, info in self._callers.items()}
                    self._callers_dirty = False
            if not dirty and callers is None and self._writable:
                self._prune_files(cutoff)
                return
            _make_private_dir(self.directory)
            for day, buckets in dirty.items():
                self._write(self.directory / f"usage-{day}.json", {"day": day, "buckets": buckets})
            if callers is not None:
                self._write(self.directory / "usage-callers.json", {"callers": callers})
            self._prune_files(cutoff)
            if not self._writable:
                logger.info("Usage statistics are written to %s again", self.directory)
            self._writable = True
        except OSError as e:
            with self._lock:
                # nothing of this round counts as written: all of it is tried again
                self._dirty.update(day for day in dirty if day in self._days)
                self._callers_dirty = self._callers_dirty or callers is not None
            if self._writable:
                logger.warning("Usage statistics cannot be written to %s (%s); they are kept in memory "
                               "and lost at a restart", self.directory, e)
            self._writable = False
        except Exception:  # noqa: BLE001
            logger.exception("Usage statistics: flush failed")

    def _prune_memory(self) -> None:
        """Drop the days and the callers beyond the retention from memory."""
        limit = time.time() - self.retention_days * 86400
        cutoff = _day(limit)
        with self._lock:
            for day in [d for d in self._days if d < cutoff]:
                del self._days[day]
                self._dirty.discard(day)
            for cid in [c for c, info in self._callers.items() if (info.get("last") or 0) < limit]:
                del self._callers[cid]

    @staticmethod
    def _write(path: Path, data: dict) -> None:
        tmp = path.with_name(path.name + ".tmp")
        # Created with its final mode and only if it is not there: opened by
        # name under the process umask, the file was readable by others until
        # the chmod, and a link somebody placed at this name was written through.
        try:
            os.unlink(tmp)          # what an interrupted write left behind
        except FileNotFoundError:
            pass
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o640)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(data, f, separators=(",", ":"))
        os.replace(tmp, path)

    def _prune_files(self, cutoff: str) -> None:
        try:
            for entry in self.directory.iterdir():
                match = _FILE_RE.match(entry.name)
                if match and match.group(1) < cutoff:
                    entry.unlink()
        except OSError:
            pass  # housekeeping only: the next prune tries again

    def _claim(self) -> None:
        """Take the directory for this process (an advisory lock on a file in
        it, released when the process ends). A second server that was pointed
        at the same log directory counts in memory only and says so once."""
        try:
            import fcntl
        except ImportError:         # Windows: no lock, as before
            return
        try:
            _make_private_dir(self.directory)
            handle = open(self.directory / ".lock", "a")
        except OSError:
            return                  # not writable: flush() reports it
        try:
            fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
            self._lock_file = handle        # kept open for the life of the process
        except OSError:
            handle.close()
            self._owner = False
            logger.warning("Usage statistics: another server instance writes to %s. This one keeps its "
                           "statistics in memory; give it a log_file in a directory of its own to keep them.",
                           self.directory)

    def _load(self) -> None:
        """Read what earlier runs wrote. Whatever is wrong with the directory or
        a file in it is logged and left out: statistics never stop a start."""
        try:
            if self.directory is None or not self.directory.is_dir():
                return
            cutoff = _day(time.time() - self.retention_days * 86400)
            entries = sorted(self.directory.iterdir())
        except Exception as e:  # noqa: BLE001 - e.g. a directory the service user cannot list
            logger.warning("Usage statistics: %s cannot be read (%s); starting empty", self.directory, e)
            return
        for entry in entries:
            match = _FILE_RE.match(entry.name)
            if not match or match.group(1) < cutoff:
                continue
            try:
                data = json.loads(entry.read_text(encoding="utf-8"))
                raw = data.get("buckets") if isinstance(data, dict) else None
                if not isinstance(raw, dict):
                    raise ValueError("no buckets")
                buckets = {}
                for key, value in raw.items():
                    if not (isinstance(key, str) and key.count("|") >= 2 and isinstance(value, list) and len(value) == 4
                            and all(isinstance(v, int) and not isinstance(v, bool) and v >= 0 for v in value)):
                        continue
                    hour = key.split("|", 1)[0]
                    if not (hour.isdigit() and len(hour) == 2 and int(hour) < 24):
                        continue
                    buckets[key] = list(value)
                self._days[match.group(1)] = buckets
            except Exception as e:  # noqa: BLE001
                logger.warning("Usage statistics: %s is not readable and is left out (%s)", entry.name, e)
        try:
            data = json.loads((self.directory / "usage-callers.json").read_text(encoding="utf-8"))
            callers = data.get("callers") if isinstance(data, dict) else None
            for cid, info in (callers.items() if isinstance(callers, dict) else ()):
                if isinstance(info, dict):
                    self._callers[str(cid)] = {"label": str(info.get("label", cid)), "kind": str(info.get("kind", "")),
                                               "last": info.get("last") if isinstance(info.get("last"), (int, float)) else None}
        except Exception:  # noqa: BLE001 - the names are a nicety; the ids are in the buckets
            pass


def _make_private_dir(directory: Path) -> None:
    """Create *directory* for the service user and its group only (0750). One
    that exists is left as it is."""
    if directory.is_dir():
        return
    directory.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(directory, 0o750)
    except OSError:
        pass  # chmod not permitted here: the directory is used as it is


def subject_of(token_info: Any) -> str | None:
    """The portal user behind an OAuth access token, or None.

    ``caller_of`` names the OAuth client, which is what the statistics count
    by. Several users can sign in through one client, so a record of who did
    something (the audit log) needs this next to it.
    """
    token_id = str(getattr(token_info, "id", "") or "")
    name = str(getattr(token_info, "name", "") or "")
    if not token_id.startswith("oauth:") or not name.startswith(token_id + ":"):
        return None
    subject = clean_id(name[len(token_id) + 1:], SUBJECT_MAX_CHARS)
    return subject if subject and subject != ANONYMOUS else None


def _local_offset() -> int:
    """Seconds this machine's clock is ahead of UTC now."""
    now = time.time()
    local = time.localtime(now)
    return int(local.tm_gmtoff or 0)


def caller_of(token_info: Any) -> tuple[str, str, str]:
    """(id, label, kind) of the caller a request came from, for the statistics.

    A token from config.toml is its config key and its name; an OAuth access
    token is the client it was issued to (the name is looked up by the portal).
    """
    if token_info is None:
        return ANONYMOUS, ANONYMOUS_LABEL, "none"
    token_id = str(getattr(token_info, "id", "") or "")
    name = str(getattr(token_info, "name", "") or token_id)
    if token_id.startswith("oauth:"):
        return token_id, token_id, "oauth"
    return (token_id or name), name, "token"
