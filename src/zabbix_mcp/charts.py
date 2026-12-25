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

"""Rendered charts kept on disk behind a link (issue #121).

``graph_render`` answers with the picture as base64 by default. That is a
few hundred kB of text in the model's context, and some clients cannot show
it at all. With ``[charts].links`` on, the tool can store the PNG here and
answer with a URL instead.

The store is a directory: ``<id>.png`` next to ``<id>.json`` (who rendered
what and until when). It is a directory and not memory because a link may be
set to stay for days or for good, and has to outlive a restart. The id is
the credential of the link (a capability URL, as for report downloads): 192
random bits, checked against a fixed pattern before anything on disk is
touched.

Only a PNG is ever stored, and so only a PNG is ever served: the bytes come
from a Zabbix frontend, which is somebody else's server.
"""

from __future__ import annotations

import json
import logging
import math
import os
import re
import secrets
import threading
import time
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

logger = logging.getLogger("zabbix_mcp.charts")

PNG_MAGIC = b"\x89PNG\r\n\x1a\n"
MAX_CHART_BYTES = 5 * 1024 * 1024
DEFAULT_TTL_S = 86400
DEFAULT_MAX_CHARTS = 200
DIR_MODE = 0o750
FILE_MODE = 0o640

_ID_RE = re.compile(r"[A-Za-z0-9_-]{32}")
#: a file this store wrote, finished or not: only these are ever cleaned up
_OWN_FILE_RE = re.compile(r"([A-Za-z0-9_-]{32})\.(png|json)(\.tmp)?")
_TEXT_LIMIT = 200


class ChartStoreError(Exception):
    """The chart cannot be stored; the message is for the caller of the tool."""


def valid_id(chart_id: object) -> bool:
    return isinstance(chart_id, str) and _ID_RE.fullmatch(chart_id) is not None


@dataclass
class ChartEntry:
    id: str
    created: float
    #: Unix time the link stops working at; None for a chart that is kept
    expires: float | None
    size: int
    server: str = ""
    graphid: str = ""
    name: str = ""
    host: str = ""
    period: str = ""
    width: int = 0
    height: int = 0
    created_by: str = ""
    created_kind: str = ""
    #: the caller's id (config key of the MCP token, or the portal user of an OAuth client): whose share of the store it counts to
    owner: str = ""

    @property
    def permanent(self) -> bool:
        return self.expires is None

    def expired(self, now: float | None = None) -> bool:
        return self.expires is not None and self.expires <= (time.time() if now is None else now)

    @classmethod
    def from_meta(cls, chart_id: str, meta: Any, *, created: float, expires: float | None,
                  size: int) -> "ChartEntry":
        """An entry from the metadata of a chart, as the tool passes it or
        as it was read back from disk: the same cleaning either way."""
        return cls(
            id=chart_id, created=created, expires=expires, size=size,
            server=_clean(meta.get("server")), graphid=_clean(meta.get("graphid")),
            name=_clean(meta.get("name")), host=_clean(meta.get("host")),
            period=_clean(meta.get("period")),
            width=int(meta.get("width") or 0), height=int(meta.get("height") or 0),
            created_by=_clean(meta.get("created_by")), created_kind=_clean(meta.get("created_kind")),
            owner=_clean(meta.get("owner")),
        )


def store_owner(token_info: Any, caller_id: str) -> str:
    """Whose share of a store (charts, report links) what a caller puts there
    counts to: *caller_id*, the id the statistics know the caller by, except
    for an OAuth access token. That one is published as ``oauth:<client>``
    with the name ``oauth:<client>:<user>``, and a user can register and
    authorise any number of clients: counted per client, each of them would
    bring a share of its own. So it counts to the portal user behind it."""
    token_id = str(getattr(token_info, "id", "") or "")
    name = str(getattr(token_info, "name", "") or "")
    if token_id.startswith("oauth:") and name.startswith(token_id + ":"):
        subject = name[len(token_id) + 1:]
        if subject and subject != "anonymous":
            return f"oauth-user:{subject}"
    return caller_id


def span_text(seconds: float) -> str:
    """A length of time for a sentence: "24 hours", "150 minutes", "7 days".

    A whole number of a unit is said exactly (a configured lifetime is one);
    anything else, such as the time a link has left, in the largest unit
    there are two of. The tool's answer and the Charts page both use this,
    so the same lifetime reads the same in both.
    """
    seconds = max(0, int(seconds))
    if seconds >= 2 * 86400 and seconds % 86400 == 0:
        return f"{seconds // 86400} days"
    if seconds >= 3600 and seconds % 3600 == 0:
        return "1 hour" if seconds == 3600 else f"{seconds // 3600} hours"
    if seconds >= 60 and seconds % 60 == 0:
        return "1 minute" if seconds == 60 else f"{seconds // 60} minutes"
    if seconds >= 2 * 86400:
        return f"{seconds // 86400} days"
    if seconds >= 2 * 3600:
        return f"{seconds // 3600} hours"
    if seconds >= 120:
        return f"{seconds // 60} minutes"
    return "less than 2 minutes"


def _clean(value: object) -> str:
    """Text of the metadata as it may be stored: one line, bounded."""
    text = "" if value is None else str(value)
    text = "".join(ch if ch.isprintable() else " " for ch in text)
    return text[:_TEXT_LIMIT]


class ChartStore:
    """PNG files with their metadata in one directory."""

    def __init__(self, directory: str | os.PathLike) -> None:
        self.directory = Path(directory)
        self._lock = threading.Lock()
        self._entries: dict[str, ChartEntry] = {}
        self._loaded = False

    # -- disk -----------------------------------------------------------

    def _png(self, chart_id: str) -> Path:
        return self.directory / f"{chart_id}.png"

    def _meta(self, chart_id: str) -> Path:
        return self.directory / f"{chart_id}.json"

    def _ensure_dir(self) -> None:
        if not self.directory.is_dir():
            self.directory.mkdir(parents=True, exist_ok=True)
            try:
                os.chmod(self.directory, DIR_MODE)
            except OSError:
                pass  # chmod not permitted here: the directory is used as it is

    def _write(self, path: Path, data: bytes) -> None:
        tmp = path.with_name(path.name + ".tmp")
        try:
            tmp.unlink()            # left by a write that was cut short
        except FileNotFoundError:
            pass  # nothing was left behind: the usual case
        # created here and nowhere else: never through a link somebody put in its place
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), FILE_MODE)
        try:
            with os.fdopen(fd, "wb") as handle:
                handle.write(data)
            os.replace(tmp, path)
        except BaseException:
            try:
                os.unlink(tmp)
            except OSError:
                pass  # the temporary file is gone already; the original error is raised below
            raise

    def _remove_files(self, chart_id: str) -> None:
        for path in (self._png(chart_id), self._meta(chart_id)):
            try:
                path.unlink()
            except FileNotFoundError:
                pass  # already removed
            except OSError as exc:
                logger.warning("Chart %s: %s cannot be removed: %s", chart_id[:8], path.name, exc)

    def _load_locked(self) -> None:
        """Read what a previous run left in the directory, and clear away
        what it left unfinished: a picture without its metadata (or the
        reverse), metadata that does not read, a half-written file. Only
        files that carry this store's own names are touched."""
        if self._loaded:
            return
        self._loaded = True
        try:
            present = list(self.directory.iterdir())
        except OSError:
            return
        for meta_path in present:
            chart_id = meta_path.stem
            if meta_path.suffix != ".json" or not valid_id(chart_id) or meta_path.is_symlink():
                continue
            png = self._png(chart_id)
            try:
                if png.is_symlink() or not png.is_file():
                    continue
                raw = json.loads(meta_path.read_text(encoding="utf-8"))
                created = float(raw.get("created") or 0)
                expires = raw.get("expires")
                expires = None if expires is None else float(expires)
                if not math.isfinite(created) or (expires is not None and not math.isfinite(expires)):
                    raise ValueError("a time that is not a number")
                self._entries[chart_id] = ChartEntry.from_meta(
                    chart_id, raw, created=created, expires=expires, size=png.stat().st_size)
            except (OSError, ValueError, TypeError, AttributeError, OverflowError):
                logger.warning("Chart metadata %s is not readable, the chart is removed", meta_path.name)
        leftovers = 0
        for path in present:
            match = _OWN_FILE_RE.fullmatch(path.name)
            if match is None or (match.group(1) in self._entries and not match.group(3)):
                continue
            try:
                path.unlink()       # a link is removed itself, never what it points to
                leftovers += 1
            except OSError as exc:
                logger.warning("Chart store: %s cannot be removed: %s", path.name, exc)
        if leftovers:
            logger.info("Chart store: removed %d unfinished or orphaned file(s)", leftovers)

    def _save_meta_locked(self, entry: ChartEntry) -> None:
        data = asdict(entry)
        data.pop("size", None)
        self._write(self._meta(entry.id), json.dumps(data, ensure_ascii=False).encode("utf-8"))

    def _sweep_locked(self, now: float | None = None) -> int:
        now = time.time() if now is None else now
        gone = [cid for cid, entry in self._entries.items() if entry.expired(now)]
        for chart_id in gone:
            del self._entries[chart_id]
            self._remove_files(chart_id)
        return len(gone)

    # -- what the tool uses -----------------------------------------------

    def put(self, png: bytes, *, ttl_s: int | None, max_charts: int = DEFAULT_MAX_CHARTS,
            dropped: list[ChartEntry] | None = None, **meta: Any) -> ChartEntry:
        """Store *png* and return its entry. ``ttl_s`` None keeps it for good.

        At the ceiling the oldest chart that expires makes room. Charts that
        are kept are never dropped for a new one: a store full of them
        refuses, and says what to do about it. The charts that made room
        are appended to *dropped* when the caller passes a list: their links
        stopped working before their time, which the caller may want to say.
        """
        if not isinstance(png, (bytes, bytearray)) or not bytes(png[:8]) == PNG_MAGIC:
            raise ChartStoreError("The Zabbix frontend did not return a PNG image, nothing was stored.")
        if len(png) > MAX_CHART_BYTES:
            raise ChartStoreError(
                f"The rendered chart is {len(png)} bytes, above the {MAX_CHART_BYTES} byte limit "
                "of a stored chart. Ask for a smaller width and height.")
        now = time.time()
        ceiling = max(1, int(max_charts))
        owner = _clean(meta.get("owner"))
        with self._lock:
            try:
                self._ensure_dir()
                self._load_locked()
            except OSError as exc:
                # a directory that cannot be made is the same to the caller
                # as one that cannot be written: no link, and the path stays
                # in the log
                logger.error("Chart directory %s cannot be used: %s", self.directory, exc)
                raise ChartStoreError(
                    "The chart cannot be written to the server's data directory "
                    f"({type(exc).__name__}). See the server log.") from exc
            self._sweep_locked(now)

            def drop(entry: ChartEntry) -> None:
                del self._entries[entry.id]
                self._remove_files(entry.id)
                if dropped is not None:
                    dropped.append(entry)

            own = [e for e in self._entries.values() if owner and e.owner == owner]
            # Where several callers store charts, one of them can hold at
            # most half of the store: filling it up then costs that caller
            # its own oldest links, not everybody else's. A caller that is
            # alone in the store (one token, or no authentication at all)
            # has all of it.
            shared = len(own) < len(self._entries)
            share = max(1, ceiling // 2) if shared and ceiling >= 2 else ceiling
            if owner and len(own) >= share:
                # one out for the one coming in: a caller that had the store
                # to itself is not cut down to the share in one go when a
                # second caller turns up
                expiring = [e for e in own if not e.permanent]
                if not expiring:
                    raise ChartStoreError(
                        f"This caller already holds {len(own)} charts that are kept without an expiry, "
                        f"the most one caller may hold here: {share} of [charts].max_charts = {ceiling}"
                        + (", as other callers store charts too" if share < ceiling else "")
                        + ". An administrator can delete some on the Charts page of the admin portal.")
                drop(min(expiring, key=lambda e: e.created))
            while len(self._entries) >= ceiling:
                expiring = [e for e in self._entries.values() if not e.permanent]
                if not expiring:
                    raise ChartStoreError(
                        f"The chart store is full: {len(self._entries)} charts are kept without an "
                        "expiry ([charts].max_charts). An administrator can delete some on the "
                        "Charts page of the admin portal or raise the limit.")
                # make room at the expense of whoever holds the most
                held: dict[str, int] = {}
                for e in expiring:
                    held[e.owner] = held.get(e.owner, 0) + 1
                biggest = max(held.values())
                drop(min((e for e in expiring if held[e.owner] == biggest), key=lambda e: e.created))
            chart_id = secrets.token_urlsafe(24)
            entry = ChartEntry.from_meta(
                chart_id, {**meta, "owner": owner}, created=now,
                expires=None if ttl_s is None else now + max(1, int(ttl_s)), size=len(png))
            try:
                self._write(self._png(chart_id), bytes(png))
                self._save_meta_locked(entry)
            except OSError as exc:
                self._remove_files(chart_id)
                logger.error("Chart cannot be written to %s: %s", self.directory, exc)
                raise ChartStoreError(
                    "The chart cannot be written to the server's data directory "
                    f"({type(exc).__name__}). See the server log.") from exc
            self._entries[chart_id] = entry
            logger.info("Stored chart %s... (graph %s on %s, %d bytes, %s)", chart_id[:8],
                        entry.graphid, entry.server, entry.size,
                        "kept" if entry.permanent else f"expires in {int(entry.expires - now)}s")
            return entry

    # -- what the routes and the portal use ---------------------------------

    def get(self, chart_id: str) -> tuple[bytes, ChartEntry] | None:
        """(png, entry), or None for an id that is unknown, malformed or expired."""
        if not valid_id(chart_id):
            return None
        with self._lock:
            self._load_locked()
            self._sweep_locked()
            entry = self._entries.get(chart_id)
            if entry is None:
                return None
            path = self._png(chart_id)
            try:
                if path.is_symlink():
                    return None
                data = path.read_bytes()
            except OSError:
                # the file is gone (deleted by hand, the directory removed): so is the chart
                del self._entries[chart_id]
                self._remove_files(chart_id)
                return None
        if data[:8] != PNG_MAGIC:
            return None
        return data, entry

    def entries(self) -> list[ChartEntry]:
        """Every chart that still exists, newest first."""
        with self._lock:
            self._load_locked()
            self._sweep_locked()
            for chart_id in [cid for cid in self._entries if not self._png(cid).is_file()]:
                del self._entries[chart_id]         # removed from disk behind the store's back
                self._remove_files(chart_id)
            return sorted(self._entries.values(), key=lambda e: e.created, reverse=True)

    def delete(self, chart_id: str) -> bool:
        if not valid_id(chart_id):
            return False
        with self._lock:
            self._load_locked()
            if self._entries.pop(chart_id, None) is None:
                return False
            self._remove_files(chart_id)
            return True

    def delete_all(self, *, only_expiring: bool = False) -> int:
        with self._lock:
            self._load_locked()
            gone = [cid for cid, e in self._entries.items() if not (only_expiring and e.permanent)]
            for chart_id in gone:
                del self._entries[chart_id]
                self._remove_files(chart_id)
            return len(gone)

    def keep(self, chart_id: str) -> bool:
        """Take the expiry off a chart."""
        return self._set_expiry(chart_id, None)

    def expire_in(self, chart_id: str, ttl_s: int) -> bool:
        """Give a chart an expiry *ttl_s* from now."""
        return self._set_expiry(chart_id, time.time() + max(1, int(ttl_s)))

    def _set_expiry(self, chart_id: str, expires: float | None) -> bool:
        if not valid_id(chart_id):
            return False
        with self._lock:
            self._load_locked()
            self._sweep_locked()
            entry = self._entries.get(chart_id)
            if entry is None:
                return False
            before = entry.expires
            entry.expires = expires
            try:
                self._save_meta_locked(entry)
            except OSError as exc:
                entry.expires = before
                logger.error("Chart %s...: the new expiry cannot be written: %s", chart_id[:8], exc)
                return False
            return True

    def total_bytes(self) -> int:
        with self._lock:
            self._load_locked()
            return sum(e.size for e in self._entries.values())


_STORE_FOR_LOCK = threading.Lock()


def default_directory() -> Path:
    """``state/charts`` of the server's data directory (see :mod:`zabbix_mcp.paths`)."""
    from zabbix_mcp import paths
    return paths.state_dir() / "charts"


def store_for(config: Any) -> ChartStore:
    """The one store of a running server, made on first use (the data
    directory is decided at start). It rides on the AppConfig, as the report
    store does: two servers in one process have two configs and two stores."""
    store = getattr(config, "_chart_store", None)
    if store is None:
        # Two first uses at once would make two stores over one directory,
        # and each would clear away the other's half-written chart.
        with _STORE_FOR_LOCK:
            store = getattr(config, "_chart_store", None)
            if store is None:
                store = ChartStore(default_directory())
                object.__setattr__(config, "_chart_store", store)
    return store
