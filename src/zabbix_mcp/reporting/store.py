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

With a directory (``[reporting] links_over_restart``, ``state/reports`` of
the data directory) a stored report is a file there, so its link still
works after a restart of the server, for the rest of the lifetime it was
given. The file is named by the SHA-256 digest of the report id, never by
the id: the id is the credential of the link, and a listing of the
directory must not be a list of working links. A report that cannot be
written stays in memory, as every report did before.
"""

from __future__ import annotations

import hashlib
import json
import logging
import math
import os
import re
import stat
import threading
import time
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from zabbix_mcp import reporting as _reporting
from zabbix_mcp.reporting import ReportLimitError

logger = logging.getLogger("zabbix_mcp.reporting.store")

DEFAULT_TTL_S = 3600          # 1 hour: long enough to click, short enough to forget
MAX_REPORTS = 20              # ~20 x a few hundred kB worst case
URI_PREFIX = "zabbix://reports/"

DIR_NAME = "reports"
DIR_MODE = 0o700
FILE_MODE = 0o600
#: the longest lifetime and the most reports config.toml can ask for: a file
#: that claims more was not written by this server
MAX_TTL_S = 86400
MAX_KEPT = 500
_FORMAT = 1
_SUFFIX = ".report"
#: a file this store wrote, finished or not: only these are read or removed
_OWN_FILE_RE = re.compile(r"([0-9a-f]{64})\.report(\.tmp)?")
#: the head of a file: one line of JSON, under this also with an owner of
#: the longest name written with escapes
_HEAD_MAX_BYTES = 8192
#: a name the server gives a report (reporting.delivery.build_filename). The
#: name is sent back in a response header, so nothing else is read from disk
_NAME_RE = re.compile(r"[A-Za-z0-9._-]{1,200}")
_OWNER_MAX_CHARS = 512
_WARN_SECONDS = 60.0


def default_directory() -> Path:
    """``state/reports`` of the server's data directory (see :mod:`zabbix_mcp.paths`)."""
    from zabbix_mcp import paths
    return paths.state_dir() / DIR_NAME


def _key(report_id: str) -> str:
    """What a report is filed under: the digest of its id."""
    return hashlib.sha256(report_id.encode("utf-8", "surrogatepass")).hexdigest()


class _Damaged(ValueError):
    """The file is not a report this server wrote."""


@dataclass
class _Entry:
    key: str
    filename: str
    owner: str
    #: Unix times, for the file: the lifetime keeps counting while the server is down
    created: float
    expires: float
    #: the same expiry on the clock of this process
    deadline: float
    size: int
    #: the PDF while it is held in memory; None once it is a file
    data: bytes | None
    on_disk: bool = False


def _head_of(entry: _Entry) -> bytes:
    return json.dumps({
        "zabbix_mcp_report": _FORMAT, "key": entry.key, "name": entry.filename, "owner": entry.owner,
        "created": entry.created, "expires": entry.expires, "size": entry.size,
    }, separators=(",", ":"), ensure_ascii=True).encode("ascii") + b"\n"


def _parse_head(raw: bytes, key: str) -> dict[str, Any]:
    """The first line of a report file as checked values, or ``_Damaged``."""
    line, newline, _ = raw.partition(b"\n")
    if not newline or len(line) > _HEAD_MAX_BYTES:
        raise _Damaged("no head")
    try:
        head = json.loads(line.decode("ascii"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise _Damaged("the head is not JSON") from exc
    if not isinstance(head, dict) or head.get("zabbix_mcp_report") != _FORMAT or head.get("key") != key:
        raise _Damaged("not the head of this file")
    name, owner, size = head.get("name"), head.get("owner"), head.get("size")
    if not isinstance(name, str) or _NAME_RE.fullmatch(name) is None:
        raise _Damaged("the name")
    if not isinstance(owner, str) or len(owner) > _OWNER_MAX_CHARS:
        raise _Damaged("the owner")
    if isinstance(size, bool) or not isinstance(size, int) or not 0 <= size <= _reporting.MAX_PDF_BYTES:
        raise _Damaged("the size")
    times = []
    for field in ("created", "expires"):
        value = head.get(field)
        if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value) or value < 0:
            raise _Damaged("a time")
        times.append(float(value))
    created, expires = times
    if not 0 <= expires - created <= MAX_TTL_S:
        raise _Damaged("the lifetime")
    return {"name": name, "owner": owner, "size": size, "created": created, "expires": expires,
            "head_bytes": len(line) + 1}


def _open_for_reading(path: Path) -> int:
    """A descriptor of the regular file at *path*, never of what a link points to."""
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise _Damaged("not a regular file")
    except BaseException:
        os.close(fd)
        raise
    return fd


class ReportStore:
    """TTL-bounded store of generated PDFs: in memory, and in *directory*
    when there is one and *persist* is on."""

    def __init__(self, ttl_s: int = DEFAULT_TTL_S, max_reports: int = MAX_REPORTS, *,
                 directory: str | os.PathLike | None = None, persist: bool = True) -> None:
        self._ttl_s = ttl_s
        self._max = max_reports
        self._lock = threading.Lock()
        # digest of the report id -> the report. The id itself is not kept:
        # nothing here needs it, and a dump of the process then holds no link.
        self._items: dict[str, _Entry] = {}
        self._dir: Path | None = None if directory is None else Path(directory)
        #: None until the first set_persistence, which also clears the
        #: directory when the answer is "off"
        self._persist: bool | None = None
        self._last_warning = 0.0
        self.set_persistence(persist)

    def set_limits(self, ttl_s: int, max_reports: int) -> None:
        """New limits after a configuration reload. Reports already stored keep
        the lifetime they were given; a smaller ceiling applies at the next one."""
        with self._lock:
            self._ttl_s = ttl_s
            self._max = max_reports

    # -- disk -------------------------------------------------------------

    @property
    def persistent(self) -> bool:
        """True while new reports are written to the directory."""
        return bool(self._persist)

    def _path(self, key: str) -> Path:
        assert self._dir is not None
        return self._dir / f"{key}{_SUFFIX}"

    def _warn(self, message: str, *args: Any) -> None:
        """A problem with the directory, said at most once a minute: every
        report after the first would say the same."""
        now = time.monotonic()
        if self._last_warning and now - self._last_warning < _WARN_SECONDS:
            return
        self._last_warning = now
        logger.warning(message, *args)

    def _ensure_dir(self) -> None:
        """The directory, made for the service account alone. Something else
        of that name (a link, a file) is not used."""
        from zabbix_mcp import paths
        directory = self._dir
        assert directory is not None
        try:
            status = os.lstat(directory)
        except FileNotFoundError:
            paths.ensure_dir(directory.parent, paths.SUBDIR_MODES.get("state", 0o750))
            os.mkdir(directory, DIR_MODE)
            try:
                os.chmod(directory, DIR_MODE)
            except OSError:
                pass  # chmod not permitted here: the directory is used as it is
            return
        if not stat.S_ISDIR(status.st_mode):
            raise OSError(f"{directory} is not a directory")

    def _own_files(self) -> list[tuple[str, bool, Path]]:
        """(key, unfinished, path) of the files in the directory that carry
        this store's names. Anything else there is somebody else's."""
        directory = self._dir
        if directory is None:
            return []
        try:
            if not stat.S_ISDIR(os.lstat(directory).st_mode):
                return []
            names = os.listdir(directory)
        except OSError:
            return []
        found = []
        for name in names:
            match = _OWN_FILE_RE.fullmatch(name)
            if match is not None:
                found.append((match.group(1), bool(match.group(2)), directory / name))
        return found

    def _unlink(self, path: Path) -> None:
        try:
            os.unlink(path)             # a link is removed itself, never what it points to
        except FileNotFoundError:
            pass  # already removed
        except OSError as exc:
            self._warn("Report links: %s cannot be removed: %s", path, exc)

    def _write(self, entry: _Entry, data: bytes) -> None:
        path = self._path(entry.key)
        tmp = path.with_name(path.name + ".tmp")
        try:
            os.unlink(tmp)              # left by a write that was cut short
        except FileNotFoundError:
            pass  # nothing was left behind: the usual case
        # created here and nowhere else: never through a link somebody put in its place
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), FILE_MODE)
        try:
            with os.fdopen(fd, "wb") as handle:
                handle.write(_head_of(entry))
                handle.write(data)
                handle.flush()
                # the answer with the link goes out after this: the report
                # is there after a power cut as well
                os.fsync(handle.fileno())
            os.replace(tmp, path)
        except BaseException:
            try:
                os.unlink(tmp)
            except OSError:
                pass  # the temporary file is gone already; the original error is raised below
            raise

    def _read(self, entry: _Entry) -> bytes:
        """The PDF of *entry* from its file; ``_Damaged`` or ``OSError`` when
        the file is not the one that was written."""
        fd = _open_for_reading(self._path(entry.key))
        with os.fdopen(fd, "rb") as handle:
            raw = handle.read(_HEAD_MAX_BYTES + 1 + entry.size + 1)
        head = _parse_head(raw[:_HEAD_MAX_BYTES + 1], entry.key)
        data = raw[head["head_bytes"]:]
        if head["size"] != entry.size or len(data) != entry.size:
            raise _Damaged("the size")
        return data

    def _load_locked(self) -> None:
        """Take over what an earlier run left in the directory: reports
        whose lifetime has not ended are served again, everything else that
        carries this store's names is removed (expired, cut short, not
        readable, more than the store may hold)."""
        now_wall, now = time.time(), time.monotonic()
        found: list[_Entry] = []
        expired = damaged = unfinished = 0
        for key, tmp, path in self._own_files():
            if tmp:
                self._unlink(path)
                unfinished += 1
                continue
            if key in self._items:
                continue
            try:
                fd = _open_for_reading(path)
                with os.fdopen(fd, "rb") as handle:
                    on_disk = os.fstat(handle.fileno()).st_size
                    head = _parse_head(handle.read(_HEAD_MAX_BYTES + 1), key)
                if on_disk != head["head_bytes"] + head["size"]:
                    raise _Damaged("the size")
            except (OSError, _Damaged):
                self._unlink(path)
                damaged += 1
                continue
            # The time left is counted on the wall clock, so the downtime
            # counts; and it is never more than the lifetime the report was
            # given, whatever became of the clock in between.
            left = min(head["expires"] - now_wall, head["expires"] - head["created"])
            if left <= 0:
                self._unlink(path)
                expired += 1
                continue
            found.append(_Entry(key=key, filename=head["name"], owner=head["owner"], created=head["created"],
                                expires=head["expires"], deadline=now + left, size=head["size"],
                                data=None, on_disk=True))
        # the ceiling of now, also when it was higher when they were stored
        room = max(0, min(self._max, MAX_KEPT) - len(self._items))
        found.sort(key=lambda entry: entry.created, reverse=True)
        for entry in found[room:]:
            self._unlink(self._path(entry.key))
        for entry in found[:room]:
            self._items[entry.key] = entry
        if damaged:
            logger.warning(
                "Report links: %d file(s) in %s were not readable as stored reports and were removed; "
                "their links answer as expired.", damaged, self._dir)
        if found or expired or unfinished:
            logger.info(
                "Report links: %d report(s) kept over the restart, %d expired, %d unfinished, %d over "
                "the limit removed.", min(len(found), room), expired, unfinished, max(0, len(found) - room))

    def set_persistence(self, persist: bool) -> None:
        """Switch keeping reports in the directory on or off (at start, and
        at a reload of ``[reporting] links_over_restart``).

        On: what the directory holds is taken over, and reports held in
        memory are written there. Off: reports that are files come back to
        memory, so their links keep working until this process ends, and
        the files are removed - nothing of them can come back when the
        option is switched on again."""
        persist = bool(persist) and self._dir is not None
        with self._lock:
            if persist is self._persist:
                # a reload that changed something else: nothing to do, and a
                # report that is being written just now is left alone
                return
            if persist:
                self._persist = True
                try:
                    self._ensure_dir()
                except OSError as exc:
                    self._warn("Report links: %s cannot be used (%s). Links keep working, and are lost "
                               "at the next restart.", self._dir, exc)
                    return
                self._load_locked()
                for entry in self._items.values():
                    if not entry.on_disk and entry.data is not None:
                        self._to_disk_locked(entry)
                return
            if self._persist:
                for entry in list(self._items.values()):
                    if not entry.on_disk:
                        continue
                    try:
                        entry.data = self._read(entry)
                        entry.on_disk = False
                    except (OSError, _Damaged):
                        del self._items[entry.key]
            self._persist = False
            for _, _, path in self._own_files():
                self._unlink(path)

    def _persistable(self, entry: _Entry) -> bool:
        # what would not be read back is not written either
        return (_NAME_RE.fullmatch(entry.filename) is not None and len(entry.owner) <= _OWNER_MAX_CHARS
                and 0 <= entry.expires - entry.created <= MAX_TTL_S)

    def _to_disk_locked(self, entry: _Entry) -> None:
        """Write a report that is held in memory (the option was switched on
        while the server ran); it stays in memory when that fails."""
        if entry.data is None or not self._persistable(entry):
            return
        try:
            self._write(entry, entry.data)
        except OSError as exc:
            self._warn("Report links: a report cannot be written to %s (%s). Links keep working, and are "
                       "lost at the next restart until the directory can be written.", self._dir, exc)
            return
        entry.on_disk, entry.data = True, None

    # -- the store --------------------------------------------------------

    def _sweep_locked(self) -> None:
        now = time.monotonic()
        for key in [k for k, entry in self._items.items() if entry.deadline <= now]:
            self._drop_locked(key)

    def _drop_locked(self, key: str) -> None:
        entry = self._items.pop(key)
        if entry.on_disk:
            self._unlink(self._path(key))

    def _oldest_locked(self, keys: list[str]) -> str:
        return min(keys, key=lambda k: self._items[k].deadline)

    def put(self, pdf_bytes: bytes, filename: str, owner: str = "") -> str:
        """Store *pdf_bytes* and return the report id. *owner* is the caller
        the report was generated for; see the share below."""
        if len(pdf_bytes) > _reporting.MAX_PDF_BYTES:
            raise ReportLimitError(
                f"The report is {len(pdf_bytes) // (1024 * 1024)} MiB, above the "
                f"{_reporting.MAX_PDF_BYTES // (1024 * 1024)} MiB a report may be. Ask for a shorter period "
                "or a smaller host group.")
        owner = str(owner or "")
        pdf_bytes = bytes(pdf_bytes)
        with self._lock:
            self._sweep_locked()
            # Where several callers have reports here, one of them holds at
            # most half of the store: filling it up then costs that caller
            # its own oldest links, not everybody else's (the same rule as
            # for chart links). A caller that is alone has all of it.
            own = [k for k, entry in self._items.items() if owner and entry.owner == owner]
            shared = len(own) < len(self._items)
            share = max(1, self._max // 2) if shared and self._max >= 2 else self._max
            if owner and own and len(own) >= share:
                self._drop_locked(self._oldest_locked(own))
            # Oldest-out rather than refusing: a stale report nobody
            # fetched matters less than the one just generated. Room is made
            # at the expense of whoever holds the most.
            while len(self._items) >= self._max:
                held: dict[str, int] = {}
                for entry in self._items.values():
                    held[entry.owner] = held.get(entry.owner, 0) + 1
                biggest = max(held.values())
                self._drop_locked(self._oldest_locked(
                    [k for k, entry in self._items.items() if held[entry.owner] == biggest]))
            rid = uuid.uuid4().hex
            now = time.time()
            entry = _Entry(key=_key(rid), filename=filename, owner=owner, created=now, expires=now + self._ttl_s,
                           deadline=time.monotonic() + self._ttl_s, size=len(pdf_bytes), data=pdf_bytes)
            self._items[entry.key] = entry
            write = self._persist and self._ttl_s > 0 and self._persistable(entry)
            # only the start of the id: the id is all it takes to download the report
            logger.info("Stored report %s... (%s, %d bytes), ttl %ds",
                        rid[:8], filename, len(pdf_bytes), self._ttl_s)
        if write:
            self._file(entry, pdf_bytes)
        return rid

    def _file(self, entry: _Entry, data: bytes) -> None:
        """Write a new report to the directory. Outside the lock: a large
        report takes a moment to write, and the links of the others are
        served meanwhile (this one from memory). A report that cannot be
        written stays in memory."""
        try:
            self._ensure_dir()
            self._write(entry, data)
        except OSError as exc:
            self._warn("Report links: a report cannot be written to %s (%s). Links keep working, and are "
                       "lost at the next restart until the directory can be written.", self._dir, exc)
            return
        with self._lock:
            if self._persist and self._items.get(entry.key) is entry:
                entry.on_disk, entry.data = True, None
            else:
                # dropped while it was written (expired, made room for
                # another), or the option was switched off meanwhile and
                # the report stays in memory
                self._unlink(self._path(entry.key))

    def get(self, report_id: str) -> tuple[bytes, str] | None:
        """Return (pdf_bytes, filename) or None when unknown/expired."""
        if not isinstance(report_id, str):
            return None
        key = _key(report_id)
        with self._lock:
            self._sweep_locked()
            entry = self._items.get(key)
            if entry is None:
                return None
            if entry.data is not None:
                return entry.data, entry.filename
        try:
            return self._read(entry), entry.filename
        except (OSError, _Damaged) as exc:
            with self._lock:
                if entry.data is not None:
                    # it came back to memory meanwhile (the option was switched off)
                    return entry.data, entry.filename
                if self._items.get(key) is entry:
                    # the file is gone or is not what was written (deleted by
                    # hand, the directory removed): so is the report
                    self._items.pop(key)
                    self._unlink(self._path(key))
                    logger.warning("Report links: the file of a stored report cannot be read (%s); its "
                                   "link answers as expired.", type(exc).__name__)
            return None

    def uri(self, report_id: str) -> str:
        return f"{URI_PREFIX}{report_id}"

    def __len__(self) -> int:
        with self._lock:
            self._sweep_locked()
            return len(self._items)
