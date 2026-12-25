#
# Zabbix MCP Server
# Copyright (C) 2026 initMAX s.r.o.
#
# This program is free software: you can redistribute it and/or modify
# it under the terms of the GNU Affero General Public License as published by
# the Free Software Foundation, version 3.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
# GNU Affero General Public License for more details.
#
# You should have received a copy of the GNU Affero General Public License
# along with this program. If not, see <https://www.gnu.org/licenses/>.
#

"""OAuth refresh tokens kept over a restart of the server (issue #132).

Access tokens, refresh tokens and authorization codes live in memory. A
restart (an upgrade, a recreated container) therefore ended every OAuth
sign-in: the client's refresh token was gone with the rest, and a person had
to sign in again in a browser. Unattended clients stayed without tools until
somebody did.

This file keeps what a refresh needs, and nothing a reader of the file could
use as a token:

- only refresh tokens, and of each only its SHA-256 digest (a refresh token
  is 256 random bits, so the digest cannot be turned back);
- with it what the checks at a refresh need: client, scopes, expiry, portal
  user, role, password fingerprint, time zone, audience and token family;
- the digests of refresh tokens that were already used, with their family,
  so a replayed one still ends its family after a restart.

It is a journal: one JSON line per change, appended and synced before the
answer that depends on it goes out, and rewritten in full (atomic replace)
at each start and when it has grown well past what is live. A file that
cannot be read as written is not used at all: everybody signs in again,
which is what happened at every restart before.
"""

from __future__ import annotations

import contextlib
import json
import logging
import os
import threading
import time
from collections import OrderedDict
from pathlib import Path
from typing import Any

logger = logging.getLogger("zabbix_mcp.oauth")

FILE_NAME = "oauth-refresh-tokens.jsonl"
_VERSION = 1
#: a file larger than this is not read (50,000 live tokens are about 25 MB)
_MAX_FILE_BYTES = 256 * 1024 * 1024
_MAX_LINE_BYTES = 64 * 1024
#: journal lines past the live entries before the file is rewritten
_SLACK_LINES = 2000
_HEX = frozenset("0123456789abcdef")
_WARN_SECONDS = 60.0


def _write_all(fd: int, data: bytes) -> None:
    """All of *data*, or OSError. ``os.write`` may write a part (a full
    disk, a quota) and say so only in what it returns: a batch cut after a
    whole line would lose a removal without anybody noticing."""
    view = memoryview(data)
    while view:
        written = os.write(fd, view)
        if written <= 0:
            raise OSError(28, "the write stopped before the end of the data")
        view = view[written:]


class Damaged(ValueError):
    """The file is not what this server wrote."""


def _digest(value: Any) -> str:
    if not isinstance(value, str) or len(value) != 64 or not set(value) <= _HEX:
        raise Damaged("a token digest is not 64 hexadecimal characters")
    return value


def _text(value: Any, what: str, limit: int, *, none: bool = False) -> Any:
    if value is None and none:
        return None
    if not isinstance(value, str) or len(value) > limit:
        raise Damaged(f"{what} is not a text of at most {limit} characters")
    return value


def _record(raw: Any) -> dict[str, Any]:
    """*raw* as a record of one refresh token, or ``Damaged``."""
    if not isinstance(raw, dict):
        raise Damaged("a token record is not an object")
    scopes = raw.get("s")
    if not isinstance(scopes, list) or len(scopes) > 1000 or not all(
            isinstance(s, str) and len(s) <= 2000 for s in scopes):
        raise Damaged("the scopes of a token are not a list of names")
    expires = raw.get("e")
    if expires is not None and (isinstance(expires, bool) or not isinstance(expires, int) or expires < 0):
        raise Damaged("the expiry of a token is not a time")
    if not isinstance(raw.get("zi", False), bool):
        raise Damaged("the time zone mark of a token is not a switch")
    return {
        "c": _text(raw.get("c"), "the client of a token", 512),
        "s": list(scopes),
        "e": expires,
        "u": _text(raw.get("u"), "the user of a token", 512),
        "r": _text(raw.get("r"), "the role of a token", 64),
        "p": _text(raw.get("p"), "the password fingerprint of a token", 256, none=True),
        "z": _text(raw.get("z"), "the time zone of a token", 128, none=True),
        "zi": bool(raw.get("zi", False)),
        "a": _text(raw.get("a"), "the audience of a token", 4096, none=True),
        "f": _text(raw.get("f"), "the family of a token", 128, none=True),
    }


class _Batch:
    """``with file.batch():``. A class, not a generator: the OAuth library's
    ``TokenError`` is a frozen dataclass, and ``contextlib.contextmanager``
    fails on an exception it cannot write to - the client would get an
    internal error in place of ``invalid_scope``."""

    def __init__(self, owner: "RefreshTokenFile") -> None:
        self._owner = owner

    def __enter__(self) -> None:
        self._owner._enter_batch()

    def __exit__(self, *exc: Any) -> None:
        self._owner._leave_batch()


class RefreshTokenFile:
    """The journal of refresh tokens at *path*.

    ``load`` gives what the file held and never raises. After it, every
    change the provider makes is reported here (``added``, ``used``,
    ``dropped``, ``forgotten``) and is on disk when the call returns, or
    when the ``batch`` it was made in ends.
    """

    def __init__(self, path: Path) -> None:
        self.path = Path(path)
        self._lock = threading.RLock()
        # what the file says now: digest -> record, used digest -> family
        self._active: dict[str, dict[str, Any]] = {}
        self._used: OrderedDict[str, str | None] = OrderedDict()
        self._lines = 0                 # journal lines since the last rewrite
        self._depth = 0                 # open batches
        self._waiting: list[str] = []   # lines of the open batch
        self._last_warning = 0.0
        #: why nothing is kept at the moment, or None
        self.problem: str | None = None

    # -- reading ---------------------------------------------------------

    def load(self) -> tuple[dict[str, dict[str, Any]], "OrderedDict[str, str | None]"]:
        """(live tokens, used tokens) of the file. A file that is missing is
        empty; one that is damaged is set aside as empty and said so."""
        with self._lock:
            self._active, self._used = {}, OrderedDict()
            try:
                self._active, self._used = self._read()
            except FileNotFoundError:
                pass
            except (OSError, Damaged, ValueError) as exc:
                logger.warning(
                    "OAuth: %s is not used (%s). Clients that signed in before this start sign in "
                    "again; the file is written anew.", self.path, exc)
            return dict(self._active), OrderedDict(self._used)

    def _read(self) -> tuple[dict[str, dict[str, Any]], "OrderedDict[str, str | None]"]:
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        fd = os.open(self.path, flags)
        with os.fdopen(fd, "rb") as handle:
            status = os.fstat(handle.fileno())
            import stat as _stat
            if not _stat.S_ISREG(status.st_mode):
                raise Damaged("it is not a regular file")
            if status.st_size > _MAX_FILE_BYTES:
                raise Damaged(f"it is larger than {_MAX_FILE_BYTES // (1024 * 1024)} MiB")
            data = handle.read(_MAX_FILE_BYTES + 1)
        active: dict[str, dict[str, Any]] = {}
        used: OrderedDict[str, str | None] = OrderedDict()
        lines = data.split(b"\n")
        # A last line without its newline is a write the process did not
        # finish: the answer that depended on it never went out.
        lines.pop()
        if not lines:
            return active, used
        head = self._parse(lines[0])
        if head.get("zabbix_mcp_refresh_tokens") != _VERSION:
            raise Damaged("its first line does not name a format this version reads")
        for raw in lines[1:]:
            entry = self._parse(raw)
            op = entry.get("op")
            if op == "add":
                active[_digest(entry.get("h"))] = _record(entry.get("t"))
            elif op == "use":
                digest = _digest(entry.get("h"))
                active.pop(digest, None)
                used[digest] = _text(entry.get("f"), "the family of a used token", 128, none=True)
            elif op == "del":
                active.pop(_digest(entry.get("h")), None)
            elif op == "old":
                used.pop(_digest(entry.get("h")), None)
            else:
                raise Damaged("a line names an operation this version does not know")
        return active, used

    @staticmethod
    def _parse(raw: bytes) -> dict[str, Any]:
        if len(raw) > _MAX_LINE_BYTES:
            raise Damaged("a line is longer than a record can be")
        try:
            entry = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, ValueError) as exc:
            raise Damaged("a line is not JSON") from exc
        if not isinstance(entry, dict):
            raise Damaged("a line is not an object")
        return entry

    # -- writing ---------------------------------------------------------

    def replace(self, active: dict[str, dict[str, Any]], used: "OrderedDict[str, str | None]") -> None:
        """Make the file hold exactly *active* and *used* (at a start: what
        the provider kept of what ``load`` gave)."""
        with self._lock:
            self._active = {digest: dict(record) for digest, record in active.items()}
            self._used = OrderedDict(used)
            self._rewrite()

    def added(self, digest: str, record: dict[str, Any]) -> None:
        with self._lock:
            self._active[digest] = dict(record)
            self._append({"op": "add", "h": digest, "t": record})

    def used(self, digest: str, family: str | None) -> None:
        with self._lock:
            self._active.pop(digest, None)
            self._used[digest] = family
            self._append({"op": "use", "h": digest, "f": family})

    def dropped(self, digest: str) -> None:
        with self._lock:
            if self._active.pop(digest, None) is not None:
                self._append({"op": "del", "h": digest})

    def forgotten(self, digest: str) -> None:
        with self._lock:
            if digest in self._used:
                del self._used[digest]
                self._append({"op": "old", "h": digest})

    def batch(self) -> "_Batch":
        """Changes made inside reach the disk together, in one write, when
        the outermost batch ends: a rotation is either on disk whole or not
        at all, and many removals cost one sync."""
        return _Batch(self)

    def _enter_batch(self) -> None:
        self._lock.acquire()
        self._depth += 1

    def _leave_batch(self) -> None:
        try:
            self._depth -= 1
            if self._depth == 0 and self._waiting:
                waiting, self._waiting = self._waiting, []
                self._write(waiting)
        finally:
            self._lock.release()

    def remove(self) -> None:
        """Delete the file (the option was switched off)."""
        with self._lock:
            self._active, self._used, self._waiting = {}, OrderedDict(), []
            try:
                os.unlink(self.path)
            except FileNotFoundError:
                pass
            except OSError as exc:
                logger.warning("OAuth: could not delete %s: %s", self.path, exc)

    def _append(self, entry: dict[str, Any]) -> None:
        line = json.dumps(entry, separators=(",", ":"), ensure_ascii=True)
        if self._depth:
            self._waiting.append(line)
        else:
            self._write([line])

    def _write(self, lines: list[str]) -> None:
        if self.problem is not None or self._lines + len(lines) > _SLACK_LINES + 3 * (
                len(self._active) + len(self._used)):
            # after a failed write the file may lack a removal: only a full
            # rewrite makes it true again
            self._rewrite()
            return
        try:
            flags = os.O_WRONLY | os.O_APPEND | getattr(os, "O_NOFOLLOW", 0)
            fd = os.open(self.path, flags)
            try:
                _write_all(fd, ("\n".join(lines) + "\n").encode("ascii"))
                os.fsync(fd)
            finally:
                os.close(fd)
            self._lines += len(lines)
        except OSError:
            self._rewrite()             # the file is missing or cannot be appended to

    def _rewrite(self) -> None:
        """The whole state to a new file put in the place of the old one."""
        lines = [json.dumps({"zabbix_mcp_refresh_tokens": _VERSION}, separators=(",", ":"))]
        lines += [json.dumps({"op": "use", "h": digest, "f": family}, separators=(",", ":"))
                  for digest, family in self._used.items()]
        lines += [json.dumps({"op": "add", "h": digest, "t": record}, separators=(",", ":"))
                  for digest, record in self._active.items()]
        temporary = self.path.with_name(f".{self.path.name}.{os.getpid()}.tmp")
        try:
            try:
                os.unlink(temporary)
            except FileNotFoundError:
                pass
            flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
            fd = os.open(temporary, flags, 0o600)
            try:
                _write_all(fd, ("\n".join(lines) + "\n").encode("ascii"))
                os.fsync(fd)
            finally:
                os.close(fd)
            os.replace(temporary, self.path)
            try:
                directory = os.open(self.path.parent, os.O_RDONLY)
                try:
                    os.fsync(directory)
                finally:
                    os.close(directory)
            except OSError:
                pass                    # not every file system syncs a directory
            self._lines = 0
            if self.problem is not None:
                logger.info("OAuth: %s is written again; sign-ins are kept over a restart.", self.path)
            self.problem = None
        except OSError as exc:
            self.problem = str(exc)
            with contextlib.suppress(OSError):
                os.unlink(temporary)
            # A file that lacks this change could bring back a token that was
            # revoked: better no file, and a new sign-in after the restart.
            with contextlib.suppress(OSError):
                os.unlink(self.path)
            stale = os.path.lexists(self.path)
            now = time.monotonic()
            if now - self._last_warning >= _WARN_SECONDS or not self._last_warning:
                self._last_warning = now
                if stale:
                    # neither written nor removed (a read-only file system):
                    # the file now says less than the memory does
                    logger.error(
                        "OAuth: %s can be neither written nor removed (%s). It is out of date: a "
                        "refresh token that was used or revoked since would work again after a "
                        "restart. Make the directory writable, or delete the file before the "
                        "server is restarted.", self.path, exc)
                logger.warning(
                    "OAuth: could not write %s (%s). Sign-ins keep working, and are lost at the next "
                    "restart until the file can be written.", self.path, exc)
