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

"""Portal sign-ins kept over a restart of the server.

The sessions of the admin portal live in memory. A restart (an upgrade, a
recreated container, the Restart button of the portal itself) therefore
signed everybody out, and a form that was being filled in was refused when
it was sent.

This file keeps what a session needs to carry on, and nothing a reader of
the file could sign in with:

- of the session cookie only its SHA-256 digest (the cookie is 384 random
  bits, so the digest cannot be turned back, and a digest sent as a cookie
  is hashed once more and found nowhere);
- the user, the role, the fingerprint of the password hash, the times the
  session began and ends (wall clock) and the address of the sign-in;
- nothing for the CSRF check: that value is derived from the cookie when the
  cookie comes back (see ``auth.csrf_token_for``).

The whole file is written anew at each change (a sign-in, a sign-out, an
expiry): to a temporary name, synced, then put in the place of the old one.
A file that cannot be read as written is not used at all: everybody signs in
again, which is what happened at every restart before.
"""

from __future__ import annotations

import contextlib
import json
import logging
import math
import os
import stat
import threading
import time
from pathlib import Path
from typing import Any

logger = logging.getLogger("zabbix_mcp.admin")

DIRECTORY_NAME = "portal-sessions"
FILE_NAME = "sessions.json"
_VERSION = 1
#: sessions the file holds at most; the newest are kept when there are more
MAX_SESSIONS = 10000
#: a file larger than this is not read (10,000 sessions are about 3 MB)
_MAX_FILE_BYTES = 16 * 1024 * 1024
_HEX = frozenset("0123456789abcdef")
_WARN_SECONDS = 60.0
_ROLES = ("admin", "operator", "viewer")
#: no time in the file is later than this (the year 36812): a larger number
#: is not a time this server wrote
_MAX_TIME = float(2 ** 40)


class Damaged(ValueError):
    """The file is not what this server wrote."""


def _digest(value: Any, what: str) -> str:
    if not isinstance(value, str) or len(value) != 64 or not set(value) <= _HEX:
        raise Damaged(f"{what} is not 64 hexadecimal characters")
    return value


def _text(value: Any, what: str, limit: int) -> str:
    if not isinstance(value, str) or len(value) > limit:
        raise Damaged(f"{what} is not a text of at most {limit} characters")
    return value


def _moment(value: Any, what: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise Damaged(f"{what} is not a time")
    moment = float(value)
    if not math.isfinite(moment) or not 0 <= moment <= _MAX_TIME:
        raise Damaged(f"{what} is not a time")
    return moment


def _record(raw: Any) -> dict[str, Any]:
    """*raw* as the record of one session, or ``Damaged``."""
    if not isinstance(raw, dict):
        raise Damaged("a session is not an object")
    user = _text(raw.get("u"), "the user of a session", 256)
    if not user:
        raise Damaged("a session has no user")
    role = _text(raw.get("r"), "the role of a session", 16)
    if role not in _ROLES:
        raise Damaged("the role of a session is none of the three roles")
    return {
        "u": user,
        "r": role,
        "p": _digest(raw.get("p"), "the password fingerprint of a session"),
        "c": _moment(raw.get("c"), "the start of a session"),
        "e": _moment(raw.get("e"), "the end of a session"),
        "ip": _text(raw.get("ip"), "the address of a session", 64),
    }


class SessionFile:
    """The file of portal sessions in *directory* (``state/portal-sessions``).

    ``load`` gives what the file held and never raises. ``save`` makes the
    file hold exactly what it is given and never raises either: when the disk
    refuses, ``problem`` says why and the sessions carry on in memory.
    """

    def __init__(self, directory: Path) -> None:
        self.directory = Path(directory)
        self.path = self.directory / FILE_NAME
        self._lock = threading.Lock()
        self._last_warning = 0.0
        #: why nothing is kept at the moment, or None
        self.problem: str | None = None
        #: time.monotonic() from which a failed write is worth another try
        self.retry_at = 0.0

    # -- reading ---------------------------------------------------------

    def load(self) -> dict[str, dict[str, Any]]:
        """digest of the cookie -> record, for every session in the file. A
        file that is missing is empty; one that is damaged is set aside as
        empty and said so, once."""
        with self._lock:
            try:
                return self._read()
            except FileNotFoundError:
                return {}
            except (OSError, Damaged, ValueError, RecursionError) as exc:
                logger.warning(
                    "Admin portal: %s is not used (%s). Users who were signed in before this start "
                    "sign in again; the file is written anew.", self.path, exc)
                return {}

    def _read(self) -> dict[str, dict[str, Any]]:
        self._check_directory()
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        fd = os.open(self.path, flags)
        with os.fdopen(fd, "rb") as handle:
            status = os.fstat(handle.fileno())
            if not stat.S_ISREG(status.st_mode):
                raise Damaged("it is not a regular file")
            if status.st_size > _MAX_FILE_BYTES:
                raise Damaged(f"it is larger than {_MAX_FILE_BYTES // (1024 * 1024)} MiB")
            data = handle.read(_MAX_FILE_BYTES + 1)
        if len(data) > _MAX_FILE_BYTES:
            raise Damaged(f"it is larger than {_MAX_FILE_BYTES // (1024 * 1024)} MiB")
        try:
            document = json.loads(data.decode("utf-8"))
        except (UnicodeDecodeError, ValueError) as exc:
            raise Damaged("it is not JSON") from exc
        if not isinstance(document, dict) or isinstance(document.get("zabbix_mcp_portal_sessions"), bool) \
                or document.get("zabbix_mcp_portal_sessions") != _VERSION:
            raise Damaged("it does not name a format this version reads")
        entries = document.get("sessions")
        if not isinstance(entries, list) or len(entries) > MAX_SESSIONS:
            raise Damaged(f"it does not hold a list of at most {MAX_SESSIONS} sessions")
        sessions: dict[str, dict[str, Any]] = {}
        for entry in entries:
            record = _record(entry)
            sessions[_digest(entry.get("h"), "the digest of a session")] = record
        return sessions

    def _check_directory(self) -> None:
        """The directory is one of ours: a real directory, not a link to
        somewhere else. Raises ``Damaged`` when it is anything else."""
        status = os.lstat(self.directory)       # FileNotFoundError: no file either
        if not stat.S_ISDIR(status.st_mode):
            raise Damaged(f"{self.directory} is not a directory")

    # -- writing ---------------------------------------------------------

    def save(self, sessions: dict[str, dict[str, Any]]) -> bool:
        """Make the file hold exactly *sessions*. False when it could not be
        written: the file is then removed, so that a session that ended since
        the last good write cannot come back at the next start."""
        with self._lock:
            lines = [json.dumps({"h": digest, **record}, separators=(",", ":"), ensure_ascii=True)
                     for digest, record in sessions.items()]
            body = ('{"zabbix_mcp_portal_sessions":%d,"sessions":[\n%s\n]}\n' % (_VERSION, ",\n".join(lines)))
            temporary = self.directory / f".{FILE_NAME}.{os.getpid()}.tmp"
            ours = False                    # the directory is a directory of our own
            try:
                self._make_directory()
                ours = True
                with contextlib.suppress(FileNotFoundError):
                    os.unlink(temporary)
                flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
                fd = os.open(temporary, flags, 0o600)
                try:
                    data = body.encode("ascii")
                    written = 0
                    while written < len(data):
                        written += os.write(fd, data[written:])
                    os.fsync(fd)
                finally:
                    os.close(fd)
                os.replace(temporary, self.path)
                try:
                    directory = os.open(self.directory, os.O_RDONLY)
                    try:
                        os.fsync(directory)
                    finally:
                        os.close(directory)
                except OSError:
                    pass                    # not every file system syncs a directory
            except (OSError, Damaged) as exc:
                self.problem = str(exc)
                self.retry_at = time.monotonic() + _WARN_SECONDS
                # A file that lacks this change could bring back a session
                # that was signed out: better no file, and a new sign-in
                # after the restart. Not behind a link in the place of the
                # directory: nothing there is ours to delete, or is read.
                if ours:
                    with contextlib.suppress(OSError):
                        os.unlink(temporary)
                    with contextlib.suppress(OSError):
                        os.unlink(self.path)
                stale = ours and os.path.lexists(self.path)
                now = time.monotonic()
                if now - self._last_warning >= _WARN_SECONDS or not self._last_warning:
                    self._last_warning = now
                    if stale:
                        logger.error(
                            "Admin portal: %s can be neither written nor removed (%s). It is out of "
                            "date: a session that was signed out since would be signed in again "
                            "after a restart. Make the directory writable, or delete the file "
                            "before the server is restarted.", self.path, exc)
                    logger.warning(
                        "Admin portal: could not write %s (%s). Sign-ins keep working, and are lost at "
                        "the next restart until the file can be written.", self.path, exc)
                return False
            if self.problem is not None:
                logger.info("Admin portal: %s is written again; sign-ins are kept over a restart.", self.path)
            self.problem = None
            return True

    def _make_directory(self) -> None:
        try:
            os.mkdir(self.directory, 0o700)
        except FileExistsError:
            pass
        self._check_directory()

    def remove(self) -> None:
        """Delete the file and its directory (the option was switched off)."""
        with self._lock:
            try:
                if not stat.S_ISDIR(os.lstat(self.directory).st_mode):
                    return                  # not ours: nothing behind a link is touched
                with contextlib.suppress(FileNotFoundError):
                    os.unlink(self.path)
                with contextlib.suppress(OSError):
                    os.rmdir(self.directory)
            except FileNotFoundError:
                pass
            except OSError as exc:
                logger.warning("Admin portal: could not delete %s: %s", self.path, exc)
