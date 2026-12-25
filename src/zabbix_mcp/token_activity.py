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

"""When each MCP token was last used, kept over a restart of the server.

The token store counts every authenticated request of a token and remembers
when and from which address the last one came. That lived in memory: after a
restart every token read "Never" on the Tokens page, and an administrator
who tidies up by that column could delete a token that is in use.

The file holds, per token id (the key of ``[tokens.<id>]`` in config.toml):
the time of the last use, the address it came from, the number of requests
and the time the counting began. With each entry goes a short mark of the
secret the numbers belong to, so that a token that got a new secret, or
another token created under the same id, starts from "Never" as it does
without a restart. The mark is a digest of the hash that config.toml holds
already; it cannot be used as a token and says nothing the config does not.

It is one small JSON file, written whole (a temporary file put in the place
of the old one) every ``FLUSH_SECONDS`` and when the server stops. A file
that cannot be read as written is not used: the tokens show "Never" until
they are used again, which is what every restart did before.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import logging
import os
import stat
import threading
import time
from datetime import datetime, timedelta, timezone
from ipaddress import ip_address
from pathlib import Path
from typing import Any

logger = logging.getLogger("zabbix_mcp.token_store")

FILE_NAME = "token-activity.json"
_VERSION = 1
#: how often what changed is written (the usage statistics use the same)
FLUSH_SECONDS = 30.0
#: more tokens than this are not kept (an entry is about 200 bytes)
MAX_ENTRIES = 10000
_MAX_FILE_BYTES = 8 * 1024 * 1024
_MAX_ID_CHARS = 256
_MAX_COUNT = 2 ** 62
#: how long the entry of a token that is not in config.toml is kept: a token
#: that one bad line took out of a reload has its numbers back when the line
#: is corrected, and a deleted token does not stay in the file for good
KEEP_UNKNOWN_SECONDS = 30 * 86400
_WARN_SECONDS = 60.0
_HEX = frozenset("0123456789abcdef")


def secret_mark(token_hash: str) -> str:
    """Which secret an entry belongs to: 16 hex characters derived from the
    ``token_hash`` of config.toml (itself a digest of the token)."""
    return hashlib.sha256(b"zabbix-mcp token activity\0" + str(token_hash).encode("utf-8", "replace")).hexdigest()[:16]


def parse_time(value: Any) -> datetime | None:
    """*value* as the aware time this module writes, or None."""
    if not isinstance(value, str) or not 10 <= len(value) <= 40:
        return None
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return None
    return parsed


def _entry(raw: Any, latest: datetime) -> dict[str, Any] | None:
    """*raw* as one checked entry, or None when it is not one."""
    if not isinstance(raw, dict):
        return None
    used = parse_time(raw.get("at"))
    # a time well ahead of the clock was not written by this server
    if used is None or used > latest:
        return None
    count = raw.get("n")
    if isinstance(count, bool) or not isinstance(count, int) or not 0 < count <= _MAX_COUNT:
        return None
    mark = raw.get("k")
    if not isinstance(mark, str) or len(mark) != 16 or not set(mark) <= _HEX:
        return None
    since = raw.get("since")
    if since is not None:
        began = parse_time(since)
        if began is None or began > used:
            return None
    address = raw.get("ip")
    if address is not None:
        if not isinstance(address, str) or len(address) > 64:
            return None
        try:
            address = str(ip_address(address))
        except ValueError:
            return None
    return {"at": raw["at"], "ip": address, "n": count, "since": since, "k": mark}


class TokenActivityFile:
    """``token-activity.json`` at *path*: ``load`` and ``write``, neither of
    which raises. Nothing about a request depends on this file."""

    def __init__(self, path: Path) -> None:
        self.path = Path(path)
        self._lock = threading.Lock()
        self._last_warning = 0.0
        #: why the last write failed, or None
        self.problem: str | None = None

    def load(self) -> dict[str, dict[str, Any]]:
        """token id -> entry. A missing file is empty; a file or an entry
        that is not what this server writes is left out, with one warning."""
        try:
            data = self._read()
        except FileNotFoundError:
            return {}
        except (OSError, ValueError) as exc:
            logger.warning(
                "Token activity: %s is not used (%s). Tokens show \"Never\" until they are used "
                "again; the file is written anew.", self.path, exc)
            return {}
        raw = data.get("tokens")
        latest = datetime.now(timezone.utc) + timedelta(days=1)
        entries: dict[str, dict[str, Any]] = {}
        skipped = 0
        for token_id, value in raw.items():
            entry = _entry(value, latest) if 0 < len(token_id) <= _MAX_ID_CHARS else None
            if entry is None or len(entries) >= MAX_ENTRIES:
                skipped += 1
                continue
            entries[token_id] = entry
        if skipped:
            logger.warning(
                "Token activity: %d of %d entries of %s are not what this server writes and are left "
                "out; those tokens show \"Never\" until they are used again.",
                skipped, len(raw), self.path)
        return entries

    def _read(self) -> dict[str, Any]:
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        fd = os.open(self.path, flags)
        with os.fdopen(fd, "rb") as handle:
            status = os.fstat(handle.fileno())
            if not stat.S_ISREG(status.st_mode):
                raise ValueError("it is not a regular file")
            if status.st_size > _MAX_FILE_BYTES:
                raise ValueError(f"it is larger than {_MAX_FILE_BYTES // (1024 * 1024)} MiB")
            data = handle.read(_MAX_FILE_BYTES + 1)
        if len(data) > _MAX_FILE_BYTES:
            raise ValueError(f"it is larger than {_MAX_FILE_BYTES // (1024 * 1024)} MiB")
        try:
            parsed = json.loads(data.decode("utf-8"))
        except (UnicodeDecodeError, ValueError, RecursionError) as exc:
            raise ValueError("it is not JSON") from exc
        if not isinstance(parsed, dict) or parsed.get("zabbix_mcp_token_activity") != _VERSION:
            raise ValueError("it does not name a format this version reads")
        if not isinstance(parsed.get("tokens"), dict):
            raise ValueError("it holds no table of tokens")
        return parsed

    def write(self, entries: dict[str, dict[str, Any]]) -> bool:
        """Make the file hold *entries*; whether it does now. A failure is
        logged at most once a minute and changes nothing in memory."""
        body = json.dumps({"zabbix_mcp_token_activity": _VERSION, "tokens": entries},
                          separators=(",", ":"), ensure_ascii=True).encode("ascii")
        temporary = self.path.with_name(f".{self.path.name}.{os.getpid()}.tmp")
        with self._lock:
            try:
                with contextlib.suppress(FileNotFoundError):
                    os.unlink(temporary)        # what an interrupted write left behind
                # created with its final mode and only if it is not there: a
                # link somebody placed at this name is not written through
                flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
                fd = os.open(temporary, flags, 0o600)
                try:
                    view = memoryview(body)
                    while view:                 # os.write may write a part only
                        done = os.write(fd, view)
                        if done <= 0:
                            raise OSError(28, "the write stopped before the end of the data")
                        view = view[done:]
                    os.fsync(fd)
                finally:
                    os.close(fd)
                os.replace(temporary, self.path)
            except OSError as exc:
                with contextlib.suppress(OSError):
                    os.unlink(temporary)
                self.problem = str(exc)
                now = time.monotonic()
                if not self._last_warning or now - self._last_warning >= _WARN_SECONDS:
                    self._last_warning = now
                    logger.warning(
                        "Token activity: could not write %s (%s). \"Last Used\" keeps working, and is "
                        "lost at the next restart until the file can be written.", self.path, exc)
                return False
            if self.problem is not None:
                logger.info("Token activity: %s is written again.", self.path)
            self.problem = None
            return True
