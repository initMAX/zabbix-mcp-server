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

"""Background tasks kept over a restart of the server.

Tasks (``task_store.py``) live in memory. A restart therefore answered
"Unknown or expired task" for every task id a client still held: a report
that was ready had to be generated again, and a client that polled a running
task could not tell a restart from a wrong id.

This module is the disk side: one file per task in ``state/tasks/``.

- The name of a file is the SHA-256 digest of the task id, and the id is not
  in the file either. A task id is what a client presents to get the result,
  so a listing of the directory, or a copy of a file, names no task.
- A file has two lines. The first is small: status, owner, times. It is all
  the server reads when it starts. The second is the result, which can be a
  whole report; it is read when its owner asks for it.
- Files are 0600 in a 0700 directory, written to a temporary name and put in
  place with ``os.replace``, and never opened through a symbolic link.

Writing is done by one worker thread, in the order the changes were made, so
the event loop does not wait for the disk and a removal cannot overtake the
write before it. Nothing here raises: a disk that cannot be written costs the
tasks their life over a restart, not their life in memory.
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
from concurrent.futures import Future, ThreadPoolExecutor
from pathlib import Path
from typing import Any, Callable

logger = logging.getLogger("zabbix_mcp.task_store")

DIR_NAME = "tasks"
_VERSION = 1
_SUFFIX = ".task"
_HEX = frozenset("0123456789abcdef")
#: the first line of a file: status, owner and times
_MAX_HEAD_BYTES = 64 * 1024
#: directory entries looked at when the server starts. The store holds at most
#: [limits].tasks_total tasks; a directory with far more names in it than that
#: was not filled by this server.
_MAX_NAMES = 200_000
_WARN_SECONDS = 60.0


class Damaged(ValueError):
    """The file is not what this server wrote."""


def digest_of(task_id: str) -> str:
    """The name a task goes by on disk."""
    return hashlib.sha256(task_id.encode("utf-8", "surrogatepass")).hexdigest()


def _is_digest(value: Any) -> bool:
    return isinstance(value, str) and len(value) == 64 and set(value) <= _HEX


class TaskFiles:
    """The task files in *directory*."""

    def __init__(self, directory: Path) -> None:
        self.directory = Path(directory)
        self._lock = threading.Lock()           # one disk operation at a time
        self._worker: ThreadPoolExecutor | None = None
        self._worker_lock = threading.Lock()
        self._last_warning = 0.0
        #: why the last write did not reach the disk, or None
        self.problem: str | None = None

    # -- the directory ---------------------------------------------------

    def prepare(self) -> bool:
        """Create the directory. False (and one warning) when that cannot be done."""
        from zabbix_mcp import paths
        try:
            paths.ensure_dir(self.directory.parent, paths.SUBDIR_MODES["state"])
            if self.directory.is_symlink():
                raise OSError("it is a symbolic link")
            paths.ensure_dir(self.directory, 0o700)
            if not stat.S_ISDIR(os.lstat(self.directory).st_mode):
                raise OSError("it is not a directory")
            return True
        except OSError as exc:
            logger.warning("Tasks: %s cannot be used (%s); tasks are lost at a restart.", self.directory, exc)
            return False

    def _names(self) -> tuple[list[str], list[str]]:
        """(task files, what a write that did not finish left behind)."""
        tasks: list[str] = []
        leftovers: list[str] = []
        seen = 0
        if self.directory.is_symlink():
            # files are never read, written or deleted through a link
            raise OSError("it is a symbolic link")
        with os.scandir(self.directory) as entries:
            for entry in entries:
                seen += 1
                if seen > _MAX_NAMES:
                    logger.warning("Tasks: %s holds more than %d names; the rest is not looked at.",
                                   self.directory, _MAX_NAMES)
                    break
                name = entry.name
                if name.endswith(_SUFFIX) and _is_digest(name[:-len(_SUFFIX)]):
                    tasks.append(name)
                elif name.startswith(".") and name.endswith(".tmp") and _is_digest(name[1:65]):
                    leftovers.append(name)
        return tasks, leftovers

    def load(self) -> tuple[dict[str, dict[str, Any]], int, str]:
        """(digest -> first line of its file, how many files were not usable,
        what was wrong with the first of them).

        Called once, when the server starts and before anything is written.
        A file that is not what this server wrote is deleted: left there it
        would be reported at every start. The caller says so in the log, once
        for all of them.
        """
        found: dict[str, dict[str, Any]] = {}
        bad = 0
        first_reason = ""
        try:
            names, leftovers = self._names()
        except FileNotFoundError:
            return found, 0, ""
        except OSError as exc:
            logger.warning("Tasks: %s cannot be read (%s); the tasks of before this start are not known.",
                           self.directory, exc)
            return found, 0, ""
        for name in leftovers:
            with contextlib.suppress(OSError):
                os.unlink(self.directory / name)
        for name in names:
            digest = name[:-len(_SUFFIX)]
            try:
                head = self._read_head(digest)
                if head.get("h") != digest:
                    raise Damaged("it does not belong under its name")
                found[digest] = head
            except (OSError, Damaged, ValueError) as exc:
                bad += 1
                first_reason = first_reason or f"{name}: {exc}"
                with contextlib.suppress(OSError):
                    os.unlink(self.directory / name)
        return found, bad, first_reason

    def _open(self, digest: str) -> int:
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        fd = os.open(self.directory / (digest + _SUFFIX), flags)
        try:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                raise Damaged("it is not a regular file")
        except BaseException:
            os.close(fd)
            raise
        return fd

    def _read_head(self, digest: str) -> dict[str, Any]:
        with os.fdopen(self._open(digest), "rb") as handle:
            line = handle.readline(_MAX_HEAD_BYTES + 1)
        if len(line) > _MAX_HEAD_BYTES or not line.endswith(b"\n"):
            raise Damaged("its first line is not complete")
        try:
            head = json.loads(line.decode("utf-8"))
        except (UnicodeDecodeError, ValueError) as exc:
            raise Damaged("its first line is not JSON") from exc
        if not isinstance(head, dict) or head.get("zabbix_mcp_task") != _VERSION:
            raise Damaged("it does not name a format this version reads")
        return head

    def read_result(self, digest: str, limit: int) -> bytes | None:
        """The second line of the file of *digest* (the result as JSON), None
        when it is not there, not complete or longer than *limit*."""
        try:
            with self._lock, os.fdopen(self._open(digest), "rb") as handle:
                size = os.fstat(handle.fileno()).st_size
                if size > _MAX_HEAD_BYTES + limit + 2:
                    return None
                head = handle.readline(_MAX_HEAD_BYTES + 1)
                if not head.endswith(b"\n"):
                    return None
                body = handle.read(limit + 2)
        except (OSError, Damaged):
            return None
        if not body.endswith(b"\n") or len(body) - 1 > limit or b"\n" in body[:-1]:
            return None
        return body[:-1]

    # -- writing ---------------------------------------------------------

    def _submit(self, work: Callable[[], None]) -> "Future[None]":
        with self._worker_lock:
            if self._worker is None:
                self._worker = ThreadPoolExecutor(max_workers=1, thread_name_prefix="zmcp-task-files")
            try:
                return self._worker.submit(work)
            except RuntimeError:
                # the interpreter is shutting down: nothing more is written
                done: Future[None] = Future()
                done.set_result(None)
                return done

    def write(self, digest: str, head: dict[str, Any],
              result: Callable[[], bytes | None] | None = None) -> "Future[None]":
        """Put the file of *digest* in place: *head* and, when *result* gives
        some, the result under it. *result* is called on the worker thread,
        so that turning a large result into JSON does not hold the loop."""
        record = dict(head, zabbix_mcp_task=_VERSION, h=digest)
        return self._submit(lambda: self._write(digest, record, result))

    def delete(self, digest: str) -> "Future[None]":
        return self._submit(lambda: self._delete(digest))

    def flush(self, timeout: float | None = 5.0) -> bool:
        """Wait until everything handed over so far is on disk (or failed)."""
        try:
            self._submit(lambda: None).result(timeout)
            return True
        except Exception:  # noqa: BLE001 - a timeout, or the worker is gone
            return False

    def close(self, timeout: float | None = 5.0) -> None:
        """The last writes, then no worker thread any more."""
        self.flush(timeout)
        with self._worker_lock:
            worker, self._worker = self._worker, None
        if worker is not None:
            worker.shutdown(wait=False)

    def _write(self, digest: str, record: dict[str, Any],
               result: Callable[[], bytes | None] | None) -> None:
        target = self.directory / (digest + _SUFFIX)
        temporary = self.directory / f".{digest}.{os.getpid()}.tmp"
        try:
            body = result() if result is not None else None
            record["r"] = body is not None
            line = json.dumps(record, separators=(",", ":"), ensure_ascii=True).encode("ascii") + b"\n"
            if len(line) > _MAX_HEAD_BYTES:
                raise OSError("the description of the task is too long to be kept")
            with self._lock:
                with contextlib.suppress(FileNotFoundError):
                    os.unlink(temporary)
                flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
                fd = os.open(temporary, flags, 0o600)
                try:
                    with os.fdopen(fd, "wb") as handle:
                        handle.write(line)
                        if body is not None:
                            handle.write(body)
                            handle.write(b"\n")
                        handle.flush()
                        os.fsync(handle.fileno())
                    os.replace(temporary, target)
                except BaseException:
                    with contextlib.suppress(OSError):
                        os.unlink(temporary)
                    raise
            if self.problem is not None:
                logger.info("Tasks: %s is written again; tasks are kept over a restart.", self.directory)
            self.problem = None
        except Exception as exc:  # noqa: BLE001 - the task lives on in memory
            self._failed(exc)
            # The file of before would say something that is no longer true
            # (a task shown as running that has ended): better no file.
            with contextlib.suppress(OSError):
                os.unlink(target)

    def _delete(self, digest: str) -> None:
        try:
            with self._lock:
                os.unlink(self.directory / (digest + _SUFFIX))
        except FileNotFoundError:
            pass
        except OSError as exc:
            self._failed(exc)

    def _failed(self, exc: BaseException) -> None:
        self.problem = str(exc)
        now = time.monotonic()
        if not self._last_warning or now - self._last_warning >= _WARN_SECONDS:
            self._last_warning = now
            logger.warning(
                "Tasks: could not write in %s (%s). Tasks keep working, and are lost at the next "
                "restart until the directory can be written.", self.directory, exc)

    def remove_all(self) -> None:
        """Delete every task file (the option was switched off), and the
        directory when nothing else is in it."""
        try:
            names, leftovers = self._names()
        except FileNotFoundError:
            return
        except OSError as exc:
            logger.warning("Tasks: %s is left as it is (%s).", self.directory, exc)
            return
        for name in names + leftovers:
            try:
                os.unlink(self.directory / name)
            except FileNotFoundError:
                pass
            except OSError as exc:
                logger.warning("Tasks: could not delete %s: %s", self.directory / name, exc)
        with contextlib.suppress(OSError):
            os.rmdir(self.directory)
