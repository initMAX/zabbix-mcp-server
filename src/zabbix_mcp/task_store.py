#
# Zabbix MCP Server
# Copyright (C) 2026 initMAX s.r.o.
# Licensed under the GNU Affero General Public License v3.
# See LICENSE for details.
#

"""Bounded task store + the official MCP tasks extension.

MCP 2026-07-28 moved tasks out of the core protocol into the
``io.modelcontextprotocol/tasks`` extension. SDK 2.0 dropped the
experimental ``InMemoryTaskStore`` / ``enable_tasks`` machinery, so this
module now owns the whole feature:

* :class:`BoundedInMemoryTaskStore` - self-contained storage with the
  same guard rails the 1.x wrapper enforced: default TTL (1 h) when the
  client omits one, a 24 h ceiling so a payload cannot be pinned in RAM
  forever, and a soft cap on live tasks with a clear retryable error.
* :class:`ZmcpTasksExtension` - an ``mcp.server.extension.Extension``
  that (a) intercepts ``tools/call`` for task-augmented tools invoked
  with ``task: {...}``, runs the real handler in the background and
  returns ``CreateTaskResult`` immediately, and (b) serves ``tasks/get``
  (poll), ``tasks/result`` (payload) and ``tasks/cancel``. ``tasks/list``
  is gone per the 2026-07-28 redesign.

The periodic sweeper (:func:`run_periodic_cleanup`) is unchanged in
spirit: it forces cleanup during quiet periods that would otherwise not
trigger the lazy sweep.

Tasks are also kept over a restart of the server when the store is given a
:class:`zabbix_mcp.task_files.TaskFiles` (``[server] tasks_over_restart``):
a finished task is there again with its result, for the rest of its
lifetime; one that was running is reported as failed, with a message that
says why. See ``task_files.py`` for what is on disk.
"""

from __future__ import annotations

import logging
import math
import time
import uuid
from concurrent.futures import Future
from dataclasses import dataclass, field
from typing import Any

import anyio

from mcp.types import (
    CallToolResult,
    CancelTaskRequestParams,
    CancelTaskResult,
    CreateTaskResult,
    GetTaskRequestParams,
    GetTaskResult,
    GetTaskPayloadRequestParams,
    Task,
    TaskMetadata,
    TextContent,
)

from zabbix_mcp.task_files import Damaged, TaskFiles, digest_of

logger = logging.getLogger("zabbix_mcp.task_store")

# Defaults, in milliseconds. Overridable from config in the future.
DEFAULT_TTL_MS = 60 * 60 * 1000  # 1 hour
MAX_TTL_MS = 24 * 60 * 60 * 1000  # 24 hours
MAX_LIVE_TASKS = 100
#: One caller holds at most this many of them, so that one caller cannot fill
#: the store for everybody else. Past it, the caller's own oldest finished
#: task makes room for its new one.
MAX_TASKS_PER_CALLER = MAX_LIVE_TASKS // 2
#: The shortest lifetime a task is given. A ttl of 0 (or below) made the task
#: expire as it was created: it then ran without a slot and without a way to
#: cancel it.
MIN_TTL_MS = 1000
#: A finished task is kept at least this long, however short its ttl was and
#: however long the work took: the client has to be able to fetch the result.
RESULT_GRACE_S = 60.0
SWEEP_INTERVAL_S = 300  # 5 minutes
POLL_INTERVAL_MS = 2000  # suggested client poll cadence

#: what the owner of a task reads when the server was restarted under it
INTERRUPTED_MESSAGE = (
    "The server was restarted while this task was running, so the task did not finish and has "
    "no result. Submit the request again.")
#: ... and when the task had finished, but its result is not there any more
RESULT_LOST_MESSAGE = (
    "This task had finished, but its result could not be kept over the restart of the server "
    "(it was too large, or its file could not be read back). Submit the request again.")
#: a status message longer than this is cut in the file (not in memory)
_MAX_MESSAGE_CHARS = 8000
_STATUSES = ("working", "input_required", "completed", "failed", "cancelled")
#: first part of the key of a task of before the restart, until its id is
#: presented again. The id is not on disk, only its digest; a key that is a
#: tuple cannot be what a client sends as a task id.
_RESTORED = "restored"


def _result_limit() -> int:
    """The longest result (as JSON) that is kept on disk: the largest report
    a server may make ([limits].report_pdf_max_mib) in base64, and room for
    what is around it."""
    from zabbix_mcp import reporting
    return reporting.MAX_PDF_BYTES * 4 // 3 + 1024 * 1024


def _error_result(message: str) -> CallToolResult:
    return CallToolResult(content=[TextContent(type="text", text=message)], is_error=True)


class TaskStoreFull(Exception):
    """Raised when ``MAX_LIVE_TASKS`` is exceeded - clients should retry later."""


def _now_iso() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


@dataclass
class _Entry:
    task: Task
    expires_at_monotonic: float
    payload: CallToolResult | None = None
    cancel_scope: anyio.CancelScope | None = field(default=None, repr=False)
    #: who created it (the MCP token or OAuth client), None without authentication
    owner: str | None = None
    created_monotonic: float = field(default_factory=time.monotonic)
    #: when its work ended (completed, failed or cancelled), None while it runs
    finished_monotonic: float | None = None
    #: the same moment as created_monotonic on the wall clock: the only clock
    #: that goes on while the server is down
    created_wall: float = field(default_factory=time.time)
    #: the name of its file (the SHA-256 digest of the task id)
    digest: str = ""
    #: a task of before the restart whose result is read from its file when
    #: it is asked for (payload stays None: a report is not held in memory
    #: for a client that may never come back for it)
    result_on_disk: bool = False


class BoundedInMemoryTaskStore:
    """In-memory task store with TTL bounds and a soft size cap.

    Self-contained since SDK 2.0 removed the experimental upstream
    store. Lazy cleanup on access + the periodic sweeper keep RAM
    bounded; ``create_task`` is serialized so two concurrent calls
    cannot both pass the cap check and overflow by one.

    With *files* every task is also written to disk as it is created and as
    it ends, and :meth:`restore` brings back the tasks of the run before.
    The bounds are the same either way: a task of before the restart has a
    place in the store like any other.
    """

    def __init__(
        self,
        *,
        default_ttl_ms: int = DEFAULT_TTL_MS,
        max_ttl_ms: int = MAX_TTL_MS,
        max_live_tasks: int | None = None,
        max_tasks_per_caller: int | None = None,
        files: TaskFiles | None = None,
    ) -> None:
        self._default_ttl_ms = default_ttl_ms
        self._max_ttl_ms = max_ttl_ms
        # None: the module's MAX_LIVE_TASKS as it is when a task is created.
        # The server builds this store once; a copy taken here would keep the
        # value of the start whatever [limits].tasks_total says later.
        self._own_max_live_tasks = max_live_tasks
        self._max_per_caller = max_tasks_per_caller
        # task id -> task; (_RESTORED, digest) -> a task of before the restart
        # whose id was not presented yet
        self._tasks: dict[Any, _Entry] = {}
        self._create_lock = anyio.Lock()
        self._files = files
        self._result_warned = False

    @property
    def _max_live_tasks(self) -> int:
        return MAX_LIVE_TASKS if self._own_max_live_tasks is None else self._own_max_live_tasks

    # -- storage primitives -------------------------------------------------

    _RUNNING = ("working", "input_required")

    def _cleanup_expired(self) -> None:
        now = time.monotonic()
        for tid, entry in list(self._tasks.items()):
            if entry.expires_at_monotonic > now:
                continue
            if entry.task.status in self._RUNNING:
                # A task that is still running keeps its slot and stays
                # cancellable past a short ttl: the work goes on whether the
                # entry is there or not. Past the longest lifetime a task can
                # have it is stopped and dropped.
                if now - entry.created_monotonic < self._max_ttl_ms / 1000.0:
                    continue
                if entry.cancel_scope is not None:
                    entry.cancel_scope.cancel()
            self._drop(tid)

    def _drop(self, key: Any) -> None:
        """Take the task out of the store, and its file off the disk."""
        entry = self._tasks.pop(key, None)
        if entry is not None and self._files is not None and entry.digest:
            self._files.delete(entry.digest)

    # -- over a restart ----------------------------------------------------

    def _save(self, entry: _Entry) -> Future[None] | None:
        """Hand the task as it is now to the writer of the files."""
        if self._files is None or not entry.digest:
            return None
        now_wall, now = time.time(), time.monotonic()
        task = entry.task
        message = task.status_message
        head = {
            "o": entry.owner,
            "st": task.status,
            "m": message[:_MAX_MESSAGE_CHARS] if isinstance(message, str) else None,
            "c": task.created_at,
            "u": task.last_updated_at,
            "ttl": task.ttl,
            "p": task.poll_interval,
            "cw": entry.created_wall,
            # the wall clock: the time the server is down counts
            "ew": now_wall + (entry.expires_at_monotonic - now),
            "fw": None if entry.finished_monotonic is None else now_wall - (now - entry.finished_monotonic),
        }
        payload = entry.payload
        limit = _result_limit()

        def result() -> bytes | None:
            if payload is None:
                return None
            data = payload.model_dump_json(by_alias=True, exclude_none=True).encode("utf-8")
            if len(data) > limit:
                logger.warning(
                    "Tasks: the result of a task is %d MiB, more than is kept on disk; the task is "
                    "reported as failed after a restart.", len(data) // (1024 * 1024))
                return None
            return data

        return self._files.write(entry.digest, head, result)

    def restore(self) -> int:
        """Bring back the tasks of the run before; how many there are.

        Called once, when the server starts. A finished task is there again
        for the rest of its lifetime. One that was running is reported as
        failed: its work ended with the process.
        """
        if self._files is None:
            return 0
        heads, damaged, reason = self._files.load()
        now_wall, now = time.time(), time.monotonic()
        entries: list[tuple[_Entry, bool]] = []
        for digest, head in heads.items():
            try:
                restored = self._entry_of(digest, head, now_wall, now)
            except (Damaged, ValueError, TypeError) as exc:
                damaged += 1
                reason = reason or str(exc)
                restored = None
            if restored is None:
                self._files.delete(digest)      # expired while the server was down, or not usable
            else:
                entries.append(restored)

        if damaged:
            logger.warning(
                "Tasks: %d file(s) in %s were not what this server wrote (the first: %s). They were "
                "deleted; those tasks are unknown after this start.", damaged, self._files.directory, reason)

        # The bounds of the store hold for what comes back too (they may have
        # been lowered for this start): the newest tasks are kept.
        entries.sort(key=lambda pair: pair[0].created_wall, reverse=True)
        per_caller = MAX_TASKS_PER_CALLER if self._max_per_caller is None else self._max_per_caller
        shares: dict[str | None, int] = {}
        interrupted = 0
        for entry, changed in entries:
            held = shares.get(entry.owner, 0)
            if len(self._tasks) >= self._max_live_tasks or (
                    0 < per_caller < self._max_live_tasks and held >= per_caller):
                self._files.delete(entry.digest)
                continue
            shares[entry.owner] = held + 1
            self._tasks[(_RESTORED, entry.digest)] = entry
            if changed:
                self._save(entry)               # it is failed on disk too, and stays so
                if entry.task.status_message == INTERRUPTED_MESSAGE:
                    interrupted += 1
        if self._tasks:
            logger.info(
                "Tasks: %d task(s) kept over the restart; %d of them were running and are reported "
                "as failed.", len(self._tasks), interrupted)
        return len(self._tasks)

    def _entry_of(self, digest: str, head: dict[str, Any], now_wall: float, now: float) -> tuple[_Entry, bool] | None:
        """(the task of *head*, whether it is not what the file says any
        more), None when it expired. Raises when *head* is not a task."""

        def number(key: str, *, none: bool = False) -> float | None:
            value = head.get(key)
            if value is None and none:
                return None
            if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value):
                raise Damaged(f"its {key!r} is not a time")
            return float(value)

        def text(key: str, limit: int, *, none: bool = False) -> str | None:
            value = head.get(key)
            if value is None and none:
                return None
            if not isinstance(value, str) or len(value) > limit:
                raise Damaged(f"its {key!r} is not a text of at most {limit} characters")
            return value

        def whole(key: str) -> int | None:
            value = head.get(key)
            if value is None:
                return None
            if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= 2**53:
                raise Damaged(f"its {key!r} is not a number")
            return value

        status = head.get("st")
        if status not in _STATUSES:
            raise Damaged("its status is not one a task can have")
        has_result = head.get("r")
        if not isinstance(has_result, bool):
            raise Damaged("it does not say whether it has a result")
        owner = text("o", 1024, none=True)
        message = text("m", _MAX_MESSAGE_CHARS, none=True)
        created_wall = number("cw")
        expires_wall = number("ew")
        finished_wall = number("fw", none=True)
        ceiling = self._max_ttl_ms / 1000.0

        # A clock that was set back while the server was down gives no task
        # a longer life than a task can have, and none an age below zero.
        age = max(0.0, now_wall - created_wall)
        remaining = min(expires_wall - now_wall, ceiling)
        running = status in self._RUNNING
        if remaining <= 0 and (not running or age >= ceiling):
            return None                         # what _cleanup_expired would have dropped

        task = Task(
            task_id=_RESTORED,                  # the real id is set when a client presents it
            status=status,
            status_message=message,
            created_at=text("c", 64),
            last_updated_at=text("u", 64),
            ttl=whole("ttl"),
            poll_interval=whole("p"),
        )
        entry = _Entry(
            task=task,
            expires_at_monotonic=now + max(remaining, 0.0),
            owner=owner,
            created_monotonic=now - age,
            created_wall=created_wall,
            digest=digest,
        )
        if running:
            entry.payload = _error_result(INTERRUPTED_MESSAGE)
            self._touch(entry, "failed", INTERRUPTED_MESSAGE)
            self._finished(entry)
            return entry, True
        entry.finished_monotonic = now - (age if finished_wall is None else max(0.0, now_wall - finished_wall))
        if status == "completed" and not has_result:
            entry.payload = _error_result(RESULT_LOST_MESSAGE)
            self._touch(entry, "failed", RESULT_LOST_MESSAGE)
            return entry, True
        if status == "failed" and not has_result:
            entry.payload = _error_result(message or "Task failed.")
        entry.result_on_disk = has_result
        return entry, False

    async def result_of(self, entry: _Entry) -> CallToolResult | None:
        """The result of *entry*, None while it has none. That of a task of
        before the restart is read from its file, off the event loop."""
        if entry.payload is not None or not entry.result_on_disk or self._files is None:
            return entry.payload
        files, digest, limit = self._files, entry.digest, _result_limit()

        def read() -> CallToolResult | None:
            raw = files.read_result(digest, limit)
            if raw is None:
                return None
            try:
                return CallToolResult.model_validate_json(raw)
            except ValueError:
                return None

        payload = await anyio.to_thread.run_sync(read)
        if payload is not None:
            return payload
        if entry.payload is None:               # (not set by a call that was here first)
            if not self._result_warned:
                self._result_warned = True
                logger.warning(
                    "Tasks: the result of a task of before the restart could not be read back from "
                    "%s; the task is reported as failed.", files.directory)
            entry.result_on_disk = False
            entry.payload = _error_result(RESULT_LOST_MESSAGE)
            self._touch(entry, "failed", RESULT_LOST_MESSAGE)
            self._save(entry)
        return entry.payload

    def flush(self, timeout: float | None = 5.0) -> bool:
        """Wait (at most *timeout* seconds) until what changed is on disk."""
        return True if self._files is None else self._files.flush(timeout)

    def close(self, timeout: float | None = 5.0) -> None:
        """The server stops: the last changes go to disk."""
        if self._files is not None:
            self._files.close(timeout)

    def _finished(self, entry: _Entry) -> None:
        """The work of *entry* ended: its result stays fetchable for a while."""
        entry.expires_at_monotonic = max(entry.expires_at_monotonic, time.monotonic() + RESULT_GRACE_S)
        if entry.finished_monotonic is None:
            entry.finished_monotonic = time.monotonic()

    async def create_task(self, metadata: TaskMetadata, task_id: str | None = None,
                          owner: str | None = None) -> Task:
        ttl = metadata.ttl
        if ttl is None:
            ttl = self._default_ttl_ms
        elif ttl > self._max_ttl_ms:
            logger.warning(
                "Client requested TTL %d ms (>%d max), capping", ttl, self._max_ttl_ms,
            )
            ttl = self._max_ttl_ms
        elif ttl < MIN_TTL_MS:
            ttl = MIN_TTL_MS

        async with self._create_lock:
            self._cleanup_expired()
            per_caller = MAX_TASKS_PER_CALLER if self._max_per_caller is None else self._max_per_caller
            own = [(tid, e) for tid, e in self._tasks.items() if e.owner == owner]
            # (a store smaller than the share of one caller has only its total)
            if 0 < per_caller < self._max_live_tasks and len(own) >= per_caller:
                done = [(tid, e) for tid, e in own if e.task.status not in self._RUNNING]
                if not done:
                    raise TaskStoreFull(
                        f"{len(own)} tasks of this caller are still running (at most {per_caller} "
                        f"at a time). Wait for some to complete and retry."
                    )
                oldest = min(done, key=lambda pair: pair[1].created_monotonic)[0]
                self._drop(oldest)
            if len(self._tasks) >= self._max_live_tasks:
                # A task whose work ended more than RESULT_GRACE_S ago makes
                # room, whoever owns it: kept for the lifetime its caller asked
                # for (up to 24 h), the finished tasks of two callers held
                # every place and nobody else could start one.
                now = time.monotonic()
                fetched = [(tid, e) for tid, e in self._tasks.items()
                           if e.finished_monotonic is not None and now - e.finished_monotonic >= RESULT_GRACE_S]
                if fetched:
                    self._drop(min(fetched, key=lambda pair: pair[1].finished_monotonic)[0])
            if len(self._tasks) >= self._max_live_tasks:
                raise TaskStoreFull(
                    f"Task store is full ({self._max_live_tasks} live tasks). "
                    f"Wait for some to complete or expire and retry."
                )
            now_iso = _now_iso()
            task = Task(
                task_id=task_id or uuid.uuid4().hex,
                status="working",
                created_at=now_iso,
                last_updated_at=now_iso,
                ttl=ttl,
                poll_interval=POLL_INTERVAL_MS,
            )
            entry = _Entry(
                task=task,
                expires_at_monotonic=time.monotonic() + ttl / 1000.0,
                owner=owner,
            )
            self._tasks[task.task_id] = entry
            if self._files is not None:
                entry.digest = digest_of(task.task_id)
                written = self._save(entry)
                if written is not None:
                    # On disk before the caller learns the id: a task that is
                    # known to a client is known after a restart, as failed
                    # if the restart came before it ended.
                    try:
                        await anyio.to_thread.run_sync(written.result)
                    except BaseException:
                        # The request was cancelled while the file was written:
                        # nobody learns this id and no work starts for it. Left
                        # in, it stayed "working" and held a place of its caller
                        # until the longest lifetime had passed.
                        self._drop(task.task_id)
                        raise
            return task

    def get_entry(self, task_id: str) -> _Entry | None:
        self._cleanup_expired()
        entry = self._tasks.get(task_id) if isinstance(task_id, str) else None
        if entry is None and self._files is not None and isinstance(task_id, str):
            # a task of before the restart is found by the digest of its id
            entry = self._tasks.pop((_RESTORED, digest_of(task_id)), None)
            if entry is not None:
                entry.task = entry.task.model_copy(update={"task_id": task_id})
                self._tasks[task_id] = entry
        return entry

    def _touch(self, entry: _Entry, status: str, message: str | None = None) -> None:
        entry.task = entry.task.model_copy(update={
            "status": status,
            "status_message": message,
            "last_updated_at": _now_iso(),
        })

    def complete(self, task_id: str, payload: CallToolResult) -> None:
        entry = self._tasks.get(task_id)
        if entry is None:
            return
        entry.payload = payload
        self._touch(entry, "completed")
        self._finished(entry)
        self._save(entry)

    def fail(self, task_id: str, message: str) -> None:
        entry = self._tasks.get(task_id)
        if entry is None:
            return
        entry.payload = _error_result(message)
        self._touch(entry, "failed", message)
        self._finished(entry)
        self._save(entry)

    def cancel(self, task_id: str) -> bool:
        entry = self._tasks.get(task_id)
        if entry is None or entry.task.status not in ("working", "input_required"):
            return False
        if entry.cancel_scope is not None:
            entry.cancel_scope.cancel()
        self._touch(entry, "cancelled")
        self._finished(entry)
        self._save(entry)
        return True


class ZmcpTasksExtension:
    """``io.modelcontextprotocol/tasks`` extension for SDK 2.0.

    Built lazily (see :func:`build_tasks_extension`) so importing this
    module does not require the extension framework at import time.
    """


def build_tasks_extension(store: BoundedInMemoryTaskStore, task_augmented_tools: set[str]):
    """Return an ``Extension`` instance serving the tasks methods.

    ``task_augmented_tools`` limits which tools may be invoked in task
    mode (currently ``report_generate``); a task request on any other
    tool falls through to the normal synchronous path, mirroring the
    1.x behaviour where only advertised tools carried
    ``execution.taskSupport``.
    """
    from mcp.server.extension import Extension, MethodBinding

    class _TasksExtension(Extension):
        identifier = "io.modelcontextprotocol/tasks"

        async def intercept_tool_call(self, params, ctx, call_next):
            if params.task is None or params.name not in task_augmented_tools:
                return await call_next(ctx)

            metadata = params.task if isinstance(params.task, TaskMetadata) else TaskMetadata(
                ttl=getattr(params.task, "ttl", None))
            from zabbix_mcp.client import _calling_client
            try:
                task = await store.create_task(metadata, owner=_calling_client())
            except TaskStoreFull as exc:
                return CallToolResult(
                    content=[TextContent(type="text", text=str(exc))], is_error=True)

            entry = store.get_entry(task.task_id)
            if entry is None:
                # no slot and no way to cancel it: such a task is not started
                return CallToolResult(
                    content=[TextContent(type="text", text="The task could not be stored. Try again.")],
                    is_error=True)

            async def _run_in_background() -> None:
                with anyio.CancelScope() as scope:
                    if entry is not None:
                        entry.cancel_scope = scope
                    try:
                        result = await call_next(ctx)
                        if isinstance(result, CallToolResult):
                            store.complete(task.task_id, result)
                        else:
                            store.complete(task.task_id, CallToolResult(
                                content=[TextContent(type="text", text=str(result))]))
                    except Exception as exc:  # noqa: BLE001 - task boundary
                        logger.exception("Task %s failed", task.task_id)
                        store.fail(task.task_id, f"Task failed: {exc}")

            import asyncio
            asyncio.get_running_loop().create_task(_run_in_background())
            # The 2026-07-28 wire surface for tools/call admits only
            # CallToolResult | InputRequiredResult - extension data rides
            # in _meta under the extension identifier. Returning the
            # legacy top-level CreateTaskResult fails serialization.
            return CallToolResult(
                content=[TextContent(
                    type="text",
                    text=(
                        f"Task {task.task_id} accepted. Poll tasks/get with "
                        f"taskId={task.task_id} until status=completed, then "
                        f"fetch the payload via tasks/result."
                    ),
                )],
                meta={
                    "io.modelcontextprotocol/tasks": CreateTaskResult(
                        task=task
                    ).model_dump(by_alias=True, exclude_none=True)["task"],
                },
            )

        def methods(self):
            def _own(task_id: str):
                """The task, for the caller that created it. To anybody else
                it is a task that does not exist: a result can be a whole
                report, and after a restart the id is all that is asked for."""
                from zabbix_mcp.client import _calling_client
                entry = store.get_entry(task_id)
                if entry is None or entry.owner != _calling_client():
                    return None
                return entry

            async def _get(ctx, params: GetTaskRequestParams):
                entry = _own(params.task_id)
                if entry is None:
                    raise ValueError(f"Unknown or expired task: {params.task_id}")
                t = entry.task
                return GetTaskResult(
                    task_id=t.task_id, status=t.status,
                    status_message=t.status_message, created_at=t.created_at,
                    last_updated_at=t.last_updated_at, ttl=t.ttl,
                    poll_interval=t.poll_interval,
                )

            async def _result(ctx, params: GetTaskPayloadRequestParams):
                entry = _own(params.task_id)
                if entry is None:
                    raise ValueError(f"Unknown or expired task: {params.task_id}")
                payload = await store.result_of(entry)
                if payload is None:
                    raise ValueError(
                        f"Task {params.task_id} is still {entry.task.status}; "
                        f"poll tasks/get until it completes")
                return payload

            async def _cancel(ctx, params: CancelTaskRequestParams):
                if _own(params.task_id) is None or not store.cancel(params.task_id):
                    raise ValueError(
                        f"Task {params.task_id} cannot be cancelled "
                        f"(unknown, expired, or already finished)")
                t = store.get_entry(params.task_id).task
                return CancelTaskResult(
                    task_id=t.task_id, status=t.status,
                    status_message=t.status_message, created_at=t.created_at,
                    last_updated_at=t.last_updated_at, ttl=t.ttl,
                    poll_interval=t.poll_interval,
                )

            return (
                MethodBinding(method="tasks/get", params_type=GetTaskRequestParams, handler=_get),
                MethodBinding(method="tasks/result", params_type=GetTaskPayloadRequestParams, handler=_result),
                MethodBinding(method="tasks/cancel", params_type=CancelTaskRequestParams, handler=_cancel),
            )

    return _TasksExtension()


async def run_periodic_cleanup(store: BoundedInMemoryTaskStore, interval_s: float = SWEEP_INTERVAL_S) -> None:
    """Sweep expired tasks at *interval_s* cadence.

    Lazy cleanup is fine when traffic is steady but a long quiet
    period can leave a finished report's payload in RAM well past its
    TTL. Spawn this as a background task on the same task group that
    runs the MCP server.
    """
    while True:
        try:
            await anyio.sleep(interval_s)
            before = len(store._tasks)
            store._cleanup_expired()
            removed = before - len(store._tasks)
            if removed:
                logger.info("Periodic cleanup removed %d expired task(s)", removed)
        except Exception:
            logger.exception("Periodic task cleanup raised; continuing")
