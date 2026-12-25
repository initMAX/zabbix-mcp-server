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

"""What the server writes when it stops, and the restart asked for in the portal.

A stop by signal (``systemctl stop``, ``docker stop``) goes through uvicorn:
no new requests, the running ones get a while to finish, then the usage
counters, the token activity and the telemetry are written. The Restart
button of the portal used to end the process on the spot: up to 30 seconds
of counters were lost and every running call was cut.

The button now takes the same road, within a bound, and still ends with
exit status 1 (see ``admin/views/servers.py`` for why that status):

1. the listeners are told to stop, as a signal tells them;
2. the main thread finishes its orderly stop and reports it here
   (:func:`stop_finished`), which ends the process;
3. if that takes longer than ``DRAIN_SECONDS`` (a call that does not end),
   what is registered with :func:`on_stop` is written from here, for at most
   ``FLUSH_SECONDS``, and the process ends all the same.

Whatever keeps state that a stop has to write registers it with
:func:`on_stop`; the orderly stop in ``server.py`` writes the same things.
"""

from __future__ import annotations

import logging
import os
import threading
import time
from collections.abc import Callable
from typing import Any

logger = logging.getLogger("zabbix_mcp.stopping")

#: exit status of a restart from the portal (a failure to systemd, so that
#: units with Restart=on-failure start the server again)
RESTART_EXIT_CODE = 1
#: the answer to the request that asked for the restart goes out first
ANSWER_SECONDS = 1.0
#: how long running calls and the orderly stop get before the process ends anyway
DRAIN_SECONDS = 5.0
#: how long the writes get when the orderly stop did not finish
FLUSH_SECONDS = 3.0

_lock = threading.Lock()
_hooks: list[tuple[str, Callable[[], Any]]] = []
_drain: Callable[[], Any] | None = None
_restart = threading.Event()
_finished = threading.Event()


def on_stop(name: str, hook: Callable[[], Any]) -> None:
    """Register *hook*: it writes what would be lost when the process ends.
    It may be called more than once and from any thread."""
    with _lock:
        _hooks[:] = [(n, h) for n, h in _hooks if n != name]
        _hooks.append((name, hook))


def on_drain(drain: Callable[[], Any] | None) -> None:
    """Register how the listeners are told to stop (``server.py``)."""
    global _drain
    _drain = drain


def run_hooks() -> None:
    """Call every registered hook. One that fails is logged and the rest
    still run: a statistic that cannot be written must not cost the others."""
    with _lock:
        hooks = list(_hooks)
    for name, hook in hooks:
        try:
            hook()
        except Exception:  # noqa: BLE001
            logger.exception("Stopping: %s was not written", name)


def restarting() -> bool:
    """True from the moment a restart was asked for in the portal."""
    return _restart.is_set()


def stop_finished(_exit: Callable[[int], Any] = os._exit) -> None:
    """The orderly stop of the main thread is done. After a restart from the
    portal this ends the process with the status that brings it back: a
    return from ``main`` would be status 0, which systemd takes for a wanted
    stop."""
    _finished.set()
    if _restart.is_set():
        logger.info("Restart: stopped in order; exiting so that the service manager starts the server again")
        _exit(RESTART_EXIT_CODE)


def restart(*, answer: float = ANSWER_SECONDS, drain: float = DRAIN_SECONDS, flush: float = FLUSH_SECONDS,
            _exit: Callable[[int], Any] = os._exit) -> None:
    """End the process for a restart; blocks until it has (call it in a
    thread). Never takes longer than *answer* + *drain* + *flush*."""
    _restart.set()
    time.sleep(answer)
    stop_listeners = _drain
    if stop_listeners is not None:
        try:
            stop_listeners()
            # stop_finished() ends the process from the main thread in this time
            _finished.wait(drain)
        except Exception:  # noqa: BLE001 - the restart happens whatever fails on the way
            logger.exception("Restart: the listeners could not be told to stop")
    if _finished.is_set():
        # the main thread is ending the process this very moment
        time.sleep(0.5)
    else:
        if stop_listeners is not None:
            logger.warning("Restart: the server did not stop in order within %.0f s (a call is still "
                           "running); writing the counters and exiting", drain)
        # in a thread of its own: a write that hangs (a dead network file
        # system) must not keep the button from restarting
        writer = threading.Thread(target=run_hooks, name="zabbix-mcp-restart-flush", daemon=True)
        writer.start()
        writer.join(flush)
        if writer.is_alive():
            logger.warning("Restart: the counters were not written within %.0f s; exiting without them", flush)
    _exit(RESTART_EXIT_CODE)


def _reset() -> None:
    """For tests: forget everything registered."""
    global _drain
    with _lock:
        _hooks.clear()
    _drain = None
    _restart.clear()
    _finished.clear()
