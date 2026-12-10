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

"""SIGHUP from the first moment of the process.

``systemctl reload`` sends SIGHUP, and a process without a handler is ended
by it. The server can only reload once it is up, but the signal may come
while it starts (a reload right after a restart, a certbot hook). So the
signal is caught as early as the program runs and remembered; the server
picks it up when it is ready (``ready``).

Standard library only: this is imported before anything else.
"""

from __future__ import annotations

import signal
import threading
from typing import Callable

_state: dict = {"target": None, "pending": False, "held": False}


def _on_hup(signum, frame) -> None:
    target = _state["target"]
    if target is None:
        _state["pending"] = True
        return
    threading.Thread(target=target, name="zabbix-mcp-reload", daemon=True).start()


def hold() -> None:
    """Catch SIGHUP from now on. No-op where there is none (Windows) or
    outside the main thread."""
    if _state["held"] or not hasattr(signal, "SIGHUP"):
        return
    try:
        signal.signal(signal.SIGHUP, _on_hup)
        _state["held"] = True
    except ValueError:
        pass  # not the main thread: a handler cannot be set from here


def ready(target: Callable[[], None]) -> None:
    """The server can reload now: *target* runs for every SIGHUP, and once
    at once when one came while the server was starting."""
    hold()
    _state["target"] = target
    if _state["pending"]:
        _state["pending"] = False
        threading.Thread(target=target, name="zabbix-mcp-reload", daemon=True).start()


def release() -> None:
    """Give SIGHUP back its usual meaning (stdio: the terminal went away)."""
    if _state["held"] and hasattr(signal, "SIGHUP"):
        try:
            signal.signal(signal.SIGHUP, signal.SIG_DFL)
        except ValueError:
            pass  # not the main thread: there is no handler of ours to give back
    _state.update(target=None, pending=False, held=False)
