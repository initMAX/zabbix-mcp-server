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

"""Audit log writer — appends JSON entries to the audit log file."""

import json
import os
import threading
import time
from pathlib import Path

AUDIT_LOG_PATH = Path("/var/log/zabbix-mcp/audit.log")

MAX_AUDIT_SIZE = 50 * 1024 * 1024  # 50 MB

# One entry is bounded: the log is kept by total size (three files of 50 MB),
# so a caller who can put a text of megabytes into a row would push the
# entries about everybody else out of it, with rows the Audit Log page skips.
#: characters of one text in an entry; a longer one is cut
MAX_AUDIT_TEXT_CHARS = 4096
#: characters of the whole entry; a larger one is written without its details
MAX_AUDIT_ENTRY_CHARS = 64 * 1024
#: characters one text takes in the file. JSON writes a character outside
#: ASCII as \uXXXX (six characters, twelve for one outside the basic plane),
#: so 4096 characters of a text could be 49 KB of the file.
MAX_AUDIT_TEXT_ENCODED_CHARS = 2 * MAX_AUDIT_TEXT_CHARS

# Rows that are written for a request nobody signed in for: a failed sign-in
# at either door, a client that registers itself. Whoever can reach the port
# can cause them, as many as the address limits let through, and the log is
# kept by size: such rows pushed the sign-ins, grants, token changes and tool
# calls of everybody else out of the three files. They are kept short, and
# they have a budget of their own, per address and for all addresses
# together; past it they are counted, not written.
BEFORE_LOGIN_ACTIONS = frozenset({
    "login_failure", "oauth.login_failed", "oauth.client_register", "oauth.client_unused_removed",
})
#: characters of one text, in the entry and in the file, of such a row
MAX_BEFORE_LOGIN_TEXT_CHARS = 256
MAX_BEFORE_LOGIN_TEXT_ENCODED_CHARS = 512
#: characters of the whole row; a larger one is written without its details
MAX_BEFORE_LOGIN_ENTRY_CHARS = 2048
#: rows of this kind written within an hour for one address ([limits].audit_rows_before_login_per_address_per_hour)
BEFORE_LOGIN_ROWS_PER_SOURCE = 300
#: and for all addresses together ([limits].audit_rows_before_login_per_hour)
BEFORE_LOGIN_ROWS_TOTAL = 3000
BEFORE_LOGIN_WINDOW_SECONDS = 3600.0

_DEFAULT_AUDIT_LOG_PATH = AUDIT_LOG_PATH
# The MCP endpoint and the portal write from two threads. Without a lock both
# could find the file over its size at the same moment and both rotate: the
# second rotation deleted the generation the first had just put aside.
_WRITE_LOCK = threading.Lock()
#: the text of the last write failure that was logged (None after a write that worked)
_WRITE_FAILURE_LOGGED: str | None = None


def configure(log_file: str | None = None) -> Path:
    """Decide once, at start, where the audit log lives; returns the path.

    ``/var/log/zabbix-mcp/audit.log`` as always when that directory can be
    written (the system install and the Docker image). Where it cannot (the
    user-mode install, a server started by hand) the log goes next to
    ``[server].log_file`` when one is set. It used to be the fixed path only:
    there every write failed with a warning and the Audit Log page stayed
    empty for good. ``ZABBIX_MCP_AUDIT_LOG`` names the file outright.
    """
    global AUDIT_LOG_PATH
    override = os.environ.get("ZABBIX_MCP_AUDIT_LOG", "").strip()
    if override:
        AUDIT_LOG_PATH = Path(override)
        return AUDIT_LOG_PATH
    default = _DEFAULT_AUDIT_LOG_PATH
    parent = default.parent
    try:
        usable = os.access(parent, os.W_OK) if parent.exists() else os.access(parent.parent, os.W_OK)
    except OSError:
        usable = False
    if not usable and log_file:
        AUDIT_LOG_PATH = Path(os.path.abspath(log_file)).parent / "audit.log"
    else:
        AUDIT_LOG_PATH = default
    return AUDIT_LOG_PATH


def _rotate_audit_log(path: Path) -> None:
    """Simple audit log rotation."""
    backup = str(path) + ".1"
    old_backup = str(path) + ".2"
    if os.path.exists(old_backup):
        os.unlink(old_backup)
    if os.path.exists(backup):
        os.rename(backup, old_backup)
    os.rename(str(path), backup)


def _encoded_chars(text: str) -> int:
    """How many characters *text* takes in a line of the file."""
    return len(json.dumps(text)) - 2


def _bounded(value, depth: int = 0, chars: int | None = None, encoded: int | None = None):
    """*value* with every text in it cut to ``MAX_AUDIT_TEXT_CHARS``, and to
    ``MAX_AUDIT_TEXT_ENCODED_CHARS`` as it is written to the file."""
    chars = MAX_AUDIT_TEXT_CHARS if chars is None else chars
    encoded = MAX_AUDIT_TEXT_ENCODED_CHARS if encoded is None else encoded
    if isinstance(value, str):
        if len(value) <= chars and _encoded_chars(value) <= encoded:
            return value
        kept = value[:chars]
        if _encoded_chars(kept) > encoded:
            # the longest start that fits: a text of characters that are
            # written as escapes is cut by what it takes in the file
            low, high = 0, len(kept)
            while low < high:
                middle = (low + high + 1) // 2
                if _encoded_chars(kept[:middle]) <= encoded:
                    low = middle
                else:
                    high = middle - 1
            kept = kept[:low]
        return kept + f"... ({len(value)} characters, cut)"
    if depth >= 8:
        return value
    if isinstance(value, dict):
        return {_bounded(key, depth + 1, chars, encoded): _bounded(item, depth + 1, chars, encoded)
                for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_bounded(item, depth + 1, chars, encoded) for item in value]
    return value


def _entry_line(entry: dict, before_login: bool = False) -> str:
    """The JSON line of *entry*, never longer than ``MAX_AUDIT_ENTRY_CHARS``
    (``MAX_BEFORE_LOGIN_ENTRY_CHARS`` for a row written before a login)."""
    if before_login:
        entry = {key: _bounded(value, 0, MAX_BEFORE_LOGIN_TEXT_CHARS, MAX_BEFORE_LOGIN_TEXT_ENCODED_CHARS)
                 for key, value in entry.items()}
        limit = MAX_BEFORE_LOGIN_ENTRY_CHARS
    else:
        entry = {key: _bounded(value) for key, value in entry.items()}
        limit = MAX_AUDIT_ENTRY_CHARS
    line = json.dumps(entry)
    if len(line) > limit:
        # many values, each short enough: who did what stays, the details go
        entry["details"] = {"truncated": True, "entry_chars": len(line)}
        line = json.dumps(entry)
    return line


def _source_of(ip: str) -> str:
    """What counts as one address for the budget: an IPv4 address, or the /64
    of an IPv6 one (a host has all of that network to send from)."""
    text = str(ip or "")[:64]
    try:
        import ipaddress
        address = ipaddress.ip_address(text.split("%", 1)[0])
    except ValueError:
        return text
    if address.version == 6:
        if address.ipv4_mapped is not None:
            return str(address.ipv4_mapped)
        return str(ipaddress.ip_network(f"{address}/64", strict=False))
    return str(address)


class _BeforeLoginBudget:
    """How many rows written before a login the log still takes this hour.

    The pattern of the budget for refused tool calls (``_RefusedRowBudget`` in
    ``server.py``), with a bound for all addresses together beside the one per
    address: the addresses a flood comes from are not bounded.
    """

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._path: str | None = None
        self._window_start = 0.0
        self._written = 0
        self._left_out = 0
        self._carried = 0
        self._per_source: dict[str, int] = {}
        self._said = False

    def take(self, source: str, path: str, now: float | None = None) -> tuple[bool, int, str]:
        """(write this row, rows left out since the last one that was written
        in an hour before this one, what to say in the server log or "")."""
        now = time.monotonic() if now is None else now
        with self._lock:
            if path != self._path:
                # another file (the path is decided at start): its own count
                self._path, self._window_start = path, now
                self._written = self._left_out = self._carried = 0
                self._per_source, self._said = {}, False
            elif now - self._window_start >= BEFORE_LOGIN_WINDOW_SECONDS:
                self._window_start = now
                self._carried += self._left_out
                self._written = self._left_out = 0
                self._per_source, self._said = {}, False
            said = ""
            if self._written >= BEFORE_LOGIN_ROWS_TOTAL:
                reason = (f"{BEFORE_LOGIN_ROWS_TOTAL} rows within an hour from all addresses together "
                          "([limits].audit_rows_before_login_per_hour)")
            elif self._per_source.get(source, 0) >= BEFORE_LOGIN_ROWS_PER_SOURCE:
                reason = (f"{BEFORE_LOGIN_ROWS_PER_SOURCE} rows within an hour from one address "
                          "([limits].audit_rows_before_login_per_address_per_hour)")
            else:
                self._written += 1
                self._per_source[source] = self._per_source.get(source, 0) + 1
                carried, self._carried = self._carried, 0
                return True, carried, ""
            self._left_out += 1
            if not self._said:
                self._said = True
                said = reason
            return False, 0, said


_before_login_budget = _BeforeLoginBudget()
#: Client registrations have a count of their own: a flood of them from many
#: addresses must not use up what failed sign-ins may write, or an attack on
#: a password made at the same time would leave no row.
_registration_budget = _BeforeLoginBudget()


def write_audit(
    action: str,
    user: str = "",
    target_type: str = "",
    target_id: str = "",
    details: dict | None = None,
    ip: str = "",
) -> None:
    """Append a single audit entry as a JSON line."""
    # at the top of the function: Python 3.10 and 3.11 refuse a "global"
    # that comes after the name is assigned further down
    global _WRITE_FAILURE_LOGGED
    entry = {
        "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
        "action": action,
        "user": user,
        "target_type": target_type,
        "target_id": target_id,
        "details": details or {},
        "ip": ip,
    }
    before_login = action in BEFORE_LOGIN_ACTIONS
    if before_login:
        budget = _registration_budget if action == "oauth.client_register" else _before_login_budget
        written, left_out, said = budget.take(_source_of(ip), str(AUDIT_LOG_PATH))
        if said:
            import logging
            logging.getLogger("zabbix_mcp.admin").warning(
                "Audit log: %s (requests before a login) reached %s. "
                "Further ones are counted, not written, until the hour is over, so that they do not push "
                "the rows of signed-in actions out of the log.",
                "client registrations" if budget is _registration_budget else "failed sign-ins", said)
        if not written:
            return
        if left_out:
            entry["details"] = {**entry["details"], "rows_before_login_not_written": left_out}
    try:
        line = _entry_line(entry, before_login)
        AUDIT_LOG_PATH.parent.mkdir(parents=True, exist_ok=True)
        # the size check, the rotation and the append as one step (see _WRITE_LOCK)
        with _WRITE_LOCK:
            # Rotate if audit log exceeds size limit
            if AUDIT_LOG_PATH.exists() and AUDIT_LOG_PATH.stat().st_size > MAX_AUDIT_SIZE:
                try:
                    _rotate_audit_log(AUDIT_LOG_PATH)
                except OSError:
                    pass  # rotation failed: the entry is still appended to the file as it is
            with open(AUDIT_LOG_PATH, "a", encoding="utf-8") as f:
                f.write(line + "\n")
    except Exception as e:
        import logging
        # once per reason: with tool calls in the audit log an unwritable
        # path would otherwise log this on every call
        if _WRITE_FAILURE_LOGGED != str(e):
            _WRITE_FAILURE_LOGGED = str(e)
            logging.getLogger("zabbix_mcp.admin").warning(
                "Failed to write audit log: %s (reported once; audit entries are being lost until this is fixed)", e)
    else:
        _WRITE_FAILURE_LOGGED = None
