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
import time
from pathlib import Path

AUDIT_LOG_PATH = Path("/var/log/zabbix-mcp/audit.log")

MAX_AUDIT_SIZE = 50 * 1024 * 1024  # 50 MB

_DEFAULT_AUDIT_LOG_PATH = AUDIT_LOG_PATH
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
    try:
        AUDIT_LOG_PATH.parent.mkdir(parents=True, exist_ok=True)
        # Rotate if audit log exceeds size limit
        if AUDIT_LOG_PATH.exists() and AUDIT_LOG_PATH.stat().st_size > MAX_AUDIT_SIZE:
            try:
                _rotate_audit_log(AUDIT_LOG_PATH)
            except OSError:
                pass  # rotation failed: the entry is still appended to the file as it is
        with open(AUDIT_LOG_PATH, "a", encoding="utf-8") as f:
            f.write(json.dumps(entry) + "\n")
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
