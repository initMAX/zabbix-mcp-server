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

"""Atomic config.toml write-back with comment preservation."""

import os
import signal
import tempfile
import threading
import logging
from pathlib import Path

logger = logging.getLogger("zabbix_mcp.admin")

_config_lock = threading.RLock()

try:
    import tomlkit
    TOMLKIT_AVAILABLE = True
except ImportError:
    TOMLKIT_AVAILABLE = False


def _require_tomlkit() -> None:
    """Raise ImportError if tomlkit is not available."""
    if not TOMLKIT_AVAILABLE:
        raise ImportError(
            "tomlkit is required for config write-back. "
            "Install it with: pip install tomlkit"
        )


def _validate_config_path(config_path: Path) -> Path:
    """Validate that config_path resolves to a real file (no symlink escapes)."""
    resolved = config_path.resolve()
    if not resolved.is_file():
        raise FileNotFoundError(f"Config file not found: {resolved}")
    return resolved


def config_problem(text: str) -> str | None:
    """Why the server would not start from this config.toml text, or None.

    The portal wrote whatever a form held, and "Restart now" then ended the
    process that serves the portal too: a typo could only be repaired with
    shell access. The text goes through the server's own loader (in this
    process, so ``${VAR}`` references see the service's environment), plus
    what the loader does not look at and the start then dies of: TLS files
    that are missing or are not a certificate and its key, and a portal
    port equal to the MCP port.
    """
    import os
    import tempfile
    from zabbix_mcp.config import ConfigError, load_config

    fd, tmp_name = tempfile.mkstemp(prefix="zmcp-check-", suffix=".toml")   # 0600: holds secrets
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
        try:
            cfg = load_config(tmp_name)
        except ConfigError as exc:
            return str(exc).replace(tmp_name, "config.toml")
        except Exception as exc:  # noqa: BLE001 - a value of the wrong type raises anything
            return f"{type(exc).__name__}: {exc}".replace(tmp_name, "config.toml")
    finally:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass  # the temporary file is gone already

    server = cfg.server
    for key in ("host", "log_file", "tls_cert_file", "tls_key_file", "public_url"):
        value = getattr(server, key, None)
        if value is not None and not isinstance(value, str):
            return f"[server].{key} must be text, got {value!r}."
    host = server.host or ""
    try:
        import ipaddress
        ipaddress.ip_address(host)
    except ValueError:
        import re
        # a name: labels of letters, digits and hyphens, and not all digits
        if not re.fullmatch(r"(?=.*[A-Za-z])[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?", host):
            return (f"[server].host must be an IP address to listen on (\"127.0.0.1\", \"0.0.0.0\") "
                    f"or a host name, got {host!r}.")
    for key in ("port", "rate_limit"):
        value = getattr(server, key, None)
        if isinstance(value, bool) or not isinstance(value, int):
            return f"[server].{key} must be a whole number, got {value!r}."
    cert, key_file = server.tls_cert_file, server.tls_key_file
    if cert and key_file:
        for label, path in (("tls_cert_file", cert), ("tls_key_file", key_file)):
            if not os.path.isfile(path):
                return f"[server].{label}: the file {path} does not exist."
        try:
            import ssl
            ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER).load_cert_chain(cert, key_file)
        except Exception as exc:  # noqa: BLE001
            return f"The TLS certificate and key cannot be used together ({exc})."
    try:
        raw_admin = tomlkit.parse(text).get("admin", {}) if TOMLKIT_AVAILABLE else {}
    except Exception:  # noqa: BLE001
        raw_admin = {}
    if raw_admin.get("enabled", False):
        admin_port = raw_admin.get("port", 9090)
        if isinstance(admin_port, bool) or not isinstance(admin_port, int) or not 1 <= admin_port <= 65535:
            return f"[admin].port must be a port number, got {admin_port!r}."
        if admin_port == server.port:
            return f"[admin].port and [server].port are both {admin_port}: the portal needs a port of its own."
    return None


def config_mtime(path: str | Path) -> str:
    """Return the config.toml mtime in nanoseconds as a string.

    Used as a concurrent-edit guard: GET embeds the value in a hidden
    `_cfg_mtime` field; POST compares the submitted value to the
    current mtime and refuses when another admin has touched the file
    in the meantime. Returns empty string on stat failure - in that
    case the save proceeds (don't gate on filesystem quirks).
    """
    try:
        return str(os.stat(str(path)).st_mtime_ns)
    except OSError:
        return ""


def load_config_document(config_path: str | Path) -> "tomlkit.TOMLDocument":
    """Load config.toml as a tomlkit document (preserves comments)."""
    _require_tomlkit()
    with _config_lock:
        path = _validate_config_path(Path(config_path))
        with open(path, "r", encoding="utf-8") as f:
            return tomlkit.load(f)


#: config file (resolved path) -> what to call after it was written. The
#: running server registers its reload here, so that whatever the portal or
#: the server itself saves is taken over at once and never shows up as a
#: file "changed outside the portal".
_WRITE_LISTENERS: dict[str, "Callable[[], None]"] = {}


def on_config_written(config_path: str | Path, callback: "Callable[..., None] | None",
                      before: "Callable[[], object] | None" = None) -> None:
    """Call *callback* after every save of *config_path* (None removes it).

    With *before*, that is called just before the file is written and what it
    returns is handed to *callback*: the server uses it to see whether the
    file already held changes it had not applied (edited by hand), which a
    save of something else must not apply on the quiet.
    """
    key = str(Path(config_path).resolve())
    if callback is None:
        _WRITE_LISTENERS.pop(key, None)
    else:
        _WRITE_LISTENERS[key] = (before, callback)


def _before_write(config_path: str | Path) -> object:
    entry = _WRITE_LISTENERS.get(str(Path(config_path).resolve()))
    if entry is None or entry[0] is None:
        return None
    try:
        return entry[0]()
    except Exception:  # noqa: BLE001
        logger.exception("Checking config.toml before the save failed")
        return None


def _notify_written(config_path: str | Path, state: object = None) -> None:
    entry = _WRITE_LISTENERS.get(str(Path(config_path).resolve()))
    if entry is None:
        return
    before, callback = entry
    try:
        if before is None:
            callback()
        else:
            callback(state)
    except Exception:  # noqa: BLE001 - the file is saved; a failed reload is reported by the reloader
        logger.exception("Applying the saved configuration failed")


def save_config_document(config_path: str | Path, doc: "tomlkit.TOMLDocument") -> None:
    """Atomically save a tomlkit document back to config.toml.

    1. Write to temp file in same directory
    2. fsync
    3. os.rename (atomic on same filesystem)
    4. Preserve original file permissions

    Then the running server is told (on_config_written).
    """
    _require_tomlkit()
    state = _before_write(config_path)
    _save_config_document(config_path, doc)
    _notify_written(config_path, state)


def _save_config_document(config_path: str | Path, doc: "tomlkit.TOMLDocument") -> None:
    with _config_lock:
        path = _validate_config_path(Path(config_path))
        parent = path.parent

        # Preserve original permissions
        original_stat = os.stat(path)
        original_mode = original_stat.st_mode

        content = tomlkit.dumps(doc)

        # Try atomic write (temp + rename), fallback to direct write
        # (rename fails on Docker bind mounts / cross-device)
        fd = None
        tmp_path = None
        try:
            fd, tmp_path = tempfile.mkstemp(dir=parent, prefix=".config_", suffix=".tmp")
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                fd = None
                f.write(content)
                f.flush()
                os.fsync(f.fileno())
            os.chmod(tmp_path, original_mode)
            os.rename(tmp_path, str(path))
            tmp_path = None
            logger.info("Config saved atomically: %s", path)
        except OSError:
            # Atomic rename failed (cross-device mount) — fall back to direct write
            if fd is not None:
                os.close(fd)
            if tmp_path is not None and os.path.exists(tmp_path):
                os.unlink(tmp_path)
            with open(path, "w", encoding="utf-8") as f:
                f.write(content)
                f.flush()
                os.fsync(f.fileno())
            logger.info("Config saved (direct write): %s", path)


def update_config_section(config_path: str | Path, section: str, data: dict) -> None:
    """Update a top-level section in config.toml.

    Example: update_config_section(path, "server", {"rate_limit": 500})
    Creates the section if it doesn't exist.
    """
    _require_tomlkit()
    doc = load_config_document(config_path)

    if section not in doc:
        doc.add(section, tomlkit.table())

    for key, value in data.items():
        doc[section][key] = value

    save_config_document(config_path, doc)
    logger.info("Updated config section [%s] with keys: %s", section, list(data.keys()))


def add_config_table(config_path: str | Path, section: str, key: str, data: dict) -> None:
    """Add a sub-table. Example: add_config_table(path, "tokens", "my_token", {...})

    Creates [tokens.my_token] section. Raises ValueError with a
    user-facing message when ``key`` already exists in ``section``,
    instead of bubbling up tomlkit's internal `Key "<x>" already
    exists.` (the word "Key" leaks the TOML data-model into the
    admin portal flash bar - reported 2026-04-27 as
    "pise to key i kdyz je to name").
    """
    _require_tomlkit()
    doc = load_config_document(config_path)

    if section not in doc:
        doc.add(section, tomlkit.table())

    if key in doc[section]:
        raise ValueError(f"'{key}' already exists. Pick a different name.")

    sub_table = tomlkit.table()
    for k, v in data.items():
        sub_table.add(k, v)

    # Assigned, not .add(): tomlkit hands out [section.*] tables that are not
    # adjacent in the file as a proxy that has no add().
    doc[section][key] = sub_table
    save_config_document(config_path, doc)
    logger.info("Added config table [%s.%s]", section, key)


def rename_table_header(doc: "tomlkit.TOMLDocument", section: str, old: str, new: str) -> "tomlkit.TOMLDocument | None":
    """*doc* with ``[section.old]`` called ``[section.new]``, in the same place.

    The order of the tables has a meaning (the first ``[zabbix.*]`` is the
    default server), and tomlkit cannot rename a key, so the header is
    rewritten in the text. None when the result is not exactly the same data
    under the new name (dotted keys, an inline table).
    """
    import re
    _require_tomlkit()
    header = re.compile(
        rf"(?m)^([ \t]*\[[ \t]*{re.escape(section)}[ \t]*\.[ \t]*)([\"']?){re.escape(old)}\2(?=[ \t]*[\].])")
    renamed = tomlkit.parse(header.sub(lambda m: m.group(1) + new, tomlkit.dumps(doc)))
    before, after = doc.unwrap(), renamed.unwrap()
    expected = [(new if k == old else k, v) for k, v in before.pop(section, {}).items()]
    if list(after.pop(section, {}).items()) != expected or after != before:
        return None
    return renamed


def remove_config_table(config_path: str | Path, section: str, key: str) -> None:
    """Remove a sub-table. Example: remove_config_table(path, "tokens", "my_token")"""
    _require_tomlkit()
    doc = load_config_document(config_path)

    if section not in doc:
        logger.warning("Section [%s] not found in config, nothing to remove", section)
        return

    if key not in doc[section]:
        logger.warning("Key '%s' not found in [%s], nothing to remove", key, section)
        return

    del doc[section][key]
    save_config_document(config_path, doc)
    logger.info("Removed config table [%s.%s]", section, key)


def signal_reload(pid_file: str | None = None) -> None:
    """Send SIGHUP to the server process for config reload.

    Try to find the PID from a pid file, systemd, or /proc.
    """
    pid = None

    # Try pid file first
    if pid_file:
        pid_path = Path(pid_file)
        if pid_path.is_file():
            try:
                pid = int(pid_path.read_text().strip())
            except (ValueError, OSError) as exc:
                logger.warning("Failed to read PID from %s: %s", pid_file, exc)

    # Try systemd
    if pid is None:
        try:
            import subprocess
            result = subprocess.run(
                ["systemctl", "show", "zabbix-mcp-server", "--property=MainPID", "--value"],
                capture_output=True, text=True, timeout=5,
            )
            if result.returncode == 0 and result.stdout.strip().isdigit():
                candidate = int(result.stdout.strip())
                if candidate > 0:
                    pid = candidate
        except (FileNotFoundError, subprocess.TimeoutExpired, OSError):
            pass  # no systemd here, or no answer from it: pid stays None

    if pid is None:
        logger.warning("Could not determine server PID, skipping reload signal")
        return

    try:
        os.kill(pid, signal.SIGHUP)
        logger.info("Sent SIGHUP to PID %d for config reload", pid)
    except ProcessLookupError:
        logger.warning("Process %d not found, cannot send reload signal", pid)
    except PermissionError:
        logger.warning("Permission denied sending SIGHUP to PID %d", pid)
