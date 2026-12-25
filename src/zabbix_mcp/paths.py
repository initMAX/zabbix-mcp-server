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

"""Where the server keeps the files the portal writes.

Custom report templates, the uploaded logo, the uploaded TLS pair and the
update-check cache live in ``templates/``, ``assets/``, ``tls/`` and
``state/`` of ONE base directory. That base is decided once at start by
:func:`configure`:

* ``ZABBIX_MCP_DATA_DIR`` when it is set to an absolute path of a directory
  that can be written (anything else is warned about and ignored);
* ``/etc/zabbix-mcp`` when config.toml lives there;
* the directory of config.toml when it already holds data (a ``templates/``,
  ``assets/``, ``tls/`` or ``state/`` with something in it): what was saved
  there stays found whatever changes about ``/etc/zabbix-mcp`` later;
* ``/etc/zabbix-mcp`` when the directory (or one of its data subdirectories)
  can be written - every system and Docker install, unchanged, including
  the paths already stored in config.toml;
* otherwise the directory of the loaded config.toml (the user-mode install,
  a server started by hand), where the fixed ``/etc/zabbix-mcp`` used to fail
  with "Permission denied".

The modules that use the directories keep their own module-level names
(``CUSTOM_TEMPLATE_DIR``, ``ASSETS_DIR``, ``TLS_DIR``, ``CACHE_PATH``,
``CURRENT_TEMPLATE_DIR``) and read them at call time; :func:`configure` sets
them. The path checks of those modules compare against these subdirectories
only - never against the base directory itself.
"""

from __future__ import annotations

import logging
import os
import sys
from pathlib import Path

logger = logging.getLogger("zabbix_mcp.paths")

DEFAULT_BASE_DIR = Path("/etc/zabbix-mcp")
#: the base directory in force (set by configure())
BASE_DIR = DEFAULT_BASE_DIR

ENV_VAR = "ZABBIX_MCP_DATA_DIR"

#: the data subdirectories; a new one is created with this mode (the installer
#: and the Docker image: tls and templates 0750)
SUBDIR_MODES = {"templates": 0o750, "assets": 0o755, "tls": 0o750, "state": 0o750}
# The modes above belong to /etc/zabbix-mcp, which the installer gives to the
# service user and its group. Anywhere else (a user-mode install keeps the
# data next to config.toml in the checkout) the group is the primary group of
# whoever runs the server, "staff" or "users", with other people in it: a
# directory created there is for the owner alone.
_SYSTEM_SUBDIR_MODES = dict(SUBDIR_MODES)
_PRIVATE_SUBDIR_MODE = 0o700

# (module, attribute, how to build it from the base directory)
_TARGETS = (
    ("zabbix_mcp.reporting.engine", "CUSTOM_TEMPLATE_DIR", lambda base: base / "templates"),
    ("zabbix_mcp.admin.views.templates", "CUSTOM_TEMPLATE_DIR", lambda base: base / "templates"),
    ("zabbix_mcp.template_migration", "CURRENT_TEMPLATE_DIR", lambda base: base / "templates"),
    ("zabbix_mcp.admin.views.uploads", "ASSETS_DIR", lambda base: base / "assets"),
    ("zabbix_mcp.admin.views.uploads", "TLS_DIR", lambda base: base / "tls"),
    ("zabbix_mcp.admin.update_check", "CACHE_PATH", lambda base: base / "state" / "version-cache.json"),
)


def _writable(path: Path) -> bool:
    try:
        return path.is_dir() and os.access(path, os.W_OK | os.X_OK)
    except OSError:
        return False


def _default_usable(default: Path) -> bool:
    """True when the default base can hold the data as it always did."""
    try:
        if not default.exists():
            # a root-run server creates it on first use, as before
            return _writable(default.parent)
    except OSError:
        return False
    if _writable(default):
        return True
    # the directory itself read-only but its data subdirectories writable (a
    # Docker image run with the config mounted elsewhere): that worked before
    return any(_writable(default / name) for name in ("templates", "assets", "tls"))


def _override_problem(value: str) -> str | None:
    """Why ``ZABBIX_MCP_DATA_DIR=value`` cannot be used, or None."""
    path = Path(value)
    if not path.is_absolute():
        return "it is not an absolute path"
    try:
        if path.exists():
            if not path.is_dir():
                return "it exists and is not a directory"
            if not _writable(path):
                return "the directory cannot be written by this user"
            return None
        ancestor = path.parent
        while not ancestor.exists() and ancestor != ancestor.parent:
            ancestor = ancestor.parent
        if not _writable(ancestor):
            return f"it does not exist and cannot be created ({ancestor} cannot be written)"
    except OSError as exc:
        return f"it cannot be examined ({exc})"
    return None


def _holds_data(config_dir: Path) -> bool:
    """True when *config_dir* already has a data subdirectory with something in it."""
    for name in SUBDIR_MODES:
        try:
            with os.scandir(config_dir / name) as entries:
                if next(entries, None) is not None:
                    return True
        except OSError:
            continue
    return False


def _decide(config_path: str | os.PathLike | None) -> tuple[Path, str, str | None]:
    """(base directory, why it is the one, a warning about the override or None)."""
    warning = None
    override = os.environ.get(ENV_VAR, "").strip()
    if override:
        problem = _override_problem(override)
        if problem is None:
            return Path(os.path.abspath(override)), f"set by {ENV_VAR}", None
        warning = f"{ENV_VAR}={override} is ignored: {problem}"
    default = DEFAULT_BASE_DIR
    if not config_path:
        return default, "the default", warning
    config_dir = Path(os.path.abspath(config_path)).parent
    try:
        in_default = config_dir.resolve() == default.resolve()
    except (OSError, RuntimeError):
        in_default = config_dir == default
    if in_default:
        return default, "config.toml lives there", warning
    if _holds_data(config_dir):
        # sticky: what was saved next to config.toml stays found, whatever
        # became of the default directory since (made writable, a root start)
        return config_dir, "next to config.toml, where data is already kept", warning
    if _default_usable(default):
        return default, "the default, which can be written", warning
    return config_dir, f"next to config.toml, {default} cannot be written", warning


def resolve_base_dir(config_path: str | os.PathLike | None = None) -> Path:
    """The base directory for *config_path* (see the module docstring)."""
    return _decide(config_path)[0]


def configure(config_path: str | os.PathLike | None = None) -> Path:
    """Decide the base directory once, at start, and hand the resulting
    directories to the modules that use them; returns the base. Logs the
    directory in force and why (one line at every start)."""
    global BASE_DIR
    BASE_DIR, reason, warning = _decide(config_path)
    private = BASE_DIR != DEFAULT_BASE_DIR
    for name, mode in _SYSTEM_SUBDIR_MODES.items():
        SUBDIR_MODES[name] = _PRIVATE_SUBDIR_MODE if private else mode
    if warning:
        logger.warning("%s", warning)
    logger.info("Data directory: %s (%s)", BASE_DIR, reason)
    for module_name, attribute, build in _TARGETS:
        module = sys.modules.get(module_name)
        if module is not None:
            setattr(module, attribute, build(BASE_DIR))
    return BASE_DIR


def templates_dir() -> Path:
    return BASE_DIR / "templates"


def assets_dir() -> Path:
    return BASE_DIR / "assets"


def tls_dir() -> Path:
    return BASE_DIR / "tls"


def state_dir() -> Path:
    return BASE_DIR / "state"


def legacy_templates_dir(current: Path) -> Path | None:
    """``/etc/zabbix-mcp/templates`` when it exists and is not *current*.

    A ``template_file`` written to config.toml before the data directory
    moved still points there; it stays readable. Nothing is written or
    deleted there: the portal saves an edit of such a template as a new file
    in the directory in force and points the config entry at it, and it
    deletes files in the directory in force only.
    """
    legacy = DEFAULT_BASE_DIR / "templates"
    try:
        if not legacy.is_dir():
            return None
        resolved = legacy.resolve()
        if resolved == current.resolve():
            return None
        return resolved
    except (OSError, RuntimeError):
        return None


def ensure_dir(path: Path, mode: int | None = None) -> None:
    """Create *path* (and its parents) when it is missing. A directory that
    is created here gets *mode*; one that exists is left exactly as it is."""
    if path.is_dir():
        return
    path.mkdir(parents=True, exist_ok=True)
    if mode is not None:
        try:
            os.chmod(path, mode)
        except OSError:
            pass  # chmod not permitted here: the directory is used as it is
