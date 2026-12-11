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

"""A first config.toml from environment variables.

A container platform that starts the image with nothing but environment
variables (no file to mount) gets a working server: when the config file
does not exist and ``ZABBIX_URL`` is set, a minimal config.toml is written
once, and from then on the file is the configuration, as always (the admin
portal edits it, a restart reads it).

Secrets are not copied into the file: the Zabbix API token and the MCP
token stay in the environment and the file refers to them (``${NAME}``).

An existing file is never touched.
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Mapping

from zabbix_mcp.config import ConfigError, parse_bool

#: the variables this reads; the first one is what switches it on
VARIABLES = (
    "ZABBIX_URL", "ZABBIX_API_TOKEN", "ZABBIX_SERVER_NAME", "ZABBIX_READ_ONLY",
    "ZABBIX_VERIFY_SSL", "MCP_AUTH_TOKEN", "MCP_PUBLIC_URL",
)


def _toml_string(value: str) -> str:
    """A TOML basic string: nothing a value holds can end it or start a new key."""
    out = []
    for ch in value:
        if ch == "\\":
            out.append("\\\\")
        elif ch == '"':
            out.append('\\"')
        elif ch < " " or ch == "\x7f":
            out.append(f"\\u{ord(ch):04x}")
        else:
            out.append(ch)
    return '"' + "".join(out) + '"'


def _flag(env: Mapping[str, str], name: str, default: bool) -> bool:
    raw = env.get(name)
    if raw is None or raw.strip() == "":
        return default
    value = parse_bool(raw, default)
    if value is None:
        raise ConfigError(f"{name} must be true or false (got {raw!r})")
    return value


def render(env: Mapping[str, str]) -> str:
    """The text of the config.toml these variables describe."""
    url = env.get("ZABBIX_URL", "").strip()
    if not url.lower().startswith(("http://", "https://")):
        raise ConfigError(f"ZABBIX_URL must start with http:// or https:// (got {url!r})")
    if not env.get("ZABBIX_API_TOKEN", "").strip():
        raise ConfigError(
            "ZABBIX_URL is set but ZABBIX_API_TOKEN is not: the first config.toml cannot be written "
            "without the API token of a Zabbix user")
    if not env.get("MCP_AUTH_TOKEN", "").strip():
        raise ConfigError(
            "ZABBIX_URL is set but MCP_AUTH_TOKEN is not: a config.toml written from the environment "
            "listens on every interface of the container, so it needs a token that MCP clients send "
            "(set MCP_AUTH_TOKEN to a long random value)")
    name = env.get("ZABBIX_SERVER_NAME", "").strip() or "main"
    if not name.replace("-", "").replace("_", "").isalnum():
        raise ConfigError(
            f"ZABBIX_SERVER_NAME may hold letters, digits, '-' and '_' only (got {name!r})")
    read_only = _flag(env, "ZABBIX_READ_ONLY", True)
    verify_ssl = _flag(env, "ZABBIX_VERIFY_SSL", True)
    public_url = env.get("MCP_PUBLIC_URL", "").strip()

    lines = [
        "# Written once by zabbix-mcp-server from environment variables (ZABBIX_URL, ...),",
        "# because no config.toml existed. From now on this file is the configuration:",
        "# edit it here or in the admin portal. The variables are not read again, except",
        "# the two tokens, which stay in the environment and are referred to below.",
        "",
        "[server]",
        'transport = "http"',
        'host = "0.0.0.0"',
        "port = 8080",
        'auth_token = "${MCP_AUTH_TOKEN}"',
    ]
    if public_url:
        lines.append(f"public_url = {_toml_string(public_url)}")
    lines += [
        "",
        f"[zabbix.{name}]",
        f"url = {_toml_string(url)}",
        'api_token = "${ZABBIX_API_TOKEN}"',
        f"read_only = {'true' if read_only else 'false'}",
        f"verify_ssl = {'true' if verify_ssl else 'false'}",
        "",
        "[admin]",
        "enabled = true",
        "port = 9090",
        "",
    ]
    return "\n".join(lines)


def write_if_missing(path: str | os.PathLike[str], env: Mapping[str, str] | None = None) -> bool:
    """Write the first config.toml when there is none and ZABBIX_URL is set.

    Returns True when a file was written. Raises ConfigError when the
    variables are there but cannot make a configuration, or the file cannot
    be written.
    """
    env = os.environ if env is None else env
    target = Path(path)
    if target.exists() or not env.get("ZABBIX_URL", "").strip():
        return False
    text = render(env)
    try:
        # exclusive: two containers starting on one volume do not overwrite each other
        fd = os.open(str(target), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        return False
    except OSError as exc:
        raise ConfigError(
            f"ZABBIX_URL is set and {target} does not exist, but the file cannot be written "
            f"({exc.strerror or exc.__class__.__name__}): mount a writable directory there, "
            "or mount your own config.toml") from None
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(text)
    return True
