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

What becomes of the two secrets:

- the Zabbix API token is not copied: the file refers to it
  (``"${ZABBIX_API_TOKEN}"``), so it has to stay in the environment;
- the MCP token is stored as its SHA-256 hash in ``[tokens.env]``, like
  every other MCP token. The variable is not read again: to change or
  revoke the token, use the admin portal.

Started with ``--transport stdio`` (a client that runs the image itself and
talks to it over standard input and output), there is no port and nobody
else to keep out: ``MCP_AUTH_TOKEN`` is not needed, and the file says
``transport = "stdio"`` with the admin portal off.

The file is checked by the loader before it gets its name, so a set of
variables that makes no valid configuration leaves nothing behind. An
existing file is never touched.
"""

from __future__ import annotations

import hashlib
import os
import re
import tempfile
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator, Mapping

from zabbix_mcp.config import ConfigError, load_config, parse_bool

# a TOML bare key, and what the portal accepts for a server name
_NAME_RE = re.compile(r"[A-Za-z0-9_-]{1,64}\Z")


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


def render(env: Mapping[str, str], transport: str | None = None) -> str:
    """The text of the config.toml these variables describe.

    *transport* is what the command line asked for: "stdio" makes a file
    without a listener, anything else the networked one.
    """
    stdio = transport == "stdio"
    url = env.get("ZABBIX_URL", "").strip()
    if not url.lower().startswith(("http://", "https://")):
        raise ConfigError(f"ZABBIX_URL must start with http:// or https:// (got {url!r})")
    if not env.get("ZABBIX_API_TOKEN", "").strip():
        raise ConfigError(
            "ZABBIX_URL is set but ZABBIX_API_TOKEN is not: the first config.toml cannot be written "
            "without the API token of a Zabbix user")
    mcp_token = env.get("MCP_AUTH_TOKEN", "").strip()
    if not mcp_token and not stdio:
        raise ConfigError(
            "ZABBIX_URL is set but MCP_AUTH_TOKEN is not: a config.toml written from the environment "
            "listens on every interface of the container, so it needs a token that MCP clients send "
            "(set MCP_AUTH_TOKEN to a long random value)")
    name = env.get("ZABBIX_SERVER_NAME", "").strip() or "main"
    if not _NAME_RE.match(name):
        raise ConfigError(
            f"ZABBIX_SERVER_NAME may hold the letters a-z and A-Z, digits, '-' and '_' only, "
            f"64 characters at most (got {name!r})")
    read_only = _flag(env, "ZABBIX_READ_ONLY", True)
    verify_ssl = _flag(env, "ZABBIX_VERIFY_SSL", True)
    public_url = env.get("MCP_PUBLIC_URL", "").strip()
    token_hash = "sha256:" + hashlib.sha256(mcp_token.encode("utf-8")).hexdigest()

    if stdio:
        return "\n".join([
            "# Written by zabbix-mcp-server from environment variables (ZABBIX_URL, ...),",
            "# because no config.toml existed and the server was started with --transport stdio.",
            "",
            "[server]",
            'transport = "stdio"',
            "",
            f"[zabbix.{name}]",
            f"url = {_toml_string(url)}",
            'api_token = "${ZABBIX_API_TOKEN}"',
            f"read_only = {'true' if read_only else 'false'}",
            f"verify_ssl = {'true' if verify_ssl else 'false'}",
            "",
            "# no listener, so no portal either",
            "[admin]",
            "enabled = false",
            "",
        ])

    lines = [
        "# Written once by zabbix-mcp-server from environment variables (ZABBIX_URL, ...),",
        "# because no config.toml existed. From now on this file is the configuration:",
        "# edit it here or in the admin portal. The variables are not read again, except",
        "# ZABBIX_API_TOKEN, which stays in the environment and is referred to below.",
        "",
        "[server]",
        'transport = "http"',
        'host = "0.0.0.0"',
        "port = 8080",
        "# every interface of the container: never start without a token",
        "require_auth = true",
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
        "# The value MCP_AUTH_TOKEN had at the first start, as its hash. Changing the",
        "# variable later changes nothing: manage tokens in the admin portal.",
        "[tokens.env]",
        'name = "MCP_AUTH_TOKEN (first start)"',
        f'token_hash = "{token_hash}"',
        'scopes = ["*"]',
        "read_only = false",
        "",
        "[admin]",
        "enabled = true",
        "port = 9090",
        "",
    ]
    return "\n".join(lines)


@contextmanager
def _in_environ(env: Mapping[str, str]) -> Iterator[None]:
    """The loader resolves ${ZABBIX_API_TOKEN} from os.environ: lend it the value."""
    key = "ZABBIX_API_TOKEN"
    had = os.environ.get(key)
    os.environ[key] = env.get(key, "")
    try:
        yield
    finally:
        if had is None:
            os.environ.pop(key, None)
        else:
            os.environ[key] = had


def write_if_missing(path: str | os.PathLike[str], env: Mapping[str, str] | None = None,
                     transport: str | None = None) -> bool:
    """Write the first config.toml when there is none and ZABBIX_URL is set.

    Returns True when a file was written. Raises ConfigError when the
    variables are there but make no valid configuration (an empty ZABBIX_URL
    included), or the file cannot
    be written; nothing is left behind then.
    """
    env = os.environ if env is None else env
    target = Path(path)
    # lexists: a dangling symlink is somebody's decision too
    if os.path.lexists(target):
        return False
    if not env.get("ZABBIX_URL", "").strip():
        if "ZABBIX_URL" in env:
            # a form (Portainer, Dokploy) was sent with the field left empty
            raise ConfigError(
                f"ZABBIX_URL is empty and there is no {target}: set ZABBIX_URL, ZABBIX_API_TOKEN and "
                "MCP_AUTH_TOKEN to start from environment variables, or mount your own config.toml")
        return False
    text = render(env, transport)
    try:
        fd, tmp_name = tempfile.mkstemp(prefix=".config-", suffix=".toml", dir=str(target.parent))
    except OSError as exc:
        raise ConfigError(
            f"ZABBIX_URL is set and {target} does not exist, but the file cannot be written "
            f"({exc.strerror or exc.__class__.__name__}): mount a writable directory there, "
            "or mount your own config.toml") from None
    tmp = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:   # mkstemp: mode 0600
            fh.write(text)
        # The loader has the last word (public_url, the address of Zabbix, ...):
        # a file it refuses must not get the name, or it would block the next try.
        try:
            with _in_environ(env):
                load_config(str(tmp))
        except ConfigError as exc:
            raise ConfigError(
                f"the environment variables do not make a valid configuration: {exc}") from None
        try:
            # a hard link fails when the name exists: two containers starting
            # on one volume do not overwrite each other, and the file appears complete
            os.link(tmp, target)
        except FileExistsError:
            return False
        except OSError:
            # a file system without hard links: exclusive create, then the content
            try:
                out = os.open(str(target), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            except FileExistsError:
                return False
            with os.fdopen(out, "w", encoding="utf-8") as fh:
                fh.write(text)
        return True
    except OSError as exc:
        raise ConfigError(
            f"{target} could not be written ({exc.strerror or exc.__class__.__name__})") from None
    finally:
        try:
            tmp.unlink()
        except OSError:
            pass  # already gone, or not ours to remove: the target is what matters
