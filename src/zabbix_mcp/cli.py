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

"""CLI entry point for zabbix-mcp-server."""

from __future__ import annotations

import argparse
import logging
import sys
from pathlib import Path

from zabbix_mcp import __version__
from zabbix_mcp.config import ConfigError, load_config, refuse_blank_auth_token
from zabbix_mcp.server import run_server

logger = logging.getLogger("zabbix_mcp")


def configure_logging(level: str, log_file: str | None) -> None:
    """Point the server's loggers at *log_file* (stderr without one) at *level*.

    Called at start and again when a configuration reload changes the level
    or the file. The handlers that were in use are closed after the new ones
    are in place, so no line is lost in between.
    """
    log_level = getattr(logging, str(level).upper(), logging.INFO)
    log_format = "%(asctime)s [%(levelname)s] %(name)s: %(message)s"
    # control characters in a message are written as escapes: text a client or
    # a Zabbix server sent cannot start a line of its own (zabbix_mcp.log_text)
    from zabbix_mcp.log_text import OneLineFormatter
    formatter = OneLineFormatter(log_format)

    # Build handler list: when log_file is set, write ONLY to file (not stderr).
    # When log_file is not set, write to stderr (goes to journal under systemd).
    handlers: list[logging.Handler] = []
    if log_file:
        log_path = Path(log_file)
        try:
            log_path.parent.mkdir(parents=True, exist_ok=True)
            handlers.append(logging.FileHandler(log_path))
        except OSError as e:
            handlers.append(logging.StreamHandler(sys.stderr))
            print(
                f"WARNING: Cannot write to {log_path} ({e.strerror or e}), "
                f"falling back to stderr. "
                f"Fix: sudo chown zabbix-mcp:zabbix-mcp {log_path}",
                file=sys.stderr,
            )
    else:
        handlers.append(logging.StreamHandler(sys.stderr))

    for h in handlers:
        h.setFormatter(formatter)

    # Configure app logger - no propagation to root to prevent duplicates
    old: list[logging.Handler] = []
    for logger_name in ("zabbix_mcp", "mcp"):
        named_logger = logging.getLogger(logger_name)
        named_logger.setLevel(log_level)
        # the OpenTelemetry export of the log (zabbix_mcp.telemetry) is not about the file
        stays = [h for h in named_logger.handlers if getattr(h, "stays_on_reload", False)]
        old.extend(h for h in named_logger.handlers if h not in stays)
        named_logger.handlers = handlers + stays
        named_logger.propagate = False
    for h in old:
        if h not in handlers:
            try:
                h.close()
            except Exception:  # noqa: BLE001
                pass

    # Silence root logger to prevent any stray duplicates
    logging.root.handlers.clear()


def main() -> None:
    parser = argparse.ArgumentParser(
        prog="zabbix-mcp-server",
        description="MCP server for the complete Zabbix API",
    )
    parser.add_argument(
        "--config",
        required=True,
        help="Path to config.toml",
    )
    parser.add_argument(
        "--transport",
        choices=["stdio", "http", "sse"],
        help="Override transport from config",
    )
    parser.add_argument(
        "--host",
        help="Override HTTP host from config",
    )
    parser.add_argument(
        "--port",
        type=int,
        help="Override HTTP port from config",
    )
    parser.add_argument(
        "--check-config",
        action="store_true",
        help="Validate config.toml and exit without starting the server",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )

    args = parser.parse_args()

    # SIGHUP is caught from here on (and from the very start of the program
    # through __main__): it reloads the configuration once the server is up.
    from zabbix_mcp import _signals
    if not args.check_config:
        _signals.hold()

    try:
        # A container started with environment variables and no file: the
        # first config.toml is written from them (see env_config).
        from zabbix_mcp import env_config
        if not args.check_config and env_config.write_if_missing(args.config, transport=args.transport):
            print(f"No {args.config}: written from ZABBIX_URL and the other environment variables.",
                  file=sys.stderr)
        config = load_config(args.config)
        # Store config path for admin portal and config writer
        object.__setattr__(config, "_config_path", str(Path(args.config).resolve()))
    except FileNotFoundError:
        print(f"ERROR: Config file not found: {args.config}", file=sys.stderr)
        sys.exit(1)
    except PermissionError:
        print(
            f"ERROR: Cannot read {args.config} (permission denied). "
            f"Fix: sudo chown zabbix-mcp:zabbix-mcp {args.config}",
            file=sys.stderr,
        )
        sys.exit(1)
    except ConfigError as e:
        print(f"Configuration error: {e}", file=sys.stderr)
        sys.exit(1)

    # --check-config: validate only, do not start the server.
    if args.check_config:
        print(f"OK: {args.config} is valid")
        sys.exit(0)

    configure_logging(config.server.log_level, config.server.log_file)

    # [limits]: the bounds of the running server take the values of the file
    # before anything is served (a reload sets what changes later).
    from zabbix_mcp import limits
    limits.apply_config(config.limits)

    transport = args.transport if args.transport is not None else config.server.transport
    if transport != "stdio":
        # the file says stdio and --transport asks for HTTP: an auth_token that
        # holds nothing is refused here as load_config refuses it for the file
        try:
            refuse_blank_auth_token(config)
        except ConfigError as e:
            print(f"Configuration error: {e}", file=sys.stderr)
            sys.exit(1)
    host = args.host if args.host is not None else config.server.host
    port = args.port if args.port is not None else config.server.port

    server_names = ", ".join(config.zabbix_servers.keys())
    logger.info("Zabbix MCP Server v%s — developed by initMAX s.r.o.", __version__)
    if transport == "stdio":
        _signals.release()      # over stdio a hangup ends the server, as it should
        logger.info("Transport: stdio (no network listener)")
    else:
        logger.info("Transport: %s | Listening on: %s:%d", transport, host, port)
    logger.info("Zabbix servers: %s", server_names)

    # What the command line decided: a reload must not report these as waiting
    # for a restart when the file changes, the file is not what is used.
    overridden = {}
    if args.transport is not None:
        overridden["server.transport"] = "--transport"
    if args.host is not None:
        overridden["server.host"] = "--host"
    if args.port is not None:
        overridden["server.port"] = "--port"
    object.__setattr__(config, "_cli_overrides", overridden)

    run_server(config, transport=transport, host=host, port=port)
