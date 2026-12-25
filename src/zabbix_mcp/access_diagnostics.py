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


"""What the HTTP layer refused, and why, for the admin portal.

A client that is refused before it reaches a tool sees only "421 Invalid
Host header" or "403 Forbidden", and the operator saw nothing at all unless
they read the log. This module keeps the effective state of the checks and a
small, bounded record of what they refused since the server started, so the
portal can say "clients that connect to 10.1.2.3:8080 are refused, and this
is the setting that does it".

Everything recorded comes from a request header or a peer address, so it is
attacker-controlled text: it is cut to a fixed length, reduced to the
characters an address is made of, and the number of distinct values is
capped. Nothing is written to disk.
"""

from __future__ import annotations

import ast
import logging
import re
import threading
import time
from typing import Any

HOST = "host"            # Host header not in the list (HTTP 421)
ORIGIN = "origin"        # Origin header not in the list (HTTP 403)
CLIENT_IP = "client_ip"  # client address outside [server].allowed_hosts (HTTP 403)

_KINDS = (HOST, ORIGIN, CLIENT_IP)
_MAX_VALUE_LEN = 120
_MAX_VALUES_PER_KIND = 25

_LOOPBACK_BINDS = ("127.0.0.1", "localhost", "::1")


#: what this server itself records in place of a value
NO_HOST_HEADER = "(no Host header)"
UNLISTED_LOCAL_PROXY = "a client behind an unlisted local proxy"
_OWN_TEXT = frozenset({NO_HOST_HEADER, UNLISTED_LOCAL_PROXY})

# A host, an origin or an address: letters, digits and the punctuation of a
# URL authority. Anything else (a space above all) is replaced, so that a
# header cannot put a sentence of its own into the advice the portal shows.
_NOT_ADDRESS_RE = re.compile(r"[^A-Za-z0-9.\-_:/\[\]*%]")


def _clean(value: Any) -> str:
    text = "" if value is None else str(value)
    if text in _OWN_TEXT:
        return text
    text = _NOT_ADDRESS_RE.sub("?", text)
    if len(text) > _MAX_VALUE_LEN:
        text = text[:_MAX_VALUE_LEN] + "..."
    return text or "(empty)"


def _quoted(entries: list[dict[str, Any]]) -> str:
    """The first values of *entries* for a sentence, each set apart in quotes."""
    return ", ".join(e["value"] if e["value"] in _OWN_TEXT else f'"{e["value"]}"' for e in entries[:3])


class AccessDiagnostics:
    """Effective state of the request checks plus what they refused."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._state: dict[str, Any] | None = None
        self._refused: dict[str, dict[str, dict[str, Any]]] = {k: {} for k in _KINDS}
        self._totals: dict[str, int] = {k: 0 for k in _KINDS}
        self._started = time.time()

    def reset(self) -> None:
        with self._lock:
            self._state = None
            self._refused = {k: {} for k in _KINDS}
            self._totals = {k: 0 for k in _KINDS}
            self._started = time.time()

    def configure(
        self,
        *,
        transport: str,
        bind_host: str,
        port: int,
        transport_security: Any,
        ip_allowlist: list[str] | None,
        public_url: str | None,
        open_endpoint: bool = False,
    ) -> None:
        """Store what the running server enforces.

        ``transport_security`` is what ``_build_transport_security`` returned:
        ``None`` means the SDK decides, and the SDK checks Host and Origin
        against localhost only when the bind address is a loopback one.
        ``open_endpoint`` says that the MCP endpoint was started without
        client authentication (the Host check of such an endpoint applies).
        """
        if transport_security is not None and not transport_security.enable_dns_rebinding_protection:
            mode = "origin_only"
            hosts = []
            origins = list(transport_security.allowed_origins)
        elif transport_security is not None:
            mode = "configured"
            hosts = list(transport_security.allowed_hosts)
            origins = list(transport_security.allowed_origins)
        elif bind_host in _LOOPBACK_BINDS:
            mode = "localhost"
            hosts = ["127.0.0.1:*", "localhost:*", "[::1]:*"]
            origins = ["http://127.0.0.1:*", "http://localhost:*", "http://[::1]:*"]
        else:
            mode = "off"
            hosts, origins = [], []
        with self._lock:
            self._state = {
                "transport": transport,
                "bind_host": bind_host,
                "port": port,
                "mode": mode,
                "allowed_hosts": hosts,
                "allowed_origins": origins,
                "ip_allowlist": list(ip_allowlist or []),
                "public_url": public_url or "",
                "open_endpoint": bool(open_endpoint),
            }

    def record(self, kind: str, value: Any) -> None:
        if kind not in _KINDS:
            return
        key = _clean(value)
        now = time.time()
        with self._lock:
            self._totals[kind] += 1
            bucket = self._refused[kind]
            entry = bucket.get(key)
            if entry is None:
                if len(bucket) >= _MAX_VALUES_PER_KIND:
                    # full: the value seen least often makes room, among those
                    # the one not seen for the longest time. By time alone, a
                    # client that sends a new value with every request pushed
                    # out the address real clients are refused with all day.
                    oldest = min(bucket, key=lambda k: (bucket[k]["count"], bucket[k]["last"]))
                    del bucket[oldest]
                entry = bucket[key] = {"value": key, "count": 0, "first": now, "last": now}
            entry["count"] += 1
            entry["last"] = now

    def snapshot(self) -> dict[str, Any]:
        """A copy for the portal: state, totals and the refused values, newest first."""
        with self._lock:
            refused = {
                kind: sorted((dict(e) for e in bucket.values()), key=lambda e: e["last"], reverse=True)
                for kind, bucket in self._refused.items()
            }
            return {
                "state": dict(self._state) if self._state else None,
                "refused": refused,
                "totals": dict(self._totals),
                "total": sum(self._totals.values()),
                "since": self._started,
            }


#: one per process: the MCP app and the admin portal run in the same process
diagnostics = AccessDiagnostics()


def _unquoted(value: str) -> str:
    """The header value as it was sent: MCP SDK 2.4 logs it as ``repr()``."""
    if len(value) >= 2 and value[0] == value[-1] and value[0] in "'\"":
        try:
            parsed = ast.literal_eval(value)
        except (ValueError, SyntaxError):
            return value
        if isinstance(parsed, str):
            return parsed
    return value


class _SdkRefusalFilter(logging.Filter):
    """Turn the SDK's "Invalid Host header: x" warnings into records.

    The SDK answers 421 / 403 itself and tells nobody but its logger, so the
    logger is where the refusal can be seen. A filter on that logger, not a
    handler: with ``log_level = "error"`` the warning would never reach a
    handler. ``watch_sdk_refusals`` therefore opens the logger for warnings
    and this filter drops again what the configured level would have hidden,
    so the log stays as the operator asked for it.
    """

    _PREFIXES = (("Invalid Host header: ", HOST), ("Invalid Origin header: ", ORIGIN))

    def __init__(self, target: AccessDiagnostics, visible_from: int) -> None:
        super().__init__()
        self._target = target
        self._visible_from = visible_from

    def filter(self, record: logging.LogRecord) -> bool:
        try:
            message = record.getMessage()
            if message == "Missing Host header in request":
                self._target.record(HOST, NO_HOST_HEADER)
            else:
                for prefix, kind in self._PREFIXES:
                    if message.startswith(prefix):
                        self._target.record(kind, _unquoted(message[len(prefix):]))
                        break
        except Exception:
            pass  # a logging filter must never raise: the diagnostics are best effort
        return record.levelno >= self._visible_from


_SDK_LOGGER = "mcp.server.transport_security"


def watch_sdk_refusals(target: AccessDiagnostics = diagnostics) -> None:
    """Attach the filter to the SDK logger (once). Call after logging is set up."""
    sdk_logger = logging.getLogger(_SDK_LOGGER)
    if any(isinstance(f, _SdkRefusalFilter) for f in sdk_logger.filters):
        return
    visible_from = sdk_logger.getEffectiveLevel()
    sdk_logger.addFilter(_SdkRefusalFilter(target, visible_from))
    if visible_from > logging.WARNING:
        sdk_logger.setLevel(logging.WARNING)


def advice(snapshot: dict[str, Any]) -> list[dict[str, str]]:
    """What the operator should know, as ``{"level", "text"}`` items.

    ``level`` is ``"warning"`` for something that refuses clients right now
    and ``"info"`` for a state worth knowing.
    """
    out: list[dict[str, str]] = []
    state = snapshot.get("state")
    if not state:
        return out
    refused = snapshot["refused"]
    mode = state["mode"]
    if refused[HOST]:
        tried = _quoted(refused[HOST])
        if mode in ("off", "origin_only") and state.get("open_endpoint"):
            why = (
                "The MCP endpoint has no client authentication, so a request from a browser is served only "
                "under an address that cannot be pointed elsewhere (an IP address or localhost) or one you "
                "listed. If that address is one of this server, set Public URL to it or add it to Additional "
                "addresses (additional_hosts); if it is not, a web page tried to use the endpoint under its "
                "own name and nothing needs to change."
            )
        elif mode == "localhost":
            why = (
                f"The server listens on {state['bind_host']}, where only local addresses are accepted. "
                "Behind a reverse proxy set Public URL to the address clients use. "
                "To serve other machines directly, listen on 0.0.0.0."
            )
        elif state["public_url"]:
            why = (
                f"Public URL is {state['public_url']}, so only that address (and localhost) is accepted. "
                "Have clients connect with the Public URL, or add the address they use to "
                "Additional addresses (additional_hosts)."
            )
        else:
            why = (
                "Only the listed addresses (and localhost) are accepted. Set Public URL to the address "
                "clients use, or add it to Additional addresses (additional_hosts)."
            )
        out.append({
            "level": "warning",
            "text": f"Clients that connect with the address {tried} are refused (HTTP 421, Invalid Host header). {why}",
        })
    if refused[ORIGIN]:
        tried = _quoted(refused[ORIGIN])
        out.append({
            "level": "warning",
            "text": (
                f"Requests from the web origin {tried} are refused (HTTP 403, Invalid Origin header). "
                "If that is a browser client you want to allow, add it to the Origin allowlist "
                "with its scheme, for example https://app.example.com."
            ),
        })
    if refused[CLIENT_IP]:
        tried = _quoted(refused[CLIENT_IP])
        out.append({
            "level": "warning",
            "text": (
                f"Clients from {tried} are refused by the IP allowlist (HTTP 403). "
                "Add the address or its network to the IP allowlist if they should get in. "
                "Behind a reverse proxy the proxy has to be listed in trusted_proxies, "
                "otherwise the proxy's own address is what is checked."
            ),
        })
    return out
