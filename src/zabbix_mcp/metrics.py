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

"""Counters for a monitoring system: ``GET /metrics`` (issue #127) and the
metrics sent over OTLP (issue #128) are two ways out for the numbers here.

Counters only grow, from the moment counting began (the start of the server,
or the reload that switched it on); the monitoring side computes the rates.
They are separate from the request statistics of the portal
(``zabbix_mcp.usage``), which are kept per hour and survive a restart, but
name a caller and a tool the same way and have the same limit on callers, so
that the number of series is bounded.

A token or an OAuth client can be left out of what is sent over OTLP
(``telemetry_metrics = false``). Its calls are counted here all the same, apart
from the others, and ``/metrics`` shows both together: one count, two views.

A label holds the name of a token or the id of an OAuth client, never a token
value. This module is imported only when a token may read the metrics or
``[telemetry]`` sends them.
"""

from __future__ import annotations

import threading
import time
from bisect import bisect_left
from dataclasses import dataclass, field
from typing import Any, Callable, Iterable

from zabbix_mcp.usage import MAX_CALLERS, OTHER, caller_of, clean_id

CONTENT_TYPE = "text/plain; version=0.0.4; charset=utf-8"

COUNTER = "counter"
GAUGE = "gauge"
HISTOGRAM = "histogram"

#: upper bounds of the duration histogram, in seconds
BUCKETS = (0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0, 30.0, 60.0)

#: why a token was refused; every one is a series from the start, at 0
REJECT_REASONS = ("invalid_token", "ip_not_allowed", "expired", "revoked")

_OAUTH_PREFIX = "oauth:"


def caller_labels(token_info: Any) -> tuple[str, str]:
    """(caller, kind) of a request: the name of the MCP token, or the id of
    the OAuth client (without the ``oauth:`` prefix, which is the kind)."""
    _caller, label, kind = caller_of(token_info)
    if kind == "oauth" and label.startswith(_OAUTH_PREFIX):
        label = label[len(_OAUTH_PREFIX):]
    return clean_id(label), kind


@dataclass
class Point:
    """One series of a family and its value now."""

    labels: tuple[tuple[str, str], ...]
    value: float = 0
    #: histogram only: calls per bucket (not cumulative, the last one is above
    #: every bound) and how many calls there were; ``value`` is the sum
    buckets: tuple[int, ...] = ()
    count: int = 0


@dataclass
class Family:
    name: str
    kind: str
    help: str
    unit: str = ""
    points: list[Point] = field(default_factory=list)


class Metrics:
    """What is counted, and a snapshot of it. Nothing here raises into a call:
    the callers of the counting methods guard them (zabbix_mcp.observability)."""

    def __init__(self, *, version: str, servers: Callable[[], Iterable[str]] | None = None,
                 tokens: Callable[[], Iterable[Any]] | None = None,
                 sessions: Callable[[], int | None] | None = None,
                 settings: Callable[[bool], Iterable[tuple[str, str, str, bool | int | float | str]]] | None = None,
                 delivery: Callable[[], Iterable[tuple[str, str, bool]]] | None = None) -> None:
        self.version = version
        self._servers = servers or (lambda: ())
        self._tokens = tokens or (lambda: ())
        self._sessions = sessions or (lambda: None)
        #: (kind, name, setting, on); called with only_sent
        self._settings = settings or (lambda only_sent: ())
        #: (signal, transport, whether it gets through)
        self._delivery = delivery or (lambda: ())
        self._lock = threading.Lock()
        self.started_at = time.time()
        # The last part of every key of these is whether it may be sent over OTLP.
        #: (caller, kind, tool, sent) -> [ok, failed]
        self._calls: dict[tuple[str, str, str, bool], list[int]] = {}
        #: (tool, sent) -> [calls per bucket, sum of seconds]
        self._durations: dict[tuple[str, bool], tuple[list[int], list[float]]] = {}
        #: (caller, kind, sent) -> time of the last call; None for a caller that was only refused
        self._callers: dict[tuple[str, str, bool], float | None] = {}
        self._limited: dict[tuple[str, str, bool], int] = {}
        #: (Zabbix server, sent) -> [ok, failed]
        self._requests: dict[tuple[str, bool], list[int]] = {}
        self._names: set[tuple[str, str]] = set()
        self._rejected: dict[str, int] = dict.fromkeys(REJECT_REASONS, 0)

    # -- counting ---------------------------------------------------------

    def _known_caller(self, caller: str, kind: str, sent: bool) -> tuple[str, str, bool]:
        """The caller as it is counted: beyond MAX_CALLERS it is "(other)". Under the lock."""
        if (caller, kind) not in self._names:
            if len(self._names) >= MAX_CALLERS:
                caller, kind = OTHER, "other"
            self._names.add((caller, kind))
        self._callers.setdefault((caller, kind, sent), None)
        return caller, kind, sent

    def tool_call(self, caller: str, kind: str, tool: str, ok: bool, seconds: float, sent: bool = True) -> None:
        """One tool call. *tool* is a registered name or ``usage.UNKNOWN_TOOL``;
        *sent* is False for a caller whose numbers do not go out over OTLP."""
        now = time.time()
        seconds = max(0.0, seconds)
        with self._lock:
            caller, kind, sent = self._known_caller(caller, kind, sent)
            self._callers[(caller, kind, sent)] = now
            self._calls.setdefault((caller, kind, tool, sent), [0, 0])[0 if ok else 1] += 1
            counts, total = self._durations.setdefault((tool, sent), ([0] * (len(BUCKETS) + 1), [0.0]))
            counts[bisect_left(BUCKETS, seconds)] += 1
            total[0] += seconds

    def rate_limited(self, caller: str, kind: str, sent: bool = True) -> None:
        with self._lock:
            key = self._known_caller(caller, kind, sent)
            self._limited[key] = self._limited.get(key, 0) + 1

    def auth_rejected(self, reason: str) -> None:
        if reason not in self._rejected:
            reason = REJECT_REASONS[0]
        with self._lock:
            self._rejected[reason] += 1

    def zabbix_request(self, server: str, ok: bool, sent: bool = True) -> None:
        """One API request to a configured Zabbix server."""
        with self._lock:
            self._requests.setdefault((server, sent), [0, 0])[0 if ok else 1] += 1

    # -- reading ----------------------------------------------------------

    def families(self, *, only_sent: bool = False) -> list[Family]:
        """Everything as it is now. Both ways out are made from this; OTLP
        takes *only_sent*, without the callers that are left out of it."""
        calls: dict[tuple[str, str, str], tuple[int, int]] = {}
        durations: dict[str, tuple[tuple[int, ...], float]] = {}
        callers: dict[tuple[str, str], float | None] = {}
        limited: dict[tuple[str, str], int] = {}
        requests: dict[str, tuple[int, int]] = {}
        with self._lock:
            for (caller, kind, tool, sent), (ok, failed) in self._calls.items():
                if sent or not only_sent:
                    before = calls.get((caller, kind, tool), (0, 0))
                    calls[(caller, kind, tool)] = (before[0] + ok, before[1] + failed)
            for (tool, sent), (counts, total) in self._durations.items():
                if sent or not only_sent:
                    had, seconds = durations.get(tool, ((0,) * len(counts), 0.0))
                    durations[tool] = (tuple(a + b for a, b in zip(had, counts)), seconds + total[0])
            for (caller, kind, sent), last in self._callers.items():
                if sent or not only_sent:
                    known = callers.get((caller, kind))
                    callers[(caller, kind)] = max(known, last) if known and last else known or last
            for (caller, kind, sent), n in self._limited.items():
                if sent or not only_sent:
                    limited[(caller, kind)] = limited.get((caller, kind), 0) + n
            for (name, sent), (ok, failed) in self._requests.items():
                if sent or not only_sent:
                    before = requests.get(name, (0, 0))
                    requests[name] = (before[0] + ok, before[1] + failed)
            rejected = dict(self._rejected)
        for name in self._servers():
            requests.setdefault(str(name), (0, 0))

        def results(labels: tuple[tuple[str, str], ...], counted: tuple[int, ...]) -> list[Point]:
            # both, the one at 0 as well: a rate needs the series to exist
            # before the first failure
            return [Point(labels + (("result", "ok"),), counted[0]),
                    Point(labels + (("result", "error"),), counted[1])]

        out = [
            Family("zabbix_mcp_build_info", GAUGE, "Version of the Zabbix MCP Server.",
                   points=[Point((("version", self.version),), 1)]),
            Family("zabbix_mcp_tool_calls_total", COUNTER, "Tool calls per caller and tool.", points=[
                point for (caller, kind, tool), counted in sorted(calls.items())
                for point in results((("caller", caller), ("kind", kind), ("tool", tool)), counted)]),
            Family("zabbix_mcp_tool_duration_seconds", HISTOGRAM, "How long the tool calls took.", "s", points=[
                Point((("tool", tool),), total, counts, sum(counts))
                for tool, (counts, total) in sorted(durations.items())]),
            Family("zabbix_mcp_caller_last_call_timestamp_seconds", GAUGE,
                   "When a caller last called a tool (Unix time).", "s", points=[
                       Point((("caller", caller), ("kind", kind)), int(last))
                       for (caller, kind), last in sorted(callers.items()) if last is not None]),
            Family("zabbix_mcp_auth_rejected_total", COUNTER, "Requests refused because of their MCP token.", points=[
                Point((("reason", reason),), n) for reason, n in rejected.items()]),
            Family("zabbix_mcp_rate_limited_total", COUNTER,
                   "Zabbix API requests not made because the caller reached [server].rate_limit.", points=[
                       Point((("caller", caller), ("kind", kind)), limited.get((caller, kind), 0))
                       for caller, kind in sorted(callers)]),
        ]
        sessions = self._sessions()
        if sessions is not None:
            out.append(Family("zabbix_mcp_sessions", GAUGE, "Open MCP sessions.", points=[Point((), sessions)]))
        out.append(Family("zabbix_mcp_token_expiry_timestamp_seconds", GAUGE,
                          "When an MCP token expires (Unix time); only tokens with expires_at.", "s",
                          points=self._expiries(only_sent)))
        out.append(Family("zabbix_mcp_zabbix_api_requests_total", COUNTER,
                          "Requests to the Zabbix API made for callers, per Zabbix server.", points=[
                              point for name, counted in sorted(requests.items())
                              for point in results((("server", name),), counted)]))
        # dict: two tokens of one name (possible in a file edited by hand) are one series
        states: dict[tuple[str, str, str], int] = {}
        numbers: dict[tuple[str, str, str], float] = {}
        choices: dict[tuple[str, str, str], str] = {}
        for kind, name, setting, value in self._settings(only_sent):
            key = (kind, clean_id(name), setting)
            if isinstance(value, bool):
                states[key] = int(value)
            elif isinstance(value, (int, float)):
                numbers[key] = value
            else:
                choices[key] = clean_id(str(value))
        labels = lambda key: (("kind", key[0]), ("name", key[1]), ("setting", key[2]))  # noqa: E731
        out.append(Family("zabbix_mcp_setting_enabled", GAUGE,
                          "What is switched on (1) or off (0) in the settings of this server.", points=[
                              Point(labels(key), on) for key, on in sorted(states.items())]))
        out.append(Family("zabbix_mcp_setting_value", GAUGE,
                          "Limits and lifetimes in the settings of this server, as numbers.", points=[
                              Point(labels(key), number) for key, number in sorted(numbers.items())]))
        out.append(Family("zabbix_mcp_setting_info", GAUGE,
                          "Choices in the settings of this server; the choice is the label value, the series is 1.",
                          points=[Point(labels(key) + (("value", choice),), 1)
                                  for key, choice in sorted(choices.items())]))
        out.append(Family("zabbix_mcp_telemetry_delivery_up", GAUGE,
                          "Whether the last export of a signal reached the collector; only signals that are sent.",
                          points=[Point((("signal", signal), ("transport", transport)), int(up))
                                  for signal, transport, up in self._delivery()]))
        return out

    def _expiries(self, only_sent: bool) -> list[Point]:
        from zabbix_mcp.token_store import parse_expiry
        found: dict[str, int] = {}
        for token in self._tokens():
            if not token.expires_at or token.revoked or (
                    only_sent and getattr(token, "telemetry_metrics", True) is False):
                continue
            try:
                when = int(parse_expiry(str(token.expires_at)).timestamp())
            except (ValueError, TypeError, OverflowError):
                continue            # the token is refused anyway, and the log says why
            name = clean_id(token.name)
            # two tokens of one name (possible in a file edited by hand) are one
            # series: the one that expires first
            found[name] = min(when, found.get(name, when))
        return [Point((("token", name),), when) for name, when in sorted(found.items())]


# -- the text exposition format ------------------------------------------------

def _escape(value: str) -> str:
    return value.replace("\\", "\\\\").replace("\n", "\\n").replace('"', '\\"')


def _number(value: float) -> str:
    return str(value) if isinstance(value, int) else repr(float(value))


def _line(name: str, labels: Iterable[tuple[str, str]], value: float) -> str:
    inner = ",".join(f'{key}="{_escape(text)}"' for key, text in labels)
    return f"{name}{{{inner}}} {_number(value)}" if inner else f"{name} {_number(value)}"


def render(families: Iterable[Family]) -> str:
    """*families* in the Prometheus text exposition format 0.0.4."""
    lines: list[str] = []
    for family in families:
        text = family.help.replace("\\", "\\\\").replace("\n", "\\n")
        lines.append(f"# HELP {family.name} {text}")
        lines.append(f"# TYPE {family.name} {family.kind}")
        for point in family.points:
            if family.kind != HISTOGRAM:
                lines.append(_line(family.name, point.labels, point.value))
                continue
            below = 0
            for bound, count in zip(BUCKETS, point.buckets):
                below += count
                lines.append(_line(f"{family.name}_bucket", point.labels + (("le", f"{bound:g}"),), below))
            lines.append(_line(f"{family.name}_bucket", point.labels + (("le", "+Inf"),), point.count))
            lines.append(_line(f"{family.name}_sum", point.labels, float(point.value)))
            lines.append(_line(f"{family.name}_count", point.labels, point.count))
    return "\n".join(lines) + "\n"
