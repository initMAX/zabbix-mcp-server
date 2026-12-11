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

"""Fetch Zabbix data and prepare report contexts."""

from __future__ import annotations

import logging
from datetime import datetime, timedelta, timezone, tzinfo
from typing import TYPE_CHECKING, Any

from zabbix_mcp.timezones import zone_name

if TYPE_CHECKING:
    from zabbix_mcp.client import ClientManager

logger = logging.getLogger("zabbix_mcp.reporting")


def _zone(tz: tzinfo | None) -> tzinfo:
    """The zone a report renders in: *tz* when given, else UTC (pre-v1.41 behaviour)."""
    return tz if tz is not None else timezone.utc


def _ts_to_str(ts: int | float, tz: tzinfo | None = None) -> str:
    """Convert a Unix timestamp to a human-readable string in *tz* (UTC by default).

    The zone's name is appended, e.g. ``2026-10-01 00:00 Europe/Prague``.
    """
    zone = _zone(tz)
    local = datetime.fromtimestamp(int(ts), tz=zone)
    return local.strftime("%Y-%m-%d %H:%M ") + zone_name(zone)


def _get_hosts(
    client_manager: ClientManager,
    server_name: str,
    params: dict,
) -> list[dict[str, Any]]:
    """Resolve hosts from hostgroupid or explicit hostids."""
    if "hostids" in params:
        return client_manager.call(
            server_name,
            "host.get",
            {"hostids": params["hostids"], "output": ["hostid", "host", "name"]},
        )
    if "hostgroupid" in params:
        return client_manager.call(
            server_name,
            "host.get",
            {
                "groupids": [params["hostgroupid"]],
                "output": ["hostid", "host", "name"],
            },
        )
    raise ValueError("Either 'hostgroupid' or 'hostids' must be provided in params")


# ---------------------------------------------------------------------------
# Availability Report
# ---------------------------------------------------------------------------


def fetch_availability_data(
    client_manager: ClientManager,
    server_name: str,
    params: dict,
    *,
    tz: tzinfo | None = None,
) -> dict:
    """Fetch availability data for the report.

    Parameters in *params*:
        hostgroupid or hostids, period_from (epoch), period_to (epoch),
        service_hours (str), operational_hours (str)

    *tz* is the zone the period labels are rendered in (UTC when omitted).

    Returns a dict suitable as Jinja2 context for ``availability.html``.
    """
    hosts = _get_hosts(client_manager, server_name, params)
    period_from = int(params["period_from"])
    period_to = int(params["period_to"])
    total_seconds = period_to - period_from

    host_results: list[dict[str, Any]] = []
    total_events = 0

    for host in hosts:
        hostid = host["hostid"]

        # Every problem that was open at some moment of the period. The
        # problem_time_* pair also returns one that began before the period
        # and was still open in it; time_from / time_till go by the moment a
        # problem began, so a host that went down the day before the period
        # and stayed down came out as 100 % available.
        events = client_manager.call(
            server_name,
            "event.get",
            {
                "hostids": [hostid],
                "problem_time_from": period_from,
                "problem_time_till": period_to,
                "source": 0,  # triggers
                "object": 0,  # triggers
                "value": 1,  # PROBLEM
                "output": ["eventid", "clock", "r_eventid"],
                "selectRelatedObject": ["triggerid", "priority"],
                "sortfield": ["clock"],
                "sortorder": "ASC",
            },
        )

        # The part of the period each problem covers
        intervals: list[tuple[int, int]] = []
        for event in events:
            event_time = int(event["clock"])
            start = max(event_time, period_from)
            end = period_to  # unresolved: open until the end of the period
            if event.get("r_eventid") and event["r_eventid"] != "0":
                recovery_events = client_manager.call(
                    server_name,
                    "event.get",
                    {
                        "eventids": [event["r_eventid"]],
                        "output": ["clock"],
                    },
                )
                if not recovery_events:
                    continue
                end = min(int(recovery_events[0]["clock"]), period_to)
            if end > start:
                intervals.append((start, end))

        event_count = len(intervals)
        total_events += event_count

        # Two problems open at the same time are one outage, not two: merge
        # the intervals before adding them up.
        problem_seconds = 0
        covered_till = period_from
        for start, end in sorted(intervals):
            start = max(start, covered_till)
            if end > start:
                problem_seconds += end - start
                covered_till = end

        if total_seconds > 0:
            availability_pct = ((total_seconds - problem_seconds) / total_seconds) * 100.0
        else:
            availability_pct = 100.0

        host_results.append(
            {
                "name": host.get("name") or host.get("host", ""),
                "event_count": event_count,
                "availability_pct": max(0.0, min(100.0, availability_pct)),
            }
        )

    # Overall availability
    if host_results:
        overall_pct = sum(h["availability_pct"] for h in host_results) / len(host_results)
    else:
        overall_pct = 100.0

    return {
        "hosts": host_results,
        "total_events": total_events,
        "availability_pct": overall_pct,
        "period_from": _ts_to_str(period_from, tz),
        "period_to": _ts_to_str(period_to, tz),
        "timezone": zone_name(_zone(tz)),
        "service_hours": params.get("service_hours", "24x7"),
        "operational_hours": params.get("operational_hours", "24x7"),
    }


# ---------------------------------------------------------------------------
# Capacity Report — Host
# ---------------------------------------------------------------------------

# Common item keys for capacity metrics
_CPU_KEYS = ["system.cpu.util", "system.cpu.util[,idle]"]
# "Memory utilization" of the stock Linux / Windows agent templates is keyed
# vm.memory.util (seen on 7.4); vm.memory.utilization is the older spelling.
_MEMORY_KEYS = ["vm.memory.utilization", "vm.memory.util", "vm.memory.size[pused]"]
# Linux/Windows by Zabbix agent templates (6.0+) collect filesystem usage
# as dependent items of vfs.fs.get, keyed vfs.fs.dependent.size[...]; the
# plain vfs.fs.size[...] key is what older templates and hand-made items
# use. item.get "search" is a substring match, so neither spelling finds
# the other - look for both, newest first (#84).
_DISK_KEYS = [
    "vfs.fs.dependent.size[/,pused]",
    "vfs.fs.dependent.size[C:,pused]",
    "vfs.fs.size[/,pused]",
    "vfs.fs.size[C:,pused]",
]

_METRIC_DEFS = [
    ("CPU Usage", _CPU_KEYS),
    ("Memory Usage", _MEMORY_KEYS),
    ("Disk Usage", _DISK_KEYS),
]


def _get_trend_stats(
    client_manager: ClientManager,
    server_name: str,
    itemid: str,
    period_from: int,
    period_to: int,
) -> dict[str, float] | None:
    """Fetch trend data for an item and compute avg/min/max."""
    trends = client_manager.call(
        server_name,
        "trend.get",
        {
            "itemids": [itemid],
            "time_from": period_from,
            "time_till": period_to,
            "output": ["value_avg", "value_min", "value_max"],
        },
    )
    if not trends:
        return None

    avg_vals = [float(t["value_avg"]) for t in trends]
    min_vals = [float(t["value_min"]) for t in trends]
    max_vals = [float(t["value_max"]) for t in trends]

    return {
        "avg": sum(avg_vals) / len(avg_vals),
        "min": min(min_vals),
        "max": max(max_vals),
    }


def _exact_item(
    client_manager: ClientManager,
    server_name: str,
    hostid: str,
    keys: list[str],
) -> list[dict[str, Any]]:
    """The host's item keyed exactly like one of *keys* (the first of them that
    exists), as a list of one item, or an empty list."""
    found = client_manager.call(
        server_name,
        "item.get",
        {
            "hostids": [hostid],
            "filter": {"key_": keys},
            "output": ["itemid", "key_", "name"],
        },
    )
    by_key = {item.get("key_"): item for item in found or []}
    for key in keys:
        if key in by_key:
            return [by_key[key]]
    return []


def _key_params(key: str) -> list[str]:
    """The parameters of an item key, unquoted: ``net.if.in["eth0",errors]``
    gives ``["eth0", "errors"]``. A key without brackets gives an empty list."""
    start = key.find("[")
    if start < 0 or not key.endswith("]"):
        return []
    body = key[start + 1 : -1]
    params: list[str] = []
    pos = 0
    while pos <= len(body):
        while pos < len(body) and body[pos] == " ":
            pos += 1
        if pos < len(body) and body[pos] == '"':
            pos += 1
            value = ""
            while pos < len(body) and body[pos] != '"':
                if body[pos] == "\\" and pos + 1 < len(body) and body[pos + 1] == '"':
                    pos += 1
                value += body[pos]
                pos += 1
            params.append(value)
            pos = body.find(",", pos)
            if pos < 0:
                break
            pos += 1
        else:
            end = body.find(",", pos)
            if end < 0:
                params.append(body[pos:].strip())
                break
            params.append(body[pos:end].strip())
            pos = end + 1
    return params


def fetch_capacity_host_data(
    client_manager: ClientManager,
    server_name: str,
    params: dict,
    *,
    tz: tzinfo | None = None,
) -> dict:
    """Fetch CPU/memory/disk capacity data per host.

    Parameters in *params*:
        hostgroupid or hostids, period_from (epoch), period_to (epoch)

    *tz* is the zone the period labels are rendered in (UTC when omitted).

    Returns a dict suitable as Jinja2 context for ``capacity_host.html``.
    """
    hosts = _get_hosts(client_manager, server_name, params)
    period_from = int(params["period_from"])
    period_to = int(params["period_to"])

    metrics: list[dict[str, Any]] = []

    for label, keys in _METRIC_DEFS:
        rows: list[dict[str, Any]] = []

        for host in hosts:
            hostid = host["hostid"]
            host_name = host.get("name") or host.get("host", "")

            # Find matching items for this host: an item keyed exactly like one
            # of *keys* first. "search" is a substring match, and with limit 1
            # the first row for system.cpu.util may as well be
            # system.cpu.util[,guest] or [,iowait].
            items = _exact_item(client_manager, server_name, hostid, keys)
            if not items:
                items = client_manager.call(
                    server_name,
                    "item.get",
                    {
                        "hostids": [hostid],
                        "search": {"key_": keys[0]},
                        "searchByAny": True,
                        "output": ["itemid", "key_", "name"],
                        "limit": 1,
                    },
                )
            # Try alternative keys if primary not found
            if not items and len(keys) > 1:
                for alt_key in keys[1:]:
                    items = client_manager.call(
                        server_name,
                        "item.get",
                        {
                            "hostids": [hostid],
                            "search": {"key_": alt_key},
                            "output": ["itemid", "key_", "name"],
                            "limit": 1,
                        },
                    )
                    if items:
                        break

            if not items:
                continue

            stats = _get_trend_stats(
                client_manager, server_name, items[0]["itemid"], period_from, period_to
            )
            if stats is None:
                continue

            # For cpu idle key, invert the value
            if items[0].get("key_", "").endswith(",idle]"):
                stats = {
                    "avg": 100.0 - stats["avg"],
                    "min": 100.0 - stats["max"],  # inverted
                    "max": 100.0 - stats["min"],  # inverted
                }

            rows.append(
                {
                    "endpoint": host_name,
                    "avg": stats["avg"],
                    "min": stats["min"],
                    "max": stats["max"],
                }
            )

        metrics.append({"label": label, "rows": rows})

    return {
        "hosts": hosts,
        "metrics": metrics,
        "period_from": _ts_to_str(period_from, tz),
        "period_to": _ts_to_str(period_to, tz),
        "timezone": zone_name(_zone(tz)),
    }


# ---------------------------------------------------------------------------
# Capacity Report — Network
# ---------------------------------------------------------------------------


def fetch_capacity_network_data(
    client_manager: ClientManager,
    server_name: str,
    params: dict,
    *,
    tz: tzinfo | None = None,
) -> dict:
    """Fetch network bandwidth/traffic data per interface.

    Parameters in *params*:
        hostgroupid or hostids, period_from (epoch), period_to (epoch)

    *tz* is the zone the period labels are rendered in (UTC when omitted).

    Returns a dict suitable as Jinja2 context for ``capacity_network.html``.
    """
    hosts_raw = _get_hosts(client_manager, server_name, params)
    period_from = int(params["period_from"])
    period_to = int(params["period_to"])

    cpu_rows: list[dict[str, Any]] = []
    host_results: list[dict[str, Any]] = []

    for host in hosts_raw:
        hostid = host["hostid"]
        host_name = host.get("name") or host.get("host", "")

        # CPU usage for this host
        cpu_stats: dict[str, float] | None = None
        cpu_items = _exact_item(client_manager, server_name, hostid, _CPU_KEYS)
        if not cpu_items:
            cpu_items = client_manager.call(
                server_name,
                "item.get",
                {
                    "hostids": [hostid],
                    "search": {"key_": "system.cpu.util"},
                    "output": ["itemid", "key_"],
                    "limit": 1,
                },
            )
        if cpu_items:
            cpu_stats = _get_trend_stats(
                client_manager, server_name, cpu_items[0]["itemid"], period_from, period_to
            )
            # For cpu idle key, invert the value (as the host report does)
            if cpu_stats and cpu_items[0].get("key_", "").endswith(",idle]"):
                cpu_stats = {
                    "avg": 100.0 - cpu_stats["avg"],
                    "min": 100.0 - cpu_stats["max"],
                    "max": 100.0 - cpu_stats["min"],
                }
            if cpu_stats:
                cpu_rows.append(
                    {
                        "endpoint": host_name,
                        "avg": cpu_stats["avg"],
                        "min": cpu_stats["min"],
                        "max": cpu_stats["max"],
                    }
                )

        # Network interfaces: look for net.if.in / net.if.out items
        net_items = client_manager.call(
            server_name,
            "item.get",
            {
                "hostids": [hostid],
                "search": {"key_": "net.if"},
                "output": ["itemid", "key_", "name", "units"],
            },
        )

        # Group items by interface name (extract from key)
        iface_map: dict[str, dict[str, str]] = {}
        for item in net_items:
            key = item.get("key_", "")
            # Parse interface name from keys like net.if.in[eth0], net.if.out[eth0]
            key_params = _key_params(key)
            if key_params:
                # net.if.in["eth0"]: the quotes are key syntax, not the name,
                # and a comma inside them ("Intel, #2") does not end it
                iface_name = key_params[0].strip("'")
                if iface_name not in iface_map:
                    iface_map[iface_name] = {}
                units = str(item.get("units", "") or "")
                if units in ("Bps", "B/s", "B"):
                    # only an item that says it counts bytes is multiplied by 8
                    iface_map[iface_name]["bytes"] = "1"
                # the traffic item itself: net.if.in[eth0] or net.if.in[eth0,bytes],
                # not net.if.in[eth0,errors] / [eth0,dropped] / [eth0,packets]
                if len(key_params) > 1 and key_params[1].lower() not in ("", "bytes"):
                    continue
                # net.if.get.in / .out: Linux by Zabbix agent of Zabbix 8.0
                if key.startswith(("net.if.in[", "net.if.get.in[")):
                    iface_map[iface_name]["in"] = item["itemid"]
                elif key.startswith(("net.if.out[", "net.if.get.out[")):
                    iface_map[iface_name]["out"] = item["itemid"]

        interfaces: list[dict[str, Any]] = []
        for iface_name, item_ids in sorted(iface_map.items()):
            # Get bandwidth from either in or out trends
            max_bps = 0.0
            for direction in ("in", "out"):
                itemid = item_ids.get(direction)
                if not itemid:
                    continue
                stats = _get_trend_stats(
                    client_manager, server_name, itemid, period_from, period_to
                )
                if stats and stats["max"] > max_bps:
                    max_bps = stats["max"]

            # To Mbit/s. The interface items of the Zabbix templates are bits per
            # second already (units "bps": change per second, multiplied by 8 in
            # preprocessing), so multiplying by 8 here printed eight times the
            # traffic. It is done only for an item whose units say bytes.
            factor = 8.0 if item_ids.get("bytes") else 1.0
            bandwidth_mbps = max_bps * factor / 1_000_000.0

            # CPU stats for this interface context (same host-level CPU)
            cpu_stat = cpu_stats if cpu_stats else {"avg": 0.0, "min": 0.0, "max": 0.0}

            interfaces.append(
                {
                    "name": iface_name,
                    "bandwidth_mbps": bandwidth_mbps,
                    "cpu_avg": cpu_stat["avg"],
                    "cpu_min": cpu_stat["min"],
                    "cpu_max": cpu_stat["max"],
                    # False: no CPU item or no trend data, the three values
                    # above are zeros that stand for "unknown". The numbers
                    # stay numbers so that custom templates written against
                    # them keep rendering; the built-in report prints n/a.
                    "cpu_known": bool(cpu_stats),
                }
            )

        host_results.append({"name": host_name, "interfaces": interfaces})

    return {
        "hosts": host_results,
        "cpu_rows": cpu_rows,
        "period_from": _ts_to_str(period_from, tz),
        "period_to": _ts_to_str(period_to, tz),
        "timezone": zone_name(_zone(tz)),
    }


# ---------------------------------------------------------------------------
# Backup Report
# ---------------------------------------------------------------------------


def fetch_backup_data(
    client_manager: ClientManager,
    server_name: str,
    params: dict,
    *,
    tz: tzinfo | None = None,
) -> dict:
    """Fetch backup status per host per day.

    Parameters in *params*:
        hostgroupid or hostids, period_from (epoch), period_to (epoch),
        period_label (str, e.g. "March 2026"),
        backup_item_key (str, optional — defaults to searching for common
        backup item keys)

    *tz* is the zone days are cut in and period labels are rendered in
    (UTC when omitted).

    Returns a dict suitable as Jinja2 context for ``backup.html``.
    """
    hosts = _get_hosts(client_manager, server_name, params)
    period_from = int(params["period_from"])
    period_to = int(params["period_to"])
    period_label = params.get("period_label", "")
    backup_key = params.get("backup_item_key", "")

    # Determine the day numbers in the report period. Days are cut at
    # local midnight in the report zone, so a backup that ran at 23:30
    # in Prague lands on that day and not on the next UTC day.
    zone = _zone(tz)
    from_dt = datetime.fromtimestamp(period_from, tz=zone)
    to_dt = datetime.fromtimestamp(period_to, tz=zone)

    # The days of the period, oldest first. A column is labelled with the
    # day number while that is unambiguous; a period that reaches the same
    # day number twice (more than a month) gets "day.month." labels, or
    # 5 October and 5 November would share one column.
    dates: list[tuple[int, int]] = []
    current = from_dt
    while current < to_dt:
        if (current.month, current.day) not in dates:
            dates.append((current.month, current.day))
        current = current.replace(hour=0, minute=0, second=0) + timedelta(days=1)
    by_number = len({day for _, day in dates}) == len(dates)
    day_label: dict[tuple[int, int], int | str] = {
        (month, day): day if by_number else f"{day}.{month}." for month, day in dates
    }
    days: list[int | str] = [day_label[d] for d in dates]

    backup_matrix: list[dict[str, Any]] = []

    # Common backup-related item key patterns
    search_keys = (
        [backup_key] if backup_key else [
            "backup",
            "veeam",
            "bacula",
            "borg",
            "restic",
        ]
    )

    for host in hosts:
        hostid = host["hostid"]
        host_name = host.get("name") or host.get("host", "")

        # Find backup-related items
        backup_items: list[dict[str, Any]] = []
        for key in search_keys:
            items = client_manager.call(
                server_name,
                "item.get",
                {
                    "hostids": [hostid],
                    "search": {"key_": key},
                    "output": ["itemid", "key_", "name", "value_type"],
                },
            )
            if items:
                backup_items.extend(items)
                break  # Use the first matching key pattern

        statuses: dict[int | str, bool] = {}

        if backup_items:
            # Use the first matching item
            item = backup_items[0]

            # Fetch history for the period
            # value_type: 0=float, 1=str, 2=log, 3=unsigned, 4=text
            history_type = item.get("value_type", "3")
            history = client_manager.call(
                server_name,
                "history.get",
                {
                    "itemids": [item["itemid"]],
                    "time_from": period_from,
                    "time_till": period_to,
                    "output": ["clock", "value"],
                    "history": history_type,
                    "sortfield": "clock",
                    "sortorder": "ASC",
                },
            )

            # Group by day and determine success/failure
            for record in history:
                ts = int(record["clock"])
                dt = datetime.fromtimestamp(ts, tz=zone)
                day_num = day_label.get((dt.month, dt.day))
                if day_num is None:
                    continue

                value = record.get("value", "")
                # Determine success: numeric 1/0, or string-based. A bare
                # "1" is covered by the numeric branch; as a keyword it made
                # every text with the digit in it a success ("exit code 1",
                # a date, "failed 10 jobs").
                try:
                    numeric_val = float(value)
                    success = numeric_val >= 1.0
                except (ValueError, TypeError):
                    value_lower = str(value).lower()
                    success = any(
                        kw in value_lower for kw in ("success", "ok", "completed")
                    )

                # Keep the latest status for each day
                statuses[day_num] = success
        else:
            # Also check triggers for backup-related problems
            triggers = client_manager.call(
                server_name,
                "trigger.get",
                {
                    "hostids": [hostid],
                    "search": {"description": "backup"},
                    "output": ["triggerid", "description"],
                    "limit": 5,
                },
            )

            if triggers:
                triggerids = [t["triggerid"] for t in triggers]
                # Every problem that was open at some moment of the period
                # (problem_time_*, as in the availability report): time_from /
                # time_till go by the moment a problem began, so a backup that
                # failed before the period and stayed failed was all green.
                events = client_manager.call(
                    server_name,
                    "event.get",
                    {
                        "objectids": triggerids,
                        "problem_time_from": period_from,
                        "problem_time_till": period_to,
                        "source": 0,
                        "object": 0,
                        "value": 1,  # PROBLEM
                        "output": ["eventid", "clock", "r_eventid"],
                        "sortfield": ["clock"],
                        "sortorder": "ASC",
                    },
                )
                recovery_ids = [
                    e["r_eventid"] for e in events
                    if e.get("r_eventid") and e["r_eventid"] != "0"
                ]
                recovered_at: dict[str, int] = {}
                if recovery_ids:
                    for recovery in client_manager.call(
                        server_name,
                        "event.get",
                        {"eventids": recovery_ids, "output": ["eventid", "clock"]},
                    ):
                        recovered_at[recovery["eventid"]] = int(recovery["clock"])

                # A day is a problem day when a problem was open on it, not
                # only on the day the problem began.
                problem_days: set[int | str | None] = set()
                for event in events:
                    start = max(int(event["clock"]), period_from)
                    end = period_to  # unresolved: open until the end of the period
                    if event.get("r_eventid") and event["r_eventid"] != "0":
                        if event["r_eventid"] not in recovered_at:
                            continue
                        end = min(recovered_at[event["r_eventid"]], period_to)
                    current = datetime.fromtimestamp(start, tz=zone)
                    # a problem over at midnight sharp did not reach into that day
                    last = datetime.fromtimestamp(max(start, end - 1), tz=zone)
                    while (current.year, current.month, current.day) <= (last.year, last.month, last.day):
                        problem_days.add(day_label.get((current.month, current.day)))
                        current = current.replace(hour=12, minute=0, second=0) + timedelta(days=1)

                for day in days:
                    statuses[day] = day not in problem_days

        backup_matrix.append({"host": host_name, "statuses": statuses})

    return {
        "backup_matrix": backup_matrix,
        "days": days,
        "period_label": period_label,
        "period_from": _ts_to_str(period_from, tz),
        "period_to": _ts_to_str(period_to, tz),
        "timezone": zone_name(zone),
    }
