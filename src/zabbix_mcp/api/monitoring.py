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

"""Zabbix API method definitions for the Monitoring category.

Covers dashboards, template dashboards, reports, HA nodes, history, trends,
events, problems, maps, tasks, and SLAs.
"""

from zabbix_mcp.api.types import MethodDef, ParamDef
from zabbix_mcp.api.common import (
    COMMON_GET_PARAMS,
    CREATE_PARAMS,
    DELETE_PARAMS,
    UPDATE_PARAMS,
)

# ---------------------------------------------------------------------------
# Dashboard
# ---------------------------------------------------------------------------

_DASHBOARD_GET = MethodDef(
    api_method="dashboard.get",
    tool_name="dashboard_get",
    description=(
        "Retrieve dashboards with their widgets, pages, and user/group sharing "
        "settings. Dashboards are the primary visualization surface in Zabbix, "
        "containing pages with widgets that display graphs, maps, problems, "
        "and other monitoring data. Use the 'output' parameter to control which "
        "fields are returned and 'selectPages' / 'selectUsers' / 'selectUserGroups' "
        "in the filter to include related objects."
    ),
    read_only=True,
    compact_fields=("dashboardid", "name"),
    params=COMMON_GET_PARAMS + [
        ParamDef(
            "dashboardids", "list[str]",
            "Return only dashboards with the given IDs.",
        ),
        ParamDef(
            "selectPages", "str",
            "Include dashboard pages and their widgets in the output. "
            "Set to 'extend' to return all page/widget fields.",
        ),
    ],
)

_DASHBOARD_CREATE = MethodDef(
    api_method="dashboard.create",
    tool_name="dashboard_create",
    description=(
        "Create a new dashboard. Requires at minimum a 'name' and at least one "
        "page with widgets. Widgets reference items, graphs, maps, or other "
        "Zabbix objects. Params example: {\"name\": \"My Dashboard\", \"pages\": "
        "[{\"widgets\": [{\"type\": \"problems\", \"x\": 0, \"y\": 0, \"width\": 36, "
        "\"height\": 5, \"fields\": [{\"type\": 2, \"name\": \"groupids.0\", \"value\": \"<groupid>\"}]}]}]} "
        "(a problems widget for one host group; field type 2 is a host group, 3 a host, 4 an item, "
        "1 text, 0 a number). From Zabbix 7.0 a list field is indexed (groupids.0, groupids.1); "
        "before 7.0 it is named groupids, one field per value. The grid is 72 columns wide from "
        "7.0 (24 before), x and width count in columns."
    ),
    read_only=False,
    params=CREATE_PARAMS,
)

_DASHBOARD_UPDATE = MethodDef(
    api_method="dashboard.update",
    tool_name="dashboard_update",
    description=(
        "Update an existing dashboard. The params dict must include "
        "'dashboardid'. Any pages or widgets provided will fully replace "
        "the existing ones, so include all desired pages/widgets in the update."
    ),
    read_only=False,
    params=UPDATE_PARAMS,
)

_DASHBOARD_DELETE = MethodDef(
    api_method="dashboard.delete",
    tool_name="dashboard_delete",
    description=(
        "Delete one or more dashboards by their IDs. This permanently removes "
        "the dashboard and all its pages and widgets."
    ),
    read_only=False,
    params=DELETE_PARAMS,
)

# ---------------------------------------------------------------------------
# Template Dashboard
# ---------------------------------------------------------------------------

_TEMPLATEDASHBOARD_GET = MethodDef(
    api_method="templatedashboard.get",
    tool_name="templatedashboard_get",
    description=(
        "Retrieve dashboards that belong to templates. Template dashboards are "
        "defined on templates and automatically appear on hosts linked to those "
        "templates. This is useful for standardising monitoring views across "
        "many hosts. Filter by templateids to find dashboards belonging to "
        "specific templates, or by dashboardids for direct lookup."
    ),
    read_only=True,
    compact_fields=("dashboardid", "name", "templateid"),
    params=COMMON_GET_PARAMS + [
        ParamDef(
            "templateids", "list[str]",
            "Return only dashboards that belong to the given templates.",
        ),
        ParamDef(
            "dashboardids", "list[str]",
            "Return only template dashboards with the given IDs.",
        ),
    ],
)

_TEMPLATEDASHBOARD_CREATE = MethodDef(
    api_method="templatedashboard.create",
    tool_name="templatedashboard_create",
    description=(
        "Create a new template dashboard. Must specify 'templateid' to associate "
        "the dashboard with a template. The dashboard will be inherited by all "
        "hosts linked to that template."
    ),
    read_only=False,
    params=CREATE_PARAMS,
)

_TEMPLATEDASHBOARD_UPDATE = MethodDef(
    api_method="templatedashboard.update",
    tool_name="templatedashboard_update",
    description=(
        "Update a template dashboard. Params must include 'dashboardid'. Changes "
        "propagate to all hosts linked to the parent template."
    ),
    read_only=False,
    params=UPDATE_PARAMS,
)

_TEMPLATEDASHBOARD_DELETE = MethodDef(
    api_method="templatedashboard.delete",
    tool_name="templatedashboard_delete",
    description=(
        "Delete one or more template dashboards by their IDs. The dashboard "
        "will be removed from all hosts linked to the parent template."
    ),
    read_only=False,
    params=DELETE_PARAMS,
)

# ---------------------------------------------------------------------------
# Report
# ---------------------------------------------------------------------------

_REPORT_GET = MethodDef(
    api_method="report.get",
    tool_name="report_get",
    description=(
        "Retrieve scheduled reports. Reports are generated from dashboards on a "
        "schedule and delivered to users or user groups via email or other media. "
        "Filter by reportids for direct lookup or by dashboardids to find all "
        "reports generated from specific dashboards."
    ),
    read_only=True,
    compact_fields=("reportid", "name", "status"),
    params=COMMON_GET_PARAMS + [
        ParamDef(
            "reportids", "list[str]",
            "Return only reports with the given IDs.",
        ),
        ParamDef(
            "dashboardids", "list[str]",
            "Return only reports associated with the given dashboard IDs.",
            api_name="filter.dashboardid",
        ),
    ],
)

_REPORT_CREATE = MethodDef(
    api_method="report.create",
    tool_name="report_create",
    description=(
        "Create a new scheduled report. Requires 'name', 'dashboardid', and a "
        "schedule definition. Reports render a dashboard to PDF and deliver it "
        "to the configured recipients."
    ),
    read_only=False,
    params=CREATE_PARAMS,
)

_REPORT_UPDATE = MethodDef(
    api_method="report.update",
    tool_name="report_update",
    description=(
        "Update a scheduled report. Params must include 'reportid'. Use this to "
        "change the schedule, recipients, or associated dashboard."
    ),
    read_only=False,
    params=UPDATE_PARAMS,
)

_REPORT_DELETE = MethodDef(
    api_method="report.delete",
    tool_name="report_delete",
    description=(
        "Delete one or more scheduled reports by their IDs."
    ),
    read_only=False,
    params=DELETE_PARAMS,
)

# ---------------------------------------------------------------------------
# HA Node
# ---------------------------------------------------------------------------

_HANODE_GET = MethodDef(
    api_method="hanode.get",
    tool_name="hanode_get",
    description=(
        "Retrieve Zabbix server High Availability (HA) cluster nodes. Returns "
        "information about each node's status, address, last access time, and "
        "role (active / standby / stopped / unavailable). Use this to monitor "
        "the health of a Zabbix HA cluster. This is a read-only method; HA "
        "nodes are managed by the Zabbix server process, not via the API."
    ),
    read_only=True,
    compact_fields=("ha_nodeid", "name", "status", "address"),
    params=COMMON_GET_PARAMS + [
        ParamDef(
            "ha_nodeids", "list[str]",
            "Return only HA nodes with the given IDs.",
        ),
    ],
)

# ---------------------------------------------------------------------------
# History
# ---------------------------------------------------------------------------

_HISTORY_GET = MethodDef(
    api_method="history.get",
    tool_name="history_get",
    description=(
        "Retrieve historical item data (collected metric values). History stores "
        "every collected value and is the most granular data source in Zabbix. "
        "Always specify the 'history' parameter to select the correct data type "
        "(0=numeric float, 1=character/string, 2=log, 3=numeric unsigned, "
        "4=text, 5=binary on 7.0+, 6=JSON on 8.0+; Zabbix assumes 3 when omitted). "
        "Use 'time_from' and 'time_till' (Unix timestamp, ISO 8601 or a relative time such as now-1h) to bound "
        "the time range. Combine with 'itemids' or 'hostids' to target specific "
        "metrics. For long time ranges, consider using trend.get instead as it "
        "returns aggregated min/avg/max values and is more efficient. "
        "With 'itemids' the newest values come first unless a sort is given, so "
        "'limit' keeps the latest ones. "
        "Identifiers come first: an item ID cannot be derived from a host name or "
        "a metric name, it has to be looked up. Resolve it with item_get (hostids "
        "or a host filter plus search on key_ or name; output itemid, name, key_, "
        "value_type, units), then pass the IDs as 'itemids' and the item's "
        "value_type as 'history'. For one item known by host name and key, "
        "item_history_summary_get does the lookup itself and returns the values "
        "with min / avg / max in one call."
    ),
    read_only=True,
    params=COMMON_GET_PARAMS + [
        ParamDef(
            "hostids", "list[str]",
            "Return only history for the given host IDs.",
        ),
        ParamDef(
            "itemids", "list[str]",
            "Return only history for the given item IDs (from item_get; never guessed). "
            "Needed for a scoped answer: without itemids or hostids the call returns "
            "the values of every item of the selected type.",
        ),
        ParamDef(
            "history", "int",
            "History data type to retrieve: 0=numeric float, 1=character/string, "
            "2=log, 3=numeric unsigned (Zabbix default when omitted), 4=text, "
            "5=binary (7.0+), 6=JSON (8.0+). Must match the item's value_type, "
            "otherwise the result is empty.",
        ),
        ParamDef(
            "time_from", "timestamp",
            "Return only data collected after this time (Unix timestamp, ISO 8601 date-time such as 2026-04-01T08:00:00Z, or a relative time such as now-1h, now/d or now-7d/d; a value without a zone is read in the zone resolved for the call) (inclusive).",
        ),
        ParamDef(
            "time_till", "timestamp",
            "Return only data collected before this time (Unix timestamp, ISO 8601 date-time such as 2026-04-01T08:00:00Z, or a relative time such as now-1h, now/d or now-7d/d; a value without a zone is read in the zone resolved for the call) (inclusive).",
        ),
    ],
)

_HISTORY_CLEAR = MethodDef(
    api_method="history.clear",
    tool_name="history_clear",
    description=(
        "Clear (delete) history data for the specified items. This permanently "
        "removes all stored historical values for the given items. Use with "
        "caution as this operation cannot be undone. "
        "Note: not supported when TimescaleDB is used for history storage."
    ),
    read_only=False,
    params=[
        ParamDef(
            "itemids", "list[str]",
            "Array of item IDs whose history data should be cleared.",
            required=True,
        ),
    ],
    array_param="itemids",
)

_HISTORY_PUSH = MethodDef(
    api_method="history.push",
    tool_name="history_push",
    description=(
        "Push historical data directly into Zabbix. This allows external systems "
        "to inject metric values. Each entry must include 'itemid', 'clock' "
        "(Unix timestamp, ISO 8601 date-time or a relative time such as now-1h), 'ns' (nanoseconds), and 'value'. The item must exist "
        "and be of type 'Zabbix trapper' or 'Dependent item'."
    ),
    read_only=False,
    params=[
        ParamDef(
            "items", "list",
            "Array of history objects to push. Each object must have: "
            "'itemid' (str), 'clock' (Unix timestamp, ISO 8601 date-time or a relative time such as now-1h), 'ns' (int, nanoseconds), "
            "'value' (str). Example: [{\"itemid\": \"12345\", \"clock\": 1609459200, "
            "\"ns\": 0, \"value\": \"42.5\"}]",
            required=True,
        ),
    ],
    array_param="items",
)

# ---------------------------------------------------------------------------
# Trend
# ---------------------------------------------------------------------------

_TREND_GET = MethodDef(
    api_method="trend.get",
    tool_name="trend_get",
    description=(
        "Retrieve trend data (hourly aggregated min/avg/max values). Trends are "
        "calculated from history and provide a compact, long-term view of metric "
        "behaviour. Each record covers a one-hour period and includes the "
        "minimum, average, and maximum values as well as the number of values "
        "collected. Use trends instead of history for time ranges spanning days "
        "or more to reduce data volume. Filter by 'itemids' and use 'time_from' "
        "/ 'time_till' to bound the time range. The item IDs have to be looked up "
        "first with item_get (output itemid, name, key_, value_type, units); only "
        "numeric items (value_type 0 or 3) have trends. trend.get cannot sort, "
        "and the order of the hours is the database's own: newest first on some "
        "installations, oldest first on others. Do not rely on it and do not cut "
        "with 'limit' (it may keep either end of the period): bound the period "
        "with 'time_from' / 'time_till' and order the rows by 'clock'."
    ),
    read_only=True,
    params=COMMON_GET_PARAMS + [
        ParamDef(
            "itemids", "list[str]",
            "Return only trend data for the given item IDs (from item_get; never guessed). "
            "Needed for a scoped answer: without them the call returns trends of every item.",
        ),
        ParamDef(
            "time_from", "timestamp",
            "Return only trend data after this time (Unix timestamp, ISO 8601 date-time such as 2026-04-01T08:00:00Z, or a relative time such as now-1h, now/d or now-7d/d; a value without a zone is read in the zone resolved for the call) (inclusive).",
        ),
        ParamDef(
            "time_till", "timestamp",
            "Return only trend data before this time (Unix timestamp, ISO 8601 date-time such as 2026-04-01T08:00:00Z, or a relative time such as now-1h, now/d or now-7d/d; a value without a zone is read in the zone resolved for the call) (inclusive).",
        ),
    ],
)

# ---------------------------------------------------------------------------
# Event
# ---------------------------------------------------------------------------

_EVENT_GET = MethodDef(
    api_method="event.get",
    tool_name="event_get",
    description=(
        "Retrieve events generated by triggers, discovery rules, or "
        "autoregistration. Events form the full audit trail of state changes. "
        "For active/current problems only, prefer problem.get instead. Use "
        "event.get when you need the complete event history including resolved "
        "events, or when you need to correlate PROBLEM and OK events. "
        "Filter by 'source' (0=trigger, 1=discovery, 2=autoregistration, "
        "3=internal) and 'object' to narrow results. Use 'time_from'/'time_till' "
        "for time-bounded queries and 'severity_min' to filter by importance. "
        "The newest events come first unless a sort is given, so 'limit' keeps "
        "the latest ones."
    ),
    read_only=True,
    compact_fields=("eventid", "name", "severity", "clock", "value", "r_eventid"),
    params=COMMON_GET_PARAMS + [
        ParamDef(
            "eventids", "list[str]",
            "Return only events with the given IDs.",
        ),
        ParamDef(
            "groupids", "list[str]",
            "Return only events for hosts belonging to the given host groups.",
        ),
        ParamDef(
            "hostids", "list[str]",
            "Return only events for the given hosts.",
        ),
        ParamDef(
            "objectids", "list[str]",
            "Return only events for the given trigger/item/LLD rule IDs "
            "(depends on the 'object' parameter).",
        ),
        ParamDef(
            "source", "int",
            "Event source: 0=trigger (default), 1=discovery, "
            "2=autoregistration, 3=internal.",
        ),
        ParamDef(
            "object", "int",
            "Event object type: 0=trigger, 1=discovered host, "
            "2=discovered service, 3=autoregistration event, 4=item, "
            "5=LLD rule.",
        ),
        ParamDef(
            "time_from", "timestamp",
            "Return only events generated after this time (Unix timestamp, ISO 8601 date-time such as 2026-04-01T08:00:00Z, or a relative time such as now-1h, now/d or now-7d/d; a value without a zone is read in the zone resolved for the call) (inclusive).",
        ),
        ParamDef(
            "time_till", "timestamp",
            "Return only events generated before this time (Unix timestamp, ISO 8601 date-time such as 2026-04-01T08:00:00Z, or a relative time such as now-1h, now/d or now-7d/d; a value without a zone is read in the zone resolved for the call) (inclusive).",
        ),
        ParamDef(
            "value", "int",
            "Event value filter: 0=OK (resolved), 1=PROBLEM (active).",
        ),
        ParamDef(
            "severity_min", "int",
            "Return only events with severity greater than or equal to this "
            "value: 0=not classified, 1=information, 2=warning, 3=average, "
            "4=high, 5=disaster.",
        ),
        ParamDef(
            "acknowledged", "bool",
            "If true, return only acknowledged events. If false, only "
            "unacknowledged events.",
        ),
    ],
)

_EVENT_ACKNOWLEDGE = MethodDef(
    api_method="event.acknowledge",
    tool_name="event_acknowledge",
    description=(
        "Acknowledge, close, suppress, or change the severity of events. This "
        "is the primary method for responding to alerts in Zabbix. The 'action' "
        "parameter is a bitmask controlling what happens: 1=close problem, "
        "2=acknowledge, 4=add message, 8=change severity, 16=unacknowledge, "
        "32=suppress (6.2+, with 'suppress_until'), 64=unsuppress (6.2+), "
        "128=make the event a cause (6.4+), 256=make the event a symptom of "
        "another event (6.4+, with 'cause_eventid'). Combine values to perform "
        "multiple actions at once, e.g. action=6 means acknowledge + add "
        "message. Pairs that exclude each other are refused by Zabbix: 2 with "
        "16, 32 with 64, 128 with 256, and 1 with 32 or 64. Closing, "
        "suppressing and rank changes are carried out by the Zabbix server a "
        "few seconds after the call, and a part that changes nothing at that "
        "moment (unsuppress of a problem that is not suppressed, 128 on an "
        "event that is already a cause) is skipped without an error: read the "
        "problem back before the next step that depends on it."
    ),
    read_only=False,
    params=[
        ParamDef(
            "eventids", "list[str]",
            "IDs of the events to update. At least one event ID is required.",
            required=True,
        ),
        ParamDef(
            "action", "int",
            "Acknowledge action bitmask: 1=close problem, 2=acknowledge, "
            "4=add message, 8=change severity, 16=unacknowledge, 32=suppress, "
            "64=unsuppress, 128=change rank to cause, 256=change rank to "
            "symptom. Combine values for multiple actions (e.g. 6 = "
            "acknowledge + add message).",
            required=True,
        ),
        ParamDef(
            "message", "str",
            "Comment text to attach to the event. Used when action includes "
            "4 (add message).",
        ),
        ParamDef(
            "severity", "int",
            "New trigger severity: 0=not classified, 1=information, 2=warning, "
            "3=average, 4=high, 5=disaster. Used when action includes "
            "8 (change severity).",
        ),
        ParamDef(
            "suppress_until", "timestamp",
            "Until when the event stays suppressed (Unix timestamp, ISO 8601 date-time such as 2026-04-01T08:00:00Z, or a relative time such as now+2h or now/d; a value without a zone is read in the zone resolved for the call); 0 suppresses it "
            "indefinitely. Used when action includes 32 (suppress). Zabbix 6.2+.",
        ),
        ParamDef(
            "cause_eventid", "str",
            "ID of the cause event the given events become symptoms of. Required "
            "when action includes 256 (change rank to symptom). Zabbix 6.4+.",
        ),
    ],
)

# ---------------------------------------------------------------------------
# Problem
# ---------------------------------------------------------------------------

_PROBLEM_GET = MethodDef(
    api_method="problem.get",
    tool_name="problem_get",
    description=(
        "Low-level audit retrieval of unresolved Zabbix problems. Returns "
        "raw rows with numeric severities and Unix timestamps, no host "
        "name, no severity label. "
        "**For an operator chat question** ('what is wrong right now', "
        "'active problems', 'current alerts', 'real problems') call "
        "problem_active_get instead -- it returns the same problems but "
        "with disabled-trigger/host noise dropped, host names attached, "
        "and human-readable time/severity, so the LLM does not have to "
        "post-process or chain three tools. "
        "Reach for problem_get only when you specifically need raw rows "
        "for a script, a bulk audit of every problem (including stale "
        "ones), or filters problem_active_get does not expose "
        "('acknowledged', 'suppressed', 'recent', 'time_from', 'time_till'). "
        "For historical events (including resolved), use event.get instead. "
        "The newest problems come first unless a sort is given."
    ),
    read_only=True,
    # objectid is needed by problem_get(monitored=True) post-filter to
    # cross-reference problems with their trigger / host status.
    compact_fields=("eventid", "name", "severity", "clock", "r_clock", "objectid"),
    params=COMMON_GET_PARAMS + [
        ParamDef(
            "eventids", "list[str]",
            "Return only problems with the given event IDs.",
        ),
        ParamDef(
            "groupids", "list[str]",
            "Return only problems for hosts in the given host groups.",
        ),
        ParamDef(
            "hostids", "list[str]",
            "Return only problems for the given hosts.",
        ),
        ParamDef(
            "objectids", "list[str]",
            "Return only problems for the given trigger/item/LLD rule IDs.",
        ),
        ParamDef(
            "source", "int",
            "Problem source: 0=trigger (default), 1=discovery, "
            "2=autoregistration, 3=internal.",
        ),
        ParamDef(
            "object", "int",
            "Problem object type: 0=trigger, 1=discovered host, "
            "2=discovered service, 3=autoregistration, 4=item, 5=LLD rule.",
        ),
        ParamDef(
            "time_from", "timestamp",
            "Return only problems created after this time (Unix timestamp, ISO 8601 date-time such as 2026-04-01T08:00:00Z, or a relative time such as now-1h, now/d or now-7d/d; a value without a zone is read in the zone resolved for the call).",
        ),
        ParamDef(
            "time_till", "timestamp",
            "Return only problems created before this time (Unix timestamp, ISO 8601 date-time such as 2026-04-01T08:00:00Z, or a relative time such as now-1h, now/d or now-7d/d; a value without a zone is read in the zone resolved for the call).",
        ),
        ParamDef(
            "acknowledged", "bool",
            "Filter by acknowledgement state: true=acknowledged only, "
            "false=unacknowledged only.",
        ),
        ParamDef(
            "severity_min", "int",
            "Minimum severity to return: 0=not classified, 1=information, "
            "2=warning, 3=average, 4=high, 5=disaster.",
        ),
        ParamDef(
            "suppressed", "bool",
            "Filter by suppression state: true = only suppressed problems "
            "(silenced by a maintenance window or by hand), false = only "
            "problems that are not suppressed. Omit it for both.",
        ),
        ParamDef(
            "recent", "bool",
            "true = also return problems that were resolved a moment ago "
            "(for as long as 'Display OK triggers for' in the Zabbix settings "
            "says); false or omitted = unresolved problems only. It is not a "
            "filter for new problems: use time_from for that.",
        ),
        ParamDef(
            "evaltype", "int",
            "Tag filter evaluation mode: 0=AND/OR (default, all tag "
            "conditions must match), 2=OR (any tag condition may match).",
        ),
        ParamDef(
            "monitored", "bool",
            "If true, drop problems whose trigger is disabled (status != 0) "
            "or whose host is disabled (status != 0). Same semantic as "
            "host_get's 'monitored' / item_get's 'monitored'. Useful to "
            "skip stale problems lingering on de-monitored objects. "
            "Default: false (returns every problem Zabbix has on file).",
        ),
    ],
)

# ---------------------------------------------------------------------------
# Map (sysmap)
# ---------------------------------------------------------------------------

_MAP_GET = MethodDef(
    api_method="map.get",
    tool_name="map_get",
    description=(
        "Retrieve network maps (sysmaps). Maps provide a visual topology view "
        "of your infrastructure, showing hosts, host groups, triggers, and the "
        "connections between them. Maps can contain elements (hosts, groups, "
        "images, triggers) and links (connections with status indicators). "
        "Use 'selectSelements' (the map elements; the Zabbix name has two "
        "'s', it is not 'selectElements') and 'selectLinks' in extra_params "
        "to include map structure details."
    ),
    read_only=True,
    compact_fields=("sysmapid", "name"),
    params=COMMON_GET_PARAMS + [
        ParamDef(
            "sysmapids", "list[str]",
            "Return only maps with the given IDs.",
        ),
    ],
)

_MAP_CREATE = MethodDef(
    api_method="map.create",
    tool_name="map_create",
    description=(
        "Create a new network map. Requires at minimum 'name', 'width', and "
        "'height'. Add elements (hosts, host groups, images) and links "
        "(connections between elements) to build the map topology."
    ),
    read_only=False,
    params=CREATE_PARAMS,
)

_MAP_UPDATE = MethodDef(
    api_method="map.update",
    tool_name="map_update",
    description=(
        "Update an existing network map. Params must include 'sysmapid'. "
        "Any elements or links provided will fully replace the existing ones."
    ),
    read_only=False,
    params=UPDATE_PARAMS,
)

_MAP_DELETE = MethodDef(
    api_method="map.delete",
    tool_name="map_delete",
    description=(
        "Delete one or more network maps by their IDs."
    ),
    read_only=False,
    params=DELETE_PARAMS,
)

# ---------------------------------------------------------------------------
# Task
# ---------------------------------------------------------------------------

_TASK_GET = MethodDef(
    api_method="task.get",
    tool_name="task_get",
    description=(
        "Retrieve tasks. Tasks are internal Zabbix work items such as "
        "diagnostic data collection requests or item value checks. Use this "
        "to monitor the status of previously created tasks."
    ),
    read_only=True,
    compact_fields=("taskid", "type", "status"),
    # task.get does not accept search/filter/limit/sortfield - it filters
    # only by ``taskids``. Anything else, the ``proxyids`` this tool used to
    # offer included, returns ``Invalid parameter "/": unexpected parameter``
    # on every release from 6.0 to 8.0.
    params=[
        ParamDef("output", "str", "Fields to return ('extend' for all)."),
        ParamDef(
            "taskids", "list[str]",
            "Return only tasks with the given IDs.",
        ),
        ParamDef(
            "extra_params", "dict",
            "Additional API parameters not covered above (e.g. ``preservekeys``).",
        ),
    ],
)

_TASK_CREATE = MethodDef(
    api_method="task.create",
    tool_name="task_create",
    description=(
        "Create a new task. Supported task types include requesting a check "
        "now for an item or requesting diagnostic information. "
        "Example for 'check now': {\"type\": 6, \"request\": {\"itemid\": \"12345\"}}. "
        "The task is picked up asynchronously by the Zabbix server or proxy."
    ),
    read_only=False,
    params=[
        ParamDef(
            "params", "dict",
            "Task definition as a JSON dictionary. Must include 'type' and a "
            "'request' object appropriate for the task type.",
            required=True,
        ),
    ],
)

# ---------------------------------------------------------------------------
# SLA (Service Level Agreement) — Zabbix 6.0+
# ---------------------------------------------------------------------------

_SLA_GET = MethodDef(
    api_method="sla.get",
    tool_name="sla_get",
    description=(
        "Retrieve SLA definitions. SLAs measure service availability against "
        "defined targets (e.g. 99.9% uptime). Each SLA has a schedule, SLO "
        "(Service Level Objective) percentage, and is linked to services via "
        "service tags. Use selectServiceTags, selectExcludedDowntimes, and "
        "selectSchedule in extra_params to include related objects."
    ),
    read_only=True,
    compact_fields=("slaid", "name", "slo", "status"),
    params=COMMON_GET_PARAMS + [
        ParamDef(
            "slaids", "list[str]",
            "Return only SLAs with the given IDs.",
        ),
        ParamDef(
            "serviceids", "list[str]",
            "Return only SLAs linked to the given services.",
        ),
    ],
)

_SLA_CREATE = MethodDef(
    api_method="sla.create",
    tool_name="sla_create",
    description=(
        "Create a new SLA. Required fields: 'name', 'slo' (target percentage, "
        "e.g. 99.9), 'period' (reporting period: 0=daily, 1=weekly, 2=monthly, "
        "3=quarterly, 4=annually), 'timezone' (an IANA name such as Europe/Prague), 'effective_date' (the day the SLA starts counting: Unix "
        "time, ISO 8601 or relative), and 'service_tags' (array of "
        "tag objects that link this SLA to services). Optionally define "
        "'schedule' and 'excluded_downtimes'."
    ),
    read_only=False,
    params=[
        ParamDef(
            "params", "dict",
            "SLA definition as a JSON dictionary. Required: name, slo, period, "
            "timezone, service_tags.",
            required=True,
        ),
    ],
)

_SLA_UPDATE = MethodDef(
    api_method="sla.update",
    tool_name="sla_update",
    description="Update an existing SLA. The 'slaid' field is required.",
    read_only=False,
    params=UPDATE_PARAMS,
)

_SLA_DELETE = MethodDef(
    api_method="sla.delete",
    tool_name="sla_delete",
    description="Delete SLAs by their IDs.",
    read_only=False,
    params=DELETE_PARAMS,
)

_SLA_GETSLI = MethodDef(
    api_method="sla.getsli",
    tool_name="sla_getsli",
    description=(
        "Get SLA Service Level Indicator (SLI) data — the actual calculated "
        "availability percentages for services covered by an SLA. Returns "
        "period-by-period SLI values showing whether the SLO target was met. "
        "Required: 'slaid'. Optionally filter by 'serviceids' and time range "
        "with 'period_from'/'period_to', or ask for a number of 'periods'."
    ),
    read_only=True,
    params=[
        ParamDef(
            "slaid", "str",
            "ID of the SLA to retrieve SLI data for.",
            required=True,
        ),
        ParamDef(
            "serviceids", "list[str]",
            "Return SLI data only for these service IDs.",
        ),
        ParamDef(
            "period_from", "timestamp",
            "Return SLI data starting from this time (Unix timestamp, ISO 8601 date-time such as 2026-04-01T08:00:00Z, or a relative time such as now-1h, now/d or now-7d/d; a value without a zone is read in the zone resolved for the call).",
        ),
        ParamDef(
            "period_to", "timestamp",
            "Return SLI data up to this time (Unix timestamp, ISO 8601 date-time such as 2026-04-01T08:00:00Z, or a relative time such as now-1h, now/d or now-7d/d; a value without a zone is read in the zone resolved for the call).",
        ),
        ParamDef(
            "periods", "int",
            "Preferred number of periods to return (1 to 100). With one of "
            "period_from / period_to it counts from that end; with neither, the "
            "most recent periods are returned.",
        ),
    ],
)

# ---------------------------------------------------------------------------
# Service (business services; rewritten in Zabbix 6.0)
# ---------------------------------------------------------------------------

_SERVICE_GET = MethodDef(
    api_method="service.get",
    tool_name="service_get",
    description=(
        "Retrieve business services: the service tree whose status is computed from "
        "problems matched by problem tags and propagated along parent / child links "
        "(algorithm, weight, propagation_rule), with SLAs attached via service tags. "
        "Filter by serviceids, parentids (deep_parentids=true for the whole subtree), "
        "childids, tags, problem_tags or slaids. Use selectParents, selectChildren, "
        "selectTags, selectProblemTags, selectProblemEvents, selectStatusRules and "
        "selectStatusTimeline in extra_params to include related data. Before Zabbix 6.0 "
        "services were trigger-based (triggerid, goodsla, showsla) and the SLA lived here; "
        "since 6.0 the SLA is sla_get / sla_getsli."
    ),
    read_only=True,
    compact_fields=("serviceid", "name", "status", "algorithm", "sortorder"),
    params=COMMON_GET_PARAMS + [
        ParamDef("serviceids", "list[str]", "Return only services with the given IDs."),
        ParamDef("parentids", "list[str]", "Return only children of the given services (direct, or the whole subtree with deep_parentids)."),
        ParamDef("deep_parentids", "bool", "With parentids: return every descendant, not only direct children (6.0+)."),
        ParamDef("childids", "list[str]", "Return only parents of the given services."),
        ParamDef("slaids", "list[str]", "Return only services covered by the given SLAs (6.0+)."),
        ParamDef("tags", "list", "Return only services with the given tags: [{'tag': ..., 'value': ..., 'operator': ...}] (6.0+)."),
        ParamDef("problem_tags", "list", "Return only services whose problem tags match: [{'tag': ..., 'value': ..., 'operator': ...}] (6.0+)."),
        ParamDef("without_problem_tags", "bool", "Return only services that have no problem tags (6.0+)."),
        ParamDef("evaltype", "int", "How tag conditions combine: 0 = And/Or (default), 2 = Or (6.0+)."),
    ],
)

_SERVICE_CREATE = MethodDef(
    api_method="service.create",
    tool_name="service_create",
    description=(
        "Create a business service. Required: 'name', 'algorithm' (status calculation: "
        "0 = set status to OK, 1 = most critical if all children have problems, 2 = most critical "
        "of child services; as the frontend defines them), 'sortorder' (0-999). Optional: 'weight', 'propagation_rule' "
        "and 'propagation_value', 'description', 'parents' / 'children' ([{'serviceid': X}]), "
        "'tags' (service tags SLAs match on), 'problem_tags' (which problems affect this "
        "service), 'status_rules'. Before 6.0 the required fields were name, algorithm, "
        "showsla, goodsla and sortorder with an optional triggerid."
    ),
    read_only=False,
    params=[
        ParamDef(
            "params", "dict",
            "Service definition as a JSON dictionary. Required: name, algorithm, sortorder.",
            required=True,
        ),
    ],
)

_SERVICE_UPDATE = MethodDef(
    api_method="service.update",
    tool_name="service_update",
    description=(
        "Update a business service. The 'serviceid' field is required; 'parents', 'children', "
        "'tags', 'problem_tags' and 'status_rules' replace the whole list when given."
    ),
    read_only=False,
    params=UPDATE_PARAMS,
)

_SERVICE_DELETE = MethodDef(
    api_method="service.delete",
    tool_name="service_delete",
    description="Delete business services by their IDs. Child services are kept and detached.",
    read_only=False,
    params=DELETE_PARAMS,
)

# ---------------------------------------------------------------------------
# Export
# ---------------------------------------------------------------------------

MONITORING_METHODS: list[MethodDef] = [
    # Dashboard
    _DASHBOARD_GET,
    _DASHBOARD_CREATE,
    _DASHBOARD_UPDATE,
    _DASHBOARD_DELETE,
    # Template Dashboard
    _TEMPLATEDASHBOARD_GET,
    _TEMPLATEDASHBOARD_CREATE,
    _TEMPLATEDASHBOARD_UPDATE,
    _TEMPLATEDASHBOARD_DELETE,
    # Report
    _REPORT_GET,
    _REPORT_CREATE,
    _REPORT_UPDATE,
    _REPORT_DELETE,
    # HA Node
    _HANODE_GET,
    # History
    _HISTORY_GET,
    _HISTORY_CLEAR,
    _HISTORY_PUSH,
    # Trend
    _TREND_GET,
    # Event
    _EVENT_GET,
    _EVENT_ACKNOWLEDGE,
    # Problem
    _PROBLEM_GET,
    # Map
    _MAP_GET,
    _MAP_CREATE,
    _MAP_UPDATE,
    _MAP_DELETE,
    # Task
    _TASK_GET,
    _TASK_CREATE,
    # SLA
    _SLA_GET,
    _SLA_CREATE,
    _SLA_UPDATE,
    _SLA_DELETE,
    _SLA_GETSLI,
    # Service
    _SERVICE_GET,
    _SERVICE_CREATE,
    _SERVICE_UPDATE,
    _SERVICE_DELETE,
]
