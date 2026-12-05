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

"""Admin view: request statistics per MCP token (issue #116)."""

from __future__ import annotations

import csv
import io
import logging
import time
from datetime import datetime
from typing import Any

from starlette.requests import Request
from starlette.responses import JSONResponse, RedirectResponse, Response, StreamingResponse

logger = logging.getLogger("zabbix_mcp.admin")

#: label, seconds
PERIODS = {"1h": ("Last hour", 3600), "24h": ("Last 24 hours", 86400), "7d": ("Last 7 days", 7 * 86400),
           "30d": ("Last 30 days", 30 * 86400), "90d": ("Last 90 days", 90 * 86400)}


def _stats(admin_app) -> Any:
    return getattr(admin_app.config, "_usage", None)


def _date(text: str | None, end: bool = False) -> float | None:
    """A date from the form (YYYY-MM-DD, this machine's zone) as Unix time; None when it is none."""
    if not text:
        return None
    try:
        day = datetime.strptime(text.strip()[:10], "%Y-%m-%d")
        return day.timestamp() + (86400 - 1 if end else 0)
    except (ValueError, OverflowError, OSError):     # not a date, or one no clock can express
        return None


def _range_error(request: Request) -> str:
    """Why the from/to dates of the request are not used, or "" when they are (or there are none)."""
    date_from = request.query_params.get("from", "").strip()
    date_to = request.query_params.get("to", "").strip()
    since, until = _date(date_from), _date(date_to, end=True)
    for label, text, value in (("From", date_from, since), ("To", date_to, until)):
        if text and value is None:
            return f"The '{label}' date is not a date (expected YYYY-MM-DD). Showing the default period instead."
    if since is not None and until is not None and since > until:
        return "The 'From' date is after the 'To' date. Showing the default period instead."
    return ""


def _period(request: Request) -> tuple[float, float, str, str, str]:
    """(since, until, period key, from, to) of the request; a from/to pair wins over the period."""
    now = time.time()
    date_from = request.query_params.get("from", "")
    date_to = request.query_params.get("to", "")
    since, until = _date(date_from), _date(date_to, end=True)
    if _range_error(request):
        since = until = None      # the default period, and the page says why
    if since is not None or until is not None:
        since = since if since is not None else (until or now) - 30 * 86400
        until = min(until if until is not None else now, now)
        return since, max(until, since), "custom", date_from, date_to
    key = request.query_params.get("period", "24h")
    if key not in PERIODS:
        key = "24h"
    return now - PERIODS[key][1], now, key, "", ""


def _oauth_names(admin_app) -> dict[str, str]:
    """oauth:<client id> -> the name the client registered with."""
    names: dict[str, str] = {}
    try:
        from zabbix_mcp.admin.config_writer import load_config_document
        section = load_config_document(admin_app.config_path).get("oauth_clients", {}) or {}
        for client_id, body in section.items():
            name = str(dict(body).get("client_name") or "").strip()
            if name:
                names[f"oauth:{client_id}"] = name
    except Exception:  # noqa: BLE001 - a name is a nicety
        logger.debug("OAuth client names not read", exc_info=True)
    return names


def _label(caller: str, label: str, names: dict[str, str]) -> str:
    if caller in names:
        return f"{names[caller]} (OAuth)"
    if caller.startswith("oauth:"):
        return f"OAuth client {caller[6:14]}"
    return label


def _when(ts: float | None, fmt: str = "%Y-%m-%d %H:%M:%S") -> str:
    return datetime.fromtimestamp(ts).strftime(fmt) if ts else ""


def _context(admin_app, request: Request) -> dict[str, Any]:
    stats = _stats(admin_app)
    since, until, period, date_from, date_to = _period(request)
    caller = request.query_params.get("token") or None
    tool = request.query_params.get("tool") or None
    from zabbix_mcp.admin.views.audit import server_tz_label
    ctx: dict[str, Any] = {
        "active": "usage", "available": stats is not None,
        # _when() and the day boundaries are the local time of this process
        "server_tz": server_tz_label(),
        "range_error": _range_error(request),
        "periods": [(k, v[0]) for k, v in PERIODS.items()],
        "filters": {"period": period, "from": date_from, "to": date_to, "token": caller or "", "tool": tool or ""},
        "query": "&".join(f"{k}={v}" for k, v in (("period", period if period != "custom" else ""), ("from", date_from),
                                                   ("to", date_to), ("token", caller or ""), ("tool", tool or "")) if v),
    }
    if stats is None:
        return ctx
    names = _oauth_names(admin_app)
    summary = stats.summary(since, until, caller, tool)
    for entry in summary["by_caller"]:
        entry["label"] = _label(entry["caller"], entry["label"], names)
        entry["last_text"] = _when(entry.get("last"))
    peak = max((slot["calls"] for slot in summary["series"]), default=0)
    fmt = "%H:%M" if summary["hourly"] else "%m-%d"
    for slot in summary["series"]:
        slot["label"] = _when(slot["start"], "%Y-%m-%d %H:%M" if summary["hourly"] else "%Y-%m-%d")
        slot["tick"] = _when(slot["start"], fmt)
        slot["height"] = int(round(100 * slot["calls"] / peak)) if peak else 0
        slot["error_height"] = int(round(100 * slot["errors"] / peak)) if peak else 0
    callers = stats.callers()
    recent = stats.recent(100, caller, tool)
    for row in recent:
        row["label"] = _label(row["caller"], row["label"], names)
        row["when"] = _when(row["time"])
    ctx.update({
        "enabled": stats.enabled,
        "persistent": (stats.directory is not None and getattr(stats, "_writable", True)
                       and getattr(stats, "_owner", True)),
        "directory": str(stats.directory) if stats.directory else "",
        "retention_days": stats.retention_days,
        "summary": summary,
        "peak": peak,
        "since": _when(since, "%Y-%m-%d %H:%M"), "until": _when(until, "%Y-%m-%d %H:%M"),
        "callers": sorted(((cid, _label(cid, info.get("label", cid), names)) for cid, info in callers.items()),
                          key=lambda pair: pair[1].lower()),
        "tools": stats.known_tools(),
        "recent": recent,
    })
    return ctx


async def usage_view(request: Request) -> Response:
    admin_app = request.app.state.admin_app
    session = admin_app.require_auth(request)
    if not session:
        return RedirectResponse("/login", status_code=303)
    import asyncio
    # adding up weeks of hourly counts is work for a thread, not for the portal's event loop
    ctx = await asyncio.to_thread(_context, admin_app, request)
    return admin_app.render("usage.html", request, ctx)


async def usage_api(request: Request) -> Response:
    """The same numbers as JSON, for a monitoring system that logs in to the portal."""
    admin_app = request.app.state.admin_app
    if not admin_app._get_session(request):
        return JSONResponse({"error": "Unauthorized"}, status_code=401)
    import asyncio
    ctx = await asyncio.to_thread(_context, admin_app, request)
    if not ctx["available"]:
        return JSONResponse({"available": False})
    summary = ctx["summary"]
    keep = ("calls", "ok", "errors", "error_pct", "avg_ms", "max_ms")
    return JSONResponse({
        "available": True, "enabled": ctx["enabled"], "since": ctx["since"], "until": ctx["until"],
        "total": {k: summary["total"][k] for k in keep},
        "tokens": [dict({k: e[k] for k in keep}, id=e["caller"], name=e["label"], kind=e["kind"], last=e["last_text"])
                   for e in summary["by_caller"]],
        "tools": [dict({k: e[k] for k in keep}, tool=e["tool"]) for e in summary["by_tool"]],
    })


def _csv_cell(value: Any) -> str:
    """A cell a spreadsheet shows as text: a tool or token name is what somebody typed."""
    text = "" if value is None else str(value)
    if text[:1] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + text
    return text


async def usage_export(request: Request) -> Response:
    """The hourly counts of the period as CSV: one row per hour, token and tool."""
    admin_app = request.app.state.admin_app
    session = admin_app.require_auth(request)
    if not session:
        return RedirectResponse("/login", status_code=303)
    stats = _stats(admin_app)
    since, until, _period_key, _f, _t = _period(request)
    output = io.StringIO()
    writer = csv.writer(output, quoting=csv.QUOTE_ALL, lineterminator="\n")
    writer.writerow(["Hour", "Token", "Token ID", "Tool", "Requests", "Successful", "Failed",
                     "Average ms", "Maximum ms"])
    if stats is not None:
        names = _oauth_names(admin_app)
        rows = stats.rows(since, until, request.query_params.get("token") or None,
                          request.query_params.get("tool") or None)
        for row in rows:
            writer.writerow([_csv_cell(v) for v in (
                _when(row["start"], "%Y-%m-%d %H:%M"), _label(row["caller"], row["label"], names), row["caller"],
                row["tool"], row["calls"], row["calls"] - row["errors"], row["errors"],
                int(round(row["total_ms"] / row["calls"])) if row["calls"] else 0, row["max_ms"],
            )])
    return StreamingResponse(iter([output.getvalue()]), media_type="text/csv",
                             headers={"Content-Disposition": "attachment; filename=mcp_usage.csv"})
