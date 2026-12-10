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

"""Admin view: the charts graph_render stored behind a link (issue #121).

Administrators only. A stored chart is monitoring data of whichever Zabbix
server it was rendered from, and the page shows every one of them with its
link, so it is not offered to the roles that see only part of the portal.
"""

from __future__ import annotations

import asyncio
import logging
import time
from datetime import datetime
from typing import Any

from starlette.requests import Request
from starlette.responses import Response

from zabbix_mcp.charts import ChartEntry, span_text, store_for, valid_id

logger = logging.getLogger("zabbix_mcp.admin")

#: what "Let it expire" gives a kept chart when the configured lifetime is "kept"
FALLBACK_TTL_S = 86400


def _store_call(config: Any, method: str, *args: Any, **kwargs: Any) -> Any:
    """One call into the store, made whole in a worker thread: the store is
    files on disk, and the portal's event loop serves everybody."""
    return getattr(store_for(config), method)(*args, **kwargs)


def _size(count: int) -> str:
    if count >= 1024 * 1024:
        return f"{count / (1024 * 1024):.1f} MB"
    return f"{max(1, round(count / 1024))} kB"


def _row(entry: ChartEntry, base: str, now: float) -> dict[str, Any]:
    return {
        "id": entry.id,
        "name": entry.name or f"Graph {entry.graphid}",
        "host": entry.host,
        "server": entry.server,
        "graphid": entry.graphid,
        "period": entry.period,
        "dimensions": f"{entry.width} x {entry.height}" if entry.width and entry.height else "",
        "created": datetime.fromtimestamp(entry.created).strftime("%Y-%m-%d %H:%M:%S") if entry.created else "",
        "created_by": entry.created_by,
        "created_kind": entry.created_kind,
        "permanent": entry.permanent,
        "expires": ("" if entry.expires is None
                    else datetime.fromtimestamp(entry.expires).strftime("%Y-%m-%d %H:%M:%S")),
        "expires_in": "" if entry.expires is None else span_text(entry.expires - now),
        "size": _size(entry.size),
        "link": f"{base}/charts/{entry.id}.png" if base else "",
    }


def _admin(request: Request):
    admin_app = request.app.state.admin_app
    session = admin_app.require_auth(request)
    if not session or session.role != "admin":
        return admin_app, session, admin_app.refuse(session, "/", "admin")
    return admin_app, session, None


async def charts_view(request: Request) -> Response:
    admin_app, session, refused = _admin(request)
    if refused is not None:
        return refused
    from zabbix_mcp.admin.views.audit import server_tz_label

    config = admin_app.config
    charts_cfg = getattr(config, "charts", None)
    # the store reads its directory: off the event loop, as the public link is
    store = await asyncio.to_thread(store_for, config)
    entries = await asyncio.to_thread(store.entries)
    base = (getattr(config.server, "public_url", "") or "").strip().rstrip("/")
    now = time.time()
    ttl = int(getattr(charts_cfg, "link_ttl", 86400) or 0)
    return admin_app.render("charts.html", request, {
        "active": "charts",
        "charts": [_row(e, base, now) for e in entries],
        "links_enabled": bool(getattr(charts_cfg, "links", False)),
        "has_public_url": bool(base),
        "link_ttl": ttl,
        "link_ttl_text": span_text(ttl) if ttl else "",
        "max_charts": int(getattr(charts_cfg, "max_charts", 200) or 200),
        "kept_count": sum(1 for e in entries if e.permanent),
        "total_size": _size(sum(e.size for e in entries)) if entries else "0 kB",
        "server_tz": server_tz_label(),
    })


async def chart_image(request: Request) -> Response:
    """The picture for the page itself: behind the admin session, whether or
    not the public links are switched on."""
    admin_app, session, refused = _admin(request)
    if refused is not None:
        return refused
    found = await asyncio.to_thread(_store_call, admin_app.config, "get", request.path_params["chart_id"])
    if found is None:
        return Response("This chart has expired or does not exist.", status_code=404)
    png, _entry = found
    return Response(png, media_type="image/png", headers={
        "Cache-Control": "no-store, private",
        "X-Content-Type-Options": "nosniff",
        "Content-Disposition": 'inline; filename="chart.png"',
    })


def _audit(request: Request, session: Any, action: str, chart_id: str = "", **details: Any) -> None:
    from zabbix_mcp.admin.audit_writer import write_audit
    write_audit(action, user=session.user, target_type="chart",
                target_id=(chart_id[:8] + "...") if chart_id else "",
                details=details or None, ip=request.client.host if request.client else "")


async def chart_delete(request: Request) -> Response:
    admin_app, session, refused = _admin(request)
    if refused is not None:
        return refused
    chart_id = request.path_params["chart_id"]
    if valid_id(chart_id) and await asyncio.to_thread(_store_call, admin_app.config, "delete", chart_id):
        _audit(request, session, "chart.delete", chart_id)
        return admin_app.flash_redirect("/charts", "Chart deleted. Its link no longer works.")
    return admin_app.flash_redirect("/charts", "That chart no longer exists.", "warning")


async def chart_keep(request: Request) -> Response:
    admin_app, session, refused = _admin(request)
    if refused is not None:
        return refused
    chart_id = request.path_params["chart_id"]
    if valid_id(chart_id) and await asyncio.to_thread(_store_call, admin_app.config, "keep", chart_id):
        _audit(request, session, "chart.keep", chart_id)
        return admin_app.flash_redirect("/charts", "The chart is kept: it no longer expires.")
    return admin_app.flash_redirect("/charts", "That chart no longer exists.", "warning")


async def chart_expire(request: Request) -> Response:
    admin_app, session, refused = _admin(request)
    if refused is not None:
        return refused
    chart_id = request.path_params["chart_id"]
    ttl = int(getattr(getattr(admin_app.config, "charts", None), "link_ttl", 0) or 0) or FALLBACK_TTL_S
    if valid_id(chart_id) and await asyncio.to_thread(_store_call, admin_app.config, "expire_in", chart_id, ttl):
        _audit(request, session, "chart.expire", chart_id, ttl_s=ttl)
        return admin_app.flash_redirect("/charts", f"The chart now expires in {span_text(ttl)}.")
    return admin_app.flash_redirect("/charts", "That chart no longer exists.", "warning")


async def charts_delete_many(request: Request) -> Response:
    """Delete every chart, or only those that expire (``scope`` in the form)."""
    admin_app, session, refused = _admin(request)
    if refused is not None:
        return refused
    form = await request.form()
    only_expiring = str(form.get("scope", "expiring")) != "all"
    count = await asyncio.to_thread(_store_call, admin_app.config, "delete_all", only_expiring=only_expiring)
    if count:
        _audit(request, session, "chart.delete_many", count=count,
               scope="expiring" if only_expiring else "all")
    noun = "chart" if count == 1 else "charts"
    return admin_app.flash_redirect(
        "/charts", f"{count} {noun} deleted." if count else "Nothing to delete.")
