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

"""Dashboard view — overview of server status, tokens, recent activity."""

from __future__ import annotations

import logging
from pathlib import Path

from starlette.requests import Request
from starlette.responses import RedirectResponse, Response

from zabbix_mcp.admin.views.servers import _normalize_url

logger = logging.getLogger("zabbix_mcp.admin")



async def dashboard(request: Request) -> Response:
    admin_app = request.app.state.admin_app
    session = admin_app.require_auth(request)
    if not session:
        return RedirectResponse("/login", status_code=303)

    # Gather stats
    token_store = admin_app.token_store
    client_manager = admin_app.client_manager

    tokens = token_store.list_tokens()
    active_tokens = sum(1 for t in tokens if not getattr(t, "revoked", False))

    # Count admin users from config
    admin_user_count = 0
    try:
        from zabbix_mcp.admin.config_writer import load_config_document, TOMLKIT_AVAILABLE
        if TOMLKIT_AVAILABLE:
            doc = load_config_document(admin_app.config_path)
            admin_section = doc.get("admin", {})
            users_section = admin_section.get("users", {})
            admin_user_count = len(users_section)
    except Exception:
        pass  # config not readable: the count stays 0

    # Zabbix server status — include both live and config-only servers
    servers = []
    config_servers = set()
    try:
        if TOMLKIT_AVAILABLE:
            doc2 = load_config_document(admin_app.config_path)
            config_servers = set(doc2.get("zabbix", {}).keys())
    except Exception:
        pass  # config not readable: only the loaded servers are listed

    # Don't check live status here — it blocks page load
    # Use cached version if available, otherwise show as "unknown"
    skipped = client_manager.skipped_servers
    all_server_names = sorted(set(client_manager.server_names) | config_servers)
    for name in all_server_names:
        if name in client_manager.server_names:
            # Use cached version (no HTTP call)
            cached_version = client_manager._versions.get(name)
            if cached_version:
                status = "online"
            else:
                status = "unknown"
            # Check config drift
            try:
                live_config = client_manager.get_server_config(name)
                cfg = {}
                if name in config_servers:
                    cfg = dict(doc2.get("zabbix", {}).get(name, {}))
                # Normalised on both sides, like /servers: the raw TOML
                # string and the loader-normalised live value differ for
                # any URL ending in a slash (#72). `status` is not
                # rendered today - the dots come from /api/server-status -
                # but leaving the broken form here is how that bug comes
                # back the moment somebody wires it up.
                if (cfg.get("url")
                        and _normalize_url(cfg["url"]) != _normalize_url(live_config.url)):
                    status = "changed"
            except Exception:
                pass  # the drift check is informational: the status stays as it is
            servers.append({"name": name, "status": status})
        elif name in skipped:
            # Section failed validation at boot and was skipped - a
            # restart cannot load it, so do NOT present it as pending
            # (issue #61: operator restarted in a loop). Carry the
            # reason so the UI can say what to actually fix.
            servers.append({
                "name": name, "status": "error", "error": skipped[name],
            })
        else:
            servers.append({"name": name, "status": "pending"})

    # Count report templates
    report_template_count = 0
    try:
        from zabbix_mcp.reporting.engine import _REPORT_TEMPLATES
        report_template_count = len(_REPORT_TEMPLATES)
        # Add custom templates from config
        if TOMLKIT_AVAILABLE:
            doc = load_config_document(admin_app.config_path)
            custom = doc.get("report_templates", {})
            report_template_count += len(custom)
    except Exception:
        pass  # reporting not installed or config not readable: the count stays as it is

    # Recent audit entries
    # the newest 20, rotated files included (the same reader as the Audit Log page)
    try:
        from zabbix_mcp.admin.views.audit import _read_audit_entries
        import asyncio
        # the end of the log only, and off the event loop (see _audit_records)
        recent_audit, _total = await asyncio.to_thread(_read_audit_entries, limit=20, newest_only=20)
    except Exception:  # noqa: BLE001 - the dashboard is shown without it
        recent_audit = []

    # Tasks API stats (MCP 2025-11-25). Sourced from the BoundedInMemoryTaskStore
    # we attached to config in server.run_server(). Falls back gracefully if the
    # store is not present (admin portal can be served without the MCP server
    # half running, e.g. during install validation).
    tasks_panel: dict | None = None
    _task_store = getattr(admin_app.config, "_task_store", None)
    if _task_store is not None:
        try:
            from datetime import datetime, timezone
            _task_store._cleanup_expired()
            live = list(_task_store._tasks.values())
            now = datetime.now(timezone.utc)
            oldest_age = None
            if live:
                oldest = min(s.task.createdAt for s in live)
                oldest_age = int((now - oldest).total_seconds())
            cap = _task_store._max_live_tasks
            tasks_panel = {
                "live": len(live),
                "max": cap,
                "usage_pct": int(round(100 * len(live) / cap)) if cap else 0,
                "oldest_age_s": oldest_age,
                "default_ttl_min": _task_store._default_ttl_ms // 60_000,
                "max_ttl_h": _task_store._max_ttl_ms // 3_600_000,
            }
        except Exception:
            logger.exception("Failed to compute tasks panel stats")

    # What the HTTP layer enforces and what it has refused since the start
    # (a wrong Host header, a wrong Origin, a client outside the IP
    # allowlist): the operator otherwise learns about those from a user
    # who "cannot connect".
    access_panel: dict | None = None
    try:
        from datetime import datetime
        from zabbix_mcp import access_diagnostics
        snap = access_diagnostics.diagnostics.snapshot()
        if snap["state"]:
            labels = {
                access_diagnostics.HOST: "Address used (Host header)",
                access_diagnostics.ORIGIN: "Web origin (Origin header)",
                access_diagnostics.CLIENT_IP: "Client address (IP allowlist)",
            }
            rows = []
            for kind, entries in snap["refused"].items():
                for e in entries:
                    rows.append({
                        "kind": labels[kind],
                        "value": e["value"],
                        "count": e["count"],
                        "last_ts": e["last"],
                        "last": datetime.fromtimestamp(e["last"]).strftime("%Y-%m-%d %H:%M:%S"),
                    })
            rows.sort(key=lambda r: r["last_ts"], reverse=True)
            access_panel = {
                "state": snap["state"],
                "total": snap["total"],
                "rows": rows[:15],
                "advice": access_diagnostics.advice(snap),
                "since": datetime.fromtimestamp(snap["since"]).strftime("%Y-%m-%d %H:%M"),
            }
    except Exception:
        logger.exception("Failed to compute the client access panel")

    # Health of the Zabbix servers as the background check last saw it
    # (zabbix_mcp.health). Read only: a page render never waits for Zabbix.
    health_panel: dict | None = None
    monitor = getattr(admin_app, "health_monitor", None)
    if monitor is not None:
        try:
            from datetime import datetime
            from zabbix_mcp import health as _health

            def _when(ts):
                return datetime.fromtimestamp(ts).strftime("%Y-%m-%d %H:%M:%S") if ts else ""

            known = monitor.known()
            rows = []
            for h in known:
                days = h.token_days_left()
                rows.append({
                    "name": h.name,
                    "status": h.status,
                    "version": h.version,
                    "response_ms": h.response_ms,
                    "checked": _when(h.checked_at),
                    "last_ok": _when(h.last_ok_at),
                    "since": _when(h.since) if h.status not in (_health.OK, _health.UNKNOWN) else "",
                    "reason": _health._REASON_TEXT.get(h.reason, ""),
                    "error": h.error,
                    "token_expiry": ("never" if h.token_expires_at == 0
                                     else (_when(h.token_expires_at) if h.token_expires_at else "")),
                    "token_days": days,
                    "token_soon": bool(h.warnings()),
                })
            health_panel = {
                "overall": _health.overall(known),
                "rows": rows,
                "interval": monitor.interval,
                "timeout": monitor.timeout,
                "last_run": _when(monitor.last_run_at),
            }
        except Exception:
            logger.exception("Failed to compute the Zabbix health panel")

    from zabbix_mcp.admin.views.audit import server_tz_label
    return admin_app.render("dashboard.html", request, {
        "active": "dashboard",
        # every time on this page is the local time of this process
        "server_tz": server_tz_label(),
        "access_panel": access_panel,
        "health_panel": health_panel,
        "stats": {
            "active_tokens": active_tokens,
            "total_tokens": len(tokens),
            "server_count": len(servers),
            "online_servers": sum(1 for s in servers if s["status"] == "online"),
            "admin_users": admin_user_count,
            "report_templates": report_template_count,
        },
        "servers": servers,
        "audit_entries": recent_audit[:10],
        "tasks_panel": tasks_panel,
    })
