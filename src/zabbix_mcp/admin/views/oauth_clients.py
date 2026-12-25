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

"""Admin portal views for OAuth registered clients.

The embedded OAuth 2.1 authorization server keeps a record of every
client that ever called ``POST /register`` (RFC 7591 dynamic client
registration) in ``[oauth_clients.<id>]`` config sections so the
operator has a clear, auditable view of "who can ask my operators
to log in".  The pages here let the operator:

* see the registered clients,
* drill into one to inspect its redirect URIs / scopes / registration
  time / live token count,
* revoke a client (deletes the config entry and revokes any
  outstanding access / refresh tokens it holds).

When ``[oauth].enabled = false`` the page still loads but renders
an empty-state explainer that points at ``docs/OAUTH.md`` -- there is
no error, just no data.
"""

from __future__ import annotations

import logging
from datetime import datetime, timezone

from starlette.requests import Request
from starlette.responses import RedirectResponse, Response

from zabbix_mcp.admin.audit_writer import write_audit
from zabbix_mcp.admin.config_writer import (
    load_config_document,
    remove_config_table,
    TOMLKIT_AVAILABLE,
)

from zabbix_mcp.admin.views.tokens import store_telemetry, telemetry_active, telemetry_submitted
from zabbix_mcp.token_store import TELEMETRY_SIGNALS, telemetry_switch

logger = logging.getLogger("zabbix_mcp.admin")

# The token lifetimes one client may be given on its page (seconds).
_MIN_CLIENT_TTL_SECONDS = 60
_MAX_CLIENT_ACCESS_TTL_SECONDS = 30 * 24 * 3600
_MAX_CLIENT_REFRESH_TTL_SECONDS = 365 * 24 * 3600


def _ts_human(ts: int | None) -> str:
    """Render a Unix epoch as ``YYYY-MM-DD HH:MM UTC`` for the table."""
    if not ts:
        return ""
    try:
        return datetime.fromtimestamp(int(ts), tz=timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    except (ValueError, TypeError, OSError):
        return ""


def _client_above_role(role: str, scope) -> bool:
    """Whether a client registered with *scope* is one that *role* may not
    re-scope, change the settings of, or revoke.

    The same rule as for a static token (``tokens._above_role``): a role
    changes only what it could have handed out itself. A client with no scope
    may ask for everything, and so does one that registered itself while
    ``[oauth].default_scopes`` is ``["*"]``. Without this an operator emptied
    the address list an admin had put on such a client, raised its token
    lifetimes to 30 and 365 days, narrowed its scope, or revoked it.
    """
    if role == "admin":
        return False
    if role != "operator":
        return True
    from zabbix_mcp.admin.views.tokens import _beyond_role
    names = scope.split() if isinstance(scope, str) else None
    return bool(_beyond_role(role, names or None))


def _client_refused(admin_app, role: str, client_id: str) -> bool:
    """:func:`_client_above_role` for *client_id* as config.toml has it right
    now and as the running server has it: either one above the role refuses.

    Asked right before the change, with no await between it and the write, so
    a scope written into the file since the page was loaded counts. A file
    that cannot be read refuses everybody but an admin.
    """
    if role == "admin":
        return False
    try:
        table = (load_config_document(admin_app.config_path).get("oauth_clients") or {}).get(client_id)
    except Exception as exc:  # noqa: BLE001
        logger.warning("oauth_clients: cannot load config: %s", exc)
        return True
    if table is not None and _client_above_role(role, table.get("scope")):
        return True
    provider = admin_app.oauth_provider
    live = provider._clients.get(client_id) if provider is not None else None
    return live is not None and _client_above_role(role, getattr(live, "scope", None))


def _client_known(admin_app, client_id: str) -> bool:
    """Whether *client_id* names a client: a ``[oauth_clients.<id>]`` section
    or one the running server holds. The id is a part of the address, so it
    is any text: without this, a change or a revoke of a client that never
    existed was answered with "done", written to the audit log under that
    text and passed on to the server log.
    """
    provider = admin_app.oauth_provider
    if provider is not None and client_id in provider._clients:
        return True
    try:
        return client_id in (load_config_document(admin_app.config_path).get("oauth_clients") or {})
    except Exception as exc:  # noqa: BLE001
        logger.warning("oauth_clients: cannot load config: %s", exc)
        return False


def _not_found(admin_app) -> Response:
    return admin_app.flash_redirect("/oauth-clients", "OAuth client not found.", flash_type="warning")


def _dropped_text(dropped: dict | None) -> str:
    """What a narrower scope took away, for the message and the audit row."""
    parts = [f"{count} {kind}" for kind, count in (dropped or {}).items() if count]
    return ", ".join(parts)


def _list_registered_clients(admin_app) -> list[dict]:
    """Read [oauth_clients.*] from config.toml and join with live token counts."""
    if not TOMLKIT_AVAILABLE:
        return []
    try:
        doc = load_config_document(admin_app.config_path)
    except Exception as exc:
        logger.warning("oauth_clients: cannot load config: %s", exc)
        return []

    raw = doc.get("oauth_clients", {}) or {}
    provider = admin_app.oauth_provider

    rows: list[dict] = []
    for cid, body in raw.items():
        body = dict(body)
        ru = body.get("redirect_uris") or []
        if isinstance(ru, str):
            ru = [ru]

        access_count = 0
        refresh_count = 0
        if provider is not None:
            try:
                access_count = sum(
                    1 for at in provider._access_tokens.values()
                    if str(getattr(at, "client_id", "")) == cid
                )
                refresh_count = sum(
                    1 for rt in provider._refresh_tokens.values()
                    if str(getattr(rt, "client_id", "")) == cid
                )
            except Exception:
                pass  # the counts are informational: they stay 0

        # A client that registered itself with more than [oauth].default_scopes
        # allows now is held to it by the running server: the page shows the
        # scope in force, not the one still written in the file.
        scope = body.get("scope") or ""
        live = provider._clients.get(cid) if provider is not None else None
        if live is not None and getattr(live, "_scope_cut_to_ceiling", False):
            scope = getattr(live, "scope", None) or scope

        rows.append({
            "id": cid,
            "name": body.get("client_name") or cid,
            "redirect_uris": [str(u) for u in ru],
            "scope": scope,
            # what decides who may change the client (see _client_refused)
            "scope_in_file": body.get("scope") or "",
            "grant_types": body.get("grant_types") or [],
            "token_endpoint_auth_method": body.get("token_endpoint_auth_method") or "none",
            "client_id_issued_at": body.get("client_id_issued_at"),
            "issued_human": _ts_human(body.get("client_id_issued_at")),
            "active_access_tokens": access_count,
            "active_refresh_tokens": refresh_count,
            "allowed_ips": list(body.get("allowed_ips") or []),
            "access_token_ttl_seconds": body.get("access_token_ttl_seconds") or "",
            "refresh_token_ttl_seconds": body.get("refresh_token_ttl_seconds") or "",
            "telemetry": {s: telemetry_switch(f"OAuth client '{cid}'", body, s) for s in TELEMETRY_SIGNALS},
        })
    rows.sort(key=lambda r: r["client_id_issued_at"] or 0, reverse=True)
    return rows


async def oauth_clients_list(request: Request) -> Response:
    """GET /oauth-clients -- list all registered OAuth clients."""
    admin_app = request.app.state.admin_app
    session = admin_app.require_auth(request)
    if not session:
        return RedirectResponse("/login", status_code=303)

    oauth_enabled = bool(getattr(admin_app.config.oauth, "enabled", False))
    clients = _list_registered_clients(admin_app)
    for row in clients:
        # no Revoke button on a client the handler would refuse
        row["above_role"] = _client_above_role(session.role, row["scope_in_file"])
    # What the file says, when it is not what is running: the switch takes a
    # restart either way, and the page says which way it is waiting.
    file_enabled = oauth_enabled
    try:
        from zabbix_mcp.admin.config_writer import load_config_document
        from zabbix_mcp.config import parse_bool
        _oauth = load_config_document(admin_app.config_path).get("oauth") or {}
        file_enabled = parse_bool(_oauth.get("enabled", False), False) is True
    except Exception:  # noqa: BLE001 - the page still shows what is running
        logger.debug("oauth_clients_list: config.toml could not be read", exc_info=True)

    return admin_app.render("oauth_clients/list.html", request, {
        "active": "oauth-clients",
        "page_title": "OAuth Clients",
        "oauth_enabled": oauth_enabled,
        "clients": clients,
        "public_url": (getattr(admin_app.config.server, "public_url", "") or "").rstrip("/"),
        "can_revoke": session.role in ("admin", "operator"),
        "can_enable": session.role == "admin",
        "oauth_waits_for_restart": file_enabled != oauth_enabled,
        # a switch-off that waits for the restart can still be taken back
        "can_keep_on": session.role == "admin" and oauth_enabled and not file_enabled,
    })


_SCOPE_DESCRIPTIONS: dict[str, str] = {
    "*":               "Full access to every tool (read + write).",
    "monitoring":      "Read live state: hosts, problems, items, triggers, history, graphs.",
    "data_collection": "Read templates, value maps, dashboards.",
    "alerts":          "Read action definitions, alerts, media types, scripts.",
    "users":           "Read or modify Zabbix users, groups, roles, MFA. High privilege.",
    "administration":  "Read or modify housekeeping, proxies, audit log, server settings. High privilege.",
    "extensions":      "Server-side analytics: graph_render, anomaly_detect, capacity_forecast, problem_active_get, problem_history_get, report_generate, health_check.",
}


def _scope_catalog(active_scopes: list[str]) -> list[dict]:
    """Build the per-scope checkbox catalog for the detail page."""
    from zabbix_mcp.config import TOOL_GROUPS
    rows: list[dict] = []
    active_set = set(active_scopes or [])
    for sid in ["*"] + list(TOOL_GROUPS.keys()):
        rows.append({
            "id": sid,
            "label": "Full access (all tools)" if sid == "*" else sid.replace("_", " ").title(),
            "description": _SCOPE_DESCRIPTIONS.get(sid, "Tool group."),
            "checked": sid in active_set,
            "is_wildcard": sid == "*",
        })
    return rows


async def oauth_client_detail(request: Request, _resubmit: dict | None = None) -> Response:
    """GET /oauth-clients/<id> -- single registered client.

    *_resubmit* (from a refused save of one of the two forms): the error and
    what was submitted, shown in that form in place of the stored values.
    """
    admin_app = request.app.state.admin_app
    session = admin_app.require_auth(request)
    if not session:
        return RedirectResponse("/login", status_code=303)

    client_id = request.path_params.get("client_id", "")
    rows = _list_registered_clients(admin_app)
    client = next((r for r in rows if r["id"] == client_id), None)
    if client is None:
        return admin_app.flash_redirect(
            "/oauth-clients", "OAuth client not found.", flash_type="warning",
        )

    active_scopes = (client["scope"] or "").split() or ["*"]
    above_role = _client_above_role(session.role, client["scope_in_file"])
    cfg_oauth = admin_app.config.oauth
    ctx = {
        "active": "oauth-clients",
        "page_title": f"OAuth Client: {client['name']}",
        "client": client,
        "scope_catalog": _scope_catalog(active_scopes),
        "default_access_ttl": cfg_oauth.access_token_ttl_seconds,
        "default_refresh_ttl": cfg_oauth.refresh_token_ttl_seconds,
        "telemetry_active": telemetry_active(admin_app),
        "telemetry_values": client["telemetry"] | ((_resubmit or {}).get("telemetry") or {}),
        "can_edit": not above_role,
        "can_revoke": not above_role,
        # an operator is told why the forms are missing; a viewer has none anyway
        "above_role_hint": above_role and session.role == "operator",
    }
    if _resubmit:
        if "scopes" in _resubmit:
            ctx["scope_catalog"] = _scope_catalog(_resubmit["scopes"])
        if "hardening" in _resubmit:
            ctx["form_hardening"] = _resubmit["hardening"]
        ctx["resubmitted_form"] = "scope" if "scopes" in _resubmit else "settings"
        ctx["flash_message"] = _resubmit["message"]
        ctx["flash_type"] = _resubmit.get("flash_type", "danger")
    return admin_app.render("oauth_clients/detail.html", request, ctx)


async def oauth_client_scope_update(request: Request) -> Response:
    """POST /oauth-clients/<id>/scope -- replace the client's scope grant."""
    admin_app = request.app.state.admin_app
    session = admin_app.require_auth(request)
    if not session:
        return RedirectResponse("/login", status_code=303)
    if session.role not in ("admin", "operator"):
        return admin_app.flash_redirect(
            f"/oauth-clients/{request.path_params.get('client_id', '')}",
            "You do not have permission to edit OAuth client scopes.",
            flash_type="danger",
        )

    client_id = request.path_params.get("client_id", "")
    if not TOMLKIT_AVAILABLE:
        return admin_app.flash_redirect(
            "/oauth-clients",
            "Config writer unavailable; cannot edit OAuth client scopes.",
            flash_type="danger",
        )

    if not _client_known(admin_app, client_id):
        return _not_found(admin_app)

    form = await request.form()
    # Each name once and no more than a registration may hold: the scope is
    # searched once per name asked for at every /authorize, which needs no
    # login. A registration is held to this; the form stored what it was sent.
    scopes = list(dict.fromkeys(str(s) for s in form.getlist("scope") if s))
    from zabbix_mcp.oauth_provider import _MAX_SCOPE_LENGTH, _MAX_SCOPE_NAMES
    # counted as it is stored, in one string
    if len(" ".join(scopes).split()) > _MAX_SCOPE_NAMES or len(" ".join(scopes)) > _MAX_SCOPE_LENGTH:
        return await oauth_client_detail(request, {
            "scopes": scopes[:_MAX_SCOPE_NAMES],
            "message": f"Not saved: a scope is at most {_MAX_SCOPE_NAMES} names and "
                       f"{_MAX_SCOPE_LENGTH} characters.",
        })
    if not scopes:
        # the page again, with the boxes as they were submitted
        return await oauth_client_detail(request, {
            "scopes": [], "flash_type": "warning",
            "message": "Pick at least one scope (or revoke the client to remove it entirely).",
        })

    # The same cap as on a static token and on the consent screen: an
    # operator cannot let a client ask for every scope, or for the user and
    # administration methods. (What is finally granted is capped again by
    # the role of whoever signs in, so this was not a way to more rights for
    # the operator - but it widened what the client could be given later.)
    from zabbix_mcp.admin.views.tokens import _beyond_role
    beyond = _beyond_role(session.role, scopes)
    if beyond:
        return await oauth_client_detail(request, {
            "scopes": [str(s) for s in scopes],
            "message": f"Not saved: your role ({session.role}) cannot hand out {', '.join(beyond)}. Only an admin can.",
        })

    if _client_refused(admin_app, session.role, client_id):
        return admin_app.flash_redirect(
            f"/oauth-clients/{client_id}",
            f"This client may ask for rights your role ({session.role}) cannot hand out; only an admin can change it.",
            flash_type="danger",
        )

    # Mutate the in-memory provider client so the next /authorize from
    # this client uses the new scope. Updating just config.toml without
    # this would require a full server restart.
    # What the client holds beyond the new scope goes with it: its tokens
    # kept the old scope, and a refresh renewed them with it for as long as
    # the client went on refreshing, while this page said "Scope updated".
    provider = admin_app.oauth_provider
    # [oauth].default_scopes is the administrator's ceiling for clients that
    # register themselves. A save on this page lifts it for the client, which
    # an operator could do as well: a scope beyond the ceiling (within the
    # operator's own role) was stored, and the client was never cut again.
    by_admin = session.role == "admin"
    above = provider.beyond_ceiling(client_id, scopes) if provider is not None and not by_admin else []
    if above:
        return await oauth_client_detail(request, {
            "scopes": [str(s) for s in scopes],
            "message": f"Not saved: {', '.join(above)} is beyond [oauth].default_scopes, the most a client "
                       "that registered itself is given. Only an admin can give this client more.",
        })
    dropped: dict | None = None
    if provider is not None:
        dropped = provider.set_client_scope(client_id, " ".join(scopes), by_admin=by_admin)

    # Persist to config so the change survives restart.
    try:
        from zabbix_mcp.admin.config_writer import (
            load_config_document, save_config_document,
        )
        doc = load_config_document(admin_app.config_path)
        section = doc.get("oauth_clients", {})
        if client_id in section:
            section[client_id]["scope"] = " ".join(scopes)
            # an administrator's word for this one client: from here on
            # [oauth].default_scopes does not cut it down (oauth_provider._hold_to_ceiling)
            if by_admin:
                section[client_id]["scope_set_in_portal"] = True
            save_config_document(admin_app.config_path, doc)
    except Exception as exc:
        logger.warning("Could not persist scope change for %s: %s", client_id, exc)
        return admin_app.flash_redirect(
            f"/oauth-clients/{client_id}",
            f"Failed to write scope change to config: {exc}",
            flash_type="danger",
        )

    write_audit(
        action="oauth_client.scope_update",
        user=session.user,
        target_type="oauth_client",
        target_id=client_id,
        details={"new_scope": " ".join(scopes), "removed_beyond_new_scope": dict(dropped or {})},
        ip=request.client.host if request.client else "",
    )
    gone = _dropped_text(dropped)
    return admin_app.flash_redirect(
        f"/oauth-clients/{client_id}",
        f"Scope updated to: {' '.join(scopes)}."
        + (f" Removed because granted beyond it: {gone}. The client signs in again for those." if gone else ""),
        flash_type="success",
    )


async def oauth_client_settings_update(request: Request) -> Response:
    """POST /oauth-clients/<id>/settings -- update TTL + IP allowlist."""
    admin_app = request.app.state.admin_app
    session = admin_app.require_auth(request)
    if not session:
        return RedirectResponse("/login", status_code=303)
    if session.role not in ("admin", "operator"):
        return admin_app.flash_redirect(
            f"/oauth-clients/{request.path_params.get('client_id', '')}",
            "You do not have permission to edit OAuth client settings.",
            flash_type="danger",
        )

    client_id = request.path_params.get("client_id", "")
    if not TOMLKIT_AVAILABLE:
        return admin_app.flash_redirect(
            "/oauth-clients",
            "Config writer unavailable; cannot edit OAuth client settings.",
            flash_type="danger",
        )

    if not _client_known(admin_app, client_id):
        return _not_found(admin_app)

    form = await request.form()

    telemetry = telemetry_submitted(form, session.role)

    # A refused value comes back as the page with the form as it was submitted.
    async def _invalid(message: str) -> Response:
        return await oauth_client_detail(request, {"message": message, "telemetry": telemetry, "hardening": {
            "allowed_ips": [str(form.get("allowed_ips", "") or "")],
            "access_token_ttl_seconds": str(form.get("access_token_ttl_seconds", "") or ""),
            "refresh_token_ttl_seconds": str(form.get("refresh_token_ttl_seconds", "") or ""),
        }})

    # Validate IP allowlist - one CIDR / IP per line, blanks ignored.
    # Each network once and a bounded number of them: the list is checked at
    # every request with a token of the client.
    raw_ips = str(form.get("allowed_ips", "") or "").strip()
    allowed_ips: list[str] = []
    if raw_ips:
        from ipaddress import ip_network
        from zabbix_mcp.oauth_provider import _MAX_ALLOWED_IPS
        entries = list(dict.fromkeys(line.strip() for line in raw_ips.splitlines() if line.strip()))
        if len(entries) > _MAX_ALLOWED_IPS:
            return await _invalid(f"The IP allowlist holds at most {_MAX_ALLOWED_IPS} entries "
                                  f"({len(entries)} were sent). Use networks (CIDR) instead of single addresses.")
        seen: set[str] = set()
        for entry in entries:
            try:
                network = str(ip_network(entry, strict=False))
            except ValueError as exc:
                return await _invalid(f"Invalid IP / CIDR: '{entry[:100]}' ({str(exc)[:200]})")
            if network in seen:
                continue    # the same network written another way
            seen.add(network)
            allowed_ips.append(entry)

    # Validate TTLs - blank means \"use [oauth] default\".
    def _ttl(field: str, lower: int, upper: int) -> int | None:
        v = str(form.get(field, "") or "").strip()
        if not v:
            return None
        try:
            n = int(v)
        except ValueError:
            return -1
        if n < lower or n > upper:
            return -1
        return n

    access_ttl = _ttl("access_token_ttl_seconds", _MIN_CLIENT_TTL_SECONDS, _MAX_CLIENT_ACCESS_TTL_SECONDS)
    if access_ttl == -1:
        return await _invalid(
            f"Access-token TTL must be an integer between {_MIN_CLIENT_TTL_SECONDS} and "
            f"{_MAX_CLIENT_ACCESS_TTL_SECONDS} ({_MAX_CLIENT_ACCESS_TTL_SECONDS // 86400} days).")
    refresh_ttl = _ttl("refresh_token_ttl_seconds", _MIN_CLIENT_TTL_SECONDS, _MAX_CLIENT_REFRESH_TTL_SECONDS)
    if refresh_ttl == -1:
        return await _invalid(
            f"Refresh-token TTL must be an integer between {_MIN_CLIENT_TTL_SECONDS} and "
            f"{_MAX_CLIENT_REFRESH_TTL_SECONDS} ({_MAX_CLIENT_REFRESH_TTL_SECONDS // 86400} days).")

    if _client_refused(admin_app, session.role, client_id):
        return admin_app.flash_redirect(
            f"/oauth-clients/{client_id}",
            f"This client may ask for rights your role ({session.role}) cannot hand out; only an admin can change it.",
            flash_type="danger",
        )

    # Apply to live provider so the next /token from this client uses
    # the new bounds without a server restart.
    provider = admin_app.oauth_provider
    if provider is not None:
        ci = provider._clients.get(client_id)
        if ci is not None:
            object.__setattr__(ci, "_allowed_ips", list(allowed_ips))
            if access_ttl is None:
                if hasattr(ci, "_access_ttl"):
                    object.__delattr__(ci, "_access_ttl")
            else:
                object.__setattr__(ci, "_access_ttl", access_ttl)
            if refresh_ttl is None:
                if hasattr(ci, "_refresh_ttl"):
                    object.__delattr__(ci, "_refresh_ttl")
            else:
                object.__setattr__(ci, "_refresh_ttl", refresh_ttl)
            object.__setattr__(ci, "_telemetry", (getattr(ci, "_telemetry", None) or {}) | telemetry)

    # Persist to config.toml for restart survival.
    try:
        from zabbix_mcp.admin.config_writer import (
            load_config_document, save_config_document,
        )
        import tomlkit
        doc = load_config_document(admin_app.config_path)
        section = doc.get("oauth_clients", {})
        if client_id in section:
            row = section[client_id]
            row["allowed_ips"] = tomlkit.array(str(allowed_ips))
            for key, val in (
                ("access_token_ttl_seconds", access_ttl),
                ("refresh_token_ttl_seconds", refresh_ttl),
            ):
                if val is None:
                    if key in row:
                        del row[key]
                else:
                    row[key] = val
            store_telemetry(row, telemetry)
            save_config_document(admin_app.config_path, doc)
    except Exception as exc:
        logger.warning("Could not persist settings for %s: %s", client_id, exc)
        return admin_app.flash_redirect(
            f"/oauth-clients/{client_id}",
            f"Failed to write settings to config: {exc}",
            flash_type="danger",
        )

    write_audit(
        action="oauth_client.settings_update",
        user=session.user,
        target_type="oauth_client",
        target_id=client_id,
        details={
            "allowed_ips": allowed_ips,
            "access_token_ttl_seconds": access_ttl,
            "refresh_token_ttl_seconds": refresh_ttl,
            **{f"telemetry_{signal}": included for signal, included in telemetry.items()},
        },
        ip=request.client.host if request.client else "",
    )
    return admin_app.flash_redirect(
        f"/oauth-clients/{client_id}",
        "Client settings updated.",
        flash_type="success",
    )


async def oauth_enable(request: Request) -> Response:
    """POST /oauth-clients/enable -- one-click switch to flip
    [oauth].enabled on plus set [server].public_url, used when the
    operator lands on the empty-state page and would otherwise have
    to hand-edit config.toml. Validates that public_url is HTTPS
    because OAuth over HTTP is not interoperable - ChatGPT custom
    apps and Claude Desktop both refuse plain-HTTP discovery URLs.
    """
    admin_app = request.app.state.admin_app
    session = admin_app.require_auth(request)
    if not session:
        return RedirectResponse("/login", status_code=303)
    if session.role != "admin":
        return admin_app.flash_redirect(
            "/oauth-clients",
            "Only the admin role can change OAuth settings.",
            flash_type="danger",
        )
    if not TOMLKIT_AVAILABLE:
        return admin_app.flash_redirect(
            "/oauth-clients",
            "Cannot edit config: tomlkit not installed.",
            flash_type="danger",
        )

    form = await request.form()
    public_url_typed = str(form.get("public_url", "") or "").strip()
    public_url = public_url_typed.rstrip("/")
    dynamic_reg = "dynamic_registration_enabled" in form

    # MUST be HTTPS with a DNS name - OAuth discovery over HTTP fails
    # on every modern MCP client (ChatGPT, Claude Desktop, MCP Inspector
    # all reject cleartext metadata) and public CAs (Let's Encrypt etc.)
    # do not issue TLS certs for raw IPs, so an IP-based URL would also
    # fail at cert verification. Localhost gets a pass for dev / smoke.
    from urllib.parse import urlparse
    import ipaddress
    if not public_url:
        return admin_app.flash_redirect(
            "/oauth-clients",
            "public_url is required - set it to the externally-reachable URL clients will use to reach this server.",
            flash_type="danger",
        )
    # Only scheme://host[:port]: with a path or a query the portal said "OAuth is
    # switched on" and config.toml then no longer loaded.
    try:
        parsed = urlparse(public_url)
        parsed.port  # noqa: B018 - raises ValueError for a port that is not a number
    except ValueError as exc:
        return admin_app.flash_redirect(
            "/oauth-clients", f"public_url is not a valid URL ({exc}).", flash_type="danger")
    wrong = None
    if parsed.scheme not in ("http", "https"):
        wrong = f"it must start with https:// (got {parsed.scheme or 'no scheme'!r})"
    elif "@" in parsed.netloc:
        wrong = "it must not contain a user name or password"
    elif parsed.path not in ("", "/") or parsed.params:
        wrong = f"it must not contain a path (got {parsed.path!r})"
    elif parsed.query or "?" in public_url_typed:
        wrong = "it must not contain a query (the part after '?')"
    elif parsed.fragment or "#" in public_url_typed:
        wrong = "it must not contain a fragment (the part after '#')"
    if wrong:
        return admin_app.flash_redirect(
            "/oauth-clients",
            f"public_url is not usable: {wrong}. Use only scheme, host and optional port, "
            f"for example 'https://mcp.example.com' or 'https://mcp.example.com:8080'.",
            flash_type="danger",
        )
    if not parsed.hostname:
        return admin_app.flash_redirect(
            "/oauth-clients",
            "public_url has no hostname. Use the form 'https://mcp.example.com' or 'https://mcp.example.com:8080'.",
            flash_type="danger",
        )
    is_localhost = parsed.hostname in ("localhost", "127.0.0.1", "::1")
    if parsed.scheme != "https" and not is_localhost:
        return admin_app.flash_redirect(
            "/oauth-clients",
            f"public_url must use https:// (got {parsed.scheme!r}). OAuth over plain HTTP is rejected by every modern MCP client. Use the install.sh request-tls subcommand for an automatic Let's Encrypt cert, or terminate TLS in a reverse proxy and point public_url at the proxy URL.",
            flash_type="danger",
        )
    # Reject raw IPs - CA-issued certs for IPs are not generally
    # available, and ChatGPT / Claude Desktop refuse self-signed.
    try:
        ipaddress.ip_address(parsed.hostname.strip("[]"))
        is_ip = True
    except ValueError:
        is_ip = False
    if is_ip and not is_localhost:
        return admin_app.flash_redirect(
            "/oauth-clients",
            f"public_url must be a DNS name, not an IP address ({parsed.hostname!r}). Public CAs do not issue TLS certs for raw IPs, so ChatGPT and Claude Desktop will reject the cert chain. Point a DNS name at this host (e.g. mcp.your-domain.tld) and use that.",
            flash_type="danger",
        )
    # Bare hostname (no TLD) cannot get a public cert either.
    if not is_localhost and "." not in parsed.hostname:
        return admin_app.flash_redirect(
            "/oauth-clients",
            f"public_url must be a fully-qualified DNS name like 'mcp.example.com', not the bare hostname {parsed.hostname!r}.",
            flash_type="danger",
        )

    try:
        from zabbix_mcp.admin.config_writer import (
            load_config_document, save_config_document,
        )
        import tomlkit
        doc = load_config_document(admin_app.config_path)
        try:
            old_dump = tomlkit.dumps(doc)
        except Exception:
            old_dump = None

        # [server].public_url
        srv = doc.get("server")
        if srv is None:
            srv = tomlkit.table()
            doc["server"] = srv

        # [oauth].enabled = true (+ optional dynamic_registration_enabled)
        oauth = doc.get("oauth")
        if oauth is None:
            oauth = tomlkit.table()
            doc["oauth"] = oauth
        srv["public_url"] = public_url
        oauth["enabled"] = True
        oauth["dynamic_registration_enabled"] = dynamic_reg

        # Would the server start from this? Refused only when this save is what
        # breaks it (the same rule as a save on the Settings page).
        from zabbix_mcp.admin.config_writer import config_problem
        problem = config_problem(tomlkit.dumps(doc))
        if problem and not (old_dump is not None and config_problem(old_dump)):
            return admin_app.flash_redirect(
                "/oauth-clients",
                f"Not saved: the server would not start with these settings. {problem}",
                flash_type="danger",
            )

        save_config_document(admin_app.config_path, doc)
    except Exception as exc:
        logger.exception("oauth_enable: failed to write config")
        return admin_app.flash_redirect(
            "/oauth-clients",
            f"Could not save config: {exc}",
            flash_type="danger",
        )

    write_audit(
        "oauth.enable",
        user=session.user,
        details={"public_url": public_url, "dynamic_registration_enabled": dynamic_reg},
        ip=request.client.host if request.client else "unknown",
    )

    # The provider boots from config at startup, so the change only
    # takes effect after the operator restarts the service. Surface
    # that explicitly instead of pretending it just works.
    admin_app.apply_config(user=session.user)
    return admin_app.flash_redirect(
        "/oauth-clients",
        "OAuth is switched on in config.toml. Its endpoints are built when the server starts: "
        "restart to activate it (the 'Restart Needed' badge in the header, or "
        "sudo systemctl restart zabbix-mcp-server).",
        flash_type="warning",
    )


def _authenticated_without_oauth(config_path: str, doc) -> bool:
    """Whether the next start finds a token to authenticate with, decided as
    the server decides it there: by the tokens its token store loads from
    [tokens.*] and by the resolved [server].auth_token. A [tokens.x] section
    is not a token yet (no token_hash, or one the loader fails on and drops
    every token), and auth_token = "${VAR}" is none while VAR is empty. A
    revoked or expired token counts, as it does for the server."""
    from zabbix_mcp.token_store import TokenStore
    store = TokenStore()
    try:
        tokens_raw = doc.get("tokens", {})
        if tokens_raw:
            store.load_from_config(tokens_raw)
    except Exception as exc:
        # the server logs it and goes on without a token
        logger.warning("oauth_disable: [tokens.*] does not load: %s", exc)
    if store.token_count > 0:
        return True
    try:
        from zabbix_mcp.config import load_config
        return bool(str(load_config(config_path).server.auth_token or "").strip())
    except Exception as exc:
        # a file the server does not start from holds no authentication
        logger.warning("oauth_disable: config does not load: %s", exc)
        return False


async def oauth_disable(request: Request) -> Response:
    """POST /oauth-clients/disable -- the way back from ``oauth_enable``:
    ``[oauth].enabled = false``. Nothing else is touched: the public URL,
    the registered clients and their settings stay in the file, so switching
    it on again finds everything as it was."""
    admin_app = request.app.state.admin_app
    session = admin_app.require_auth(request)
    if not session:
        return RedirectResponse("/login", status_code=303)
    if session.role != "admin":
        return admin_app.flash_redirect(
            "/oauth-clients", "Only the admin role can change OAuth settings.", flash_type="danger")
    if not TOMLKIT_AVAILABLE:
        return admin_app.flash_redirect(
            "/oauth-clients", "Cannot edit config: tomlkit not installed.", flash_type="danger")
    try:
        from zabbix_mcp.admin.config_writer import load_config_document, save_config_document
        doc = load_config_document(admin_app.config_path)
        oauth = doc.get("oauth")
        if oauth is None or not oauth.get("enabled"):
            return admin_app.flash_redirect("/oauth-clients", "OAuth is already switched off in config.toml.", "warning")
        # OAuth as the only authentication: without it the next start either
        # serves the MCP endpoint to anybody ([server].require_auth off) or
        # does not start at all (require_auth on). What the file holds is
        # what the next start reads.
        if not _authenticated_without_oauth(admin_app.config_path, doc):
            return admin_app.flash_redirect(
                "/oauth-clients",
                "Not switched off: OAuth is the only authentication of this server (there is no MCP token). "
                "Without it the MCP endpoint would accept requests WITHOUT authentication after the next "
                "restart, or the server would not start ([server].require_auth). Create an MCP token on "
                "the Tokens page first.",
                flash_type="danger")
        oauth["enabled"] = False
        save_config_document(admin_app.config_path, doc)
    except Exception as exc:
        logger.exception("oauth_disable: failed to write config")
        return admin_app.flash_redirect("/oauth-clients", f"Could not save config: {exc}", flash_type="danger")

    write_audit("oauth.disable", user=session.user,
                ip=request.client.host if request.client else "unknown")
    # As for switching it on: the endpoints are built when the server
    # starts, so they answer until it is restarted.
    admin_app.apply_config(user=session.user)
    return admin_app.flash_redirect(
        "/oauth-clients",
        "OAuth is switched off in config.toml. Its endpoints, and the access of every OAuth client, "
        "stop when the server restarts (the 'Restart Needed' badge in the header, or "
        "sudo systemctl restart zabbix-mcp-server). MCP tokens are not affected. The registered "
        "clients are kept for when OAuth is switched on again.",
        flash_type="warning",
    )


async def oauth_keep_on(request: Request) -> Response:
    """POST /oauth-clients/keep-on -- takes back a switch-off that waits for
    the restart: ``[oauth].enabled = true`` again, nothing else is touched.
    Only while the running server still has OAuth on; a server without it
    is switched on with the form of ``oauth_enable``, which asks for the
    public URL."""
    admin_app = request.app.state.admin_app
    session = admin_app.require_auth(request)
    if not session:
        return RedirectResponse("/login", status_code=303)
    if session.role != "admin":
        return admin_app.flash_redirect(
            "/oauth-clients", "Only the admin role can change OAuth settings.", flash_type="danger")
    if not TOMLKIT_AVAILABLE:
        return admin_app.flash_redirect(
            "/oauth-clients", "Cannot edit config: tomlkit not installed.", flash_type="danger")
    if not getattr(admin_app.config.oauth, "enabled", False):
        return admin_app.flash_redirect(
            "/oauth-clients", "OAuth is not running: switch it on with the form on this page.", "warning")
    try:
        from zabbix_mcp.admin.config_writer import load_config_document, save_config_document
        from zabbix_mcp.config import parse_bool
        doc = load_config_document(admin_app.config_path)
        oauth = doc.get("oauth")
        if oauth is None:
            import tomlkit
            oauth = tomlkit.table()
            doc["oauth"] = oauth
        if parse_bool(oauth.get("enabled", False), False) is True:
            return admin_app.flash_redirect("/oauth-clients", "OAuth is already switched on in config.toml.", "warning")
        oauth["enabled"] = True
        save_config_document(admin_app.config_path, doc)
    except Exception as exc:
        logger.exception("oauth_keep_on: failed to write config")
        return admin_app.flash_redirect("/oauth-clients", f"Could not save config: {exc}", flash_type="danger")

    write_audit("oauth.keep_on", user=session.user,
                ip=request.client.host if request.client else "unknown")
    admin_app.apply_config(user=session.user)
    return admin_app.flash_redirect(
        "/oauth-clients",
        "OAuth stays switched on: config.toml says on again, as the running server does. "
        "The OAuth clients keep working across a restart.",
        flash_type="success",
    )


async def oauth_client_revoke(request: Request) -> Response:
    """POST /oauth-clients/<id>/revoke -- delete the registration and
    revoke every access / refresh token the client currently holds."""
    admin_app = request.app.state.admin_app
    session = admin_app.require_auth(request)
    if not session:
        return RedirectResponse("/login", status_code=303)
    if session.role not in ("admin", "operator"):
        return admin_app.flash_redirect(
            "/oauth-clients",
            "You do not have permission to revoke OAuth clients.",
            flash_type="danger",
        )

    client_id = request.path_params.get("client_id", "")
    if not TOMLKIT_AVAILABLE:
        return admin_app.flash_redirect(
            "/oauth-clients",
            "Config writer unavailable; cannot revoke OAuth clients.",
            flash_type="danger",
        )

    if not _client_known(admin_app, client_id):
        return _not_found(admin_app)

    if _client_refused(admin_app, session.role, client_id):
        return admin_app.flash_redirect(
            "/oauth-clients",
            f"This client may ask for rights your role ({session.role}) cannot hand out; only an admin can revoke it.",
            flash_type="danger",
        )

    # Count what the client holds BEFORE the config entry goes: saving
    # config.toml makes the running server reload its clients, and that reload
    # removes the client with its tokens. Counted afterwards, the message and
    # the audit row always said "0 access token(s) and 0 refresh token(s)".
    provider = admin_app.oauth_provider
    revoked_at = 0
    revoked_rt = 0
    if provider is not None:
        try:
            revoked_at = sum(1 for at in list(provider._access_tokens.values())
                             if str(getattr(at, "client_id", "")) == client_id)
            revoked_rt = sum(1 for rt in list(provider._refresh_tokens.values())
                             if str(getattr(rt, "client_id", "")) == client_id)
        except Exception as exc:
            logger.warning("oauth_clients: could not count the tokens of %s: %s", client_id, exc)

    # 1. Drop the config entry so re-registration cannot resurrect it
    #    silently.  remove_config_table is idempotent on missing keys.
    try:
        remove_config_table(admin_app.config_path, "oauth_clients", client_id)
    except Exception as exc:
        logger.warning("oauth_clients: could not remove [oauth_clients.%s]: %s", client_id, exc)
        return admin_app.flash_redirect(
            "/oauth-clients",
            f"Failed to remove OAuth client config: {exc}",
            flash_type="danger",
        )

    # 2. Forget the client and every token it holds in the live
    #    provider so the next call from that client is rejected.
    #    (Usually the reload after the save has done it already; this is for
    #    a portal whose save is not followed by a reload.)
    #    Under the provider's lock, the one a token is minted under: a
    #    /token request in progress cannot put a pair in after this.
    if provider is not None:
        try:
            provider.remove_client(client_id)
        except Exception as exc:
            logger.warning("oauth_clients: in-memory revoke partial for %s: %s", client_id, exc)

    write_audit(
        action="oauth_client.revoke",
        user=session.user,
        target_type="oauth_client",
        target_id=client_id,
        details={"access_tokens": revoked_at, "refresh_tokens": revoked_rt},
        ip=request.client.host if request.client else "",
    )
    return admin_app.flash_redirect(
        "/oauth-clients",
        f"OAuth client '{client_id}' revoked. {revoked_at} access token(s) and {revoked_rt} refresh token(s) invalidated.",
        flash_type="success",
    )
