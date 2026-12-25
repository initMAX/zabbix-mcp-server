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

"""Zabbix server views — status, create, edit, delete, test connection."""

from __future__ import annotations

import asyncio
import logging
import re

from starlette.requests import Request
from starlette.responses import JSONResponse, RedirectResponse, Response

from zabbix_mcp.admin.audit_writer import write_audit
from zabbix_mcp.admin.config_writer import (
    add_config_table,
    load_config_document,
    remove_config_table,
    rename_table_header,
    save_config_document,
)

logger = logging.getLogger("zabbix_mcp.admin")

# Default HTTP timeout matches Zabbix PHP frontend's max_execution_time so
# expensive exports / long history.get ranges can complete. Match the
# default in ZabbixServerConfig.request_timeout.
_DEFAULT_TIMEOUT = 300
_MIN_TIMEOUT = 5
_MAX_TIMEOUT = 3600  # 1 hour; anything longer blocks the MCP thread pool too long.

# Server name as it lands in [zabbix.<name>] in config.toml and as the
# `server` argument in MCP tool calls. Lowercase or mixed case + digits
# + dash + underscore. Must start with a letter so TOML keys cannot be
# confused with numeric tables. The HTML5 `pattern` attribute on the
# Add Server / Edit Server forms uses the same expression - keep them
# in sync.
_SERVER_NAME_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9_-]*$")

# Addresses of cloud metadata services that the address classes below do not
# cover (the well-known 169.254.169.254 is link-local and is covered).
_METADATA_ADDRESSES = frozenset({"fd00:ec2::254", "100.100.100.200", "192.0.0.192"})
# What a token is allowed in place of its last server when that server is
# deleted. An empty list means every server, and no server can have this name.
_NO_SERVER_LEFT = "removed:{name}"


def _internal_address_problem(hostname: str, allow_loopback: bool, unresolved_ok: bool) -> str | None:
    """Why the portal does not connect to *hostname* or store it, or None.

    Link-local addresses (the metadata service of a cloud at 169.254.169.254
    among them), reserved, unspecified and multicast addresses are never a
    Zabbix. RFC1918 private ranges are where Zabbix usually lives and are
    allowed. Every address the name resolves to is looked at: a name can
    carry a public address first and an internal one second.

    *allow_loopback*: a Zabbix on this machine can be stored (it is a
    deployment people run), while Test Connection, which sends credentials
    somebody typed to an address somebody typed, does not go there.
    *unresolved_ok*: a name that does not resolve right now can be stored;
    a test of it is refused, the connection would resolve it once more.
    """
    import socket
    from ipaddress import ip_address as _ip
    host = (hostname or "").strip().lower().rstrip(".")
    if not host:
        return "the URL has no host name"
    if not allow_loopback and (host == "localhost" or host.endswith(".localhost")):
        return "it names this machine"
    if host == "metadata.google.internal" or host.endswith(".metadata.google.internal") \
            or host == "metadata.google" or host.endswith(".metadata.google"):
        return "it names a cloud metadata service"
    try:
        addrinfo = socket.getaddrinfo(host, None, socket.AF_UNSPEC, socket.SOCK_STREAM)
    except (socket.gaierror, UnicodeError, ValueError):
        return None if unresolved_ok else "the host name cannot be resolved"
    for entry in addrinfo:
        try:
            addr = _ip(str(entry[4][0]).split("%")[0])
        except ValueError:
            continue
        # Unwrap IPv4-mapped IPv6 (``::ffff:127.0.0.1`` -> ``127.0.0.1``)
        # so the checks see the real IPv4 underneath.
        if getattr(addr, "ipv4_mapped", None) is not None:
            addr = addr.ipv4_mapped
        if str(addr) in _METADATA_ADDRESSES:
            return "it resolves to the address of a cloud metadata service"
        if addr.is_loopback:
            if not allow_loopback:
                return "it resolves to a loopback address"
            continue
        # ``is_unspecified`` covers ``0.0.0.0`` / ``::`` - a TCP connect to
        # the wildcard address reaches a service on this machine (``http://0``
        # resolves to it). No Zabbix lives at a multicast address.
        if addr.is_link_local or addr.is_reserved or addr.is_unspecified or addr.is_multicast:
            return "it resolves to a link-local, reserved or unspecified address"
    return None


def _parse_timeout(raw) -> int:
    """Coerce a form value into a safe timeout seconds integer.

    Falls back to the default on empty / non-numeric / out-of-range
    input rather than raising, so a bad form submission cannot crash
    the edit handler before it can re-render the page.
    """
    try:
        v = int(str(raw).strip()) if raw not in (None, "") else _DEFAULT_TIMEOUT
    except (TypeError, ValueError):
        return _DEFAULT_TIMEOUT
    if v < _MIN_TIMEOUT:
        return _MIN_TIMEOUT
    if v > _MAX_TIMEOUT:
        return _MAX_TIMEOUT
    return v


def _timeout_note(raw, saved: int) -> str:
    """What to tell the administrator when the timeout that was saved is not
    the one that was asked for, and why there is a limit at all."""
    try:
        asked = int(str(raw).strip())
    except (TypeError, ValueError):
        return ""
    if asked > _MAX_TIMEOUT:
        return (f" The request timeout was lowered from {asked} to {saved} seconds, the most the portal "
                "saves: a call that waits holds one of the server's worker threads for that long, and a "
                "few of them waiting for an hour leave none for anybody else.")
    if asked < _MIN_TIMEOUT:
        return (f" The request timeout was raised from {asked} to {saved} seconds, the least the portal "
                "saves: below that an ordinary Zabbix API call does not finish and every tool call fails.")
    return ""


def _parse_timezone(raw) -> tuple[str, str | None]:
    """Coerce the optional ``timezone`` form field (issue #75).

    Returns ``(normalised_name, None)`` for a valid zone, ``("", None)``
    for an empty field (= inherit, the key is dropped from config) and
    ``("", error_message)`` for anything the loader would refuse at the
    next boot.
    """
    text = str(raw or "").strip()
    if not text:
        return "", None
    from zabbix_mcp.timezones import validate_timezone
    try:
        return validate_timezone(text), None
    except ValueError as exc:
        return "", f"Time zone is invalid: {exc}"


def _normalize_url(url: str) -> str:
    """Normalise a Zabbix URL the way the config loader does.

    The two sides of the drift check come from different places: this
    page reads the raw TOML string, while ``live_config`` went through
    the loader, which strips the trailing slash (``config.py``). Comparing
    them unnormalised reports permanent drift for any URL written as
    ``https://host/`` - and restarting cannot clear it, because the next
    boot strips the slash again and the page compares the same two values
    (reported by @G0nz0uk in #67: a restart banner that survived every
    restart and appeared only on this page).
    """
    return (url or "").rstrip("/")


def _render_servers_list(request: Request, admin_app, extra: dict | None = None) -> Response:
    """Render the /servers page. Shared by `servers_view` (GET) and
    `server_create` so that a validation failure on Add Server can
    re-render the same page with `add_form_open=True` plus the form
    values the operator already typed - instead of `flash_redirect`
    which wipes the form (especially the API token, which the user
    would have to retype from scratch)."""
    client_manager = admin_app.client_manager
    servers = []
    drift_detected = False
    skipped_servers = client_manager.skipped_servers

    # Read config to get latest saved values (may differ from live)
    config_zabbix = {}
    try:
        doc = load_config_document(admin_app.config_path)
        config_zabbix = {k: dict(v) for k, v in doc.get("zabbix", {}).items()}
    except Exception:
        pass  # config not readable: the list stays empty

    # Show only servers that exist in the *config* — that's the source of
    # truth the user just edited. Stale live entries (ones that exist in
    # the running ClientManager but no longer in config — deleted or
    # renamed away) are hidden, since the user already removed them; we
    # only need to remind them via the global "restart needed" banner.
    for name in sorted(config_zabbix.keys()):
        cfg = config_zabbix[name]
        live_config = None
        try:
            live_config = client_manager.get_server_config(name)
        except Exception:
            pass  # not loaded by the running server (new or skipped): live_config stays None

        # Use config URL (latest saved), fall back to live
        url = cfg.get("url", live_config.url if live_config else "")
        # as the loader reads them: a quoted "false" is false
        from zabbix_mcp.config import parse_bool
        read_only = parse_bool(cfg.get("read_only"), live_config.read_only if live_config else True) is not False
        verify_ssl = parse_bool(cfg.get("verify_ssl"), live_config.verify_ssl if live_config else True)

        # Don't check live status here — it blocks page load.
        # Status will be loaded async via HTMX /servers/{name}/test
        config_changed = False
        config_error = skipped_servers.get(name)
        if config_error is not None:
            # Section failed validation at boot and was SKIPPED. This
            # is not restart-pending drift: restarting re-skips it and
            # re-raises the banner forever (issue #61 - operator
            # restarted in a loop). Show the validation error on the
            # card instead and keep it out of drift_detected.
            pass
        elif name not in client_manager.server_names:
            # In config but not live — newly added (or renamed in),
            # not yet active.
            config_changed = True
            drift_detected = True
        elif (live_config and cfg.get("url")
                and _normalize_url(cfg["url"]) != _normalize_url(live_config.url)):
            config_changed = True
            drift_detected = True

        servers.append({
            "name": name,
            "url": url,
            "read_only": read_only,
            "verify_ssl": verify_ssl,
            "config_changed": config_changed,
            "config_error": config_error,
            "legacy_auth": bool(cfg.get("legacy_auth")),
            "user_token": {"true": "allowed"}.get(str(cfg.get("user_token", "off")).lower(),
                                                  str(cfg.get("user_token", "off")).lower()),
            "is_live": name in client_manager.server_names,
        })

    # Drift also covers the inverse case: live servers that no longer
    # exist in config (deleted or renamed away). They are hidden from
    # the card list above, but the banner must still appear so the user
    # knows a restart is needed to apply the deletion.
    for name in client_manager.server_names:
        if name not in config_zabbix:
            drift_detected = True

    # A difference between the file and the running server is a file that
    # was edited outside the portal and not applied yet; the header says so
    # and offers "Apply" (AdminApp.config_state).

    ctx = {
        "active": "servers",
        "servers": servers,
        # config.toml and the running server differ (the file was edited
        # outside the portal and is not applied yet)
        "config_drift": drift_detected,
        # Existing server names for the on-blur duplicate-check on
        # the Add Server form (base.html _zmcpDupCheck).
        "existing_server_names": list(config_zabbix.keys()),
        "allow_user_token": _allow_user_token(_server_doc(admin_app.config_path)),
    }
    if extra:
        ctx.update(extra)
    return admin_app.render("servers.html", request, ctx)


async def servers_view(request: Request) -> Response:
    admin_app = request.app.state.admin_app
    session = admin_app.require_auth(request)
    if not session:
        return RedirectResponse("/login", status_code=303)
    return _render_servers_list(request, admin_app)


async def server_create(request: Request) -> Response:
    """Create a new Zabbix server in config.toml."""
    admin_app = request.app.state.admin_app
    session = admin_app.require_auth(request)
    if not session or session.role != "admin":
        return admin_app.refuse(session, "/servers", "admin")

    form = await request.form()
    name = str(form.get("name", "")).strip()
    # Normalised on the way in, so the value stored in config.toml is the
    # one the loader will hand the running client. Tolerating the
    # difference is the fix for #72; not writing it in the first place is
    # what stops the mismatch existing at all.
    url = _normalize_url(str(form.get("url", "")).strip())
    api_token = str(form.get("api_token", "")).strip()
    # Zabbix < 5.4 has no API tokens — username/password is the
    # alternative. `password` may stay empty on create (nothing to keep);
    # it is only stored when the operator typed something.
    username = str(form.get("username", "")).strip()
    password = str(form.get("password", "")).strip()
    legacy_auth = "legacy_auth" in form
    read_only = "read_only" in form
    verify_ssl = "verify_ssl" in form
    request_timeout = _parse_timeout(form.get("request_timeout"))
    timezone_raw = str(form.get("timezone", "")).strip()
    timezone_name, timezone_err = _parse_timezone(timezone_raw)

    # Re-render the /servers page with the Add Server card open and
    # the typed values preserved so a typo (especially in the URL)
    # does not wipe the API token the operator just pasted.
    def _err(msg: str) -> Response:
        return _render_servers_list(request, admin_app, {
            "add_form_open": True,
            "add_form_error": msg,
            "form_name": name,
            "form_url": url,
            "form_api_token": api_token,
            "form_username": username,
            # The password is deliberately NOT echoed back into the
            # page on a validation error - it would land in the DOM,
            # browser history and any page capture. Retyping it is the
            # lesser cost.
            "form_legacy_auth": legacy_auth,
            "form_read_only": read_only,
            "form_verify_ssl": verify_ssl,
            "form_timezone": timezone_raw,
        })

    if not name or not _SERVER_NAME_RE.match(name):
        return _err("Invalid server name. Must start with a letter and contain only letters, digits, dashes, and underscores.")

    if not url.startswith(("http://", "https://")):
        return _err("Invalid URL. Must start with http:// or https://.")

    # Strict hostname validation: reject malformed inputs like
    # "http://0.0.0.0.0.0.0" or "http://host with spaces" before they
    # land in config.toml. Without this, parse_config at next boot
    # would skip the broken server with a warning, but the operator
    # would have no idea why.
    try:
        from zabbix_mcp.config import _parse_zabbix_server
        _parse_zabbix_server("__validate__", {
            "url": url,
            "api_token": api_token or "x",  # token validated separately above
        })
    except Exception as exc:
        return _err(f"Invalid URL: {exc}")

    # The address Test Connection refuses is not stored either: saved first,
    # the same URL was then reached by the test of the saved server.
    from urllib.parse import urlparse as _urlparse
    address_problem = await asyncio.to_thread(
        _internal_address_problem, _urlparse(url).hostname or "", True, True)
    if address_problem:
        return _err(f"This URL is not accepted: {address_problem}. Enter the address of the Zabbix frontend.")

    # Auth method. Mirrors _parse_zabbix_server exactly: password login
    # only behind the explicit legacy checkbox, never as a fallback, and
    # never together with a token.
    if legacy_auth:
        if api_token:
            return _err("Legacy auth is for Zabbix 5.0-5.2, which has no API tokens. Clear the API token, or untick Legacy auth.")
        if not username or not password:
            return _err("Legacy auth needs both a username and a password.")
    else:
        if username or password:
            return _err("Username/password login is only for Zabbix 5.0-5.2 and must be enabled with the Legacy auth checkbox. On Zabbix 5.4+ use an API token.")
        if not api_token:
            return _err("API token is required.")

    if timezone_err:
        return _err(timezone_err)

    # Explicit duplicate-name check before tomlkit raises
    # `KeyAlreadyPresent: Key "<name>" already exists.` and we have to
    # reformat its internal "Key" wording into a user-facing
    # "server name" sentence. Doing the check up front gives us a
    # clean message and short-circuits before the disk write.
    try:
        existing = load_config_document(admin_app.config_path).get("zabbix", {})
    except Exception:
        existing = {}
    if name in existing:
        return _err(f"A server named '{name}' already exists. Pick a different name.")

    try:
        server_data = {
            "url": url,
            "read_only": read_only,
            "verify_ssl": verify_ssl,
            "request_timeout": request_timeout,
        }
        if legacy_auth:
            # No api_token key at all on a legacy entry, so the file
            # cannot end up carrying both credentials.
            server_data["legacy_auth"] = True
            server_data["username"] = username
            server_data["password"] = password
        else:
            server_data["api_token"] = api_token
        if timezone_name:
            # Empty = inherit; the key is simply absent (never "").
            server_data["timezone"] = timezone_name
        add_config_table(admin_app.config_path, "zabbix", name, server_data)
        logger.info("Zabbix server '%s' added by %s", name, session.user)
        client_ip = request.client.host if request.client else ""
        write_audit("server_create", user=session.user, target_type="server", target_id=name, ip=client_ip)
        return admin_app.flash_redirect("/servers", *admin_app.saved_message(
            f"Server '{name}' added." + _timeout_note(form.get("request_timeout"), request_timeout), session.user))
    except Exception as e:
        logger.error("Failed to add server: %s", e)
        return _err(f"Failed to add server: {e}")


def _edit_context(admin_app, server_name: str) -> dict | None:
    """What servers_edit.html is rendered from, read from the file (None: no such server)."""
    # Read current server config
    try:
        doc = load_config_document(admin_app.config_path)
        zabbix = doc.get("zabbix", {})
        srv = dict(zabbix.get(server_name, {}))
    except Exception:
        srv = {}

    if not srv:
        return None

    # Both are on unless the file says otherwise (config._parse_zabbix_server),
    # and the form has to show them the way the server reads them. Taken
    # straight from the file, a section without the two keys came up with
    # both boxes empty, and saving any other field then wrote
    # read_only = false and verify_ssl = false: writes switched on and the
    # certificate check switched off by a save that touched neither.
    from zabbix_mcp.config import parse_bool
    from zabbix_mcp.config import shown_min_severity
    # 3 or "Not classified" in the file is the same setting: show it as the option it is
    srv["problem_min_severity"] = shown_min_severity(srv.get("problem_min_severity", ""), allow_off=True)
    srv["read_only"] = parse_bool(srv.get("read_only"), True) is not False
    srv["verify_ssl"] = parse_bool(srv.get("verify_ssl"), True) is not False
    srv["skip_version_check"] = parse_bool(srv.get("skip_version_check"), False) is True

    # A timeout that is no number (the loader skips the server for it) was
    # read as 0 by the page, which then offered 5 and saved it without a word
    # about what was there. The page says what the file holds and offers the
    # default.
    from zabbix_mcp.config import ConfigError, _int_setting
    timeout_not_a_number = None
    try:
        _int_setting(srv, "request_timeout", _DEFAULT_TIMEOUT, "", empty_is_default=False)
    except ConfigError:
        # as it is written in the file, quotes included
        raw = srv["request_timeout"]
        timeout_not_a_number = raw.as_string() if hasattr(raw, "as_string") else repr(raw)
        srv["request_timeout"] = _DEFAULT_TIMEOUT

    from zabbix_mcp.admin.config_writer import config_mtime
    # Existing server names for the on-blur duplicate-check on
    # the rename input. data-current-name on the input excludes
    # the current value so the operator can save without rename.
    try:
        all_servers = list(load_config_document(admin_app.config_path).get("zabbix", {}).keys())
    except Exception:
        all_servers = []
    return {
        "active": "servers",
        "edit_server_name": server_name,
        "server": srv,
        "timeout_not_a_number": timeout_not_a_number,
        "config_mtime": config_mtime(admin_app.config_path),
        "allow_user_token": _allow_user_token(_server_doc(admin_app.config_path)),
        "global_min_severity": _global_min_severity(_server_doc(admin_app.config_path)),
        "existing_server_names": all_servers,
    }


async def server_edit(request: Request) -> Response:
    """Edit a Zabbix server in config.toml."""
    admin_app = request.app.state.admin_app
    session = admin_app.require_auth(request)
    if not session or session.role != "admin":
        return admin_app.refuse(session, "/servers", "admin")

    server_name = request.path_params["server_name"]

    if request.method == "GET":
        ctx = _edit_context(admin_app, server_name)
        if ctx is None:
            return admin_app.flash_redirect(
                "/servers", "That Zabbix server is not in config.toml (any more). These are the servers there are.", "warning")
        return admin_app.render("servers_edit.html", request, ctx)

    # POST — save changes
    form = await request.form()

    # Concurrent-edit guard
    from zabbix_mcp.admin.config_writer import config_mtime
    submitted_mtime = str(form.get("_cfg_mtime", "") or "")
    if submitted_mtime and submitted_mtime != config_mtime(admin_app.config_path):
        return admin_app.flash_redirect(
            f"/servers/{server_name}/edit",
            "Another admin saved this config while you were editing. Reload to see the latest values, then re-apply your change.",
            "danger",
        )

    new_name = str(form.get("name", "")).strip()
    url = _normalize_url(str(form.get("url", "")).strip())
    api_token = str(form.get("api_token", "")).strip()
    # Zabbix < 5.4 auth. username follows the same "text field, blank =
    # clear" rule as frontend_username; password follows the "leave empty
    # to keep" rule as frontend_password / api_token. Clearing the
    # username also drops the stored password so no orphan secret lingers.
    username = str(form.get("username", "")).strip()
    password = str(form.get("password", "")).strip()
    legacy_auth = "legacy_auth" in form
    read_only = "read_only" in form
    verify_ssl = "verify_ssl" in form
    skip_version_check = "skip_version_check" in form
    request_timeout = _parse_timeout(form.get("request_timeout"))
    # Whose Zabbix identity tool calls use (off / allowed / required).
    user_token = str(form.get("user_token", "off")).strip().lower() or "off"
    # Severity floor of the problem tools: "" inherits [server], "off" or a severity name.
    problem_min_severity = str(form.get("problem_min_severity", "")).strip().lower()
    # Frontend creds for graph_render (v1.27+). Username writes
    # through; password follows the same "leave empty to keep" rule
    # as api_token so the existing value is not wiped on every save.
    # The presence of the field is what tells us the user explicitly
    # cleared it (vs. just not changing).
    frontend_username = str(form.get("frontend_username", "")).strip()
    frontend_password = str(form.get("frontend_password", "")).strip()
    timezone_name, timezone_err = _parse_timezone(form.get("timezone", ""))

    # A refused value comes back as the same page with what was typed still in
    # the form (the redirect reloaded the stored values). The three secrets
    # are never written back into the page: they come back empty.
    def _invalid(message: str) -> Response:
        ctx = _edit_context(admin_app, server_name)
        if ctx is None:
            return admin_app.flash_redirect("/servers", message, "danger")
        typed = dict(ctx["server"])
        typed.update({
            "url": str(form.get("url", "") or ""),
            "legacy_auth": legacy_auth,
            "username": str(form.get("username", "") or ""),
            "read_only": read_only,
            "verify_ssl": verify_ssl,
            "skip_version_check": skip_version_check,
            "user_token": user_token,
            "problem_min_severity": problem_min_severity,
            "timezone": str(form.get("timezone", "") or ""),
            "frontend_username": str(form.get("frontend_username", "") or ""),
        })
        if "request_timeout" in form:
            typed["request_timeout"] = str(form.get("request_timeout", "") or "")
        dropped = [label for label, value in (("API token", api_token), ("password", password),
                                              ("frontend password", frontend_password)) if value]
        if dropped:
            message += f" The {' and the '.join(dropped)} you typed {'was' if len(dropped) == 1 else 'were'} not kept: type {'it' if len(dropped) == 1 else 'them'} again."
        ctx.update({
            "stored_server": ctx["server"],
            "server": typed,
            "form_name": str(form.get("name", "") or ""),
            # the baseline the form was opened with, so the next submit is
            # still checked against it
            "config_mtime": submitted_mtime or ctx["config_mtime"],
            "flash_message": message,
            "flash_type": "danger",
        })
        return admin_app.render("servers_edit.html", request, ctx)

    # Validate new name (allow keeping the same name as a no-op rename)
    if not new_name or not _SERVER_NAME_RE.match(new_name):
        return _invalid("Invalid server name. Must start with a letter and contain only letters, digits, dashes, and underscores.")

    try:
        doc = load_config_document(admin_app.config_path)
        zabbix = doc.get("zabbix", {})
        if server_name not in zabbix:
            return admin_app.flash_redirect("/servers", f"Server '{server_name}' not found in config.", "danger")

        renamed = new_name != server_name
        if renamed and new_name in zabbix:
            return _invalid(f"A server named '{new_name}' already exists.")

        # Auth method, with the same rules as on create and in
        # _parse_zabbix_server. "Keep current" semantics apply to the
        # secret fields, so the check looks at what will be stored, not
        # only at what was typed.
        stored = dict(zabbix[server_name])
        _back = f"/servers/{server_name}/edit"
        if legacy_auth:
            if api_token:
                return _invalid("Legacy auth is for Zabbix 5.0-5.2, which has no API tokens. Clear the API token, or untick Legacy auth.")
            if not username:
                return _invalid("Legacy auth needs a username.")
            if not password and not stored.get("password"):
                return _invalid("Legacy auth needs a password.")
        else:
            if username or password:
                return _invalid("Username/password login is only for Zabbix 5.0-5.2 and must be enabled with the Legacy auth checkbox. On Zabbix 5.4+ use an API token.")
            if not api_token and not stored.get("api_token"):
                return _invalid("API token is required when Legacy auth is off.")
        if timezone_err:
            return _invalid(timezone_err)
        from zabbix_mcp.config import USER_TOKEN_MODES
        if user_token not in USER_TOKEN_MODES:
            return _invalid("Caller's Zabbix token must be Off, Allowed or Required.")
        if user_token != "off" and not _allow_user_token(doc):
            # switched off for the whole installation: what the file already
            # says may be saved again (or lowered), nothing may be switched on
            was = {"true": "allowed"}.get(str(stored.get("user_token", "off")).lower(), str(stored.get("user_token", "off")).lower())
            if user_token != was:
                return admin_app.flash_redirect(_back, "Not saved: the caller's own Zabbix token is switched off for this MCP server as a whole. An administrator switches it on in Settings - TLS & Network Security - Caller's Zabbix token; after that it can be set for this Zabbix server.", "danger")
        if user_token != "off" and legacy_auth:
            return _invalid("The caller's own Zabbix token cannot be combined with Legacy auth: Zabbix 5.0-5.2 has no API tokens a caller could send.")
        from zabbix_mcp.config import SEVERITY_NAMES
        if problem_min_severity not in ("", "off", *SEVERITY_NAMES):
            return _invalid("Default problem severity must be a Zabbix severity, Off or the MCP server's default.")

        # A new address is held to what the create form accepts. The stored
        # one is not asked again: an entry written in config.toml by hand can
        # still be edited here.
        if url and url != _normalize_url(str(stored.get("url", "") or "").strip()):
            from urllib.parse import urlparse as _urlparse
            try:
                new_host = _urlparse(url).hostname or ""
            except ValueError:
                new_host = ""       # not a URL: the loader's check below says so
            address_problem = (await asyncio.to_thread(_internal_address_problem, new_host, True, True)
                               if new_host else None)
            if address_problem:
                return _invalid(f"Not saved: this URL is not accepted: {address_problem}. "
                                "Enter the address of the Zabbix frontend.")

        # Apply field updates to the existing table first
        if url:
            zabbix[server_name]["url"] = url
        if api_token:
            zabbix[server_name]["api_token"] = api_token
        zabbix[server_name]["read_only"] = read_only
        zabbix[server_name]["verify_ssl"] = verify_ssl
        # skip_version_check: false is the default and is not written
        if skip_version_check:
            zabbix[server_name]["skip_version_check"] = True
        else:
            zabbix[server_name].pop("skip_version_check", None)
        zabbix[server_name]["request_timeout"] = request_timeout
        # user_token: "off" is the default and is not written, so files
        # that never used it stay as they were.
        if user_token == "off":
            zabbix[server_name].pop("user_token", None)
        else:
            zabbix[server_name]["user_token"] = user_token
        # problem_min_severity: empty = the default of [server] = key removed
        if problem_min_severity:
            zabbix[server_name]["problem_min_severity"] = problem_min_severity
        else:
            zabbix[server_name].pop("problem_min_severity", None)
        # timezone (issue #75): text field, blank = inherit = key removed
        # so the file never carries `timezone = ""`.
        if timezone_name:
            zabbix[server_name]["timezone"] = timezone_name
        else:
            zabbix[server_name].pop("timezone", None)
        # frontend_username always writes (text field, blank = clear).
        zabbix[server_name]["frontend_username"] = frontend_username
        # frontend_password: only overwrite when the operator typed
        # something. Empty = keep current. To explicitly clear, the
        # operator clears username (above) which makes the wrapper
        # ignore the password regardless.
        if frontend_password:
            zabbix[server_name]["frontend_password"] = frontend_password
        elif not frontend_username:
            # User cleared username -> also drop password to avoid
            # orphan secret stored without a matching username.
            zabbix[server_name].pop("frontend_password", None)

        # Zabbix API auth. The legacy checkbox decides which credential
        # the entry carries; switching it drops the other one so the
        # file never holds both. Password only overwrites when typed
        # (empty = keep), same as the token.
        if legacy_auth:
            zabbix[server_name]["legacy_auth"] = True
            zabbix[server_name]["username"] = username
            if password:
                zabbix[server_name]["password"] = password
            zabbix[server_name].pop("api_token", None)
        else:
            zabbix[server_name].pop("legacy_auth", None)
            zabbix[server_name].pop("username", None)
            zabbix[server_name].pop("password", None)

        # The entry as it will be stored has to be one the loader takes: the
        # create form checks the URL this way, the edit form did not, and a
        # typing error in the URL was stored, reported as "updated", and the
        # reload that follows dropped the running Zabbix server.
        try:
            from zabbix_mcp.config import _parse_zabbix_server
            _table = zabbix[server_name]
            _parse_zabbix_server(new_name, _table.unwrap() if hasattr(_table, "unwrap") else dict(_table))
        except Exception as exc:
            return _invalid(f"Not saved: {exc}")

        if renamed:
            # In place: the first [zabbix.*] table is the default server, so
            # a renamed one must not move behind the others.
            in_place = rename_table_header(doc, "zabbix", server_name, new_name)
            if in_place is not None:
                doc = in_place
            else:
                # Not written as [zabbix.<name>]: copy the data into a new
                # entry and delete the old one. Preserves all keys (including
                # any extras like ssl_cert that the form doesn't expose).
                import tomlkit
                old_table = zabbix[server_name]
                new_table = tomlkit.table()
                for k, v in dict(old_table).items():
                    new_table.add(k, v)
                # assignment, not add(): add() fails when the [zabbix.*]
                # tables are not next to each other in the file
                zabbix[new_name] = new_table
                del zabbix[server_name]

            # Update tokens that explicitly reference the old name in
            # allowed_servers, so the rename doesn't silently break ACLs.
            tokens_section = doc.get("tokens", {})
            updated_tokens: list[str] = []
            for token_id in list(tokens_section.keys()):
                token_table = tokens_section[token_id]
                allowed = token_table.get("allowed_servers")
                if isinstance(allowed, list) and server_name in allowed:
                    new_allowed = [new_name if s == server_name else s for s in allowed]
                    token_table["allowed_servers"] = new_allowed
                    updated_tokens.append(token_id)
            if updated_tokens:
                logger.info(
                    "Rename '%s' -> '%s': updated allowed_servers in tokens %s",
                    server_name, new_name, updated_tokens,
                )

        save_config_document(admin_app.config_path, doc)
        target_id = new_name if renamed else server_name
        action_msg = (
            f"Server renamed '{server_name}' -> '{new_name}'."
            if renamed else
            f"Server '{server_name}' updated."
        )
        logger.info("Zabbix server '%s' updated by %s%s",
                    server_name, session.user,
                    f" (renamed to '{new_name}')" if renamed else "")
        client_ip = request.client.host if request.client else ""
        write_audit(
            "server_rename" if renamed else "server_edit",
            user=session.user,
            target_type="server",
            target_id=target_id,
            details={"old_name": server_name, "new_name": new_name} if renamed else None,
            ip=client_ip,
        )
        action_msg += _timeout_note(form.get("request_timeout"), request_timeout)
        return admin_app.flash_redirect("/servers", *admin_app.saved_message(action_msg, session.user))
    except Exception as e:
        logger.error("Failed to update server: %s", e)
        return admin_app.flash_redirect("/servers", f"Failed to update server: {e}", "danger")


async def server_delete(request: Request) -> Response:
    """Delete a Zabbix server from config.toml."""
    admin_app = request.app.state.admin_app
    session = admin_app.require_auth(request)
    if not session or session.role != "admin":
        return admin_app.refuse(session, "/servers", "admin")

    server_name = request.path_params["server_name"]
    # The name comes from the address of the request. One that is no server
    # was reported, logged and audited as deleted all the same, whatever
    # characters it held.
    if not _SERVER_NAME_RE.match(server_name):
        return admin_app.flash_redirect("/servers", "That is not the name of a Zabbix server. Nothing was deleted.", "danger")
    try:
        from zabbix_mcp.admin.config_writer import config_transaction
        narrowed: list[str] = []
        emptied: list[str] = []
        found = False
        with config_transaction(admin_app.config_path) as doc:
            zabbix = doc.get("zabbix", {})
            if server_name in zabbix:
                found = True
                del zabbix[server_name]
                # The name goes out of every token's allowed_servers, as a rename
                # rewrites it there. Left in, a token made for this server was
                # allowed whatever server was given the name later.
                tokens_section = doc.get("tokens", {})
                for token_id in list(tokens_section.keys()):
                    token_table = tokens_section[token_id]
                    allowed = token_table.get("allowed_servers")
                    if isinstance(allowed, list) and server_name in allowed:
                        left = [s for s in allowed if s != server_name]
                        if left:
                            narrowed.append(token_id)
                        else:
                            # an empty list would mean every server
                            left = [_NO_SERVER_LEFT.format(name=server_name)]
                            emptied.append(token_id)
                        token_table["allowed_servers"] = left
        if not found:
            return admin_app.flash_redirect(
                "/servers", f"Server '{server_name}' is not in config.toml (any more). Nothing was deleted.", "warning")
        if narrowed or emptied:
            # the running token store reads the lists from the file
            from zabbix_mcp.admin.views.tokens import _reload_tokens
            _reload_tokens(admin_app)
        logger.info("Zabbix server '%s' deleted by %s", server_name, session.user)
        client_ip = request.client.host if request.client else ""
        write_audit("server_delete", user=session.user, target_type="server", target_id=server_name,
                    details=({"tokens_narrowed": narrowed, "tokens_without_server": emptied}
                             if narrowed or emptied else None), ip=client_ip)
        from zabbix_mcp.admin.views import tokens as _tokens_views
        note = ""
        if narrowed:
            note += f" It was taken out of the allowed servers of the token(s) {', '.join(narrowed[:_tokens_views.NOTE_TOKENS_SHOWN])}."
        if emptied:
            note += (f" The token(s) {', '.join(emptied[:_tokens_views.NOTE_TOKENS_SHOWN])} were allowed this server only and are allowed "
                     "none now: pick their servers under Tokens, or delete them.")
        message, kind = admin_app.saved_message(f"Server '{server_name}' deleted.{note}", session.user)
        return admin_app.flash_redirect("/servers", message, "warning" if emptied else kind)
    except Exception as e:
        logger.error("Failed to delete server: %s", e)
        return admin_app.flash_redirect("/servers", f"Failed to delete server: {e}", "danger")


def _server_doc(config_path) -> dict:
    try:
        return load_config_document(config_path)
    except Exception:  # noqa: BLE001
        return {}


def _global_min_severity(doc) -> str:
    """[server].problem_min_severity as it stands in the file ("" when none)."""
    try:
        from zabbix_mcp.config import shown_min_severity
        return shown_min_severity((doc.get("server", {}) or {}).get("problem_min_severity", ""), allow_off=False)
    except Exception:  # noqa: BLE001
        return ""


def _allow_user_token(doc) -> bool:
    """[server].allow_user_token as the loader reads it (default false)."""
    from zabbix_mcp.config import parse_bool
    try:
        return parse_bool((doc.get("server", {}) or {}).get("allow_user_token"), False) is True
    except Exception:  # noqa: BLE001 - a file that cannot be read does not switch it on
        return False


def _friendly_error(exc: Exception) -> str:
    """Translate raw urllib / network errors to user-facing messages.

    The previous server card "Error: Unable to connect to ...:
    <urlopen error [Errno 111] Connec" output (truncated mid-word!)
    was reported 2026-04-17 as "bad error/copy for user". This
    helper maps the common errno / SSL / HTTP cases to a short
    actionable line plus keeps the technical detail short.
    """
    msg = str(exc)
    lower = msg.lower()
    # ECONNREFUSED on Linux = errno 111, on macOS = errno 61
    if "errno 111" in lower or "errno 61" in lower or "connection refused" in lower:
        return "Connection refused. Is Zabbix running on this URL?"
    if "errno -2" in lower or "name or service not known" in lower or "nodename nor servname" in lower:
        return "Could not resolve hostname. Check the URL is correct."
    if "errno -3" in lower or "temporary failure in name resolution" in lower:
        return "DNS lookup temporarily failed. Try again or fix DNS."
    if "timed out" in lower or "timeout" in lower:
        return "Connection timed out. Check the network or raise request_timeout."
    if "ssl" in lower or "certificate" in lower:
        return "TLS handshake failed. Check the certificate or set verify_ssl = false in config.toml."
    if "401" in msg or "unauthorized" in lower:
        return "Zabbix returned 401. The API token or username/password is invalid or expired."
    if "403" in msg or "forbidden" in lower:
        # Cloudflare / generic WAF in front of the Zabbix frontend
        # randomly returns 403 to direct JSON-RPC POSTs (no browser
        # cookies / JA3 fingerprint / managed challenge passed). The
        # symptom on /servers is Test Connection flapping between OK
        # and Error - reported 2026-04-27 as "obcas OK obcas ze to
        # nejde". Surface a hint so the operator knows this is not
        # the API token but the WAF in the way.
        if "cloudflare" in lower or "cf-ray" in lower or "challenge" in lower:
            return "Zabbix returned 403 from a Cloudflare-style WAF. Allowlist this server's IP at the proxy/WAF or exclude /api_jsonrpc.php from challenge rules."
        return "Zabbix returned 403. Either the API token lacks permission OR a WAF / reverse proxy in front of Zabbix is blocking the JSON-RPC POST. Test from the host with curl."
    if "404" in msg or "not found" in lower:
        return "Zabbix returned 404. The URL points outside the Zabbix frontend."
    # Fallback: trim to a clean word boundary so we never end mid-word
    # like the original "Connec" report.
    if len(msg) > 120:
        cutoff = msg.rfind(" ", 0, 120)
        if cutoff < 60:
            cutoff = 120
        msg = msg[:cutoff].rstrip(",.;:") + "..."
    return msg


def _end_probe_session(api) -> None:
    """Log the probe out of Zabbix. A password login opens a session there,
    and every test left one behind until Zabbix timed it out."""
    try:
        api.logout()
    except Exception:  # noqa: BLE001 - the probe has its answer; a session that stays is ended by Zabbix
        logger.debug("Test connection: the probe session could not be closed", exc_info=True)


# The tests that are running, by event loop and server name. A second request
# for a server that is being tested waits for that test: each one makes a new
# login with the stored credential and holds a worker thread until Zabbix
# answers or the request timeout is over, and the page asks without a limit.
_TESTS_RUNNING: dict = {}


async def _one_test_per_server(server_name: str, probe) -> str:
    loop = asyncio.get_running_loop()
    key = (loop, server_name)
    task = _TESTS_RUNNING.get(key)
    if task is None:
        task = loop.create_task(probe())
        _TESTS_RUNNING[key] = task
        task.add_done_callback(lambda _done: _TESTS_RUNNING.pop(key, None))
    # shielded: a browser that goes away does not end the test the others wait for
    return await asyncio.shield(task)


def _probe_user_login(url: str, username: str, password: str, verify_ssl: bool) -> tuple[bool, str]:
    """Probe a Zabbix server using username/password auth (Zabbix < 5.4).

    Returns ``(auth_ok, version)``: ``auth_ok`` is False when the API is
    reachable but the credentials were rejected (the API answered
    ``api_version()`` but ``host.get`` failed). Raises on connection /
    TLS / DNS failures so the caller can show a red error.

    Mirrors the two-step check the token path already runs: the green
    status must mean "credentials work", not just "Zabbix answered".
    """
    from zabbix_utils import ZabbixAPI
    api = ZabbixAPI(url=url, validate_certs=verify_ssl, skip_version_check=True)
    version = str(api.api_version())
    # Same lock the runtime client applies: legacy login is for releases
    # without API tokens, full stop. A green "Connected" here on a 7.x
    # would invite the operator to save a password where a token belongs.
    if api.version >= 5.4:
        raise ValueError(
            f"Zabbix {version} supports API tokens - legacy password login is "
            f"refused on 5.4 and newer. Untick Legacy auth and use a token."
        )
    # Raises on bad credentials as well as connection problems.
    api.login(user=username, password=password)
    try:
        api.host.get(limit=1, output=["hostid"])
        return True, version
    except Exception:
        return False, version
    finally:
        _end_probe_session(api)


async def server_test(request: Request) -> Response:
    """Test connection to a specific Zabbix server (HTMX endpoint)."""
    admin_app = request.app.state.admin_app
    session = admin_app.require_auth(request)
    if not session:
        # 200 with the reason: the page puts no 4xx answer on the card, so an
        # expired session left it on "Checking..." like a server that hangs
        from starlette.responses import HTMLResponse as _HTML
        return _HTML('<span class="test-session-ended" data-state="session">'
                     '<span class="status-dot status-dot-yellow"></span> Session ended - '
                     '<a href="/login">sign in again</a></span>')

    server_name = request.path_params["server_name"]
    client_manager = admin_app.client_manager

    from starlette.responses import HTMLResponse
    import html as _html

    # Servers configured with username/password (Zabbix < 5.4) can't go
    # through client_manager.check_connection, which always logs in with
    # the API token. Read the *saved* config so we test exactly what will
    # be loaded on restart; fall back to check_connection for
    # token-authenticated servers.
    async def _probe() -> str:
        saved = {}
        try:
            doc = load_config_document(admin_app.config_path)
            saved = dict(doc.get("zabbix", {}).get(server_name, {}) or {})
        except Exception:
            logger.debug("Test connection: the saved config of '%s' could not be read", server_name, exc_info=True)

        if saved.get("legacy_auth"):
            # Explicit legacy entry: password login, version-locked in the probe.
            try:
                from zabbix_mcp.config import _resolve_env_vars
                auth_ok, version = await asyncio.to_thread(
                    _probe_user_login,
                    saved.get("url", ""),
                    _resolve_env_vars(str(saved.get("username", "") or "")),
                    _resolve_env_vars(str(saved.get("password", "") or "")),
                    bool(saved.get("verify_ssl", True)),
                )
            except Exception as e:
                msg = _html.escape(_friendly_error(e))
                return (
                    f'<span class="status-dot status-dot-red"></span> Error'
                    f'<span class="test-reason test-reason-error" style="margin-left:8px; font-size:0.8em; color:var(--color-danger-text, var(--color-danger));">{msg}</span>'
                )
            if auth_ok:
                return (
                    f'<span class="status-dot status-dot-green"></span> Connected'
                    f'<span style="margin-left:8px;">Zabbix {_html.escape(version)}</span>'
                    f'<span class="test-ok" style="margin-left:8px; color:var(--color-success-text, var(--color-success));">&#x2713;</span>'
                )
            return (
                f'<span class="status-dot status-dot-yellow"></span> API online'
                f'<span style="margin-left:8px;">Zabbix {_html.escape(version)}</span>'
                f'<span class="test-reason test-reason-warn" style="margin-left:8px; font-size:0.8em; color:var(--color-warning-text, var(--color-warning));">&#x26A0; Invalid credentials</span>'
            )

        # check_connection raises when the server cannot be reached at all. That
        # used to leave this handler with HTTP 500, which htmx does not put on
        # the page: the card of exactly the server that is down stayed on
        # "Checking..." for good.
        try:
            result = await asyncio.to_thread(client_manager.check_connection, server_name)
        except Exception as e:  # noqa: BLE001 - whatever stopped the connection is the answer
            msg = _html.escape(_friendly_error(e))
            return (
                f'<span class="status-dot status-dot-red"></span> Error'
                f'<span class="test-reason test-reason-error" style="margin-left:8px; font-size:0.8em; color:var(--color-danger-text, var(--color-danger));">{msg}</span>'
            )
        version = _html.escape(client_manager.get_version(server_name))
        if result.get("token_ok"):
            return (
                f'<span class="status-dot status-dot-green"></span> Connected'
                f'<span style="margin-left:8px;">Zabbix {version}</span>'
                f'<span class="test-ok" style="margin-left:8px; color:var(--color-success-text, var(--color-success));">&#x2713;</span>'
            )
        else:
            return (
                f'<span class="status-dot status-dot-yellow"></span> API online'
                f'<span style="margin-left:8px;">Zabbix {version}</span>'
                f'<span class="test-reason test-reason-warn" style="margin-left:8px; font-size:0.8em; color:var(--color-warning-text, var(--color-warning));">&#x26A0; Invalid token or credentials</span>'
            )

    return HTMLResponse(await _one_test_per_server(server_name, _probe))


async def server_restart(request: Request) -> Response:
    """Restart the MCP server by exiting the current process with status 1.

    Backwards compatible with all existing deployments — no unit/compose
    file changes required:

      - systemd Restart=on-failure (v1.16 - v1.18 unit): exit 1 is a
        failure, so the unit respawns automatically.
      - systemd Restart=always (v1.19+ unit): always respawns.
      - Docker restart: unless-stopped: PID 1 exit -> container restart.

    Why os._exit(1) and not SIGTERM? systemd treats SIGTERM as a clean
    shutdown ("success") and Restart=on-failure does NOT respawn. Exit
    code 1 covers all three deployment modes uniformly.

    Why not sudo systemctl restart? The systemd unit ships with
    NoNewPrivileges=yes which blocks sudo from elevating, even with a
    NOPASSWD sudoers entry. The old fallback (SIGTERM to PID 1) only
    works in Docker, where PID 1 == this Python process; on bare-metal
    PID 1 is systemd itself and ignores the signal.
    """
    admin_app = request.app.state.admin_app
    session = admin_app.require_auth(request)
    # The restart dialog asks with fetch() and "Accept: application/json": a
    # refusal then comes back as JSON it can show. As a redirect, fetch
    # followed it to a page, failed to parse that and the reason was lost
    # (the page it had fetched silently used up the flash message).
    wants_json = "application/json" in (request.headers.get("accept") or "")
    if not session or session.role != "admin":
        if wants_json:
            return JSONResponse(
                {"error": "Only an administrator can restart the server." if session
                 else "Your session ended. Sign in again."}, status_code=403)
        return RedirectResponse("/servers", status_code=303)

    import threading

    # The portal lives in the process that is about to exit: if config.toml
    # does not load, nothing comes back up and the repair needs a shell.
    try:
        from pathlib import Path
        from zabbix_mcp.admin.config_writer import config_problem
        problem = config_problem(Path(admin_app.config_path).read_text(encoding="utf-8"))
    except Exception:  # noqa: BLE001 - a check that cannot run must not block a restart
        logger.exception("Could not check config.toml before the restart")
        problem = None
    if problem:
        logger.warning("Restart refused, config.toml does not load: %s", problem)
        if wants_json:
            return JSONResponse(
                {"error": "Not restarted: the server would not start from the current "
                          f"config.toml. {problem}"}, status_code=409)
        return admin_app.flash_redirect(
            "/servers",
            f"Not restarted: the server would not start from the current config.toml. {problem}",
            "danger",
        )

    admin_app.restart_needed = False
    client_ip = request.client.host if request.client else ""
    write_audit("server_restart", user=session.user, ip=client_ip)
    logger.info("Restart requested by %s - stopping the process so that it is started again", session.user)

    # The process still ends with os._exit(1) (see above for the status), but
    # no longer on the spot: that lost what the usage statistics and the
    # token activity had counted since their last write (up to 30 seconds)
    # and cut every running call. zabbix_mcp.stopping waits a second so that
    # this answer goes out, stops the listeners as a stop signal does, lets
    # the orderly stop write its files, and ends the process after a few
    # seconds whatever is still running: the button always restarts.
    from zabbix_mcp import stopping
    threading.Thread(target=stopping.restart, name="zabbix-mcp-restart", daemon=True).start()
    return JSONResponse({"status": "restarting"})


async def server_test_new(request: Request) -> Response:
    """Test connection to a new Zabbix server before saving."""
    from starlette.responses import HTMLResponse
    import html as _html

    admin_app = request.app.state.admin_app
    session = admin_app.require_auth(request)
    if not session or session.role != "admin":
        return HTMLResponse(
            '<span class="test-reason test-reason-error" style="color:var(--color-danger-text, var(--color-danger));">'
            + ("Only an administrator can test a new server." if session else
               'Session ended - <a href="/login">sign in again</a>.') + "</span>")

    form = await request.form()
    url = str(form.get("url", "")).strip()
    api_token = str(form.get("api_token", "")).strip()
    username = str(form.get("username", "")).strip()
    password = str(form.get("password", "")).strip()
    legacy_auth = form.get("legacy_auth") == "1"
    verify_ssl = form.get("verify_ssl") == "1"

    # SECURITY: validate URL scheme and block internal/private addresses (SSRF prevention)
    if not url.startswith(("http://", "https://")):
        return HTMLResponse('<span class="text-danger">URL must start with http:// or https://</span>')

    from urllib.parse import urlparse
    parsed = urlparse(url)
    hostname = parsed.hostname or ""

    # SECURITY: no connection to this machine, to link-local, reserved or
    # unspecified addresses, or to a cloud metadata service. RFC1918 private
    # IP ranges (10/8, 172.16/12, 192.168/16) are explicitly ALLOWED -
    # they are exactly where Zabbix typically lives, and blocking them
    # made the entire admin portal unable to add a server in 90% of
    # real deployments (reported by tester 2026-04-17).
    #
    # ALL addresses of the name are looked at (not just the first one):
    # reported by @fsolen on the public fork (bug/dns-resolution-fix). A
    # name that does not resolve is refused here as well: the connection
    # would resolve it a second time, to an address nobody looked at.
    address_problem = await asyncio.to_thread(_internal_address_problem, hostname, False, False)
    if address_problem == "the host name cannot be resolved":
        return HTMLResponse('<span class="text-danger">Could not resolve hostname. Check the URL is correct.</span>')
    if address_problem and ("this machine" in address_problem or "loopback" in address_problem
                            or "metadata" in address_problem):
        return HTMLResponse('<span class="text-danger">URL points to a blocked internal address. A Zabbix on this machine is added as [zabbix.&lt;name&gt;] in config.toml, or by its network name here.</span>')
    if address_problem:
        return HTMLResponse('<span class="text-danger">URL resolves to a loopback / link-local / reserved / unspecified address (blocked)</span>')

    if not url:
        return HTMLResponse('<span class="text-danger">URL is required</span>')

    # Auth method: either an API token or a username/password pair
    # (Zabbix < 5.4 has no API tokens). Mirrors _parse_zabbix_server.
    # Same rules as save: legacy only behind the checkbox, never together
    # with a token, never as a fallback.
    if legacy_auth:
        if api_token:
            return HTMLResponse('<span class="text-danger">Legacy auth is for Zabbix 5.0 / 5.2, which has no API tokens - clear the token or untick Legacy auth</span>')
        if not username or not password:
            return HTMLResponse('<span class="text-danger">Legacy auth needs both a username and a password</span>')
    else:
        if username or password:
            return HTMLResponse('<span class="text-danger">Username/password login requires the Legacy auth checkbox (Zabbix 5.0 / 5.2 only)</span>')
        if not api_token:
            return HTMLResponse('<span class="text-danger">API token is required</span>')

    try:
        from zabbix_utils import ZabbixAPI
        # Throwaway probe: skip the library's min/max version gate here as
        # before (zabbix-utils 2.0.4 stops at 7.4, so an 8.0 would not test
        # green with a token otherwise). The legacy version lock below is
        # our own check.
        api = ZabbixAPI(url=url, validate_certs=verify_ssl, skip_version_check=True)
        version = _html.escape(str(api.api_version()))
        if legacy_auth:
            # Version lock, identical to the runtime client and the
            # saved-server probe.
            if api.version >= 5.4:
                return HTMLResponse(
                    f'<span class="status-dot status-dot-red"></span>'
                    f'<span class="test-reason test-reason-error" style="color:var(--color-danger-text, var(--color-danger));"> Zabbix {version} supports API tokens - legacy password login is refused on 5.4 and newer. Untick Legacy auth and use a token.</span>'
                )
            api.login(user=username, password=password)
        else:
            api.login(token=api_token)
    except Exception as e:
        msg = _html.escape(_friendly_error(e))
        return HTMLResponse(
            f'<span class="status-dot status-dot-red"></span>'
            f'<span class="test-reason test-reason-error" style="color:var(--color-danger-text, var(--color-danger));"> {msg}</span>'
        )
    # api_version() is unauthenticated - it only proves the URL
    # points at a Zabbix frontend. Hit an authenticated method too
    # so the green status reflects "credentials work" not just
    # "Zabbix answered". Reported 2026-04-27 with a video where the
    # dialog said OK against a wrong api_token. Mirrors the same
    # two-step check the live `/servers/<n>/test` endpoint already runs.
    try:
        api.host.get(limit=1, output=["hostid"])
        return HTMLResponse(
            f'<span class="status-dot status-dot-green"></span>'
            f'<span style="color:var(--color-success-text, var(--color-success));"> Connected - Zabbix {version}</span>'
        )
    except Exception:
        return HTMLResponse(
            f'<span class="status-dot status-dot-yellow"></span>'
            f'<span class="test-reason test-reason-warn" style="color:var(--color-warning-text, var(--color-warning));"> API online (Zabbix {version}) but the credentials were rejected. Check that the token or username/password has at least read permissions.</span>'
        )
    finally:
        if legacy_auth:
            _end_probe_session(api)
