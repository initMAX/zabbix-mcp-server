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

"""MCP Token CRUD views — create, list, edit, revoke, delete."""

from __future__ import annotations

import logging
import re

from starlette.requests import Request
from starlette.responses import RedirectResponse, Response

from zabbix_mcp.admin.config_writer import (
    add_config_table,
    load_config_document,
    remove_config_table,
    TOMLKIT_AVAILABLE,
)
from zabbix_mcp.admin.audit_writer import write_audit
from zabbix_mcp.admin.log_text import has_control_characters, log_safe
from zabbix_mcp.config import TOOL_GROUPS
from zabbix_mcp.token_store import TokenStore

logger = logging.getLogger("zabbix_mcp.admin")


def _safe_return_to(raw: str) -> str:
    """Validate a `return_to` redirect target.

    Only accepts a single-slash absolute path pointing at the Client
    Wizard (``/wizard`` or ``/wizard?...``). Everything else - empty
    strings, absolute URLs, ``//host`` protocol-relative URLs,
    ``javascript:`` and other dangerous schemes, and paths that
    do not start with ``/wizard`` - maps to ``""`` so the caller
    falls back to the default post-create view.

    Without this guard, an attacker could craft
    ``/tokens/create?return_to=https://evil/steal`` (or
    ``javascript:fetch(...)``) and leak the freshly-minted raw token
    via the URL fragment the success page appends to the "Continue"
    link (see tokens/create.html).
    """
    if not raw:
        return ""
    # Reject schemes and host-based URLs outright.
    if ":" in raw.split("/", 1)[0]:
        return ""
    # Reject protocol-relative URLs (//evil.example/x) - still absolute.
    if raw.startswith("//") or not raw.startswith("/"):
        return ""
    # No CR/LF in case this flows into a header later.
    if "\n" in raw or "\r" in raw:
        return ""
    # Only /wizard is a legitimate return target today.
    path_only = raw.split("?", 1)[0].split("#", 1)[0]
    if path_only != "/wizard":
        return ""
    return raw


def _parse_timezone(raw) -> tuple[str, str | None]:
    """Coerce the optional ``timezone`` form field (issue #75).

    Returns ``(normalised_name, None)`` for a valid zone, ``("", None)``
    for an empty field (= inherit from the Zabbix entry / [server]; the
    key is dropped from config) and ``("", error_message)`` for a value
    the token store would ignore with a warning at the next reload.
    """
    text = str(raw or "").strip()
    if not text:
        return "", None
    from zabbix_mcp.timezones import validate_timezone
    try:
        return validate_timezone(text), None
    except ValueError as exc:
        return "", f"Time zone is invalid: {exc}"


# All known tool groups
_ALL_GROUPS = list(TOOL_GROUPS.keys())

# Build tool data for templates (groups with their child tool prefixes)
_TOOL_DATA = []
_GROUP_DESCRIPTIONS = {
    "monitoring": "Hosts, problems, triggers, items, events, history, trends, SLA, business services, APM traces / spans / logs / metrics (8.0)",
    "data_collection": "Templates, template groups, dashboards, value maps, configuration",
    "alerts": "Actions, media types, alert history, script execution",
    "users": "Users, user groups, roles, tokens, authentication",
    "administration": "Settings, proxies, housekeeping, audit log, connectors, modules, API version, server info, mobile devices (8.0)",
    "extensions": "Graph render, anomaly detection, capacity forecast, PDF reports, raw API call, action approval",
}
for _gname, _gtools in TOOL_GROUPS.items():
    _TOOL_DATA.append({
        "name": _gname,
        "type": "group",
        "desc": _GROUP_DESCRIPTIONS.get(_gname, _gname),
        "tools": list(_gtools),
    })


def telemetry_active(admin_app) -> dict:
    """What [telemetry] sends at all, for _telemetry_switches.html."""
    from zabbix_mcp.token_store import TELEMETRY_SIGNALS
    telemetry = getattr(admin_app.config, "telemetry", None)
    enabled = bool(getattr(telemetry, "enabled", False))
    return {"enabled": enabled,
            "values_on": [s for s in TELEMETRY_SIGNALS if enabled and getattr(telemetry, s, False)]}


def telemetry_submitted(form, role: str) -> dict[str, bool]:
    """signal -> switched on, for the signals the form had a switch for. One
    that was greyed out is not in the form, and not in here: it stays as it is.
    Only an admin decides what is seen of a caller (as about [telemetry]
    itself): from any other role nothing is taken."""
    if role != "admin":
        return {}
    from zabbix_mcp.token_store import TELEMETRY_SIGNALS
    offered = str(form.get("_telemetry_fields", "") or "").split(",")
    return {s: f"telemetry_{s}" in form for s in TELEMETRY_SIGNALS if s in offered}


def store_telemetry(table, submitted: dict[str, bool]) -> None:
    """Into a [tokens.<id>] or [oauth_clients.<id>] table; on is the default and
    is written only over a value that is there."""
    for signal, included in submitted.items():
        key = f"telemetry_{signal}"
        if not included or key in table:
            table[key] = included


def telemetry_values(source, submitted: dict[str, bool] | None = None) -> dict[str, bool]:
    """signal -> switched on, of a TokenInfo (or None: the defaults), with what a refused form held."""
    from zabbix_mcp.token_store import TELEMETRY_SIGNALS
    return {s: getattr(source, f"telemetry_{s}", True) is not False for s in TELEMETRY_SIGNALS} | (submitted or {})


def _get_global_context(admin_app) -> dict:
    """Read global disabled_tools and allowed_hosts from config for token templates."""
    disabled_tools: list[str] = []
    global_allowed_hosts: list[str] = []
    if TOMLKIT_AVAILABLE:
        try:
            doc = load_config_document(admin_app.config_path)
            server_cfg = doc.get("server", {})
            raw_disabled = server_cfg.get("disabled_tools", [])
            if isinstance(raw_disabled, list):
                disabled_tools = list(raw_disabled)
            raw_hosts = server_cfg.get("allowed_hosts", [])
            if isinstance(raw_hosts, list):
                global_allowed_hosts = list(raw_hosts)
        except Exception:
            pass  # config not readable: the form shows no global restrictions
    # Expand groups into individual tool prefixes for the full disabled set
    from zabbix_mcp.config import _expand_tool_groups
    expanded_disabled = _expand_tool_groups(disabled_tools) if disabled_tools else []
    # Get available Zabbix server names
    zabbix_servers: list[str] = []
    if TOMLKIT_AVAILABLE:
        try:
            if 'doc' not in dir():
                doc = load_config_document(admin_app.config_path)
            zabbix_section = doc.get("zabbix", {})
            zabbix_servers = list(zabbix_section.keys())
        except Exception:
            pass  # config not readable: only the loaded servers below are offered
    # Also include runtime servers
    if hasattr(admin_app, 'client_manager'):
        for s in admin_app.client_manager.server_names:
            if s not in zabbix_servers:
                zabbix_servers.append(s)

    # Existing token display names for the on-blur duplicate-check
    # client-side validator (base.html _zmcpDupCheck). The same check
    # also runs server-side at submit, this is purely a UX hint so
    # the operator sees the conflict before hitting Save.
    existing_token_names = [t.name for t in admin_app.token_store.list_tokens()]

    return {
        "telemetry_active": telemetry_active(admin_app),
        "disabled_groups": [g for g in disabled_tools if g in _ALL_GROUPS],
        "disabled_tools_list": disabled_tools,
        "expanded_disabled": expanded_disabled,
        "global_allowed_hosts": global_allowed_hosts,
        "tool_data": _TOOL_DATA,
        "zabbix_servers": zabbix_servers,
        "existing_token_names": existing_token_names,
    }


# Cap on a single bulk-delete batch - prevents a malicious / typo'd
# POST from pinning the tomlkit save loop on tens of thousands of
# deletions. Generous ceiling - production deployments typically
# have under 50 active tokens.
BULK_DELETE_MAX = 500


_NO_SERVER_PICKED = "Pick at least one Zabbix server, or choose All servers."


def _validate_and_dedupe_ips(ip_lines: list[str]) -> tuple[list[str], str | None]:
    """Validate and deduplicate an IP allowlist (token IP Restriction).

    Returns ``(deduped_list, None)`` on success or ``([], error_msg)``
    on first failure. Catches:
      - malformed IPv4 / IPv6 addresses or CIDR ranges
      - duplicate entries after canonicalization, so
        ``192.168.1.1`` and ``192.168.1.1/32`` cannot both end up in
        the list, and ``2001:db8::1`` collapses with
        ``2001:0db8:0000::1``.
    Both runtime auth checks (``token_store.is_authorized`` and the
    server-level allowed_hosts middleware) accept either form, but
    storing duplicates wastes config space and makes diff review
    harder. Used by token_create and token_detail edit paths.
    """
    from ipaddress import ip_network as _ipnet
    seen: dict[str, str] = {}
    deduped: list[str] = []
    for ip in ip_lines:
        try:
            norm = str(_ipnet(ip, strict=False))
        except ValueError:
            return [], f"IP allowlist entry '{ip}' is not a valid IPv4 / IPv6 address or CIDR range."
        if norm in seen:
            return [], f"Duplicate IP allowlist entry: '{ip}' is the same as '{seen[norm]}'."
        seen[norm] = ip
        deduped.append(ip)
    return deduped, None



_SCOPE_NAME_RE = re.compile(r"^(?:\*|[a-z][a-z0-9_]{0,63})$")


def _not_scope_names(scopes) -> list[str]:
    """Entries that cannot be a scope: a scope is ``*``, a tool group or a tool
    prefix, all lower-case words. Anything else was stored as typed (an admin
    is not held to a list), so a pasted sentence became a "scope"."""
    return [str(s)[:40] for s in (scopes or []) if not _SCOPE_NAME_RE.match(str(s))]


#: Scope names of one token. There are about a hundred names to choose from
#: (the tool groups and the tool prefixes), so no token needs more.
MAX_TOKEN_SCOPES = 1000


def _scope_list(names) -> tuple[list[str], str | None]:
    """*names* without repeats, and the error when there are too many.

    The list was stored as typed. Every tool call of the token expands it, one
    entry at a time, so "monitoring" written ninety thousand times became a
    list of millions on the MCP event loop for each call.
    """
    scopes = list(dict.fromkeys(str(name) for name in names))
    if len(scopes) > MAX_TOKEN_SCOPES:
        return [], f"Scopes: at most {MAX_TOKEN_SCOPES} names are accepted (you entered {len(scopes)})."
    return scopes, None


def _name_problem(name: str) -> str | None:
    """Why *name* cannot be the name of a token, or None."""
    # Cap token name at 100 chars - prevents the token list table
    # layout breaking on extreme input (reported 2026-04-17 with a
    # 5000-char name that pushed the Delete button off-screen).
    if len(name) > 100:
        return f"Token name must be 100 characters or fewer (you entered {len(name)})."
    # a line break inside a name started a new line wherever the name was logged
    if has_control_characters(name):
        return "Token name must not contain line breaks, tabs or other control characters."
    return None


def tokens_created_by(admin_app, username: str) -> list[str]:
    """The ids of the usable tokens whose secret *username* was shown.

    A bearer token is not tied to the portal account that made it: it keeps
    working when that account is deleted, disabled, demoted or given a new
    password. They are not revoked by themselves (a token of a CI job would
    stop with the colleague who set it up); the admin is told which ones
    there are and decides.
    """
    from datetime import datetime, timezone
    from zabbix_mcp.token_store import parse_expiry
    found: list[str] = []
    now = datetime.now(timezone.utc)
    for token in admin_app.token_store.list_tokens():
        if token.created_by != username or token.revoked:
            continue
        if token.expires_at:
            try:
                if parse_expiry(token.expires_at) <= now:
                    continue
            except (ValueError, TypeError):
                pass  # a date nobody can read: listed, the admin looks at it
        found.append(token.id)
    return sorted(found)


#: Token ids one message names; the audit row holds all of them.
NOTE_TOKENS_SHOWN = 8


def created_tokens_note(token_ids: list[str]) -> str:
    """The sentence about *token_ids* for the message after a user was changed ("" for none)."""
    if not token_ids:
        return ""
    shown = ", ".join(token_ids[:NOTE_TOKENS_SHOWN]) + (
        f" and {len(token_ids) - NOTE_TOKENS_SHOWN} more" if len(token_ids) > NOTE_TOKENS_SHOWN else "")
    return (f" This user created {len(token_ids)} token(s) that still work: {shown}. "
            "Review them under Tokens: revoke or regenerate those that should not.")


def _beyond_role(role: str, scopes) -> list[str]:
    """The scopes of a token that *role* may not hand out (empty when all are within it).

    An operator gets, through OAuth, monitoring / data_collection / alerts /
    extensions at most; a static token made in the portal is held to the same, so
    an operator cannot mint (or take over by editing or regenerating) a token for
    the users and administration methods, or one with every scope.
    """
    if role == "admin":
        return []
    from zabbix_mcp.config import TOOL_GROUPS
    from zabbix_mcp.oauth_login import _scope_cap_for_role
    cap = _scope_cap_for_role(role)
    allowed = set(cap)
    for group in cap:
        allowed.update(TOOL_GROUPS.get(group, []))
    return [s for s in (scopes or ["*"]) if s not in allowed]


def _above_role(role: str, token) -> bool:
    """Whether *token* is one that *role* may not edit, revoke or regenerate.

    A viewer changes nothing. Anybody else is held to what the role may hand
    out: the scopes (:func:`_beyond_role`) and the rights only an admin gives,
    which is ``allow_metrics``. Looking at the scopes alone let an operator
    regenerate a metrics token with monitoring scopes and read GET /metrics
    with the new secret, or lift its address list.
    """
    if role == "admin":
        return False
    if role != "operator":      # a viewer, and any role this portal does not know
        return True
    if getattr(token, "allow_metrics", False):
        return True
    return bool(_beyond_role(role, token.scopes))


def _stored_above_role(role: str, table) -> bool:
    """The same question asked of a ``[tokens.<id>]`` table just read from config.toml.

    The handlers decide on the token store, which is as old as its last load.
    A right written into the file since then (by hand, by another process)
    is in the table that is about to be saved and not in the store, so it is
    asked again right before the write.
    """
    if role == "admin":
        return False
    if role != "operator":      # a viewer, and any role this portal does not know
        return True
    from zabbix_mcp.config import parse_bool
    if parse_bool(table.get("allow_metrics"), False) is not False:   # set, or not a boolean at all
        return True
    scopes = table.get("scopes")
    return bool(_beyond_role(role, list(scopes) if isinstance(scopes, (list, tuple)) else None))


def _role_scope_cap(role: str) -> list[str]:
    """The scope groups *role* may put on a token, for the form's default
    and its hints: ["*"] for an admin, the role's cap otherwise."""
    if role == "admin":
        return ["*"]
    from zabbix_mcp.oauth_login import _scope_cap_for_role
    return sorted(_scope_cap_for_role(role))


async def token_list(request: Request) -> Response:
    admin_app = request.app.state.admin_app
    session = admin_app.require_auth(request)
    if not session:
        return RedirectResponse("/login", status_code=303)

    tokens = admin_app.token_store.list_tokens()
    return admin_app.render("tokens/list.html", request, {
        "active": "tokens",
        "tokens": tokens,
        # the tokens this role may edit, duplicate, revoke or regenerate: the
        # page offered all of that on every token and the handler then refused
        "manageable_token_ids": [t.id for t in tokens
                                 if not _above_role(session.role, t)],
    })


async def token_create(request: Request) -> Response:
    admin_app = request.app.state.admin_app
    session = admin_app.require_auth(request)
    if not session:
        return RedirectResponse("/login", status_code=303)
    if session.role not in ("admin", "operator"):
        return admin_app.refuse(session, "/tokens", "operator")

    # Capture return_to so the form (and any error re-renders) can pass
    # it through. Used by the Client Wizard chain: /tokens/create?return_to=/wizard...
    # Only same-origin paths starting with `/wizard` are allowed; anything
    # else (absolute URLs, `javascript:`, other routes) is silently dropped
    # to prevent open-redirect + token-leak via URL fragment.
    return_to = _safe_return_to(request.query_params.get("return_to") or "")

    if request.method == "GET":
        ctx = {"active": "tokens", "return_to": return_to, "telemetry_values": telemetry_values(None)}
        # Optional clone-from-existing source: /tokens/create?duplicate_from=<id>
        # pre-fills every field from the source token under a "(copy)"
        # name suffix. Operator adjusts and saves -> brand new token id
        # + fresh raw secret, original token untouched. Useful for
        # spinning up a sibling token (e.g. same scopes, narrower IP
        # range) without retyping every checkbox.
        dup_from = (request.query_params.get("duplicate_from") or "").strip()
        if dup_from:
            src = admin_app.token_store.get_token(dup_from)
            if src is not None:
                ctx["form_name"] = (src.name + " (copy)")[:100]
                ctx["form_scopes"] = ",".join(src.scopes or ["*"])
                ctx["form_allowed_servers"] = ",".join(src.allowed_servers or ["*"])
                ctx["form_ip_allowlist"] = "\n".join(src.allowed_ips or [])
                ctx["form_expires_at"] = src.expires_at or ""
                ctx["form_read_only"] = bool(src.read_only)
                ctx["form_allow_raw_json"] = bool(getattr(src, "allow_raw_json", False))
                ctx["form_allow_report"] = bool(getattr(src, "allow_report", True))
                ctx["form_allow_report_email"] = bool(getattr(src, "allow_report_email", False))
                ctx["form_allow_metrics"] = bool(getattr(src, "allow_metrics", False))
                # leaving a token out of the export is an admin's decision, also for a copy
                ctx["telemetry_values"] = telemetry_values(src if session.role == "admin" else None)
                # what is greyed out is not in the form: the copy takes it from its source
                ctx["duplicated_from"] = src.id
                ctx["form_timezone"] = getattr(src, "timezone", None) or ""
                ctx["duplicated_from_name"] = src.name
        ctx.update(_get_global_context(admin_app))
        ctx["role_scope_cap"] = _role_scope_cap(session.role)
        return admin_app.render("tokens/create.html", request, ctx)

    # POST — create token
    form = await request.form()
    # Form may carry return_to as a hidden field too (POST clears query string).
    # Re-validate the form copy: never trust it, since the hidden input was
    # rendered into HTML that the browser may have had replaced by an XSS
    # in another tab sharing the same origin.
    return_to = _safe_return_to(str(form.get("return_to", return_to) or return_to))
    name = str(form.get("name", "")).strip()
    copied_from = admin_app.token_store.get_token(str(form.get("_duplicated_from", "") or ""))
    # the switches an operator cannot set are not taken from another token either:
    # a copy of a token an admin left out of the export would be left out too
    telemetry_source = copied_from if session.role == "admin" else None
    # Re-render context that preserves what the operator already typed
    # so a validation failure does not wipe the whole form.
    def _err(msg: str) -> Response:
        ctx = {
            "active": "tokens",
            "return_to": return_to,
            "error": msg,
            "form_name": name,
            "form_ip_allowlist": str(form.get("ip_allowlist", "") or ""),
            "form_expires_at": str(form.get("expires_at", "") or ""),
            "form_read_only": "read_only" in form,
            "form_allow_raw_json": "allow_raw_json" in form,
            "form_allow_report": "allow_report" in form,
            "form_allow_report_email": "allow_report_email" in form,
            "form_allow_metrics": "allow_metrics" in form,
            "telemetry_values": telemetry_values(telemetry_source, telemetry_submitted(form, session.role)),
            "duplicated_from": copied_from.id if copied_from is not None else "",
            "form_scopes": str(form.get("scopes", "") or ""),
            "form_allowed_servers": str(form.get("allowed_servers", "") or ""),
            "form_timezone": str(form.get("timezone", "") or ""),
        }
        ctx.update(_get_global_context(admin_app))
        ctx["role_scope_cap"] = _role_scope_cap(session.role)
        return admin_app.render("tokens/create.html", request, ctx)

    if not name:
        return _err("Name is required.")
    name_problem = _name_problem(name)
    if name_problem:
        return _err(name_problem)
    # Display-name uniqueness - matches the same check on the edit
    # path. Two tokens with the same visible name (different ids)
    # render ambiguously in the list.
    for t in admin_app.token_store.list_tokens():
        if t.name == name:
            return _err(f"Another token already uses the name '{name}'. Pick a different one.")

    # Parse scopes from hidden input (comma-separated) or checkboxes
    scopes_raw = str(form.get("scopes", "")).strip()
    if scopes_raw:
        scopes = [s.strip() for s in scopes_raw.split(",") if s.strip()]
    else:
        scopes = form.getlist("scopes")
    if not scopes:
        scopes = ["*"]
    scopes, scopes_problem = _scope_list(scopes)
    if scopes_problem:
        return _err(scopes_problem)
    if _not_scope_names(scopes):
        return _err("Scopes: only tool group and tool names are accepted (lower-case words, or * for all).")
    beyond = _beyond_role(session.role, scopes)
    if beyond:
        return _err(f"Your role ({session.role}) cannot give a token these scopes: {', '.join(beyond)}. "
                    "Pick narrower scopes, or ask an admin.")

    read_only = "read_only" in form
    allow_raw_json = "allow_raw_json" in form
    allow_report = "allow_report" in form
    allow_report_email = "allow_report_email" in form
    # a token that reads /metrics sees every caller and how the server is set
    # up: an admin's decision, like [telemetry]
    allow_metrics = "allow_metrics" in form and session.role == "admin"
    allowed_ips_raw = str(form.get("ip_allowlist", "")).strip()
    allowed_ips = [ip.strip() for ip in allowed_ips_raw.split("\n") if ip.strip()] if allowed_ips_raw else None
    # Validate every IP / CIDR before write so a typo cannot park a
    # malformed string in config.toml and surface as a 500 at every
    # token-auth check later.
    if allowed_ips:
        allowed_ips, ip_err = _validate_and_dedupe_ips(allowed_ips)
        if ip_err:
            return _err(ip_err)
    expires_at = str(form.get("expires_at", "")).strip() or None
    if expires_at:
        # Accept the same ISO 8601 form the token store consumes
        # (YYYY-MM-DD or full timestamp). Reject everything else
        # so we don't have to deal with parse errors later.
        from datetime import datetime as _dt
        parsed_dt: "_dt | None" = None
        for fmt in ("%Y-%m-%d", "%Y-%m-%dT%H:%M:%S", "%Y-%m-%dT%H:%M:%SZ", "%Y-%m-%d %H:%M:%S"):
            try:
                parsed_dt = _dt.strptime(expires_at, fmt)
                break
            except ValueError:
                continue
        if parsed_dt is None:
            return _err(f"Expiry date '{expires_at}' is not a recognized format. Use YYYY-MM-DD or YYYY-MM-DD HH:MM:SS.")
        # Reject past dates - creating a token that is already
        # expired makes no sense and the list view used to mark it
        # as Active anyway. Reported 2026-04-27.
        # Against UTC, the way the token store reads the value: a date is
        # 00:00 UTC of that day. Compared with the local clock, "tomorrow"
        # typed west of UTC in the evening made a token that was refused
        # on its first use.
        from datetime import timezone as _tz
        from zabbix_mcp.token_store import parse_expiry as _parse_expiry
        if _parse_expiry(expires_at) <= _dt.now(_tz.utc):
            return _err(f"Expiry date '{expires_at}' is in the past. Pick a future date or leave the field empty for no expiry.")

    # Parse allowed_servers and validate each entry refers to a real
    # configured Zabbix server (or is the wildcard '*'). Without this
    # check a typo silently locks the token out of every server at
    # call time with no UI hint where the mismatch is.
    # No chip selected arrives as an empty value, and that was stored as ["*"]:
    # every server, the opposite of what was chosen. "*" is stored only when
    # the form sends it.
    servers_raw = str(form.get("allowed_servers", "") or "").strip()
    allowed_servers = [s.strip() for s in servers_raw.split(",") if s.strip()]
    if not allowed_servers:
        return _err(_NO_SERVER_PICKED)
    known_servers = set(admin_app.client_manager.server_names)
    for sname in allowed_servers:
        if sname == "*":
            continue
        if sname not in known_servers:
            return _err(
                f"Allowed server '{sname}' is not a configured Zabbix server. "
                f"Known: {', '.join(sorted(known_servers)) or '(none)'}."
            )

    # Per-client time zone (issue #75). Wins over the Zabbix entry's and
    # [server]'s zone; empty = inherit and the key is not written.
    timezone_name, timezone_err = _parse_timezone(form.get("timezone", ""))
    if timezone_err:
        return _err(timezone_err)

    # Generate token
    raw_token, token_hash = TokenStore.generate_token()

    # Create a safe config key from the name
    token_id = re.sub(r"[^a-z0-9_]", "_", name.lower())[:50]
    if not token_id or not token_id[0].isalpha():
        token_id = "t_" + token_id

    # Check for ID collision with existing tokens
    existing_token = admin_app.token_store.get_token(token_id)
    if existing_token is not None:
        return _err(f"A token with ID '{token_id}' already exists. Choose a different name.")

    # Write to config.toml
    from datetime import datetime, timezone
    token_data = {
        "name": name,
        "token_hash": token_hash,
        "scopes": list(scopes),
        "read_only": read_only,
        "created_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        # who was shown the secret (see tokens_created_by)
        "created_by": session.user,
    }
    token_data["allowed_servers"] = allowed_servers
    if allowed_ips:
        token_data["allowed_ips"] = allowed_ips
    if expires_at:
        token_data["expires_at"] = expires_at
    if allow_raw_json:
        # Persist only when explicitly enabled, so existing config files
        # stay clean and a future audit "grep allow_raw_json config.toml"
        # only finds the tokens that have actually been opted in.
        token_data["allow_raw_json"] = True
    # reports (#109): written only when they differ from the default, like allow_raw_json
    if not allow_report:
        token_data["allow_report"] = False
    if allow_report_email:
        token_data["allow_report_email"] = True
    if allow_metrics:
        token_data["allow_metrics"] = True
    for signal, included in telemetry_values(telemetry_source, telemetry_submitted(form, session.role)).items():
        if not included:
            token_data[f"telemetry_{signal}"] = False
    if timezone_name:
        token_data["timezone"] = timezone_name

    try:
        add_config_table(admin_app.config_path, "tokens", token_id, token_data)
        # Reload token store
        _reload_tokens(admin_app)
        logger.info("Token '%s' created by %s", log_safe(name), session.user)
        client_ip = request.client.host if request.client else ""
        write_audit("token_create", user=session.user, target_type="token", target_id=token_id, ip=client_ip)
    except Exception as e:
        logger.error("Failed to create token: %s", e)
        # through _err: the form comes back with what was typed, not empty
        return _err(f"Not created: config.toml could not be updated ({e.__class__.__name__}: {e}).")

    # If the operator started from the wizard, build a continue link
    # back to it with the new token id appended.
    continue_to = ""
    if return_to:
        sep = "&" if "?" in return_to else "?"
        continue_to = f"{return_to}{sep}token={token_id}"

    # Show the raw token ONCE
    return admin_app.render("tokens/create.html", request, {
        "active": "tokens",
        "created_token": raw_token,
        "token_name": name,
        "token_id": token_id,
        "return_to": return_to,
        "continue_to": continue_to,
    })


async def token_detail(request: Request) -> Response:
    admin_app = request.app.state.admin_app
    session = admin_app.require_auth(request)
    if not session:
        return RedirectResponse("/login", status_code=303)

    token_id = request.path_params["token_id"]
    token = admin_app.token_store.get_token(token_id)
    if not token:
        return admin_app.flash_redirect("/tokens", "That token does not exist (any more). These are the tokens there are.", "warning")

    may_change = session.role in ("admin", "operator")
    if request.method == "POST" and not may_change:
        # it fell through to the page as if the save had simply done nothing
        return admin_app.refuse(session, f"/tokens/{token_id}", "operator")
    if request.method == "POST" and _above_role(session.role, token):
        return admin_app.flash_redirect(
            f"/tokens/{token_id}",
            f"This token has rights your role ({session.role}) cannot hand out; only an admin can change it.",
            "danger",
        )
    if request.method == "POST" and may_change:
        form = await request.form()

        # Concurrent-edit guard: GET embedded the config.toml mtime in
        # a hidden _cfg_mtime field. If another admin saved the same
        # file between GET and POST, refuse this submit so we don't
        # silently overwrite their change.
        from zabbix_mcp.admin.config_writer import config_mtime
        submitted_mtime = str(form.get("_cfg_mtime", "") or "")
        if submitted_mtime and submitted_mtime != config_mtime(admin_app.config_path):
            return admin_app.flash_redirect(
                f"/tokens/{token_id}",
                "Another admin saved this config while you were editing. Reload to see the latest values, then re-apply your change.",
                "danger",
            )

        # A refused value comes back as the same page with everything that was
        # typed still in the form (the redirect reloaded the stored values).
        def _invalid(message: str) -> Response:
            return _render_detail(admin_app, request, session, token, form=form, error=message)

        updates = {}
        name = str(form.get("name", "")).strip()
        if name:
            name_problem = _name_problem(name)
            if name_problem:
                return _invalid(name_problem)
            # Display-name uniqueness across tokens - without this two
            # tokens can end up with the same visible name (different
            # ids, same label), which renders ambiguously in the list.
            # Reported 2026-04-27: renaming a token to an existing
            # token's name silently dropped the change with no error.
            for t in admin_app.token_store.list_tokens():
                if t.id != token_id and t.name == name:
                    return _invalid(f"Another token already uses the name '{name}'. Pick a different one.")
            updates["name"] = name

        scopes_raw = str(form.get("scopes", "")).strip()
        if scopes_raw:
            scopes = [s.strip() for s in scopes_raw.split(",") if s.strip()]
        else:
            scopes = form.getlist("scopes")
        scopes, scopes_problem = _scope_list(scopes)
        if scopes_problem:
            return _invalid(scopes_problem)
        if scopes and _not_scope_names(scopes):
            return _invalid("Scopes: only tool group and tool names are accepted (lower-case words, or * for all).")
        if scopes:
            beyond = _beyond_role(session.role, scopes)
            if beyond:
                return _invalid(f"Your role ({session.role}) cannot give a token these scopes: {', '.join(beyond)}.")
            updates["scopes"] = list(scopes)

        read_only = "read_only" in form
        updates["read_only"] = read_only

        # raw_json policy toggle - default false, must be re-confirmed on
        # every edit so a checkbox left unchecked clears the flag rather
        # than silently preserving it.
        updates["allow_raw_json"] = "allow_raw_json" in form
        # reports (#109), re-confirmed on every edit like the raw_json flag; only from a
        # form that has the two switches (a page opened before the update has not, and
        # saving it must not turn reports off)
        if "_report_fields" in form:
            updates["allow_report"] = "allow_report" in form
            updates["allow_report_email"] = "allow_report_email" in form
        # GET /metrics (#127), by the same rule
        if "_metrics_field" in form and session.role == "admin":
            updates["allow_metrics"] = "allow_metrics" in form

        allowed_ips_raw = str(form.get("ip_allowlist", "")).strip()
        if allowed_ips_raw:
            ips = [ip.strip() for ip in allowed_ips_raw.split("\n") if ip.strip()]
            ips, ip_err = _validate_and_dedupe_ips(ips)
            if ip_err:
                return _invalid(ip_err)
            updates["allowed_ips"] = ips
        else:
            updates["allowed_ips"] = []

        expires_at = str(form.get("expires_at", "")).strip()
        if expires_at:
            # Mirror the create-path expiry checks (format + must
            # be in the future) so the edit path stays in sync.
            from datetime import datetime
            parsed_dt = None
            for fmt in ("%Y-%m-%dT%H:%M:%SZ", "%Y-%m-%dT%H:%M:%S", "%Y-%m-%d %H:%M:%S",
                        "%Y-%m-%dT%H:%M", "%Y-%m-%d %H:%M", "%Y-%m-%d"):
                try:
                    parsed_dt = datetime.strptime(expires_at, fmt)
                    break
                except ValueError:
                    continue
            if parsed_dt is None:
                return _invalid(f"Expiry date '{expires_at}' is not a recognized format. Use YYYY-MM-DD or YYYY-MM-DD HH:MM:SS.")
            from datetime import timezone as _tz
            from zabbix_mcp.token_store import parse_expiry as _parse_expiry
            if _parse_expiry(expires_at) <= datetime.now(_tz.utc):
                return _invalid(f"Expiry date '{expires_at}' is in the past. Pick a future date or leave the field empty for no expiry.")
            updates["expires_at"] = expires_at

        # An empty selection is refused (it was stored as ["*"], every server).
        # A form without the field at all leaves the stored list as it is.
        if "allowed_servers" in form:
            servers_raw = str(form.get("allowed_servers", "") or "").strip()
            servers_list = [s.strip() for s in servers_raw.split(",") if s.strip()]
            if not servers_list:
                return _invalid(_NO_SERVER_PICKED)
            known_servers = set(admin_app.client_manager.server_names)
            for sname in servers_list:
                if sname == "*":
                    continue
                if sname not in known_servers:
                    return _invalid(f"Allowed server '{sname}' is not a configured Zabbix server. Known: {', '.join(sorted(known_servers)) or '(none)'}.")
            updates["allowed_servers"] = servers_list

        # Per-client time zone (issue #75). Text field: a value is
        # validated and written, blank clears the key (= inherit) so
        # the file never carries `timezone = ""`.
        timezone_name, timezone_err = _parse_timezone(form.get("timezone", ""))
        if timezone_err:
            return _invalid(timezone_err)
        removals: list[str] = []
        if not expires_at and str(form.get("no_expiry", "")) == "1":
            # "Never expires" ticked: the date input is disabled then and
            # is not posted, so the stored date has to be removed here.
            # Before, the form said "Token updated" and the old date stayed.
            removals.append("expires_at")
        if timezone_name:
            updates["timezone"] = timezone_name
        else:
            removals.append("timezone")

        try:
            # Read current, merge updates
            doc = load_config_document(admin_app.config_path)
            tokens_section = doc.get("tokens", {})
            if token_id in tokens_section and _stored_above_role(session.role, tokens_section[token_id]):
                _reload_tokens(admin_app)
                return admin_app.flash_redirect(
                    f"/tokens/{token_id}",
                    f"This token has rights your role ({session.role}) cannot hand out; only an admin can change it.",
                    "danger",
                )
            if token_id in tokens_section:
                for k, v in updates.items():
                    tokens_section[token_id][k] = v
                for k in removals:
                    tokens_section[token_id].pop(k, None)
                store_telemetry(tokens_section[token_id], telemetry_submitted(form, session.role))
                from zabbix_mcp.admin.config_writer import save_config_document
                save_config_document(admin_app.config_path, doc)
                _reload_tokens(admin_app)
                logger.info("Token '%s' updated by %s", token_id, session.user)
                client_ip = request.client.host if request.client else ""
                write_audit("token_edit", user=session.user, target_type="token", target_id=token_id, ip=client_ip)

                return admin_app.flash_redirect(
                    f"/tokens/{token_id}", *admin_app.saved_message("Token updated.", session.user))
            else:
                return admin_app.flash_redirect(f"/tokens/{token_id}", "Token not found in config.", "danger")
        except Exception as e:
            logger.error("Failed to update token: %s", e)
            return admin_app.flash_redirect(f"/tokens/{token_id}", f"Failed to save: {e}", "danger")

    return _render_detail(admin_app, request, session, token)


def _render_detail(admin_app, request: Request, session, token, form=None, error: str | None = None) -> Response:
    """The token page. With *form* (a refused save) the fields hold what was
    submitted, the error is the page's flash and ``_cfg_mtime`` stays the one
    the form was opened with, so a second submit is checked against the same
    baseline."""
    from zabbix_mcp.admin.config_writer import config_mtime
    token_id = token.id
    ctx = {
        "active": "tokens",
        "token": token,
        "token_id": token_id,
        "config_mtime": config_mtime(admin_app.config_path),
        "telemetry_values": telemetry_values(token, telemetry_submitted(form, session.role) if form is not None else None),
    }
    if form is not None:
        from dataclasses import replace
        typed_ips = str(form.get("ip_allowlist", "") or "")
        scopes_typed = str(form.get("scopes", "") or "").strip()
        typed = replace(
            token,
            name=str(form.get("name", "") or ""),
            scopes=([s.strip() for s in scopes_typed.split(",") if s.strip()] if scopes_typed
                    else [str(s) for s in form.getlist("scopes") if str(s)] or list(token.scopes)),
            read_only="read_only" in form,
            allow_raw_json="allow_raw_json" in form,
            allowed_ips=[typed_ips] if typed_ips.strip() else None,
            expires_at=str(form.get("expires_at", "") or "") or None,
            timezone=str(form.get("timezone", "") or "") or None,
        )
        if "_report_fields" in form:
            typed.allow_report = "allow_report" in form
            typed.allow_report_email = "allow_report_email" in form
        if "_metrics_field" in form and session.role == "admin":
            typed.allow_metrics = "allow_metrics" in form
        if "allowed_servers" in form:
            # an empty selection stays empty: that is what was refused
            typed.allowed_servers = [s.strip() for s in str(form.get("allowed_servers", "") or "").split(",") if s.strip()]
            ctx["form_no_servers"] = not typed.allowed_servers
        ctx["form_token"] = typed
        ctx["config_mtime"] = str(form.get("_cfg_mtime", "") or "") or ctx["config_mtime"]
        ctx["flash_message"] = error
        ctx["flash_type"] = "danger"
    ctx.update(_get_global_context(admin_app))
    # what this token did in the last 30 days (zabbix_mcp.usage), for the card on the page
    try:
        import time as _time
        stats = getattr(admin_app.config, "_usage", None)
        if stats is not None:
            now = _time.time()
            from zabbix_mcp.usage import clean_id
            # the statistics keep a caller under its cleaned id (usage.record)
            ctx["usage_30d"] = stats.summary(now - 30 * 86400, now, caller=clean_id(token_id))["total"]
    except Exception:  # noqa: BLE001 - the page works without the numbers
        logger.debug("Usage of token %s not read", token_id, exc_info=True)
    ctx["can_manage"] = not _above_role(session.role, token)
    ctx["role_scope_cap"] = _role_scope_cap(session.role)
    return admin_app.render("tokens/detail.html", request, ctx)


async def token_revoke(request: Request) -> Response:
    admin_app = request.app.state.admin_app
    session = admin_app.require_auth(request)
    if not session or session.role not in ("admin", "operator"):
        return admin_app.refuse(session, "/tokens", "operator")

    token_id = request.path_params["token_id"]
    existing = admin_app.token_store.get_token(token_id)
    if existing is not None and _above_role(session.role, existing):
        return admin_app.flash_redirect("/tokens", "Only an admin can change this token.", "danger")
    try:
        doc = load_config_document(admin_app.config_path)
        tokens_section = doc.get("tokens", {})
        if token_id in tokens_section and _stored_above_role(session.role, tokens_section[token_id]):
            _reload_tokens(admin_app)
            return admin_app.flash_redirect("/tokens", "Only an admin can change this token.", "danger")
        if token_id in tokens_section:
            # the token store's reading: a quoted "false" is revoked, and so
            # is anything that is no spelling of a boolean
            from zabbix_mcp.config import parse_bool
            current = parse_bool(tokens_section[token_id].get("is_active"), True) or False
            tokens_section[token_id]["is_active"] = not current
            from zabbix_mcp.admin.config_writer import save_config_document
            save_config_document(admin_app.config_path, doc)
            _reload_tokens(admin_app)
            action = "revoked" if current else "activated"
            logger.info("Token '%s' %s by %s", token_id, action, session.user)
            client_ip = request.client.host if request.client else ""
            write_audit(f"token_{action}", user=session.user, target_type="token", target_id=token_id, ip=client_ip)
            return admin_app.flash_redirect("/tokens", *admin_app.saved_message(f"Token {action}.", session.user))
    except Exception as e:
        logger.error("Failed to revoke token: %s", e)
        return admin_app.flash_redirect("/tokens", f"Failed: {e}", "danger")

    return RedirectResponse("/tokens", status_code=303)


async def token_regenerate(request: Request) -> Response:
    """Issue a fresh raw token for an existing token id.

    Same name, scopes, allowed_servers, allowed_ips, expires_at, and
    read_only flag - just a new secret value. The old raw token stops
    working as soon as the new hash is saved + token_store reloaded,
    so this is the right action when an operator suspects leakage.

    Re-uses tokens/create.html success state to surface the new raw
    value once (the same way creation does), with a `regenerated`
    flag so the page header reads "Token regenerated successfully"
    instead of "Token created successfully".
    """
    admin_app = request.app.state.admin_app
    session = admin_app.require_auth(request)
    if not session or session.role not in ("admin", "operator"):
        return admin_app.refuse(session, "/tokens", "operator")

    token_id = request.path_params["token_id"]
    token = admin_app.token_store.get_token(token_id)
    if not token:
        return admin_app.flash_redirect("/tokens", f"Token '{token_id}' not found.", "danger")
    if _above_role(session.role, token):
        # a new secret for a wider token would hand it to whoever asked
        return admin_app.flash_redirect("/tokens", "Only an admin can regenerate this token.", "danger")

    raw_token, token_hash = TokenStore.generate_token()
    try:
        doc = load_config_document(admin_app.config_path)
        tokens_section = doc.get("tokens", {})
        if token_id not in tokens_section:
            return admin_app.flash_redirect("/tokens", f"Token '{token_id}' not in config.", "danger")
        if _stored_above_role(session.role, tokens_section[token_id]):
            _reload_tokens(admin_app)
            return admin_app.flash_redirect("/tokens", "Only an admin can regenerate this token.", "danger")
        tokens_section[token_id]["token_hash"] = token_hash
        # the new secret is shown to this user, and to nobody else any more
        tokens_section[token_id]["created_by"] = session.user
        from zabbix_mcp.admin.config_writer import save_config_document
        save_config_document(admin_app.config_path, doc)
        _reload_tokens(admin_app)
        client_ip = request.client.host if request.client else ""
        write_audit("token_regenerate", user=session.user, target_type="token", target_id=token_id, ip=client_ip)
        logger.info("Token '%s' regenerated by %s", token_id, session.user)
    except Exception as e:
        logger.error("Failed to regenerate token: %s", e)
        return admin_app.flash_redirect(f"/tokens/{token_id}", f"Failed to regenerate: {e}", "danger")

    return admin_app.render("tokens/create.html", request, {
        "active": "tokens",
        "created_token": raw_token,
        "token_name": token.name,
        "token_id": token_id,
        "regenerated": True,
    })


async def token_delete(request: Request) -> Response:
    admin_app = request.app.state.admin_app
    session = admin_app.require_auth(request)
    if not session or session.role != "admin":
        return admin_app.refuse(session, "/tokens", "admin")

    token_id = request.path_params["token_id"]
    try:
        was_legacy = _is_legacy(admin_app, [token_id])
        remove_config_table(admin_app.config_path, "tokens", token_id)
        legacy_note = _forget_auth_token(admin_app, session.user) if was_legacy else ""
        _reload_tokens(admin_app)
        logger.info("Token '%s' deleted by %s", token_id, session.user)
        client_ip = request.client.host if request.client else ""
        write_audit("token_delete", user=session.user, target_type="token", target_id=token_id, ip=client_ip)
        open_note = _open_after_restart(admin_app)
        if open_note:
            # No token, no OAuth: the next start wires no authentication at all
            return admin_app.flash_redirect(
                "/tokens", f"Token '{token_id}' deleted.{legacy_note} {open_note}", "warning")
        message, kind = admin_app.saved_message(f"Token '{token_id}' deleted.{legacy_note}", session.user)
        return admin_app.flash_redirect("/tokens", message, kind)
    except Exception as e:
        logger.error("Failed to delete token: %s", e)
        return admin_app.flash_redirect("/tokens", f"Failed to delete token: {e}", "danger")


async def token_bulk_delete(request: Request) -> Response:
    """Delete multiple tokens in one shot (Bug 27).

    The list page renders one checkbox per token; the operator picks
    a set, types `DELETE N` to confirm, and we receive `ids=t1&ids=t2&...`
    All ids are removed from config.toml in a single tomlkit save so
    the file never sits in a half-deleted state. One audit row per
    token id (so it shows up in the per-token audit history search).
    """
    admin_app = request.app.state.admin_app
    session = admin_app.require_auth(request)
    if not session or session.role != "admin":
        return admin_app.refuse(session, "/tokens", "admin")

    form = await request.form()
    ids = [str(s).strip() for s in form.getlist("ids") if str(s).strip()]
    if not ids:
        return admin_app.flash_redirect("/tokens", "No tokens selected.", "danger")
    if len(ids) > BULK_DELETE_MAX:
        return admin_app.flash_redirect(
            "/tokens",
            f"Bulk delete is capped at {BULK_DELETE_MAX} tokens per request (got {len(ids)}).",
            "danger",
        )

    try:
        from zabbix_mcp.admin.config_writer import save_config_document
        doc = load_config_document(admin_app.config_path)
        tokens_section = doc.get("tokens")
        if tokens_section is None:
            return admin_app.flash_redirect("/tokens", "No tokens section in config.", "danger")
        deleted: list[str] = []
        missing: list[str] = []
        was_legacy = _is_legacy(admin_app, ids)
        for tid in ids:
            if tid in tokens_section:
                del tokens_section[tid]
                deleted.append(tid)
            else:
                missing.append(tid)
        save_config_document(admin_app.config_path, doc)
        legacy_note = _forget_auth_token(admin_app, session.user) if was_legacy else ""
        _reload_tokens(admin_app)
        client_ip = request.client.host if request.client else ""
        for tid in deleted:
            write_audit("token_delete", user=session.user, target_type="token", target_id=tid, ip=client_ip)
        logger.info("Bulk-deleted %d token(s) by %s: %s", len(deleted), session.user, deleted)
        msg = f"Deleted {len(deleted)} token(s).{legacy_note}"
        if missing:
            msg += f" Skipped (not found): {', '.join(missing)}."
        open_note = _open_after_restart(admin_app)
        if open_note:
            return admin_app.flash_redirect("/tokens", f"{msg} {open_note}", "warning")
        return admin_app.flash_redirect("/tokens", *admin_app.saved_message(msg, session.user))
    except Exception as e:
        logger.error("Bulk-delete tokens failed: %s", e)
        return admin_app.flash_redirect("/tokens", f"Bulk-delete failed: {e}", "danger")


def _open_after_restart(admin_app) -> str:
    """The warning for a delete that leaves the server without authentication
    at its next start, or "" when something is left.

    Decided from config.toml, as the start decides it, and not from the
    running config: [oauth].enabled is read once at start, so after OAuth was
    switched off on its page the running value is still true until the
    restart. Going by it, deleting the last token then gave no warning, and
    the restart the portal asks for opened the MCP endpoint to everybody.
    """
    try:
        from zabbix_mcp.admin.views.oauth_clients import _authenticated_without_oauth
        from zabbix_mcp.config import parse_bool
        doc = load_config_document(admin_app.config_path)
        if parse_bool((doc.get("oauth") or {}).get("enabled", False), False) is True:
            return ""
        if _authenticated_without_oauth(admin_app.config_path, doc):
            return ""
    except Exception:  # noqa: BLE001 - the delete itself is done; the page still loads
        logger.exception("Could not tell whether authentication is left after the delete")
        return ""
    if getattr(getattr(admin_app.config, "oauth", None), "enabled", False):
        now = ("That was the last token and OAuth is switched off in config.toml: OAuth clients are "
               "served until the restart, and")
    else:
        now = "That was the last token: every client is refused now, and"
    return (f"{now} after the next restart the MCP endpoint accepts requests WITHOUT authentication. "
            "Create a token before restarting.")


def _is_legacy(admin_app, token_ids) -> bool:
    """Whether one of *token_ids* is the token migrated from [server].auth_token."""
    for token_id in token_ids:
        token = admin_app.token_store.get_token(token_id)
        if token is not None and token.is_legacy:
            return True
    return False


def _forget_auth_token(admin_app, user: str) -> str:
    """Take ``auth_token`` out of ``[server]`` after its migrated token was deleted;
    the sentence for the message, or "" when the file has none.

    The raw value stays in the file after the migration, and a start that
    finds no token imports it again: the token an admin deleted (after a
    leak, say) was back with every scope after the next restart, once no
    other token was left.
    """
    try:
        from zabbix_mcp.admin.config_writer import save_config_document
        doc = load_config_document(admin_app.config_path)
        server = doc.get("server")
        if server is None or "auth_token" not in server:
            return ""
        del server["auth_token"]
        save_config_document(admin_app.config_path, doc)
    except Exception as exc:  # noqa: BLE001
        logger.error("Could not remove [server].auth_token after the legacy token was deleted: %s", exc)
        return (" Its source, auth_token in [server] of config.toml, could NOT be removed: remove it by "
                "hand, or the token is back after a restart that finds no other token.")
    logger.info("[server].auth_token removed from config.toml by %s (its migrated token was deleted)", user)
    write_audit("auth_token_remove", user=user, target_type="config", target_id="server.auth_token")
    return " Its source, auth_token in [server] of config.toml, was removed too, so it does not come back."


def _reload_tokens(admin_app) -> None:
    """Reload tokens from config.toml into the token store."""
    try:
        doc = load_config_document(admin_app.config_path)
        tokens_raw = doc.get("tokens", {})
        admin_app.token_store.load_from_config(tokens_raw)
    except Exception as e:
        logger.error("Failed to reload tokens: %s", e)
