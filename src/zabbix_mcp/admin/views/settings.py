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

"""Settings view — display and edit all config.toml sections."""

from __future__ import annotations

import logging

from starlette.requests import Request
from starlette.responses import RedirectResponse, Response

from zabbix_mcp.config import _int_setting, parse_bool as _parse_bool
from zabbix_mcp.admin.config_writer import (
    load_config_document,
    save_config_document,
    TOMLKIT_AVAILABLE,
)

logger = logging.getLogger("zabbix_mcp.admin")

# Settings that require a server restart to take effect
# Fields that wait for a restart; every other setting is applied when it is
# saved. One source for the server and the portal: zabbix_mcp.reload.SETTINGS.
from zabbix_mcp.reload import MIXED as _MIXED, RESTART as _RESTART, SETTINGS as _SETTINGS
from zabbix_mcp import limits as _limits

#: the [server] settings that wait (the other sections: _restart_marks)
RESTART_REQUIRED = {key.split(".", 1)[1] for key, (mode, _l, _w) in _SETTINGS.items()
                    if mode == _RESTART and key.startswith("server.")}

# List fields — split comma-separated into TOML arrays
LIST_KEYS = {"cors_origins", "allowed_hosts", "allowed_origins", "additional_hosts", "allowed_import_dirs", "tools", "disabled_tools", "allowed_recipients",
             "trusted_proxies", "default_scopes"}

# Boolean fields — checkbox present = True, absent = False
BOOL_KEYS = {"compact_output", "enabled", "update_check_enabled", "use_starttls", "usage_stats", "allow_user_token",
             "mask_secrets", "traces", "metrics", "logs",
             "use_ssl", "download_urls", "links", "dynamic_registration_enabled", "register_write_tools", "strip_write_params",
             "validate_get_params", "schema_constraints", "reject_unknown_arguments", "verify_tls", "require_auth",
             "persist_refresh_tokens", "sessions_over_restart", "links_over_restart", "tasks_over_restart"}

# Map UI section names to actual config.toml section + allowed keys
SECTION_CONFIG = {
    "server": {
        "toml_section": "server",
        "allowed_keys": {"host", "port", "transport", "log_level", "log_file", "compact_output", "response_max_chars", "public_url", "timezone",
                         "health_check_interval", "health_check_timeout",
                         "usage_stats", "usage_retention_days", "audit_tool_calls", "problem_min_severity",
                         "tasks_over_restart"},
        "min_role": "admin",
    },
    "tls_access": {
        "toml_section": "server",
        "allowed_keys": {"tls_cert_file", "tls_key_file", "cors_origins", "allowed_hosts", "allowed_origins", "additional_hosts", "allowed_import_dirs", "rate_limit", "require_auth", "allow_user_token",
                         "mask_secrets",
                         "trusted_proxies"},
        "min_role": "admin",
    },
    "tools": {
        "toml_section": "server",
        "allowed_keys": {"tools", "disabled_tools", "register_write_tools", "strip_write_params", "validate_get_params",
                         "schema_constraints", "reject_unknown_arguments", "tools_list_cache_ttl"},
        "min_role": "admin",
    },
    "reporting": {
        "toml_section": "server",
        # report_logo is set by the upload (/settings/upload/logo) only: a path typed
        # here was read and shown in the template preview, whatever file it named
        "allowed_keys": {"report_company", "report_subtitle"},
        "min_role": "operator",
    },
    # [reporting] / [reporting.email] - out-of-band delivery of generated
    # PDFs (issue #68). Admin-only: output_dir points at a directory the
    # service writes into, and the email block holds SMTP credentials
    # plus the recipient allowlist that fences what an AI client may do.
    "report_delivery": {
        "toml_section": "reporting",
        "allowed_keys": {"output_dir", "link_ttl", "link_max_reports", "download_urls", "links_over_restart"},
        "min_role": "admin",
    },
    # [charts] - rendered charts behind a link (issue #121). Admin-only: it
    # makes the server write files and serve them to whoever has the link.
    "charts": {
        "toml_section": "charts",
        "allowed_keys": {"links", "link_ttl", "max_charts", "default_output"},
        "min_role": "admin",
    },
    # [telemetry] - traces and metrics for an OpenTelemetry collector (issue
    # #128). Admin-only: it names where data goes, and holds credentials.
    "telemetry": {
        "toml_section": "telemetry",
        "allowed_keys": {"enabled", "protocol", "otlp_endpoint", "certificate_file",
                         "client_certificate_file", "client_key_file", "headers", "traces", "metrics", "logs",
                         "sample_ratio", "service_name"},
        "min_role": "admin",
    },
    # [oauth] - what the embedded authorization server hands out. Switching it
    # on or off stays on the OAuth Clients page (it needs the Public URL and a
    # restart); the login path stays in the file.
    "oauth": {
        "toml_section": "oauth",
        "allowed_keys": {"dynamic_registration_enabled", "default_scopes", "auth_code_ttl_seconds",
                         "access_token_ttl_seconds", "refresh_token_ttl_seconds", "persist_refresh_tokens"},
        "min_role": "admin",
    },
    "report_email": {
        "toml_section": "reporting.email",
        "allowed_keys": {
            "enabled", "smtp_host", "smtp_port", "smtp_user", "smtp_password",
            "from_address", "use_starttls", "use_ssl", "verify_tls", "timeout",
            "allowed_recipients",
        },
        "min_role": "admin",
    },
    "admin": {
        "toml_section": "admin",
        # `enabled` intentionally NOT exposed: disabling the admin
        # portal from inside the admin portal is a foot-gun (operator
        # locks themselves out). To disable: edit config.toml directly
        # and restart.
        "allowed_keys": {"port", "update_check_enabled", "sessions_over_restart"},
        "min_role": "admin",
    },
    # [admin.ai] - optional sub-table driving the "Generate with AI"
    # button on the report template editor. Leaving api_key blank in
    # the form is treated as "keep existing" so the operator does not
    # have to paste their key every save.
    "admin_ai": {
        "toml_section": "admin.ai",
        "allowed_keys": {"enabled", "provider", "api_key", "model", "api_base", "timeout", "max_tokens"},
        "min_role": "admin",
    },
    # [limits] - what one request, caller or report may take. The fields are
    # generated from zabbix_mcp.limits.LIMITS. Admin-only: a bound set too low
    # refuses the work of everybody, one set too high takes the bound away.
    "limits": {
        "toml_section": "limits",
        "allowed_keys": {entry.name for entry in _limits.LIMITS},
        "min_role": "admin",
    },
}

def _restart_marks() -> dict[str, dict[str, dict[str, str]]]:
    """Per settings form: which fields wait for a restart and why.

    ``{"server": {"port": {"mode": "restart", "why": "..."}}, ...}``; a field
    that is not listed is applied when it is saved.
    """
    marks: dict[str, dict[str, dict[str, str]]] = {}
    for ui_section, cfg in SECTION_CONFIG.items():
        for key in cfg["allowed_keys"]:
            entry = _SETTINGS.get(f"{cfg['toml_section']}.{key}")
            if entry and entry[0] in (_RESTART, _MIXED):
                marks.setdefault(ui_section, {})[key] = {"mode": entry[0], "why": entry[2]}
    return marks


# Keys that must not be cleared when the submitted value is empty.
# The settings UI sends "" for api_key when the operator does not want
# to rotate the stored secret; treat that as "keep current value".
SECRET_KEEP_EMPTY = {"api_key", "smtp_password", "headers"}


# A stored secret and what decides where it is sent. The secret is never put
# into the page, and an empty field keeps it. Changing the destination while
# the field stays empty sent the stored secret to the new place: an admin who
# is not meant to read the provider key, the SMTP password or the collector's
# headers pointed the section at a host of their own and read it there.
# section -> (secret key, its name in the message, the keys that name the destination)
_SECRET_DESTINATIONS = {
    "admin_ai": ("api_key", "API key", ("provider", "api_base")),
    "report_email": ("smtp_password", "SMTP password", ("smtp_host",)),
    "telemetry": ("headers", "headers", ("otlp_endpoint", "protocol")),
}
# [reporting.email]: the switches that protect the password on its way, and their defaults
_MAIL_TLS_DEFAULTS = {"use_starttls": True, "use_ssl": False, "verify_tls": True}


def _plain(value):
    """A value of the TOML document as plain Python, for a comparison."""
    return value.unwrap() if hasattr(value, "unwrap") else value


def _destination(section: str, table) -> dict | None:
    """The secret of *section* and where it goes, as *table* says now (None for a section without one)."""
    entry = _SECRET_DESTINATIONS.get(section)
    if entry is None:
        return None
    secret, _label, keys = entry
    state = {key: str(_plain(table.get(key, "")) or "").strip().rstrip("/") for key in keys}
    if section == "telemetry":
        # without the scheme: the save adds it to an address written without
        # one, and that is not another address ("protocol" says plain or TLS)
        import re as _re
        state["otlp_endpoint"] = _re.sub(r"^https?://", "", state["otlp_endpoint"], flags=_re.IGNORECASE)
    if section == "report_email":
        from zabbix_mcp.config import parse_bool
        tls = {key: parse_bool(_plain(table.get(key)), default) is True for key, default in _MAIL_TLS_DEFAULTS.items()}
        state["encrypted"] = tls["use_starttls"] or tls["use_ssl"]
        state["verify_tls"] = tls["verify_tls"]
    state["secret"] = bool(_plain(table.get(secret)))
    return state


def _secret_kept_for_new_destination(section: str, before: dict | None, table, entered: bool) -> str | None:
    """The refusal for a save that moves a stored secret to another destination, or None.

    *entered*: the secret was typed in this save (or its removal was ticked).
    """
    after = _destination(section, table)
    if before is None or after is None or entered or not before["secret"]:
        return None
    _secret, label, keys = _SECRET_DESTINATIONS[section]
    # "provider" and "protocol" have a default: a file that does not name
    # them says nothing a first save from the form could differ from
    changed = [key for key in keys
               if before[key] != after[key] and (before[key] or key not in ("provider", "protocol"))]
    if section == "report_email":
        # switched off, not on: a password that was sent encrypted and checked would no longer be
        changed += [key for key in ("encrypted", "verify_tls") if before[key] and not after[key]]
    if not changed:
        return None
    names = {"provider": "the provider", "api_base": "the API base", "smtp_host": "the SMTP host",
             "otlp_endpoint": "the collector address", "protocol": "the protocol",
             "encrypted": "the encryption of the connection", "verify_tls": "the certificate check"}
    what = " and ".join(names.get(key, key) for key in changed)
    return (f"Not saved: {what} changed, and the stored {label} would be sent to the new destination. "
            f"Enter the {label} again to confirm it"
            + (", or tick \"Remove the stored headers\"." if section == "telemetry" else "."))


def _log_file_problem(admin_app, log_file: str) -> str | None:
    """Why the portal does not take *log_file* as the new log file, or None.

    The server opens that path for appending, and part of what it appends is
    text somebody sent (a user name at a failed sign-in). With any path
    accepted, a portal admin could have lines added to any file the service
    account can write: a shell profile, authorized_keys. From the portal the
    log therefore stays where logs already are: the directory of the log file
    in use or of the audit log, under a name that ends in ``.log``. Any other
    place is set in config.toml, by somebody with a shell on the host.
    """
    import os as _os
    from zabbix_mcp.admin import audit_writer

    def _real(path: str) -> str:
        return _os.path.realpath(_os.path.expanduser(path))

    stored = ""
    try:
        stored = str((load_config_document(admin_app.config_path).get("server", {}) or {}).get("log_file", "") or "")
    except Exception:  # noqa: BLE001 - an unreadable file is reported by the save itself
        stored = ""
    running = str(getattr(admin_app.config.server, "log_file", "") or "")
    if log_file in (stored, running):
        return None                 # the path already in use, saved again untouched
    allowed = {_os.path.dirname(_real(current)) for current in (stored, running) if current}
    allowed.add(_os.path.dirname(_real(str(audit_writer.AUDIT_LOG_PATH))))
    target = _os.path.expanduser(log_file)
    where = ", ".join(sorted(allowed))
    if _os.path.dirname(_real(target)) not in allowed or _os.path.realpath(_os.path.dirname(target)) not in allowed:
        return (f"Log file: from the portal the log can be moved within its directory only ({where}). "
                "For another place, set log_file under [server] in config.toml.")
    if not _os.path.basename(target).lower().endswith(".log"):
        return "Log file: the name must end in .log (for example server.log)."
    if _os.path.islink(target) or (_os.path.exists(target) and not _os.path.isfile(target)):
        return f"Log file: {log_file} exists and is not a plain file. Pick another name."
    return None


def _normalize_ip_entry(entry: str) -> str:
    """Return the canonical string form of an IP / CIDR entry.

    Collapses equivalent forms so a duplicate check can catch them:
        192.168.1.1            -> 192.168.1.1/32
        192.168.001.001        -> 192.168.1.1/32
        2001:db8::1            -> 2001:db8::1/128
        2001:0db8::0001        -> 2001:db8::1/128
    Raises ValueError for invalid input - callers should already
    have validated via ip_network() before calling this.
    """
    from ipaddress import ip_network
    return str(ip_network(entry, strict=False))


def _validate_list_entry(key: str, entry: str) -> str | None:
    """Per-list-key value sanity check. Returns an error string when
    the entry is malformed, None when OK.

    Catches bad input at form submit instead of letting it land in
    config.toml and bricking the next boot. Token IP Restriction
    already validates each line; this brings the global / settings
    parallel of that validation up to the same bar.

    Note: this is a per-entry check. Cross-entry checks (duplicate
    detection) live in the LIST_KEYS save loop because they need to
    see all entries together.
    """
    if key == "allowed_hosts":
        # Global IP allowlist - same shape as token allowed_ips.
        # Both IPv4 and IPv6 (with and without CIDR suffix) accepted.
        try:
            _normalize_ip_entry(entry)
        except (ValueError, TypeError):
            return f"'{entry}' is not a valid IPv4 / IPv6 address or CIDR range."
        return None
    if key == "cors_origins":
        # Browser CORS Origin header - must be scheme://host[:port],
        # no trailing path, no wildcards beyond '*'.
        if entry == "*":
            return None
        if not entry.startswith(("http://", "https://")):
            return f"CORS origin '{entry}' must start with http:// or https://"
        from urllib.parse import urlsplit
        try:
            parts = urlsplit(entry)
        except ValueError:
            return f"CORS origin '{entry}' is not a valid URL."
        if not parts.netloc:
            return f"CORS origin '{entry}' is missing a host."
        if parts.path not in ("", "/"):
            return f"CORS origin '{entry}' must not include a path - drop everything after the host[:port]."
        if parts.query or parts.fragment:
            return f"CORS origin '{entry}' must not include query / fragment - just scheme://host[:port]."
        return None
    if key == "trusted_proxies":
        # An address or a network (or "localhost"): the loader keeps anything
        # else as a literal that matches nothing a peer address can be.
        if entry.lower() == "localhost":
            return None
        try:
            _normalize_ip_entry(entry)
        except (ValueError, TypeError):
            return f"Trusted proxy '{entry}' is not an IPv4 / IPv6 address or CIDR range."
        return None
    if key == "default_scopes":
        # What the loader takes, no less: *, a tool group, or one tool
        # prefix or tool name, in any letter case. A config written by
        # hand with "problem" in it has to stay saveable from here.
        from zabbix_mcp.config import TOOL_GROUPS, _expand_tool_groups
        known = set(TOOL_GROUPS) | set(_expand_tool_groups(list(TOOL_GROUPS)))
        if entry != "*" and entry.lower() not in known:
            return (f"'{entry}' is not a scope. Use *, a tool group ("
                    + ", ".join(TOOL_GROUPS) + ") or the name of one tool or tool prefix.")
        return None
    if key == "additional_hosts":
        from zabbix_mcp.config import validate_additional_host
        return validate_additional_host(entry)
    if key == "allowed_origins":
        # MCP 2025-11-25 DNS-rebinding allowlist. Same shape as cors_origins
        # except MCPServer's TransportSecurityMiddleware ALSO accepts the
        # ``host:*`` port-wildcard suffix (e.g. ``https://app.example.com:*``)
        # to cover varying client ports without listing each one.
        if not entry.startswith(("http://", "https://")):
            return f"Origin '{entry}' must start with http:// or https://"
        from urllib.parse import urlsplit
        # Strip optional ``:*`` port-wildcard before URL parsing - urlsplit
        # rejects '*' as a port. The wildcard is MCPServer-internal syntax.
        probe = entry[:-2] if entry.endswith(":*") else entry
        try:
            parts = urlsplit(probe)
        except ValueError:
            return f"Origin '{entry}' is not a valid URL."
        if not parts.hostname:
            return f"Origin '{entry}' is missing a host."
        if parts.path not in ("", "/"):
            return f"Origin '{entry}' must not include a path - drop everything after the host[:port]."
        if parts.query or parts.fragment:
            return f"Origin '{entry}' must not include query / fragment - just scheme://host[:port]."
        return None
    if key == "allowed_import_dirs":
        # Filesystem path. Reject null bytes (Linux abuse) and
        # Windows-style backslashes that would break os.path checks.
        if "\x00" in entry:
            return f"Import directory '{entry}' contains a null byte."
        if not entry.startswith("/"):
            return f"Import directory '{entry}' must be an absolute path (start with /)."
        return None
    if key in ("tools", "disabled_tools"):
        # Tool group names + tool names. Whitelist against the
        # known catalog so a typo (e.g. 'monitorng') does not
        # silently disable nothing.
        from zabbix_mcp.config import TOOL_GROUPS, _expand_tool_groups
        all_groups = set(TOOL_GROUPS.keys())
        all_tools = set(_expand_tool_groups(list(TOOL_GROUPS.keys())))
        # any letter case, as the loader reads it
        if entry.lower() not in all_groups and entry.lower() not in all_tools:
            return f"'{entry}' is not a known tool or tool group."
        return None
    return None

# Integer fields with explicit bounds. Without these, an operator can
# accidentally submit `timeout = 0` (request blocks until the AI
# provider gives up - minutes per call) or `max_tokens = 999999999`
# (one report exhausts the model's budget for a month). Caps land
# at safe-but-generous values and reject silently-broken extremes.
INT_BOUNDS = {
    "port":             (1, 65535),
    "rate_limit":       (0, 100000),
    "response_max_chars": (5000, 1_000_000),   # the loader refuses less than 5000
    "health_check_interval": (0, 86400),       # 0 = off; the loader refuses 1 to 9
    "health_check_timeout": (1, 120),
    "usage_retention_days": (1, 3650),
    "tools_list_cache_ttl": (0, 86400),         # 0 = clients do not cache the tool list
    "auth_code_ttl_seconds": (60, 3600),
    "access_token_ttl_seconds": (60, 2592000),
    "refresh_token_ttl_seconds": (300, 31536000),
    "timeout":          (5, 600),
    "max_tokens":       (256, 200_000),
    "smtp_port":        (1, 65535),
}

# Text settings: "0" or "2026" typed here stays text. Everything all-digit
# was turned into a number, and `host = 0` or `log_file = 2026` ended the
# next start with a TypeError.
TEXT_KEYS = {"host", "log_file", "log_level", "transport", "public_url", "timezone", "audit_tool_calls",
             "problem_min_severity", "default_output",
             "tls_cert_file", "tls_key_file", "report_company", "report_subtitle", "output_dir",
             "smtp_host", "smtp_user", "smtp_password", "from_address",
             "protocol", "otlp_endpoint", "certificate_file", "client_certificate_file", "client_key_file", "service_name",
             "provider", "api_key", "model", "api_base"}


def _looks_like_address(text: str) -> bool:
    """One "@", something in front of it and a domain with a dot (or localhost) after it.

    Also true for an allowlist pattern such as ``*@example.com``.
    """
    local, _sep, domain = text.partition("@")
    if text.count("@") != 1 or not local.strip():
        return False
    domain = domain.strip().lower()
    # any host name: an internal relay is often a single label (zabbix@mailhost)
    return bool(domain) and not any(c.isspace() for c in domain) and ".." not in domain and "@" not in domain


from zabbix_mcp.admin.config_writer import config_mtime as _config_mtime  # re-export under old name


#: the name settings.html reads a field from, where it is not the form field's
#: own name (settings_view prefixes the sections that are not [server])
_TEMPLATE_KEYS = {
    "report_delivery": {"output_dir": "report_output_dir", "link_ttl": "report_link_ttl",
                        "link_max_reports": "report_link_max", "download_urls": "report_download_urls",
                        "links_over_restart": "report_links_over_restart"},
    "report_email": {key: f"mail_{key}" for key in (
        "enabled", "smtp_host", "smtp_port", "smtp_user", "from_address", "use_starttls",
        "use_ssl", "verify_tls", "timeout", "allowed_recipients")},
    "charts": {"links": "chart_links", "link_ttl": "chart_link_ttl", "max_charts": "chart_max",
               "default_output": "chart_default_output"},
    "oauth": {"dynamic_registration_enabled": "oauth_dcr", "default_scopes": "oauth_default_scopes",
              "auth_code_ttl_seconds": "oauth_code_ttl", "access_token_ttl_seconds": "oauth_access_ttl",
              "refresh_token_ttl_seconds": "oauth_refresh_ttl",
              "persist_refresh_tokens": "oauth_persist"},
    "telemetry": {key: f"otel_{key}" for key in (
        "enabled", "protocol", "otlp_endpoint", "certificate_file", "client_certificate_file",
        "client_key_file", "traces", "metrics", "logs", "sample_ratio",
        "service_name")},
    "admin": {"port": "admin_port", "sessions_over_restart": "admin_sessions_over_restart"},
    "admin_ai": {key: f"ai_{key}" for key in ("enabled", "provider", "model", "api_base", "timeout", "max_tokens")},
    "limits": {entry.name: f"limit_{entry.name}" for entry in _limits.LIMITS},
}

_SECRET_LABELS = {"api_key": "API key", "smtp_password": "SMTP password", "headers": "headers"}


def _shown_protocol(protocol: str, address: str) -> tuple[str, str]:
    """(protocol, address without its scheme) as the form shows them: one of
    the four, also when the file or the environment says it in another way."""
    import os
    from zabbix_mcp.config import TELEMETRY_PROTOCOLS
    protocol = protocol.strip().lower()
    scheme, separator, rest = address.strip().partition("://")
    if not separator or scheme.lower() not in ("http", "https"):
        scheme, rest = "", address.strip()
    if protocol not in TELEMETRY_PROTOCOLS:
        family = protocol or os.environ.get("OTEL_EXPORTER_OTLP_PROTOCOL", "").strip().lower()
        tls = (scheme or os.environ.get("OTEL_EXPORTER_OTLP_ENDPOINT", "").strip()).lower().startswith("https")
        protocol = ("grpc+tls" if tls else "grpc") if family == "grpc" else ("https" if tls else "http")
    return protocol, rest


def _typed_headers(text: str) -> dict[str, str]:
    """The headers field of [telemetry]: one ``Name: value`` per line.

    Raises ValueError with a message that does not quote what was typed."""
    from zabbix_mcp.config import ConfigError, parse_telemetry_headers
    headers: dict[str, str] = {}
    for number, line in enumerate(text.splitlines(), 1):
        if not line.strip():
            continue
        name, colon, value = line.partition(":")
        name = name.strip()
        if not colon or not value.strip():
            raise ValueError(f"Headers: line {number} is not \"Name: value\".")
        try:
            # alone: which name is wrong is said without any of the values
            parse_telemetry_headers({name: value}, resolve=False)
        except ConfigError:
            raise ValueError(f"Headers: line {number} is not a valid header (a name of letters, digits and "
                             "hyphens, and a value of printable ASCII characters).") from None
        if name.lower() in (other.lower() for other in headers):
            raise ValueError(f"Headers: line {number} repeats a name.")
        headers[name] = value.strip()
    return headers


def _typed_settings(section: str, allowed_keys, form) -> tuple[dict, list[str]]:
    """What one submitted section holds, under the names settings.html reads.

    Returns the values and the labels of the secrets that were typed: those
    are never written back into the page.
    """
    names = _TEMPLATE_KEYS.get(section, {})
    typed: dict = {}
    secrets_typed: list[str] = []
    for key in allowed_keys:
        if key in SECRET_KEEP_EMPTY:
            if str(form.get(key, "") or "").strip():
                secrets_typed.append(_SECRET_LABELS.get(key, key))
            continue
        name = names.get(key, key)
        if key in BOOL_KEYS:
            typed[name] = key in form
        elif key in form:
            raw = str(form.get(key, "") or "")
            # the [server] lists are joined by the template; one entry holding
            # the text as typed comes out unchanged
            typed[name] = ([raw] if raw.strip() else []) if (key in LIST_KEYS and name == key) else raw
    return typed, secrets_typed


def _stored_settings(config_path) -> tuple[dict, bool, dict[str, list[str]]]:
    """What config.toml holds, under the names settings.html reads.

    Returns the values, whether a legacy auth_token is set, and per form
    (the SECTION_CONFIG name) the options whose stored value could not be
    read. Such an option is shown as its default, so its form must not be
    saved: that would write the default over what is in the file. ``"*"``
    stands for every form (the file itself could not be read).
    """
    # Read current config — keep server and admin sections separate
    settings: dict = {}
    has_legacy_token = False
    unreadable: dict[str, list[str]] = {}

    def _number(form: str, cfg: dict, key: str, default: int, where: str, **kwargs) -> int:
        # as the loader reads it ("7200" and 7200.0 are 7200). One value that
        # is no number stopped the whole read here, and every section after
        # it showed its defaults.
        try:
            return _int_setting(cfg, key, default, where, **kwargs)
        except Exception:
            unreadable.setdefault(form, []).append(f"{where}.{key}")
            return default

    if TOMLKIT_AVAILABLE:
        try:
            doc = load_config_document(config_path)
            server_cfg = dict(doc.get("server", {}))
            admin_cfg = dict(doc.get("admin", {}))

            # Detect legacy auth_token
            if server_cfg.get("auth_token"):
                has_legacy_token = True

            # Remove sensitive values
            server_cfg.pop("auth_token", None)
            # Remove users sub-table from admin display
            admin_cfg.pop("users", None)

            # Merge server fields directly
            settings.update(server_cfg)
            # a quoted "false" is off, as the loader reads it: the page ticked
            # the box and Save wrote true
            settings["usage_stats"] = _parse_bool(server_cfg.get("usage_stats"), True) is not False
            settings["tasks_over_restart"] = _parse_bool(server_cfg.get("tasks_over_restart"), True) is not False
            # 3 or "Not classified" in the file is the same setting: show it as the option it is
            from zabbix_mcp.config import shown_min_severity
            settings["problem_min_severity"] = shown_min_severity(
                server_cfg.get("problem_min_severity", ""), allow_off=False)

            # Admin fields — prefix to avoid collision (both have "port")
            settings["admin_enabled"] = _parse_bool(admin_cfg.get("enabled"), False) is True
            settings["admin_port"] = admin_cfg.get("port", 9090)
            settings["update_check_enabled"] = admin_cfg.get("update_check_enabled", True)
            settings["admin_sessions_over_restart"] = _parse_bool(admin_cfg.get("sessions_over_restart"), True) is not False

            # [admin.ai] sub-table. We expose the provider, model,
            # and enabled flag verbatim, but never the raw api_key -
            # instead we just report whether one is configured so the
            # UI can display "Key configured" without leaking it.
            ai_cfg = dict(admin_cfg.get("ai", {})) if isinstance(admin_cfg.get("ai"), dict) else {}
            # Default True matches AdminAIConfig.enabled so legacy
            # configs without the flag continue to show the feature as
            # enabled in the UI.
            settings["ai_enabled"] = _parse_bool(ai_cfg.get("enabled"), True) is True
            settings["ai_provider"] = ai_cfg.get("provider", "")
            settings["ai_model"] = ai_cfg.get("model", "")
            settings["ai_api_base"] = ai_cfg.get("api_base", "")
            settings["ai_api_key_configured"] = bool(ai_cfg.get("api_key"))
            settings["ai_timeout"] = _number("admin_ai", ai_cfg, "timeout", 300, "[admin.ai]")
            settings["ai_max_tokens"] = _number("admin_ai", ai_cfg, "max_tokens", 16000, "[admin.ai]")

            # [reporting] / [reporting.email] - out-of-band report
            # delivery (#68). Same rule as the AI key: the SMTP
            # password is never sent to the browser, only whether one
            # is stored, so the field can be left blank to keep it.
            rep_cfg = dict(doc.get("reporting", {})) if isinstance(doc.get("reporting"), dict) else {}
            mail_cfg = dict(rep_cfg.get("email", {})) if isinstance(rep_cfg.get("email"), dict) else {}
            settings["report_output_dir"] = rep_cfg.get("output_dir", "")
            settings["report_link_ttl"] = _number("report_delivery", rep_cfg, "link_ttl", 3600, "[reporting]")
            settings["report_link_max"] = _number("report_delivery", rep_cfg, "link_max_reports", 20, "[reporting]")
            settings["report_download_urls"] = bool(rep_cfg.get("download_urls", True))
            settings["report_links_over_restart"] = _parse_bool(rep_cfg.get("links_over_restart"), True) is not False
            # [oauth] - lifetimes and client registration
            oauth_cfg = dict(doc.get("oauth", {})) if isinstance(doc.get("oauth"), dict) else {}
            settings["oauth_enabled"] = _parse_bool(oauth_cfg.get("enabled"), False) is True
            settings["oauth_dcr"] = _parse_bool(oauth_cfg.get("dynamic_registration_enabled"), True) is not False
            _scopes = oauth_cfg.get("default_scopes", ["*"])
            settings["oauth_default_scopes"] = ", ".join(str(x) for x in _scopes) if isinstance(_scopes, list) else str(_scopes)
            settings["oauth_code_ttl"] = _number("oauth", oauth_cfg, "auth_code_ttl_seconds", 600, "[oauth]")
            settings["oauth_access_ttl"] = _number("oauth", oauth_cfg, "access_token_ttl_seconds", 3600, "[oauth]")
            settings["oauth_refresh_ttl"] = _number("oauth", oauth_cfg, "refresh_token_ttl_seconds", 30 * 24 * 3600, "[oauth]")
            settings["oauth_persist"] = _parse_bool(oauth_cfg.get("persist_refresh_tokens"), True) is not False
            # [charts] - chart links (#121)
            charts_cfg = dict(doc.get("charts", {})) if isinstance(doc.get("charts"), dict) else {}
            settings["chart_links"] = _parse_bool(charts_cfg.get("links"), False) is True
            # 0 is a lifetime of its own here (kept until deleted), not "use the default"
            settings["chart_link_ttl"] = _number("charts", charts_cfg, "link_ttl", 86400, "[charts]", empty_is_default=False)
            settings["chart_max"] = _number("charts", charts_cfg, "max_charts", 200, "[charts]")
            settings["chart_default_output"] = str(charts_cfg.get("default_output") or "image").strip().lower()
            # [telemetry] - of the headers only the names: the values are credentials
            otel_cfg = dict(doc.get("telemetry", {})) if isinstance(doc.get("telemetry"), dict) else {}
            settings["otel_enabled"] = _parse_bool(otel_cfg.get("enabled"), False) is True
            settings["otel_traces"] = _parse_bool(otel_cfg.get("traces"), True) is not False
            settings["otel_metrics"] = _parse_bool(otel_cfg.get("metrics"), True) is not False
            settings["otel_logs"] = _parse_bool(otel_cfg.get("logs"), True) is not False
            for key in ("protocol", "otlp_endpoint", "certificate_file", "client_certificate_file",
                        "client_key_file", "service_name"):
                settings[f"otel_{key}"] = str(otel_cfg.get(key, "") or "")
            settings["otel_protocol"], settings["otel_otlp_endpoint"] = _shown_protocol(
                settings["otel_protocol"], settings["otel_otlp_endpoint"])
            settings["otel_sample_ratio"] = otel_cfg.get("sample_ratio", 1.0)
            _headers = otel_cfg.get("headers")
            settings["otel_header_names"] = [str(name) for name in _headers] if isinstance(_headers, dict) else []
            settings["mail_enabled"] = _parse_bool(mail_cfg.get("enabled"), False) is True
            settings["mail_smtp_host"] = mail_cfg.get("smtp_host", "")
            settings["mail_smtp_port"] = _number("report_email", mail_cfg, "smtp_port", 587, "[reporting.email]")
            settings["mail_smtp_user"] = mail_cfg.get("smtp_user", "")
            settings["mail_password_configured"] = bool(mail_cfg.get("smtp_password"))
            settings["mail_from_address"] = mail_cfg.get("from_address", "")
            settings["mail_use_starttls"] = _parse_bool(mail_cfg.get("use_starttls"), True) is True
            settings["mail_use_ssl"] = _parse_bool(mail_cfg.get("use_ssl"), False) is True
            settings["mail_verify_tls"] = _parse_bool(mail_cfg.get("verify_tls"), True) is True
            settings["mail_timeout"] = _number("report_email", mail_cfg, "timeout", 30, "[reporting.email]")
            _recips = mail_cfg.get("allowed_recipients", []) or []
            settings["mail_allowed_recipients"] = ", ".join(str(x) for x in _recips) if isinstance(_recips, list) else str(_recips)
            # [limits] - only what the file sets; an empty field shows the
            # default as its placeholder and stands for "not set"
            limits_cfg = dict(doc.get("limits", {})) if isinstance(doc.get("limits"), dict) else {}
            for entry in _limits.LIMITS:
                stored = _plain(limits_cfg.get(entry.name, ""))
                if stored != "" and (isinstance(stored, bool) or not isinstance(stored, int)):
                    unreadable.setdefault("limits", []).append(f"[limits].{entry.name}")
                    stored = ""
                settings[f"limit_{entry.name}"] = stored
        except Exception as e:
            logger.error("Failed to read config: %s", e)
            # whatever was not read yet shows its defaults: no form is saved from this
            unreadable["*"] = [str(e)]
    return settings, has_legacy_token, unreadable


async def settings_view(request: Request, _resubmit: dict | None = None) -> Response:
    """The Settings page. *_resubmit* (from a refused save): the submitted
    section's values to show in place of the stored ones, the error and the
    ``_cfg_mtime`` the form was opened with."""
    admin_app = request.app.state.admin_app
    session = admin_app.require_auth(request)
    if not session:
        return RedirectResponse("/login", status_code=303)

    settings, has_legacy_token, _ = _stored_settings(admin_app.config_path)

    from zabbix_mcp.admin.views.templates import ai_default_models
    from zabbix_mcp.admin.views.tokens import _TOOL_DATA
    ctx = {
        "ai_default_models": ai_default_models(),
        "active": "settings",
        "settings": settings,
        "tool_data": _TOOL_DATA,
        "restart_required_fields": RESTART_REQUIRED,
        "restart_marks": _restart_marks(),
        "has_legacy_token": has_legacy_token,
        "can_edit": session.role in ("admin", "operator"),
        "config_mtime": _config_mtime(admin_app.config_path),
        "limit_groups": [(group, [entry for entry in _limits.LIMITS if entry.group == group])
                         for group in _limits.GROUPS],
    }
    if _resubmit:
        # what the page says about the running state (TLS active, the ports in
        # a hint) stays the stored value
        ctx["stored_settings"] = dict(settings)
        settings.update(_resubmit["values"])
        ctx["config_mtime"] = _resubmit.get("config_mtime") or ctx["config_mtime"]
        ctx["flash_message"] = _resubmit["message"]
        ctx["flash_type"] = "danger"
        ctx["resubmitted_section"] = _resubmit["section"]
    return admin_app.render("settings.html", request, ctx)


async def settings_update(request: Request) -> Response:
    admin_app = request.app.state.admin_app
    session = admin_app.require_auth(request)
    if not session or session.role not in ("admin", "operator"):
        return admin_app.refuse(session, "/settings", "operator")

    section = request.path_params["section"]
    section_cfg = SECTION_CONFIG.get(section)
    if not section_cfg:
        return RedirectResponse("/settings", status_code=303)

    # Check minimum role for this section
    if section_cfg["min_role"] == "admin" and session.role != "admin":
        logger.warning("User '%s' (role=%s) denied access to settings/%s", session.user, session.role, section)
        return admin_app.refuse(session, "/settings", "admin")

    config_section_name = section_cfg["toml_section"]
    allowed_keys = section_cfg["allowed_keys"]

    form = await request.form()

    # Concurrent edit detection: the GET render embedded the
    # config.toml mtime into a hidden field. If another admin has
    # saved between then and now, refuse this submit so we don't
    # silently overwrite their change. Reported 2026-04-27.
    submitted_mtime = str(form.get("_cfg_mtime", "") or "")
    if submitted_mtime and submitted_mtime != _config_mtime(admin_app.config_path):
        return admin_app.flash_redirect(
            "/settings",
            "Another admin saved settings while you were editing. Reload to see the latest values, then re-apply your change.",
            "danger",
        )

    # A refused value comes back as the Settings page with this section holding
    # what was typed (the redirect reloaded the stored values); the other
    # sections show what is stored. A typed secret is not written back.
    async def _invalid(message: str) -> Response:
        values, secrets_typed = _typed_settings(section, allowed_keys, form)
        if secrets_typed:
            message += f" The {' and the '.join(secrets_typed)} you typed was not kept: type it again."
        return await settings_view(request, {
            "section": section, "values": values, "message": message,
            # the baseline the form was opened with, so the next submit is
            # still checked against it
            "config_mtime": submitted_mtime,
        })

    # A stored value the page could not read was shown as its default, and an
    # untouched Save wrote that default (and, before, the defaults of every
    # section read after it) over what is in the file.
    unreadable = _stored_settings(admin_app.config_path)[2]
    if "*" in unreadable:
        return await _invalid(
            f"Not saved: config.toml could not be read ({unreadable['*'][0]}), so this page shows defaults "
            "in place of what is stored. Correct the file first.")
    if section in unreadable:
        return await _invalid(
            f"Not saved: this page cannot read {', '.join(unreadable[section])} as it is written in "
            "config.toml, and saving would replace it with the default. Correct it in the file first.")

    # [limits]: an empty field is "not set" (the default applies); everything
    # else has to be a whole number in the range of its option. Checked by
    # the same function as the file, so the page takes what the loader takes.
    limit_values: dict[str, int] = {}
    if section == "limits":
        import re as _re
        problems = []
        for entry in _limits.LIMITS:
            typed = str(form.get(entry.name, "") or "").strip()
            if not typed:
                continue
            allowed = f"a whole number from {entry.range_text()} ({entry.unit})"
            # (int() also takes "1_000" and digits of other scripts, and refuses
            # a number of thousands of digits with an error of its own)
            if not _re.fullmatch(r"-?[0-9]{1,18}", typed):
                problems.append(f"{entry.label} must be {allowed}.")
                continue
            if _limits.validate({entry.name: int(typed)})[1]:
                problems.append(f"{entry.label} must be {allowed}, not {typed[:20]}.")
                continue
            limit_values[entry.name] = int(typed)
        if problems:
            return await _invalid("Not saved: " + " ".join(problems))

    # Field-level validation: catch bad input before it lands in
    # config.toml and bricks the next server start.
    if "public_url" in allowed_keys and "public_url" in form:
        public_url_raw = str(form.get("public_url", "") or "").strip()
        if public_url_raw:
            try:
                from zabbix_mcp.config import _validate_public_url
                # Pass current tls_cert_file so https/http requirement
                # is enforced consistently with config.py validation.
                tls = getattr(admin_app.config.server, "tls_cert_file", None)
                _validate_public_url(public_url_raw, tls)
            except Exception as exc:
                return await _invalid(f"Public URL is invalid: {exc}")

    # [server].timezone (issue #75): default zone for Zabbix entries
    # without one. The loader refuses an unknown name at boot, so
    # validate here; the normalised spelling (UTC, system) is what
    # gets written.
    normalized_values: dict[str, str] = {}
    if "timezone" in allowed_keys and "timezone" in form:
        tz_raw = str(form.get("timezone", "") or "").strip()
        if tz_raw:
            from zabbix_mcp.timezones import validate_timezone
            try:
                normalized_values["timezone"] = validate_timezone(tz_raw)
            except ValueError as exc:
                return await _invalid(f"Time zone is invalid: {exc}")

    # [reporting] / [reporting.email] - the config parser refuses these
    # at boot, so catch them here instead of letting a save brick the
    # next start (issue #68).
    if section == "report_delivery":
        out_dir = str(form.get("output_dir", "") or "").strip()
        if out_dir:
            import os as _os
            expanded = _os.path.expanduser(out_dir)
            if not _os.path.isabs(expanded):
                return await _invalid("Report output directory must be an absolute path.")
            if not _os.path.isdir(expanded):
                return await _invalid(f"Report output directory does not exist: {out_dir}. "
                    f"Create it and make it writable by the service user first.")
            if not _os.access(expanded, _os.W_OK):
                return await _invalid(f"Report output directory is not writable by the service: {out_dir}. "
                    f"Check ownership, and note that on a systemd install the unit runs with "
                    f"ProtectSystem=strict - a path outside ReadWritePaths / StateDirectory is "
                    f"read-only however it is owned. /var/lib/zabbix-mcp/reports is set up for "
                    f"this out of the box; for anything else add it with "
                    f"'systemctl edit zabbix-mcp-server'.")

    if section == "report_delivery":
        for key, label, lo, hi in (
            ("link_ttl", "Link lifetime", 60, 86400),
            ("link_max_reports", "Stored reports limit", 1, 500),
        ):
            raw_val = str(form.get(key, "") or "").strip()
            if raw_val:
                try:
                    val = int(raw_val)
                except ValueError:
                    return await _invalid(f"{label} must be a whole number.")
                if not (lo <= val <= hi):
                    return await _invalid(f"{label} must be between {lo} and {hi}.")

    if section == "charts":
        ttl_raw = str(form.get("link_ttl", "") or "").strip()
        if ttl_raw:
            try:
                ttl_val = int(ttl_raw)
            except ValueError:
                return await _invalid("Chart link lifetime must be a whole number of seconds.")
            if not (ttl_val == 0 or 60 <= ttl_val <= 31536000):
                return await _invalid("Chart link lifetime must be 0 (kept until deleted) or between 60 "
                                      "and 31536000 seconds.")
        max_raw = str(form.get("max_charts", "") or "").strip()
        if max_raw:
            try:
                max_val = int(max_raw)
            except ValueError:
                return await _invalid("Stored charts limit must be a whole number.")
            if not (1 <= max_val <= 5000):
                return await _invalid("Stored charts limit must be between 1 and 5000.")
        if str(form.get("default_output", "image") or "image").strip().lower() not in ("image", "url"):
            return await _invalid("Default chart output must be image or url.")

    otel_headers: dict[str, str] = {}
    if section == "telemetry":
        ratio_raw = str(form.get("sample_ratio", "") or "").strip()
        try:
            in_range = not ratio_raw or 0 <= float(ratio_raw) <= 1
        except ValueError:
            in_range = False
        if not in_range:
            return await _invalid("Trace sample ratio must be a number from 0 to 1.")
        from zabbix_mcp.config import ConfigError, otlp_address
        protocol = str(form.get("protocol", "") or "").strip().lower()
        address = str(form.get("otlp_endpoint", "") or "").strip()
        if address and "${" not in address:
            try:
                # stored with the scheme, so that the file says it as well
                normalized_values["otlp_endpoint"] = otlp_address(address, protocol)
            except ConfigError as exc:
                return await _invalid(str(exc).replace("'[telemetry].otlp_endpoint'", "Collector address"))
        # used by an encrypted connection only; without JavaScript the fields are there for the others too
        if protocol not in ("http", "grpc"):
            import os as _os
            for key, label in (("certificate_file", "CA certificate"), ("client_certificate_file", "Client certificate"),
                               ("client_key_file", "Client key")):
                path = str(form.get(key, "") or "").strip()
                if path and not _os.path.isabs(path):
                    return await _invalid(f"{label} must be an absolute path.")
                if path and not (_os.path.isfile(path) and _os.access(path, _os.R_OK)):
                    return await _invalid(f"{label}: {path} does not exist or the service cannot read it.")
            if "client_key_file" in form and (bool(str(form.get("client_certificate_file", "") or "").strip())
                                              != bool(str(form.get("client_key_file", "") or "").strip())):
                return await _invalid("Client certificate and Client key are only used together: fill in both or none.")
        try:
            otel_headers = _typed_headers(str(form.get("headers", "") or ""))
        except ValueError as exc:
            return await _invalid(str(exc))
        if otel_headers and "headers_clear" in form:
            return await _invalid("Either type new headers or tick \"Remove the stored headers\", not both.")

    if "problem_min_severity" in allowed_keys and "problem_min_severity" in form:
        from zabbix_mcp.config import SEVERITY_NAMES
        floor = str(form.get("problem_min_severity", "") or "").strip().lower()
        if floor and floor not in SEVERITY_NAMES:
            return await _invalid("Default problem severity is not a Zabbix severity.")

    if section == "report_email" and str(form.get("enabled", "")).lower() in ("on", "true", "1", "yes"):
        missing = [label for key, label in (
            ("smtp_host", "SMTP host"), ("from_address", "From address"),
        ) if not str(form.get(key, "") or "").strip()]
        if missing:
            return await _invalid(f"{' and '.join(missing)} required when report email is enabled.")
        if not str(form.get("allowed_recipients", "") or "").strip():
            return await _invalid("Allowed recipients must list at least one address or pattern - "
                "without it an AI client could mail reports to any address. "
                "Use e.g. ops@example.com or *@example.com.")

    # A log file in a directory that is not there: the server did not start with it.
    if "log_file" in allowed_keys and "log_file" in form:
        log_file = str(form.get("log_file", "") or "").strip()
        if log_file:
            import os as _os
            parent = _os.path.dirname(_os.path.expanduser(log_file)) or "."
            if not _os.path.isdir(parent):
                return await _invalid(f"Log file: the directory {parent} does not exist or is not a directory. "
                    f"Create it first, or pick another path.")
            problem = _log_file_problem(admin_app, log_file)
            if problem:
                return await _invalid(problem)

    if section == "report_email":
        # STARTTLS and SSL both ticked is not refused: the form ticks STARTTLS
        # by default, so a file with use_ssl = true could not be saved
        # untouched. When both are set SSL is used (reporting/delivery.py).
        from_address = str(form.get("from_address", "") or "").strip()
        smtp_host = str(form.get("smtp_host", "") or "").strip()
        if from_address:
            if not _looks_like_address(from_address):
                return await _invalid(f"From address '{from_address}' is not an e-mail address (expected name@example.com).")
        elif smtp_host:
            return await _invalid("From address is required when an SMTP host is set.")
        recipients_raw = str(form.get("allowed_recipients", "") or "").strip()
        # split as the save below does, so that what is checked is what is stored
        for entry in (e.strip() for e in recipients_raw.split("\n" if "\n" in recipients_raw else ",")):
            if entry and not _looks_like_address(entry):
                return await _invalid(f"Allowed recipients: '{entry}' is not an e-mail address or pattern "
                    f"(expected ops@example.com or *@example.com).")

    try:
        doc = load_config_document(admin_app.config_path)
        import tomlkit

        # Snapshot the serialized TOML BEFORE any writes so we can
        # diff against the post-write version. If the operator hits
        # Save without actually changing anything (or reverts a
        # change), the dump is identical and we skip the
        # restart_needed flag entirely - reported 2026-04-17 as
        # "even with no changes - still pops out 'restart required'".
        # Per-field comparison was unreliable because of tomlkit
        # types vs Python types and config-default-vs-explicit edge
        # cases. File-content diff is bulletproof.
        try:
            old_dump = tomlkit.dumps(doc)
        except Exception:
            old_dump = None

        # Support dotted section names (e.g. "admin.ai" for nested
        # TOML sub-tables) by walking the path and creating missing
        # tables as we go.
        parts = config_section_name.split(".")
        config_section = doc
        for i, part in enumerate(parts):
            if part not in config_section:
                # a table whose parts are split in the file ([admin] ... [zabbix.a]
                # ... [admin.users.x]) comes back as an OutOfOrderTableProxy,
                # which has no add(): item assignment works for both
                if hasattr(config_section, "add"):
                    config_section.add(part, tomlkit.table())
                else:
                    config_section[part] = tomlkit.table()
            config_section = config_section[part]

        # what the section says before this save, for _secret_kept_for_new_destination below
        destination_before = _destination(section, config_section)

        for key in allowed_keys:
            if section == "limits":
                # Only what differs from the default is written: a file that
                # names no limit follows the defaults of a later version.
                if key not in form:
                    continue
                typed_limit = limit_values.get(key)
                if typed_limit is None or typed_limit == _limits.BY_NAME[key].default:
                    if key in config_section:
                        del config_section[key]
                elif key not in config_section or _plain(config_section[key]) != typed_limit:
                    config_section[key] = typed_limit
                continue
            if section == "telemetry" and key in ("headers", "sample_ratio"):
                # the two that are neither text, a whole number nor a switch
                if key == "headers":
                    if otel_headers:
                        table = tomlkit.inline_table()
                        table.update(otel_headers)
                        config_section[key] = table
                    elif "headers_clear" in form and key in config_section:
                        del config_section[key]
                elif str(form.get(key, "") or "").strip():
                    ratio = float(str(form.get(key)).strip())
                    # an untouched "1" stays as it is written in the file
                    if key not in config_section or config_section[key] != ratio:
                        config_section[key] = ratio
                elif key in form and key in config_section:
                    del config_section[key]
            elif key in BOOL_KEYS:
                config_section[key] = key in form
            elif key in LIST_KEYS:
                raw = str(form.get(key, "")).strip()
                if key == "default_scopes" and key in form and not raw.strip(", \n"):
                    # An empty list removes the key, and without the key the
                    # loader's default is "*": clearing the field to hand out
                    # nothing would hand out everything.
                    return await _invalid(
                        "Scopes of a new client cannot be empty: without the option a new client "
                        "may ask for everything. Type * for that, or the scopes it may ask for.")
                if raw:
                    # Tools list comes from the drag-and-drop bubbles
                    # which use newline separators; everything else
                    # comes from comma-separated text inputs.
                    sep = "\n" if "\n" in raw else ","
                    parsed = [s.strip() for s in raw.split(sep) if s.strip()]
                    for entry in parsed:
                        err = _validate_list_entry(key, entry)
                        if err:
                            return await _invalid(err)
                    # Duplicate detection. For IP-typed keys we
                    # normalize first so 192.168.1.1 and 192.168.1.1/32
                    # collapse to the same canonical form (and IPv6
                    # variants like 2001:0db8::1 vs 2001:db8::1).
                    seen: dict[str, str] = {}
                    deduped: list[str] = []
                    for entry in parsed:
                        if key == "allowed_hosts":
                            try:
                                key_norm = _normalize_ip_entry(entry)
                            except ValueError:
                                key_norm = entry  # validator above would have caught it
                        else:
                            key_norm = entry
                        if key_norm in seen:
                            return await _invalid(f"Duplicate entry: '{entry}' is the same as '{seen[key_norm]}'.")
                        seen[key_norm] = entry
                        deduped.append(entry)
                    config_section[key] = deduped
                elif key in config_section:
                    del config_section[key]
            elif key in form:
                value = normalized_values.get(key, str(form.get(key, "")).strip())
                if value == "":
                    # Secrets like api_key: blank form value means
                    # "don't touch the stored value" so the operator
                    # does not have to re-paste the key on every save.
                    if key in SECRET_KEEP_EMPTY:
                        continue
                    if key in config_section:
                        del config_section[key]
                    continue
                if key in INT_BOUNDS and not value.isdigit():
                    # "8e3", "8080.0", "-1": written as text before, and the
                    # server did not start with it
                    return await _invalid(f"Value for '{key}' must be a whole number, got '{value}'.")
                if value.isdigit() and key not in TEXT_KEYS:
                    value = int(value)
                    bounds = INT_BOUNDS.get(key)
                    if bounds is not None:
                        lo, hi = bounds
                        if value < lo or value > hi:
                            return await _invalid(f"Value for '{key}' is out of range. Must be between {lo} and {hi}.")
                config_section[key] = value
            else:
                continue

        if section == "limits" and not len(config_section):
            # no limit differs from its default: no empty [limits] header is left behind
            del doc["limits"]

        _secret_key = _SECRET_DESTINATIONS.get(section, ("",))[0]
        refusal = _secret_kept_for_new_destination(
            section, destination_before, config_section,
            entered=(bool(otel_headers) or "headers_clear" in form) if section == "telemetry"
            else bool(str(form.get(_secret_key, "") or "").strip()))
        if refusal:
            return await _invalid(refusal)

        # File-content diff: only flag restart if the serialized TOML
        # actually differs from before. Replaces the previous
        # per-field old_cmp/new_cmp string comparison which had false
        # positives for boolean and list types coming from tomlkit.
        try:
            new_dump = tomlkit.dumps(doc)
        except Exception:
            new_dump = None
        needs_restart = (old_dump is None or new_dump is None or old_dump != new_dump)

        # Would the server start from this? Refused only when this save is
        # what breaks it: a file that did not load before can still be edited
        # (that is how it gets repaired from here).
        if new_dump is not None and new_dump != old_dump:
            from zabbix_mcp.admin.config_writer import config_problem
            problem = config_problem(new_dump)
            if problem and not (old_dump is not None and config_problem(old_dump)):
                return await _invalid(f"Not saved: the server would not start with these settings. {problem}")

        if not needs_restart:
            # nothing differs from the file: not written, so nothing is "saved" or applied
            return admin_app.flash_redirect("/settings", "Settings saved. Nothing was changed.")
        save_config_document(admin_app.config_path, doc)
        logger.info("Settings [%s] updated by %s", section, session.user)
        from zabbix_mcp.admin.audit_writer import write_audit
        client_ip = request.client.host if request.client else ""
        write_audit("settings_update", user=session.user, target_type="settings", target_id=section, ip=client_ip)

        return admin_app.flash_redirect("/settings", *admin_app.saved_message("Settings saved.", session.user))

    except Exception as e:
        logger.error("Failed to update settings: %s", e)
        return admin_app.flash_redirect("/settings", f"Failed to save settings: {e}", "danger")
