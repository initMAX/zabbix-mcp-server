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

"""Configuration loading and validation."""

from __future__ import annotations

import logging
import os
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path

from zabbix_mcp.limits import LimitsConfig, validate as validate_limits

logger = logging.getLogger("zabbix_mcp.config")


def trusted_proxy_matcher(entries, *, warn: bool = True):
    """``is_trusted(address)`` for a ``[server].trusted_proxies`` list.

    An entry is an address or a network, so ``10.0.0.0/24`` and any spelling
    of an IPv6 address match the peer; string equality matched neither. An
    entry that is not one stays a literal, so nothing that worked stops.
    The MCP endpoint and the admin portal both go by this.
    """
    import ipaddress

    nets = []
    literals = set()
    for entry in entries or ():
        if str(entry).strip().lower() == "localhost":
            # the peer is always an address; until v1.41 uvicorn believed
            # loopback by itself, so this entry never had to match anything
            nets.extend((ipaddress.ip_network("127.0.0.0/8"), ipaddress.ip_network("::1/128")))
            continue
        try:
            nets.append(ipaddress.ip_network(str(entry), strict=False))
        except ValueError:
            literals.add(entry)
            if warn:
                logger.warning(
                    "trusted_proxies entry %r is not an IP address or network; it will "
                    "only match an exact string.", entry)

    def is_trusted(addr) -> bool:
        if not addr:
            return False
        if addr in literals:
            return True
        try:
            parsed = ipaddress.ip_address(addr)
        except ValueError:
            return False
        return any(parsed in net for net in nets)

    return is_trusted


class LiveProxyMatcher:
    """``trusted_proxy_matcher`` whose list a configuration reload can replace."""

    def __init__(self, entries, *, warn: bool = True) -> None:
        self._warn = warn
        self.update(entries)

    def update(self, entries) -> None:
        self._match = trusted_proxy_matcher(entries, warn=self._warn)

    def __call__(self, addr) -> bool:
        return self._match(addr)


def _bare_address(entry: str) -> str:
    """``203.0.113.9:51234`` and ``[2001:db8::1]:443`` without the port."""
    entry = entry.strip()
    if entry.startswith("["):
        return entry[1:].split("]", 1)[0]
    if entry.count(":") == 1:
        return entry.split(":", 1)[0]
    return entry


def forwarded_client(header: str, is_trusted) -> str | None:
    """The client a trusted proxy reports in ``X-Forwarded-For``.

    The right-most entry that is not itself a trusted proxy. A proxy that
    appends (nginx ``$proxy_add_x_forwarded_for``, Apache ``mod_proxy``)
    leaves whatever the client sent in front, so the first entry is the
    client's own claim. Taken at its word, anybody behind such a proxy could
    name an address inside a token's IP allowlist, or a new one for every
    login attempt. What the nearest trusted hop wrote is what this server can
    vouch for; walking left past further trusted proxies reaches the client
    behind a chain of them. Until v1.41 the first entry was used.

    When every entry is a trusted proxy the client was one of them, and the
    left-most entry is returned (what uvicorn's own handling did). None for a
    header without an entry.
    """
    entries = [a for a in (_bare_address(e) for e in header.split(",")) if a]
    for address in reversed(entries):
        if not is_trusted(address):
            return address
    return entries[0] if entries else None


# Where a request carries the address of the trusted proxy it came through
# (set by resolve_forwarded, absent for a request that came directly).
FORWARDED_BY = "zabbix_mcp.forwarded_by"
# Set on a request that a local proxy forwarded without being listed: the
# client's address is unknown, and whatever allows by address refuses.
UNVOUCHED = "zabbix_mcp.unvouched"


def _is_loopback(address) -> bool:
    import ipaddress
    try:
        parsed = ipaddress.ip_address(address)
    except (TypeError, ValueError):
        return False
    mapped = getattr(parsed, "ipv4_mapped", None)
    return parsed.is_loopback or bool(mapped and mapped.is_loopback)


_FORWARDED_HEADERS = frozenset({b"x-forwarded-for", b"x-forwarded-proto", b"x-forwarded-host"})
# What tells that a request was passed on by a proxy. Only the X-Forwarded-*
# ones are ever believed (from a listed proxy); the other two are what a proxy
# may be set up to send instead.
_PROXY_HEADERS = _FORWARDED_HEADERS | {b"forwarded", b"x-real-ip"}


def resolve_forwarded(scope: dict, is_trusted) -> dict:
    """Make a request that came through a trusted proxy look like the client's own.

    The one place where ``X-Forwarded-For`` and ``X-Forwarded-Proto`` are
    read, for the MCP endpoint and for the admin portal. uvicorn is started
    without its own proxy handling: that believes every peer on loopback,
    whether or not ``[server].trusted_proxies`` lists it, so a local proxy
    that passed the client's header through handed the client the choice of
    its address (and with it ``allowed_hosts``, a token's ``allowed_ips`` and
    the login limits).

    For a peer in the list a copy of *scope* is returned with ``client`` set
    to the address the proxy reports (``forwarded_client``), ``scheme`` to
    what it reports in ``X-Forwarded-Proto`` and ``FORWARDED_BY`` to the
    proxy's own address. For anybody else the headers are not believed: the
    scope comes back as it is, or, for a loopback peer that sends
    a forwarding header (a local proxy nobody listed), marked ``UNVOUCHED``.
    """
    if scope.get("type") not in ("http", "websocket"):
        return scope
    client = scope.get("client")
    peer = client[0] if client else None
    headers = scope.get("headers") or []
    if not is_trusted(peer):
        if _is_loopback(peer) and any(k in _PROXY_HEADERS for k, _ in headers):
            # A local process that forwards somebody else's request and is not
            # listed: who that somebody is, nobody vouched for. Until v1.41
            # uvicorn resolved such a proxy itself; taking it for a local
            # client now would open every allowlist that contains 127.0.0.1.
            # The address-based allow decisions refuse it (UNVOUCHED).
            # Any header a proxy adds says so, not X-Forwarded-For alone: a
            # proxy set up to send only X-Forwarded-Proto, X-Real-IP or
            # Forwarded passed for a local client.
            return dict(scope, **{UNVOUCHED: True})
        return scope
    # several header lines are one list, in the order they were sent
    forwarded_for = b", ".join(v for k, v in headers if k == b"x-forwarded-for").decode("latin-1")
    proto = b",".join(v for k, v in headers if k == b"x-forwarded-proto").decode("latin-1")
    proto = proto.split(",")[-1].strip().lower()      # the nearest hop, as for the host
    resolved = dict(scope)
    resolved[FORWARDED_BY] = peer
    address = forwarded_client(forwarded_for, is_trusted)
    if address:
        resolved["client"] = (address, 0)
    if proto in ("http", "https"):
        if scope["type"] == "websocket":
            proto = "wss" if proto == "https" else "ws"
        resolved["scheme"] = proto
    return resolved




def ignored_forwarded_warner(is_trusted, *, limit: int = 8):
    """``note(scope)``: say once per peer that its ``X-Forwarded-*`` headers are ignored.

    Only for a peer on loopback or a private address, which is where a
    reverse proxy lives. After an upgrade from v1.41 this is how an operator
    with a proxy on the same host learns that the proxy has to be listed.
    """
    import ipaddress

    told: set[str] = set()

    def note(scope: dict) -> None:
        if scope.get("type") not in ("http", "websocket") or len(told) >= limit:
            return
        client = scope.get("client")
        peer = client[0] if client else None
        if not peer or peer in told or is_trusted(peer):
            return
        if not any(k in _FORWARDED_HEADERS for k, _ in scope.get("headers") or []):
            return
        try:
            address = ipaddress.ip_address(peer)
        except ValueError:
            return
        if not (address.is_loopback or address.is_private):
            return
        told.add(peer)
        logger.warning(
            "X-Forwarded-* headers from %s are ignored: it is not listed in [server].trusted_proxies. "
            "If %s is your reverse proxy, add it to the list. Until then the clients behind it are not "
            "known: rate limits and the audit log see %s, IP allowlists (allowed_hosts, a token's "
            "allowed_ips) refuse what a local proxy forwards, and X-Forwarded-Proto / -Host are not used.",
            peer, peer, peer)

    return note

if sys.version_info >= (3, 11):
    import tomllib
else:
    try:
        import tomllib
    except ModuleNotFoundError:
        import tomli as tomllib  # type: ignore[no-redef]


@dataclass(frozen=True)
class ZabbixServerConfig:
    """Configuration for a single Zabbix server."""

    name: str
    url: str
    api_token: str
    read_only: bool = True
    verify_ssl: bool = True
    skip_version_check: bool = False
    # Zone for ``<field>_local`` renderings and for date-times the caller
    # sends without a zone (issue #75). IANA name, "UTC" or "system".
    # Empty = the zone of the Zabbix user behind the API token, then the
    # Zabbix frontend default, then this host's zone. A token's own
    # ``timezone`` wins over this; this wins over ``[server].timezone``.
    timezone: str = ""
    # Legacy password login for Zabbix 5.0-5.2, which have no API tokens.
    # Off by default and only honoured when `legacy_auth` is set: the
    # operator has to say out loud that they are pointing an AI at a
    # Zabbix release that is out of upstream support, with a password in
    # the config rather than a revocable token. Mutually exclusive with
    # `api_token` - nothing is inferred from which one happens to be
    # present. The client additionally refuses this path against any
    # Zabbix >= 5.4, so it cannot be used to avoid tokens on a current
    # release.
    legacy_auth: bool = False
    username: str = ""
    password: str = ""
    # Optional username + password used by ``graph_render`` to acquire
    # a Zabbix frontend session cookie when the API token alone is
    # rejected by ``/chart2.php`` (Zabbix 6.0+ frontend uses signed
    # session cookies, which only ``user.login`` can produce). Leave
    # empty to keep the token-only behaviour - graph_render will
    # surface a clear error if the frontend rejects it.
    frontend_username: str = ""
    frontend_password: str = ""
    # Request timeout (seconds). A hung Zabbix frontend must not stall
    # the MCP thread pool indefinitely. Default 300 s matches the
    # Zabbix PHP frontend's max_execution_time (and typical nginx
    # fastcgi_read_timeout), so whatever timeout your Zabbix UI
    # respects, we respect too. Expensive tools like
    # configuration.export of a large host or history.get over a
    # multi-day range can legitimately run that long.
    request_timeout: int = 300
    # Whose Zabbix identity a tool call uses. "off" (default): always the
    # shared ``api_token`` above. "allowed": a caller that sends its own
    # Zabbix API token (header ``X-Zabbix-Token``) is served under that
    # token, everybody else under the shared one. "required": a tool call
    # without the caller's own token is refused; the shared token is then
    # only used by the server itself (health check, version, time zone).
    # Everything this server enforces (token scopes, read_only,
    # allowed_servers, disabled tools, rate limit, audit) applies first
    # either way: the caller's token can only narrow what Zabbix allows,
    # never widen what this server allows.
    user_token: str = "off"
    # The lowest severity problem_active_get and problem_history_get return
    # on this server when the call names none: "" (default) takes
    # [server].problem_min_severity, "off" switches the default off for this
    # server whatever [server] says, a severity name sets it for this server.
    problem_min_severity: str = ""


USER_TOKEN_MODES = ("off", "allowed", "required")

#: Zabbix severities in their order; the index is the numeric code.
SEVERITY_NAMES = ("not_classified", "information", "warning", "average", "high", "disaster")


def _min_severity_setting(value: object, where: str, *, allow_off: bool) -> str:
    """A severity floor as it stands in the file: a name, its code 0-5, or
    nothing. ``allow_off`` is the per-server form, where "off" is a value of
    its own (do not inherit the default of [server])."""
    if value is None or value is False:
        return ""
    if isinstance(value, bool):
        raise ConfigError(f"{where} must be a severity name, got true")
    if isinstance(value, int):
        if 0 <= value < len(SEVERITY_NAMES):
            return SEVERITY_NAMES[value]
        raise ConfigError(f"{where} must be between 0 and 5, got {value}")
    text = str(value).strip().lower().replace(" ", "_").replace("-", "_")
    if text == "":
        return ""
    if text == "off":
        return "off" if allow_off else ""
    if text in ("0", "1", "2", "3", "4", "5"):
        return SEVERITY_NAMES[int(text)]
    if text in SEVERITY_NAMES:
        return text
    names = ", ".join(f'"{n}"' for n in SEVERITY_NAMES)
    raise ConfigError(
        f"{where} must be one of {names}" + (', "off"' if allow_off else "")
        + f" or empty, got {value!r}")


def shown_min_severity(value: object, *, allow_off: bool) -> str:
    """What a form shows for a stored value: the name the loader would read
    it as (``3`` and ``"Not classified"`` are valid in the file), or "" for
    one the loader would refuse."""
    try:
        return _min_severity_setting(value, "problem_min_severity", allow_off=allow_off)
    except ConfigError:
        return ""


def severities_from(floor: str) -> list[int]:
    """The severity codes at and above *floor* (a name from SEVERITY_NAMES)."""
    return list(range(SEVERITY_NAMES.index(floor), len(SEVERITY_NAMES)))


def problem_min_severity_for(config: object, server_name: str) -> tuple[str, str]:
    """The configured severity floor for *server_name* and where it is set.

    ("", "") when none applies: the tools then keep their built-in default.
    """
    servers = getattr(config, "zabbix_servers", None) or {}
    own = getattr(servers.get(server_name), "problem_min_severity", "") or ""
    if own == "off":
        return "", ""
    if own:
        return own, f"[zabbix.{server_name}].problem_min_severity"
    shared = getattr(getattr(config, "server", None), "problem_min_severity", "") or ""
    if shared:
        return shared, "[server].problem_min_severity"
    return "", ""


@dataclass(frozen=True)
class ServerConfig:
    """MCP server configuration."""

    transport: str = "stdio"
    host: str = "127.0.0.1"
    port: int = 8080
    log_level: str = "info"
    log_file: str | None = None
    auth_token: str | None = None
    rate_limit: int = 300
    tools: list[str] | None = None
    disabled_tools: list[str] | None = None
    # Leave write tools out of the catalog instead of registering them
    # and refusing them at call time. Default true keeps the current
    # behaviour.
    register_write_tools: bool = True
    tls_cert_file: str | None = None
    tls_key_file: str | None = None
    # External URL clients use to reach this server. Overrides the
    # auto-derived "{scheme}://{host}:{port}" when populating OAuth
    # discovery (issuer_url + resource_server_url) and the Client MCP
    # Wizard snippets / curl quick-test box. Required when host is
    # "0.0.0.0" / "::" and the server is exposed via a public DNS
    # name or reverse proxy - otherwise discovery advertises the bind
    # host literal (e.g. "https://0.0.0.0:8080/") and remote clients
    # cannot follow it. Empty = preserve legacy auto-derive behavior.
    public_url: str = ""
    cors_origins: list[str] | None = None
    allowed_import_dirs: list[str] | None = None
    allowed_hosts: list[str] | None = None
    # Optional explicit Origin header allowlist for DNS rebinding protection
    # (MCP 2025-11-25 §security). When unset and `public_url` is configured,
    # the scheme://host[:port] derived from it is used. When unset on a
    # localhost bind, MCPServer applies its own localhost wildcard defaults.
    # Wildcard ports work as ``http://example.com:*``. ``allowed_hosts`` is
    # unrelated: it is the client IP allowlist, not a Host header list.
    allowed_origins: list[str] | None = None
    # Further addresses clients may use to reach this server, next to the
    # one in ``public_url``: "host" or "host:port" as it stands in their URL
    # (``"10.1.2.3:8080"``, ``"zabbix-mcp"``). A name without a port is
    # accepted on any port. Only read when the Host check is on.
    additional_hosts: list[str] | None = None
    # IPs of reverse proxies whose X-Forwarded-For / Forwarded headers
    # we trust for client-IP attribution. Empty (default) means we only
    # ever use the raw TCP peer. Populate with e.g. ["127.0.0.1"] when
    # running behind nginx on localhost.
    trusted_proxies: list[str] | None = None
    compact_output: bool = True
    validate_get_params: bool = True
    # Put the get contracts into the JSON Schema of tools/list (enum,
    # propertyNames) next to the descriptions (issue #106).
    schema_constraints: bool = True
    # Refuse a tool call that carries an argument the tool does not have
    # (the MCP SDK drops it and runs the rest: a misspelt filter returned
    # every row). False restores that, for a client that adds keys of its own.
    reject_unknown_arguments: bool = True
    # refuse to start over HTTP on an address other than loopback when no client
    # authentication is configured (no token, no auth_token, no OAuth)
    require_auth: bool = False
    strip_write_params: bool = True
    response_max_chars: int = 50000
    # Freshness hint (seconds) attached to tools/list results as the
    # 2026-07-28 CacheableResult ``ttlMs``. The tool catalog only changes
    # on a restart (or a token's scopes changing), so letting clients
    # reuse it for a few minutes saves re-sending ~100k tokens of schema
    # on every session. Scope is always "private" - the catalog is
    # filtered per calling token, so a shared cache must never reuse it
    # across authorizations. 0 disables caching (always re-fetch).
    tools_list_cache_ttl: int = 300
    report_logo: str | None = None
    report_company: str = ""
    report_subtitle: str = "IT Monitoring Service"
    # When the MCP runs over stdio (no bearer-token auth context),
    # ``raw_json=true`` is rejected by default so an LLM client like
    # Claude Desktop cannot strip its own prompt-injection mitigation.
    # Operators driving the stdio process from a non-LLM script can
    # opt in here. HTTP transport uses the per-token ``allow_raw_json``
    # flag instead and ignores this setting.
    stdio_allow_raw_json: bool = False
    # Background check of every configured Zabbix server (issue #117): how
    # often, in seconds (0 = no background check, a server is checked when
    # somebody asks), and how long one check may take.
    health_check_interval: int = 60
    health_check_timeout: int = 10
    # Request statistics per MCP token (issue #116): counted per token, tool
    # and hour, kept this many days next to the audit log.
    usage_stats: bool = True
    # Background tasks (report_generate run as a task) kept over a restart:
    # one file per task in state/tasks. Off, a restart forgets every task.
    tasks_over_restart: bool = True
    # The switch above every [zabbix.<name>].user_token. Off by default:
    # passing a caller's own Zabbix token through is something an operator
    # decides for the installation first and for a Zabbix server second.
    # false = no Zabbix server here takes a caller's token, whatever its
    # section says, and the portal does not let anyone switch it on. A
    # server set to "allowed" then behaves as "off"; one set to "required"
    # refuses its tool calls rather than quietly serving everybody under
    # the shared token it was told not to use for them.
    allow_user_token: bool = False
    # Credentials stored in Zabbix (media type passwords, webhook tokens, a
    # chat webhook URL saved as a media address, SNMP communities, PSKs ...)
    # are replaced by a fixed marker in what the tools return, a write that
    # sends the marker back is refused, and so is a configuration export
    # that holds such a value (zabbix_mcp/secret_mask.py, docs/SECRET-MASKING.md).
    # Off by default: every answer is what Zabbix returned.
    mask_secrets: bool = False
    # Which tool calls get a row in the portal's audit log (since v1.46):
    # "writes" (default) every call of a tool that changes something,
    # "all" reads as well (one row per call: the file grows fast on a busy
    # server), "off" none. The row says who, which tool, which Zabbix server,
    # under whose Zabbix identity, the outcome and the duration; never the
    # arguments or the answer. Not written over stdio.
    audit_tool_calls: str = "writes"
    # The lowest severity problem_active_get and problem_history_get return
    # when the call names none (issue #121): a severity name, e.g. "average".
    # Empty (default) = no configured floor, the tools keep their built-in
    # default (warning and above). [zabbix.<name>].problem_min_severity
    # overrides it for one server. A call that passes ``severities`` itself
    # is never changed. The raw problem_get and event_get are not filtered.
    problem_min_severity: str = ""
    usage_retention_days: int = 30
    # Default zone for every Zabbix entry that has none of its own
    # (issue #75); see ``ZabbixServerConfig.timezone``. Empty = ask Zabbix.
    timezone: str = ""


@dataclass(frozen=True)
class ReportEmailConfig:
    """SMTP settings for mailing generated PDF reports (issue #68).

    Disabled by default. ``allowed_recipients`` is the safety fence:
    an AI client may ask for a report to be mailed, but only to an
    address the operator listed. Entries may glob a domain, e.g.
    ``*@example.com``. An empty list permits nothing.
    """

    enabled: bool = False
    smtp_host: str = ""
    smtp_port: int = 587
    smtp_user: str = ""
    smtp_password: str = ""
    from_address: str = ""
    use_starttls: bool = True
    use_ssl: bool = False
    # check the SMTP server's certificate and name (STARTTLS and implicit TLS).
    # False only for a server with a self-signed certificate on a trusted network.
    verify_tls: bool = True
    timeout: int = 30
    allowed_recipients: list[str] = field(default_factory=list)


@dataclass(frozen=True)
class ReportingConfig:
    """Out-of-band delivery for generated reports (issue #68).

    A full PDF returned inline as base64 can exceed an LLM's context
    window or a proxy's read timeout. With ``output_dir`` set, the
    report can be written to disk instead and the tool returns just the
    path. Empty (the default) keeps the tool read-only with respect to
    the filesystem.
    """

    output_dir: str = ""
    # How long a zabbix://reports/<id> link stays fetchable, in seconds.
    # Long enough for the user to click through in the conversation,
    # short enough that a forgotten report does not sit in RAM all day.
    link_ttl: int = 3600
    # Ceiling on concurrently held reports; the oldest is evicted first,
    # because the report just generated matters more than one nobody
    # fetched.
    link_max_reports: int = 20
    # Also hand out an https download URL next to the MCP resource link.
    # zabbix://reports/<id> is only fetchable by an MCP client - a human
    # reading the conversation cannot click it. The URL carries the same
    # random 122-bit id as the resource and expires with it: a capability
    # URL, deliberately usable without a bearer token so the operator can
    # simply open it. Set false to hand out the MCP link only.
    download_urls: bool = True
    # Keep stored reports in state/reports of the data directory, so a link
    # handed out before a restart still works after it, until its own
    # lifetime ends. False: reports are held in memory only, as before
    # v1.51.2, and every restart ends every link.
    links_over_restart: bool = True
    email: ReportEmailConfig = field(default_factory=ReportEmailConfig)


CHART_OUTPUTS = ("image", "url")


@dataclass(frozen=True)
class ChartsConfig:
    """Rendered charts behind a link instead of base64 (issue #121).

    Off by default: with ``links`` on, the server writes PNG files to its
    data directory and serves them, to anyone who has the link, on the MCP
    port.
    """

    # graph_render may store the PNG on the server and answer with a URL
    # (``output = "url"``). false = the tool answers with base64 only.
    links: bool = False
    # How long a link works, in seconds. 0 = charts are kept until an
    # administrator deletes them on the Charts page of the portal.
    link_ttl: int = 86400
    # Ceiling on stored charts. The oldest chart that expires makes room for
    # a new one; charts that are kept are never dropped automatically.
    max_charts: int = 200
    # What graph_render answers with when the call does not say: "image"
    # (base64, as always) or "url" (only when ``links`` is on).
    default_output: str = "image"


#: [telemetry].protocol -> whether the connection is encrypted
TELEMETRY_PROTOCOLS = {"http": False, "https": True, "grpc": False, "grpc+tls": True}
#: what OpenTelemetry itself calls OTLP over HTTP: accepted, the scheme of the address decides about TLS
TELEMETRY_HTTP_PROTOBUF = "http/protobuf"
#: files of [telemetry] that only a TLS connection uses
TELEMETRY_FILES = ("certificate_file", "client_certificate_file", "client_key_file")


@dataclass(frozen=True)
class TelemetryConfig:
    """Traces, metrics and logs sent to an OpenTelemetry collector (issue #128).

    Off by default; needs the optional packages of the ``otel`` extra. What an
    option leaves empty is taken from the standard ``OTEL_EXPORTER_OTLP_*``
    environment variables, then from their defaults (docs/TELEMETRY.md).
    """

    enabled: bool = False
    # "http", "https", "grpc" or "grpc+tls"; empty = OTEL_EXPORTER_OTLP_PROTOCOL, else HTTP,
    # encrypted when the address is an https:// one
    protocol: str = ""
    # The base address of the collector. Always with http:// (plain text) or
    # https:// (TLS) here; in the file the protocol says it, and it can be left out.
    otlp_endpoint: str = ""
    # PEM file of the CA that signed the collector's certificate, when it is
    # not one of the public ones.
    certificate_file: str = ""
    # PEM files of this server's own certificate and key, for a receiver that
    # asks for one (mutual TLS). Only together. All three files are used over
    # https:// and ignored over http://.
    client_certificate_file: str = ""
    client_key_file: str = ""
    # Sent with every export (gRPC: metadata). Credentials: never logged,
    # never shown in the portal, ${ENV_VAR} is resolved in the values.
    headers: dict[str, str] = field(default_factory=dict, repr=False)
    traces: bool = True
    metrics: bool = True
    # The server's own log records, INFO and above, at [server].log_level
    logs: bool = True
    # Share of the traces that is kept, 0.0 to 1.0. A trace the client began
    # follows the client's decision.
    sample_ratio: float = 1.0
    # service.name; empty = OTEL_SERVICE_NAME, else "zabbix-mcp-server"
    service_name: str = ""


@dataclass(frozen=True)
class AdminAIConfig:
    """Admin portal AI assistant (report template generator).

    When `provider` and `api_key` are both set, the /templates page
    shows a "Generate with AI" button that calls an LLM to produce a
    Jinja2 template from a plain-English description. Missing or empty
    config disables the feature cleanly (the UI button is hidden).
    """

    enabled: bool = True  # admin-portal toggle; False hides the wizard even if keys are set
    # Supported providers: anthropic | openai | gemini | azure-openai | ollama | mistral | groq
    provider: str = ""
    api_key: str = ""  # supports ${ENV_VAR} expansion; optional for Ollama
    model: str = ""  # empty = provider default (zabbix_mcp.admin.ai_template)
    # Custom endpoint for Ollama / Azure OpenAI / self-hosted deployments.
    # Ignored for providers with a canonical API host.
    api_base: str = ""
    max_tokens: int = 16000
    # A reasoning model can take minutes for a full template.
    timeout: int = 300


@dataclass(frozen=True)
class OAuthConfig:
    """OAuth 2.1 authorization server settings.

    When `enabled` is True, the MCP server boots an embedded OAuth
    authorization server that ChatGPT custom apps, Claude Desktop
    remote connectors, and any MCP 2025-11-25 client can negotiate
    against -- no external IdP needed. Authorization codes /
    refresh tokens are held in memory; registered clients persist
    in `[oauth_clients.<id>]` config sections and survive restart.

    Login uses the existing admin-portal users (scrypt hashes in
    `[admin.users.*]`); operators do not maintain a second identity
    store. Issued access tokens are bound by `aud` claim to
    `[server].public_url` so a leaked token cannot be replayed
    against a different MCP deployment (RFC 8707).
    """

    enabled: bool = False
    # Path on the MCP server where the user-agent is redirected for
    # the login + consent step of the authorize flow. Must live on
    # the same origin as the issuer URL (= [server].public_url).
    login_path: str = "/oauth/login"
    # When True, any client meeting RFC 7591 may register itself via
    # POST /register. When False, operators must add clients by hand
    # (or wait for the admin UI to grow a "register client" button).
    dynamic_registration_enabled: bool = True
    # Default scopes assigned to a client that does not list any in
    # its registration request. Mirrors the legacy bearer default
    # (full access) so an operator-driven flow does not have to
    # rediscover the scope catalog.
    default_scopes: list[str] = field(default_factory=lambda: ["*"])
    # Token lifetimes. Defaults follow OAuth 2.1 / industry norms.
    # Operators can shorten any of these for a tighter security
    # posture (paid for in a higher /token call rate from clients).
    auth_code_ttl_seconds: int = 600         # 10 min  (OAuth 2.1 §4.1.3)
    access_token_ttl_seconds: int = 3600     # 1 hour
    refresh_token_ttl_seconds: int = 30 * 24 * 3600  # 30 days, rotated
    # Keep the refresh tokens over a restart, as SHA-256 digests in
    # state/oauth-refresh-tokens.jsonl (issue #132). Off: every restart
    # ends every OAuth sign-in, as before v1.51.2.
    persist_refresh_tokens: bool = True


@dataclass(frozen=True)
class AppConfig:
    """Top-level application configuration."""

    server: ServerConfig = field(default_factory=ServerConfig)
    zabbix_servers: dict[str, ZabbixServerConfig] = field(default_factory=dict)
    admin_ai: AdminAIConfig = field(default_factory=AdminAIConfig)
    oauth: OAuthConfig = field(default_factory=OAuthConfig)
    reporting: ReportingConfig = field(default_factory=ReportingConfig)
    charts: ChartsConfig = field(default_factory=ChartsConfig)
    telemetry: TelemetryConfig = field(default_factory=TelemetryConfig)
    # [limits]: what one request, caller or report may take (zabbix_mcp.limits)
    limits: LimitsConfig = field(default_factory=LimitsConfig)
    # [zabbix.X] sections that failed validation at load time and were
    # skipped (name -> human-readable reason). The admin portal shows
    # these as "config error" instead of the misleading "needs restart"
    # - a skipped section stays skipped no matter how often the
    # operator restarts (issue #61).
    skipped_zabbix_servers: dict[str, str] = field(default_factory=dict)

    @property
    def default_server(self) -> str | None:
        """Return the name of the first configured Zabbix server."""
        servers = list(self.zabbix_servers)
        return servers[0] if servers else None


_TRUE_WORDS = frozenset({"true", "yes", "on", "1"})
_FALSE_WORDS = frozenset({"false", "no", "off", "0"})


def parse_bool(value: object, default: bool) -> bool | None:
    """A config.toml switch as True / False; None when it is no spelling of one.

    ``bool("false")`` is True: a quoted ``"false"`` (or ``0``) cast that way
    turned on what the operator turned off. A missing key is *default*; the
    words true/false, yes/no, on/off and 1/0 (quoted or not) mean what they
    say, so nothing that worked as meant changes.
    """
    if value is None:
        return default
    if isinstance(value, bool):
        return value
    if isinstance(value, int) and value in (0, 1):
        return bool(value)
    if isinstance(value, str):
        word = value.strip().lower()
        if word in _TRUE_WORDS:
            return True
        if word in _FALSE_WORDS:
            return False
    return None


def user_disabled(user: object) -> bool:
    """Whether a portal user (a ``[admin.users.<name>]`` table) is disabled.

    Read through ``parse_bool``: a hand-written ``disabled = "false"`` is an
    enabled user, not a locked-out one. A value that is no spelling of a
    switch counts as disabled, the careful side for a flag that takes access
    away.
    """
    if not user:
        return False
    try:
        raw = user.get("disabled")  # type: ignore[attr-defined]
    except AttributeError:
        return False
    return parse_bool(raw, False) is not False


def _bool_setting(section: dict, key: str, default: bool, where: str) -> bool:
    """``parse_bool`` for the loader: anything else is a ConfigError."""
    raw = section.get(key)
    value = parse_bool(raw, default)
    if value is None:
        raise ConfigError(f"'{where}.{key}' must be true or false (got {raw!r})")
    if raw is not None and not isinstance(raw, bool):
        logger.warning("%s.%s = %r read as %s; write plain true / false", where, key, raw,
                       str(value).lower())
    return value


_ENV_VAR_RE = re.compile(r"\$\{([^}]+)}")


def _resolve_env_vars(value: str) -> str:
    """Replace ${VAR_NAME} references with environment variable values."""

    def _replace(match: re.Match[str]) -> str:
        var_name = match.group(1)
        env_value = os.environ.get(var_name)
        if env_value is None:
            raise ConfigError(
                f"Environment variable '{var_name}' referenced in config is not set"
            )
        return env_value

    return _ENV_VAR_RE.sub(_replace, value)


TOOL_GROUPS: dict[str, list[str]] = {
    "monitoring": [
        "host", "hostgroup", "hostinterface", "hostprototype",
        "item", "itemprototype", "trigger", "triggerprototype",
        "problem", "problem_active_get", "problem_history_get", "event", "history", "trend",
        "graph", "graphitem", "graphprototype",
        "discoveryrule", "discoveryruleprototype",
        "dcheck", "dhost", "drule", "dservice", "httptest", "sla", "service",
        "apmtrace", "apmspan", "apmlog", "apmmetric", "hostdashboard",
        # Pre-correlated views (one-shot replacements for raw chains)
        "host_status_get", "hostgroup_overview_get",
        "infrastructure_summary_get", "item_history_summary_get",
    ],
    "data_collection": [
        "template", "templategroup", "templatedashboard",
        "valuemap", "dashboard",
    ],
    "alerts": [
        "action", "alert", "mediatype", "script", "ceprule",
    ],
    "users": [
        "user", "usergroup", "userdirectory", "usermacro",
        "token", "role", "mfa",
    ],
    "administration": [
        "settings", "housekeeping", "authentication", "autoregistration",
        "configuration", "connector", "correlation", "hanode",
        "iconmap", "image", "maintenance", "map", "module",
        "proxy", "proxygroup", "regexp", "report", "task",
        "auditlog", "apiinfo", "serverinfo", "device",
    ],
    "extensions": [
        "graph_render", "anomaly_detect", "capacity_forecast",
        "item_threshold_search", "problem_active_get", "problem_history_get",
        "host_status_get", "hostgroup_overview_get",
        "infrastructure_summary_get", "item_history_summary_get",
        "report_generate", "action_prepare", "action_confirm",
        "zabbix_raw_api_call", "health_check",
    ],
}


def _parse_zabbix_server(name: str, srv: object) -> "ZabbixServerConfig":
    """Validate one [zabbix.<name>] section and build ZabbixServerConfig.

    Raises ConfigError on any problem so the caller can log and skip
    just this entry instead of failing the whole MCP boot.
    """
    if not isinstance(srv, dict):
        raise ConfigError(f"Invalid Zabbix server config for '{name}'")
    url = srv.get("url")
    if not url:
        raise ConfigError(f"Zabbix server '{name}' is missing 'url'")
    if not isinstance(url, str) or not url.startswith(("http://", "https://")):
        raise ConfigError(
            f"Zabbix server '{name}' has invalid URL '{url}'. "
            f"Must start with http:// or https://"
        )
    # Catch malformed hostnames like "0.0.0.0.0.0.0" or "host with
    # spaces" before they propagate to ZabbixAPI() and surface as a
    # cryptic urllib error mid-request. We do not resolve DNS here -
    # the Zabbix host may legitimately be down at MCP boot.
    from urllib.parse import urlparse as _urlparse
    try:
        _parsed = _urlparse(url)
    except ValueError as exc:
        raise ConfigError(
            f"Zabbix server '{name}' URL '{url}' could not be parsed: {exc}"
        ) from exc
    if not _parsed.hostname:
        raise ConfigError(
            f"Zabbix server '{name}' URL '{url}' has no hostname"
        )
    import re as _re_url
    from ipaddress import ip_address as _ip_addr_url
    host = _parsed.hostname
    is_valid = False
    try:
        _ip_addr_url(host)
        is_valid = True
    except ValueError:
        # RFC 1123 hostname: labels of [A-Za-z0-9-], 1-63 chars each,
        # total <=253. Reject all-numeric strings that are not valid
        # IPs (catches typos like 0.0.0.0.0.0.0 - too many octets).
        # An underscore is let through as well: no DNS host name has one,
        # but Docker and Kubernetes resolve service and container names
        # that do (http://zabbix_web:8080), and such a URL works.
        if 0 < len(host) <= 253 and _re_url.fullmatch(
            r"(?!-)[A-Za-z0-9_-]{1,63}(?<!-)(\.(?!-)[A-Za-z0-9_-]{1,63}(?<!-))*", host
        ):
            if not _re_url.fullmatch(r"[0-9.]+", host):
                is_valid = True
    if not is_valid:
        raise ConfigError(
            f"Zabbix server '{name}' URL '{url}' has an invalid hostname "
            f"'{host}'. Use a DNS name (e.g. zabbix.example.com) or a valid "
            f"IPv4/IPv6 address."
        )
    api_token = srv.get("api_token")
    legacy_auth = srv.get("legacy_auth", False)
    if not isinstance(legacy_auth, bool):
        raise ConfigError(
            f"Zabbix server '{name}' has non-boolean 'legacy_auth' "
            f"(got {type(legacy_auth).__name__}); use plain true / false"
        )
    username = str(srv.get("username", "") or "")
    password = str(srv.get("password", "") or "")
    if legacy_auth:
        # Zabbix 5.0-5.2: password login, and only that. A token on the
        # same entry would leave it ambiguous which credential is live.
        if api_token:
            raise ConfigError(
                f"Zabbix server '{name}' sets both 'legacy_auth = true' and "
                f"'api_token'. Legacy password login is for Zabbix 5.0-5.2 "
                f"only, which has no API tokens - pick one."
            )
        if not username or not password:
            raise ConfigError(
                f"Zabbix server '{name}' has 'legacy_auth = true' but is missing "
                f"'username' or 'password'"
            )
        username = _resolve_env_vars(username)
        password = _resolve_env_vars(password)
        if not username.strip() or not password.strip():
            raise ConfigError(
                f"Zabbix server '{name}' has empty 'username' or 'password' after "
                f"resolving environment variables"
            )
        api_token = ""
    else:
        # The normal path. A username/password pair without the explicit
        # flag is refused rather than quietly used: the point of the
        # flag is that password auth is never a silent fallback.
        if username or password:
            raise ConfigError(
                f"Zabbix server '{name}' has 'username'/'password' but not "
                f"'legacy_auth = true'. Password login is only for Zabbix 5.0-5.2 "
                f"(no API tokens there) and must be enabled explicitly; on "
                f"Zabbix 5.4+ use 'api_token'."
            )
        if not api_token:
            raise ConfigError(f"Zabbix server '{name}' is missing 'api_token'")
        if not isinstance(api_token, str):
            # a token without quotes (api_token = 12345) was a TypeError that
            # stopped the whole start instead of skipping this server
            raise ConfigError(
                f"Zabbix server '{name}': 'api_token' must be text in quotes "
                f"(got {type(api_token).__name__})")
        api_token = _resolve_env_vars(api_token)
        if not api_token.strip():
            raise ConfigError(
                f"Zabbix server '{name}' has empty 'api_token' after resolving "
                f"environment variables"
            )
        username = password = ""
    return ZabbixServerConfig(
        name=name,
        url=url.rstrip("/"),
        api_token=api_token,
        legacy_auth=legacy_auth,
        username=username,
        password=password,
        read_only=_bool_setting(srv, "read_only", True, f"[zabbix.{name}]"),
        verify_ssl=_bool_setting(srv, "verify_ssl", True, f"[zabbix.{name}]"),
        skip_version_check=_bool_setting(srv, "skip_version_check", False, f"[zabbix.{name}]"),
        timezone=_validate_timezone_setting(srv.get("timezone", ""), f"[zabbix.{name}].timezone"),
        frontend_username=str(srv.get("frontend_username", "")),
        frontend_password=_resolve_env_vars(str(srv.get("frontend_password", ""))),
        request_timeout=_int_setting(srv, "request_timeout", 300, f"[zabbix.{name}]", empty_is_default=False),
        user_token=_user_token_setting(srv.get("user_token", "off"), name, legacy_auth),
        problem_min_severity=_min_severity_setting(
            srv.get("problem_min_severity", ""), f"[zabbix.{name}].problem_min_severity", allow_off=True),
    )


AUDIT_TOOL_CALLS_MODES = ("off", "writes", "all")


def _audit_tool_calls_setting(value: object) -> str:
    """``[server].audit_tool_calls``: off / writes / all (false and true are read as off and writes)."""
    if value is False:
        return "off"
    if value is True or value is None:
        return "writes"
    mode = str(value).strip().lower()
    if mode not in AUDIT_TOOL_CALLS_MODES:
        raise ConfigError(
            f"[server].audit_tool_calls must be one of \"off\", \"writes\" or \"all\", got {value!r}")
    return mode


def _user_token_setting(value: object, name: str, legacy_auth: bool) -> str:
    """``[zabbix.<name>].user_token``: off / allowed / required (false and true are read as off and allowed)."""
    if value is False or value is None:
        return "off"
    if value is True:
        value = "allowed"
    mode = str(value).strip().lower()
    if mode not in USER_TOKEN_MODES:
        raise ConfigError(
            f"[zabbix.{name}].user_token must be one of \"off\", \"allowed\" or \"required\", got {value!r}")
    if mode != "off" and legacy_auth:
        raise ConfigError(
            f"[zabbix.{name}].user_token = \"{mode}\" cannot be combined with legacy_auth: "
            f"Zabbix 5.0-5.2 has no API tokens a caller could send.")
    return mode


def _validate_timezone_setting(value: object, where: str) -> str:
    """Empty stays empty; anything else must be a zone ``timezones.validate_timezone`` accepts."""
    if value is None:
        return ""
    if not isinstance(value, str):
        raise ConfigError(f"{where} must be a string such as \"Europe/London\", got {value!r}")
    if not value.strip():
        return ""
    from zabbix_mcp.timezones import validate_timezone
    try:
        return validate_timezone(value)
    except ValueError as e:
        raise ConfigError(f"{where}: {e}") from e


def validate_additional_host(entry: str) -> str | None:
    """Why *entry* is not a usable ``additional_hosts`` value, or None.

    The value is compared with the ``Host`` header: a host name or an IP
    address, optionally with a port (``:8080``, or ``:*`` for any). No
    scheme and no path - that is ``public_url`` / ``allowed_origins``.
    """
    if not entry:
        return "'additional_hosts' has an empty entry."
    if "://" in entry or "/" in entry:
        return (f"'additional_hosts' entry '{entry}' must be a host or host:port as in the address clients use "
                "(e.g. \"10.1.2.3:8080\"), without http:// and without a path.")
    ipv6_hint = f"'additional_hosts' entry '{entry}': an IPv6 address has to be written in brackets, [::1]:8080."
    not_a_host = f"'additional_hosts' entry '{entry}' is not a host or host:port."
    if entry.startswith("["):                       # [2001:db8::1]:8080
        end = entry.find("]")
        if end < 0:
            return ipv6_hint
        host, rest = entry[: end + 1], entry[end + 1:]
        if not re.fullmatch(r"\[[0-9A-Fa-f:.]+\]", host) or (rest and not rest.startswith(":")):
            return not_a_host
        port = rest[1:] if rest else None
    else:
        if entry.count(":") > 1:
            return ipv6_hint
        host, _, tail = entry.partition(":")
        port = tail if ":" in entry else None
        if not re.fullmatch(r"[A-Za-z0-9]([A-Za-z0-9._-]{0,251}[A-Za-z0-9])?", host):
            return not_a_host
    if port is not None and not (port == "*" or (port.isdigit() and 1 <= int(port) <= 65535)):
        return f"'additional_hosts' entry '{entry}': the port must be a number or * for any port."
    return None


def _validate_public_url(value: str, tls_cert_file: object) -> str:
    """Validate the optional `[server].public_url` override.

    Empty string is allowed - falls through to legacy auto-derive.
    Non-empty must be:
      - a valid http:// or https:// URL
      - https:// when tls_cert_file is set (server is serving TLS)
      - bare URL only - no path, query, or fragment (we append /mcp etc.
        downstream so a path here would compound)
      - host part non-empty and not a wildcard bind address
    """
    if not value:
        return ""
    from urllib.parse import urlparse
    try:
        parsed = urlparse(value)
    except ValueError as e:
        raise ConfigError(f"'public_url' is not a valid URL: {e}") from e
    if parsed.scheme not in {"http", "https"}:
        raise ConfigError(
            f"'public_url' must start with http:// or https:// (got '{value}')"
        )
    if not parsed.hostname:
        raise ConfigError(f"'public_url' is missing the host part: '{value}'")
    if parsed.hostname in {"0.0.0.0", "::", "[::]"}:
        raise ConfigError(
            f"'public_url' cannot be a wildcard bind address ('{parsed.hostname}'); "
            "use the actual public DNS name or IP that clients reach"
        )
    if parsed.path and parsed.path not in {"", "/"}:
        raise ConfigError(
            f"'public_url' must be a bare URL with no path ('{parsed.path}' "
            "found); the /mcp or /sse path is appended automatically"
        )
    if parsed.query or parsed.fragment:
        raise ConfigError("'public_url' must not contain a query string or fragment")
    if tls_cert_file and parsed.scheme != "https":
        raise ConfigError(
            "'public_url' must use https:// when tls_cert_file is set "
            f"(got '{value}')"
        )
    # Strip trailing slash so downstream concatenation is predictable.
    return value.rstrip("/")


def _int_setting(raw: dict, key: str, default: int, where: str, *, empty_is_default: bool = True) -> int:
    """A whole number from the file, or a ConfigError that names the option.

    ``int()`` on a value such as ``"five minutes"`` raised ValueError, which
    is not a ConfigError: the per-server skip did not catch it and the whole
    load stopped with a traceback instead of a sentence.
    """
    value = raw.get(key, default)
    if empty_is_default and not value:
        value = default
    try:
        return int(value)
    except (TypeError, ValueError, OverflowError):
        # OverflowError: inf, which TOML takes for a number
        raise ConfigError(f"{where}.{key} must be a whole number, got {value!r}") from None


def unknown_tool_entries(entries) -> list[str]:
    """Entries of ``tools`` / ``disabled_tools`` that select nothing.

    An entry is a group, a tool prefix ("host" for host_get, host_create, ...)
    or the name of an extension tool. Anything else (a typo, or a whole tool
    name such as "host_delete") matched no tool and was passed over without
    a word: a denylist entry that did not deny.
    """
    known = set(TOOL_GROUPS)
    for members in TOOL_GROUPS.values():
        known.update(members)
    return [e for e in dict.fromkeys(str(x).strip().lower() for x in entries or ()) if e not in known]


def _warn_unknown_tool_entries(key: str, entries) -> None:
    stray = unknown_tool_entries(entries)
    if not stray:
        return
    effect = ("nothing is switched off by it" if key == "disabled_tools"
              else "no tool is registered for it")
    logger.warning(
        "config: [server].%s entry %s matches no tool group, tool prefix or extension tool; %s. "
        "The filter goes by prefix: \"host\" stands for host_get, host_create, host_update and "
        "host_delete together, a single API tool such as \"host_delete\" cannot be named. "
        "The groups and prefixes are listed in config.example.toml.",
        key, ", ".join(repr(e) for e in stray), effect)


def _expand_tool_groups(tools: list[str]) -> list[str]:
    """Expand group names (e.g. 'monitoring') into individual tool prefixes."""
    expanded: list[str] = []
    for entry in tools:
        entry = entry.lower()
        if entry in TOOL_GROUPS:
            expanded.extend(TOOL_GROUPS[entry])
        else:
            expanded.append(entry)
    return list(dict.fromkeys(expanded))  # deduplicate, preserve order


def _telemetry_config(raw: object) -> TelemetryConfig:
    """The ``[telemetry]`` section, validated whether it is switched on or not."""
    if raw is None:
        return TelemetryConfig()
    if not isinstance(raw, dict):
        raise ConfigError("'[telemetry]' must be a table")

    def text(key: str) -> str:
        value = raw.get(key, "")
        if value is None or value == "":
            return ""
        if not isinstance(value, str):
            raise ConfigError(f"'[telemetry].{key}' must be text in quotes, got {value!r}")
        return value.strip()

    enabled = _bool_setting(raw, "enabled", False, "[telemetry]")
    protocol = text("protocol").lower()
    if protocol and protocol not in TELEMETRY_PROTOCOLS and protocol != TELEMETRY_HTTP_PROTOBUF:
        raise ConfigError("'[telemetry].protocol' must be \"http\", \"https\", \"grpc\" or \"grpc+tls\", "
                          f"got {protocol!r}")
    ratio = raw.get("sample_ratio", 1.0)
    if isinstance(ratio, bool) or not isinstance(ratio, (int, float)) or not 0 <= ratio <= 1:
        raise ConfigError("'[telemetry].sample_ratio' must be a number from 0.0 to 1.0")
    endpoint = text("otlp_endpoint")
    if enabled:
        endpoint = _resolve_env_vars(endpoint)
    if endpoint and not _ENV_VAR_RE.search(endpoint):
        endpoint = otlp_address(endpoint, protocol)
    files = {key: text(key) for key in TELEMETRY_FILES}
    if not endpoint.startswith("http://"):
        # with a plain text address none of them is used, whatever they say
        for key, path in files.items():
            if path and not os.path.isabs(path):
                raise ConfigError(f"'[telemetry].{key}' must be an absolute path, got {path!r}")
        if bool(files["client_certificate_file"]) != bool(files["client_key_file"]):
            missing = "client_key_file" if files["client_certificate_file"] else "client_certificate_file"
            raise ConfigError(f"'[telemetry].{missing}' is missing: the client certificate and its key are "
                              "only used together")
    return TelemetryConfig(
        enabled=enabled, protocol=protocol, otlp_endpoint=endpoint, **files,
        headers=parse_telemetry_headers(raw.get("headers"), resolve=enabled),
        traces=_bool_setting(raw, "traces", True, "[telemetry]"),
        metrics=_bool_setting(raw, "metrics", True, "[telemetry]"),
        logs=_bool_setting(raw, "logs", True, "[telemetry]"),
        sample_ratio=float(ratio), service_name=text("service_name"))


def otlp_address(endpoint: str, protocol: str) -> str:
    """The address with its scheme, which the protocol gives when it has none.

    Raises ConfigError for an address nothing could be sent to, and for one
    that contradicts the protocol. The value is quoted only where it cannot
    hold a credential."""
    from urllib.parse import urlsplit
    where = "'[telemetry].otlp_endpoint'"
    tls = TELEMETRY_PROTOCOLS.get(protocol)
    if tls is not None:
        scheme = "https://" if tls else "http://"
        if "://" not in endpoint:
            endpoint = scheme + endpoint
        elif endpoint.lower().startswith(("http://", "https://")) and not endpoint.lower().startswith(scheme):
            other = {"http": "https", "https": "http", "grpc": "grpc+tls", "grpc+tls": "grpc"}[protocol]
            raise ConfigError(f"{where} starts with {'http' if tls else 'https'}://, but protocol = \"{protocol}\" is "
                              f"{'encrypted' if tls else 'plain text'}: use protocol = \"{other}\", or leave the "
                              "http:// or https:// out of the address")
    try:
        parts = urlsplit(endpoint)
        host, _port = parts.hostname, parts.port
    except ValueError as e:
        raise ConfigError(f"{where} is not a valid address: {e}") from None
    if parts.scheme not in ("http", "https") or not host or any(c.isspace() for c in endpoint):
        raise ConfigError(f"{where} must be the address of the collector, e.g. \"otel-collector.example.com:4318\"; "
                          "without a protocol it has to start with http:// (plain text) or https:// (TLS)")
    if "@" in parts.netloc:
        raise ConfigError(f"{where} must not hold a user name or password; send credentials in [telemetry].headers")
    if parts.query or parts.fragment:
        raise ConfigError(f"{where} must not have a query string or fragment")
    path = parts.path.rstrip("/")
    if path.endswith(("/v1/traces", "/v1/metrics", "/v1/logs")):
        raise ConfigError(f"{where} is the base address of the collector: leave out {path[path.rindex('/v1/'):]}, "
                          "it is added for each signal")
    if protocol.startswith("grpc") and path:
        raise ConfigError(f"{where} cannot have a path with protocol = \"{protocol}\" (got {path!r})")
    # the scheme in lower case: what reads the address later looks for "http://"
    scheme, sep, rest = endpoint.partition("://")
    return scheme.lower() + sep + rest


_HEADER_NAME_RE = re.compile(r"[A-Za-z0-9!#$%&'*+.^_`|~-]{1,128}")


def parse_telemetry_headers(value: object, *, resolve: bool) -> dict[str, str]:
    """``[telemetry].headers`` as a mapping; *resolve* replaces ``${VAR}``.
    A message names the header, never its value: that is a credential."""
    if value is None or value == "":
        return {}
    if not isinstance(value, dict):
        raise ConfigError("'[telemetry].headers' must be a table of names and values, "
                          "e.g. { Authorization = \"Bearer ${OTLP_TOKEN}\" }")
    headers: dict[str, str] = {}
    for name, content in value.items():
        if not _HEADER_NAME_RE.fullmatch(str(name)):
            raise ConfigError(f"'[telemetry].headers': {str(name)[:40]!r} is not a header name")
        if str(name).lower() in (other.lower() for other in headers):
            raise ConfigError(f"'[telemetry].headers' has {name} twice (letter case does not count)")
        if not isinstance(content, str):
            raise ConfigError(f"'[telemetry].headers': the value of {name} must be text in quotes")
        content = (_resolve_env_vars(content) if resolve else content).strip()
        if not all(" " <= ch <= "~" for ch in content):
            raise ConfigError(f"'[telemetry].headers': the value of {name} may hold printable ASCII characters only")
        if not content:
            raise ConfigError(f"'[telemetry].headers': the value of {name} is empty")
        headers[str(name)] = content
    return headers


class ConfigError(Exception):
    """Raised when configuration is invalid."""


def _warn_misplaced_server_options(raw: dict) -> None:
    """Warn about [server] options that ended up in a [report_templates.X] table.

    Up to v1.43 config.example.toml carried the commented
    ``# [report_templates.my_custom_report]`` example in the middle of the
    [server] options. With that header uncommented, every server option
    uncommented below it (allowed_hosts, tls_cert_file, tools, ...) belongs
    to the template table in TOML and is never read. Installed configs keep
    that layout, so say it instead of ignoring the option silently.
    """
    templates = raw.get("report_templates")
    if not isinstance(templates, dict):
        return
    own = {"display_name", "description", "template_file"}
    server_fields = set(ServerConfig.__dataclass_fields__) - own
    for name, table in templates.items():
        if not isinstance(table, dict):
            continue
        stray = sorted(k for k in table if k in server_fields)
        if stray:
            logger.warning(
                "config: %s under [report_templates.%s] is ignored - a [server] option "
                "has to stand above every other [section] header. Move the "
                "[report_templates.%s] block below the last [server] option.",
                ", ".join(stray), name, name,
            )


def refuse_blank_auth_token(config: "AppConfig") -> None:
    """Raise when ``[server].auth_token`` is written in the file, holds nothing,
    and nothing else authenticates the clients.

    ``auth_token = "${MCP_AUTH_TOKEN}"`` with the variable set but empty (the
    shipped compose file always defines it) was taken for "no token": the
    operator had asked for a token and the endpoint was open, with a line in
    the log. Like an empty Zabbix ``api_token`` it now stops the start. Only
    for the HTTP transports: over stdio there is no endpoint and the option is
    not used. ``load_config`` calls this for the transport the file names, the
    command line for a ``--transport`` that overrides it.

    Not with a token in ``[tokens.*]`` or with OAuth on: the endpoint asks for
    a token then, and the line is what the migration of the old ``auth_token``
    to ``[tokens.legacy]`` leaves behind once the variable is taken out of
    ``.env``. That start gets a warning (``load_config``).
    """
    if getattr(config, "_auth_token_blank", False):
        raise ConfigError(
            "'[server].auth_token' is set but empty (an environment variable that is empty, "
            "for example MCP_AUTH_TOKEN?), and no [tokens.*] or OAuth is configured: the MCP "
            "endpoint would accept requests without authentication. Give it a value, or remove "
            "the auth_token line from config.toml if clients are not to authenticate")


def _authenticates_without_auth_token(raw: dict, oauth_enabled: bool) -> bool:
    """Whether the server asks its clients for a token without ``auth_token``:
    OAuth is on, or ``[tokens.*]`` holds a token the token store loads (counted
    as the server counts them at start, a revoked or expired one included)."""
    if oauth_enabled:
        return True
    tokens = raw.get("tokens")
    if not isinstance(tokens, dict) or not tokens:
        return False
    try:
        from zabbix_mcp.token_store import TokenStore
        store = TokenStore()
        store.load_from_config(tokens)
        return store.token_count > 0
    except Exception:  # noqa: BLE001 - a table the store cannot read is no token
        return False


def _default_scopes_setting(oauth_raw: dict, enabled: bool) -> list:
    """``[oauth].default_scopes`` as a list; ``["*"]`` when the option is absent.

    The list is the most a client that registers itself may ask for. A value
    that is not a list (``default_scopes = "monitoring"``), an entry that is
    not text, or a list with no scope in it used to load as "no limit": the
    operator wrote a restriction and got none. With OAuth on that is refused.
    With OAuth off nothing reads the value, so a file that loaded before
    still loads, with a warning.
    """
    if "default_scopes" not in oauth_raw:
        return ["*"]
    value = oauth_raw["default_scopes"]
    if not isinstance(value, list):
        problem = f"must be a list of scope names, e.g. [\"monitoring\"] (got {type(value).__name__})"
    elif not all(isinstance(entry, str) for entry in value):
        problem = "must be a list of scope names in quotes"
    elif not any(entry.strip() for entry in value):
        problem = "names no scope"
    else:
        return value
    message = (f"'[oauth].default_scopes' {problem}. List the scopes a client that registers "
               "itself may ask for, or [\"*\"] for no limit")
    if enabled:
        raise ConfigError(message)
    logger.warning("%s. Ignored while [oauth].enabled is false; the server will not start "
                   "with OAuth on until it is corrected.", message)
    return ["*"]


def load_config(path: str | Path) -> AppConfig:
    """Load and validate configuration from a TOML file."""
    path = Path(path)
    if not path.exists():
        raise ConfigError(f"Config file not found: {path}")

    try:
        with open(path, "rb") as f:
            raw = tomllib.load(f)
    except Exception as e:
        raise ConfigError(f"Failed to parse {path}: {e}") from e

    _warn_misplaced_server_options(raw)

    server_raw = raw.get("server", {})
    transport = server_raw.get("transport", "stdio")
    if transport not in ("stdio", "http", "sse"):
        raise ConfigError(f"Invalid transport '{transport}', must be 'stdio', 'http', or 'sse'")

    # Validate log_level
    log_level = server_raw.get("log_level", "info")
    if not isinstance(log_level, str):
        raise ConfigError(
            f"Invalid log_level {log_level!r}, must be one of: debug, info, warning, error, critical"
        )
    if log_level.upper() not in ("DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"):
        raise ConfigError(
            f"Invalid log_level '{log_level}', must be one of: debug, info, warning, error, critical"
        )

    # Validate port range
    port = server_raw.get("port", 8080)
    if not isinstance(port, int) or not 1 <= port <= 65535:
        raise ConfigError(f"Invalid port '{port}', must be an integer between 1 and 65535")

    tools_raw = server_raw.get("tools")
    tools_filter: list[str] | None = None
    if tools_raw is not None:
        if not isinstance(tools_raw, list):
            raise ConfigError("'tools' must be a list of tool group names")
        # spaces around an entry are a typo here; token and OAuth scopes are
        # NOT stripped (a scope that selected nothing must not start to select)
        tools_filter = _expand_tool_groups([str(t).strip() for t in tools_raw])
        _warn_unknown_tool_entries("tools", tools_raw)

    disabled_tools_raw = server_raw.get("disabled_tools")
    disabled_tools_filter: list[str] | None = None
    if disabled_tools_raw is not None:
        if not isinstance(disabled_tools_raw, list):
            raise ConfigError("'disabled_tools' must be a list of tool group names")
        disabled_tools_filter = _expand_tool_groups([str(t).strip() for t in disabled_tools_raw])
        _warn_unknown_tool_entries("disabled_tools", disabled_tools_raw)

    # TLS configuration
    tls_cert_file = server_raw.get("tls_cert_file")
    tls_key_file = server_raw.get("tls_key_file")
    if tls_cert_file and not tls_key_file:
        raise ConfigError("tls_key_file is required when tls_cert_file is set")
    if tls_key_file and not tls_cert_file:
        raise ConfigError("tls_cert_file is required when tls_key_file is set")

    # Public URL override - what we advertise to clients (OAuth discovery,
    # wizard snippets) instead of the auto-derived "{scheme}://{host}:{port}".
    # See `_validate_public_url` for the rules. Empty = legacy auto-derive.
    public_url_raw = server_raw.get("public_url", "") or ""
    public_url = _validate_public_url(str(public_url_raw).strip(), tls_cert_file)

    # CORS configuration
    cors_raw = server_raw.get("cors_origins")
    cors_origins: list[str] | None = None
    if cors_raw is not None:
        if not isinstance(cors_raw, list):
            raise ConfigError("'cors_origins' must be a list of origin URLs")
        cors_origins = [str(o) for o in cors_raw]

    # Allowed import directories for source_file feature
    import_dirs_raw = server_raw.get("allowed_import_dirs")
    allowed_import_dirs: list[str] | None = None
    if import_dirs_raw is not None:
        if not isinstance(import_dirs_raw, list):
            raise ConfigError("'allowed_import_dirs' must be a list of directory paths")
        allowed_import_dirs = [str(d) for d in import_dirs_raw]

    # IP allowlist configuration
    allowed_hosts_raw = server_raw.get("allowed_hosts")
    allowed_hosts: list[str] | None = None
    if allowed_hosts_raw is not None:
        if not isinstance(allowed_hosts_raw, list):
            raise ConfigError("'allowed_hosts' must be a list of IP addresses or CIDR ranges")
        allowed_hosts = [str(h) for h in allowed_hosts_raw]
        import ipaddress
        for entry in allowed_hosts:
            # Checked here, not first when the server builds the allowlist:
            # --check-config said "valid" and the start then died with a
            # traceback. A name is the usual mistake (this is not a Host list).
            try:
                ipaddress.ip_network(entry, strict=False)
            except ValueError:
                raise ConfigError(
                    f"'allowed_hosts' entry '{entry}' is not an IP address or CIDR range. "
                    "allowed_hosts is the list of client addresses that may connect "
                    "(e.g. \"10.0.0.0/24\"), not the names the server is reached by; "
                    "for those see public_url."
                ) from None

    additional_hosts_raw = server_raw.get("additional_hosts")
    additional_hosts: list[str] | None = None
    if additional_hosts_raw is not None:
        if not isinstance(additional_hosts_raw, list):
            raise ConfigError("'additional_hosts' must be a list of addresses (e.g. \"10.1.2.3:8080\")")
        additional_hosts = []
        for raw_host in additional_hosts_raw:
            problem = validate_additional_host(str(raw_host).strip())
            if problem:
                raise ConfigError(problem)
            additional_hosts.append(str(raw_host).strip())
        additional_hosts = additional_hosts or None

    allowed_origins_raw = server_raw.get("allowed_origins")
    allowed_origins: list[str] | None = None
    if allowed_origins_raw is not None:
        if not isinstance(allowed_origins_raw, list):
            raise ConfigError("'allowed_origins' must be a list of origin URLs (e.g. 'https://app.example.com')")
        from urllib.parse import urlsplit
        cleaned: list[str] = []
        for raw_origin in allowed_origins_raw:
            entry = str(raw_origin).strip()
            if not entry:
                continue
            if not entry.startswith(("http://", "https://")):
                raise ConfigError(
                    f"'allowed_origins' entry '{entry}' must start with http:// or https://"
                )
            # Strip the ``:*`` port-wildcard before URL parsing; it is
            # MCPServer-internal syntax that urlsplit otherwise rejects.
            probe = entry[:-2] if entry.endswith(":*") else entry
            try:
                parts = urlsplit(probe)
            except ValueError as e:
                raise ConfigError(f"'allowed_origins' entry '{entry}' is not a valid URL: {e}")
            if not parts.hostname:
                raise ConfigError(f"'allowed_origins' entry '{entry}' is missing a host")
            if parts.path not in ("", "/"):
                raise ConfigError(
                    f"'allowed_origins' entry '{entry}' must not include a path - "
                    f"drop everything after host[:port]"
                )
            if parts.query or parts.fragment:
                raise ConfigError(
                    f"'allowed_origins' entry '{entry}' must not include query / fragment"
                )
            cleaned.append(entry)
        allowed_origins = cleaned or None

    trusted_proxies_raw = server_raw.get("trusted_proxies")
    trusted_proxies: list[str] | None = None
    if trusted_proxies_raw is not None:
        if not isinstance(trusted_proxies_raw, list):
            raise ConfigError("'trusted_proxies' must be a list of IP addresses")
        trusted_proxies = [str(h) for h in trusted_proxies_raw]

    log_file = server_raw.get("log_file")

    compact_output_raw = server_raw.get("compact_output", True)
    if not isinstance(compact_output_raw, bool):
        raise ConfigError("'compact_output' must be a boolean (true or false)")

    validate_get_raw = server_raw.get("validate_get_params", True)
    if not isinstance(validate_get_raw, bool):
        raise ConfigError("'validate_get_params' must be a boolean (true or false)")

    schema_constraints_raw = server_raw.get("schema_constraints", True)
    if not isinstance(schema_constraints_raw, bool):
        raise ConfigError("'schema_constraints' must be a boolean (true or false)")

    reject_unknown_raw = server_raw.get("reject_unknown_arguments", True)
    if not isinstance(reject_unknown_raw, bool):
        raise ConfigError("'reject_unknown_arguments' must be a boolean (true or false)")

    require_auth_raw = server_raw.get("require_auth", False)
    if not isinstance(require_auth_raw, bool):
        raise ConfigError("'require_auth' must be a boolean (true or false)")

    strip_write_raw = server_raw.get("strip_write_params", True)
    if not isinstance(strip_write_raw, bool):
        raise ConfigError("'strip_write_params' must be a boolean (true or false)")

    register_write_tools_raw = server_raw.get("register_write_tools", True)
    if not isinstance(register_write_tools_raw, bool):
        raise ConfigError("'register_write_tools' must be a boolean (true or false)")

    response_max_chars_raw = server_raw.get("response_max_chars", 50000)
    if not isinstance(response_max_chars_raw, int) or response_max_chars_raw < 5000:
        raise ConfigError("'response_max_chars' must be an integer >= 5000")

    tools_cache_ttl_raw = server_raw.get("tools_list_cache_ttl", 300)
    if not isinstance(tools_cache_ttl_raw, int) or tools_cache_ttl_raw < 0:
        raise ConfigError("'tools_list_cache_ttl' must be an integer >= 0 (seconds; 0 disables client caching)")
    if tools_cache_ttl_raw > 86400:
        raise ConfigError("'tools_list_cache_ttl' must be <= 86400 (24 h)")

    # A number of calls per minute. Whatever was written here was taken as it
    # was, and text ("300") ended every tool call with a TypeError.
    rate_limit = server_raw.get("rate_limit", 300)
    if isinstance(rate_limit, str) and rate_limit.strip().isdigit():
        logger.warning("config: [server].rate_limit is written as text (\"%s\"); read as the number", rate_limit)
        rate_limit = int(rate_limit.strip())
    elif isinstance(rate_limit, float) and rate_limit == int(rate_limit):
        rate_limit = int(rate_limit)
    if isinstance(rate_limit, bool) or not isinstance(rate_limit, int):
        raise ConfigError("'rate_limit' must be a whole number of calls per minute (0 = no limit)")
    if rate_limit < 0:
        # v1.44 and before took any number and treated zero and less as "no limit"
        logger.warning("config: [server].rate_limit = %d is read as 0 (no limit)", rate_limit)
        rate_limit = 0

    health_interval_raw = server_raw.get("health_check_interval", 60)
    if (not isinstance(health_interval_raw, int) or isinstance(health_interval_raw, bool)
            or health_interval_raw < 0 or 0 < health_interval_raw < 10 or health_interval_raw > 86400):
        raise ConfigError("'health_check_interval' must be 0 (off) or an integer from 10 to 86400 (seconds)")
    health_timeout_raw = server_raw.get("health_check_timeout", 10)
    if (not isinstance(health_timeout_raw, int) or isinstance(health_timeout_raw, bool)
            or not 1 <= health_timeout_raw <= 120):
        raise ConfigError("'health_check_timeout' must be an integer from 1 to 120 (seconds)")

    usage_stats_raw = _bool_setting(server_raw, "usage_stats", True, "[server]")
    usage_retention_raw = server_raw.get("usage_retention_days", 30)
    if (not isinstance(usage_retention_raw, int) or isinstance(usage_retention_raw, bool)
            or not 1 <= usage_retention_raw <= 3650):
        raise ConfigError("'usage_retention_days' must be an integer from 1 to 3650 (days)")

    # A token that is written in the file and holds nothing after the
    # environment is filled in ("${MCP_AUTH_TOKEN}" with the variable empty,
    # or nothing but blanks) is no token; over HTTP it is refused below
    # (refuse_blank_auth_token). auth_token = "" is the way to write "none",
    # as for the other options of this section, and stays that.
    auth_token_raw = server_raw.get("auth_token")
    auth_token_blank = False
    if isinstance(auth_token_raw, str) and auth_token_raw:
        auth_token_raw = _resolve_env_vars(auth_token_raw)
        auth_token_blank = not auth_token_raw.strip()
    elif auth_token_raw:
        auth_token_raw = _resolve_env_vars(auth_token_raw)
    else:
        auth_token_raw = None

    server_config = ServerConfig(
        transport=transport,
        host=server_raw.get("host", "127.0.0.1"),
        port=port,
        log_level=log_level,
        log_file=log_file,
        auth_token=None if auth_token_blank else auth_token_raw,
        rate_limit=rate_limit,
        tools=tools_filter,
        disabled_tools=disabled_tools_filter,
        register_write_tools=register_write_tools_raw,
        tls_cert_file=tls_cert_file,
        tls_key_file=tls_key_file,
        public_url=public_url,
        cors_origins=cors_origins,
        allowed_import_dirs=allowed_import_dirs,
        allowed_hosts=allowed_hosts,
        allowed_origins=allowed_origins,
        additional_hosts=additional_hosts,
        trusted_proxies=trusted_proxies,
        compact_output=compact_output_raw,
        validate_get_params=validate_get_raw,
        schema_constraints=schema_constraints_raw,
        reject_unknown_arguments=reject_unknown_raw,
        require_auth=require_auth_raw,
        strip_write_params=strip_write_raw,
        response_max_chars=response_max_chars_raw,
        tools_list_cache_ttl=tools_cache_ttl_raw,
        health_check_interval=health_interval_raw,
        health_check_timeout=health_timeout_raw,
        usage_stats=usage_stats_raw,
        tasks_over_restart=_bool_setting(server_raw, "tasks_over_restart", True, "[server]"),
        allow_user_token=_bool_setting(server_raw, "allow_user_token", False, "[server]"),
        mask_secrets=_bool_setting(server_raw, "mask_secrets", False, "[server]"),
        audit_tool_calls=_audit_tool_calls_setting(server_raw.get("audit_tool_calls", "writes")),
        problem_min_severity=_min_severity_setting(
            server_raw.get("problem_min_severity", ""), "[server].problem_min_severity", allow_off=False),
        usage_retention_days=usage_retention_raw,
        report_logo=server_raw.get("report_logo"),
        report_company=server_raw.get("report_company", ""),
        report_subtitle=server_raw.get("report_subtitle", "IT Monitoring Service"),
        stdio_allow_raw_json=_bool_setting(server_raw, "stdio_allow_raw_json", False, "[server]"),
        timezone=_validate_timezone_setting(server_raw.get("timezone", ""), "[server].timezone"),
    )

    zabbix_raw = raw.get("zabbix", {})
    if not zabbix_raw:
        raise ConfigError(
            "No Zabbix servers configured. Add at least one [zabbix.<name>] section."
        )

    zabbix_servers: dict[str, ZabbixServerConfig] = {}
    skipped_servers: list[tuple[str, str]] = []
    for name, srv in zabbix_raw.items():
        # Per-server validation now logs a warning and SKIPS the bad
        # server instead of killing the whole MCP. A single broken
        # [zabbix.*] section (typo in URL, expired token env var,
        # malformed hostname) used to take down the entire service at
        # boot - reported by tester 2026-04-17 ("saved and restarted.
        # mcp dead :D"). Skipping isolates the failure: other Zabbix
        # servers still register, the broken one is reported on the
        # /servers admin page so the operator can fix it.
        try:
            zabbix_servers[name] = _parse_zabbix_server(name, srv)
        except ConfigError as exc:
            logger.warning(
                "Skipping Zabbix server '%s' because of config error: %s",
                name, exc,
            )
            skipped_servers.append((name, str(exc)))

    if not zabbix_servers and not skipped_servers:
        raise ConfigError(
            "No Zabbix servers configured. Add at least one [zabbix.<name>] section."
        )
    if not zabbix_servers and skipped_servers:
        raise ConfigError(
            "All configured Zabbix servers failed validation: "
            + "; ".join(f"{n}: {e}" for n, e in skipped_servers)
        )

    # Optional [admin.ai] block for the report-template AI assistant.
    # Missing section = feature disabled, no error.
    admin_raw = raw.get("admin", {}) or {}
    ai_raw = admin_raw.get("ai", {}) or {}
    admin_ai = AdminAIConfig(
        enabled=_bool_setting(ai_raw, "enabled", True, "[admin.ai]"),
        provider=str(ai_raw.get("provider", "") or "").strip().lower(),
        api_key=str(ai_raw.get("api_key", "") or "").strip(),
        model=str(ai_raw.get("model", "") or "").strip(),
        api_base=str(ai_raw.get("api_base", "") or "").strip(),
        max_tokens=_int_setting(ai_raw, "max_tokens", 16000, "[admin.ai]"),
        timeout=_int_setting(ai_raw, "timeout", 300, "[admin.ai]"),
    )

    # Optional [oauth] block for the embedded OAuth 2.1 AS. Missing
    # section = feature disabled (the legacy bearer-token path stays
    # active).  When enabled, [server].public_url MUST be set so the
    # issuer URL on metadata documents is reachable from remote
    # clients (Claude Desktop, ChatGPT custom apps).
    oauth_raw = raw.get("oauth", {}) or {}
    oauth_enabled = _bool_setting(oauth_raw, "enabled", False, "[oauth]")
    default_scopes_raw = _default_scopes_setting(oauth_raw, oauth_enabled)
    oauth_cfg = OAuthConfig(
        enabled=oauth_enabled,
        login_path=str(oauth_raw.get("login_path", "/oauth/login") or "/oauth/login"),
        dynamic_registration_enabled=_bool_setting(oauth_raw, "dynamic_registration_enabled", True, "[oauth]"),
        default_scopes=[str(s) for s in default_scopes_raw],
        auth_code_ttl_seconds=_int_setting(oauth_raw, "auth_code_ttl_seconds", 600, "[oauth]"),
        access_token_ttl_seconds=_int_setting(oauth_raw, "access_token_ttl_seconds", 3600, "[oauth]"),
        refresh_token_ttl_seconds=_int_setting(oauth_raw, "refresh_token_ttl_seconds", 30 * 24 * 3600, "[oauth]"),
        persist_refresh_tokens=_bool_setting(oauth_raw, "persist_refresh_tokens", True, "[oauth]"),
    )

    # ------------------------------------------------------------------
    # [reporting] / [reporting.email] - out-of-band report delivery (#68)
    # ------------------------------------------------------------------
    reporting_raw = raw.get("reporting", {}) or {}
    email_raw = reporting_raw.get("email", {}) or {}

    output_dir = str(reporting_raw.get("output_dir", "") or "")
    if output_dir:
        output_dir = _resolve_env_vars(output_dir)
        if not os.path.isabs(os.path.expanduser(output_dir)):
            raise ConfigError(
                "'[reporting].output_dir' must be an absolute path "
                f"(got {output_dir!r})"
            )

    allowed_recipients_raw = email_raw.get("allowed_recipients", []) or []
    if not isinstance(allowed_recipients_raw, list) or not all(
        isinstance(r, str) for r in allowed_recipients_raw
    ):
        raise ConfigError("'[reporting.email].allowed_recipients' must be a list of strings")

    email_enabled = _bool_setting(email_raw, "enabled", False, "[reporting.email]")
    email_cfg = ReportEmailConfig(
        enabled=email_enabled,
        smtp_host=str(email_raw.get("smtp_host", "") or ""),
        smtp_port=_int_setting(email_raw, "smtp_port", 587, "[reporting.email]"),
        smtp_user=str(email_raw.get("smtp_user", "") or ""),
        smtp_password=_resolve_env_vars(str(email_raw.get("smtp_password", "") or "")),
        from_address=str(email_raw.get("from_address", "") or ""),
        use_starttls=_bool_setting(email_raw, "use_starttls", True, "[reporting.email]"),
        use_ssl=_bool_setting(email_raw, "use_ssl", False, "[reporting.email]"),
        verify_tls=_bool_setting(email_raw, "verify_tls", True, "[reporting.email]"),
        timeout=_int_setting(email_raw, "timeout", 30, "[reporting.email]"),
        allowed_recipients=list(allowed_recipients_raw),
    )
    if email_enabled:
        if not email_cfg.smtp_host:
            raise ConfigError("'[reporting.email].smtp_host' is required when email is enabled")
        if not email_cfg.from_address:
            raise ConfigError("'[reporting.email].from_address' is required when email is enabled")
        if not email_cfg.allowed_recipients:
            raise ConfigError(
                "'[reporting.email].allowed_recipients' must list at least one address "
                "or pattern when email is enabled - without it an AI client could mail "
                "monitoring data anywhere. Use e.g. [\"ops@example.com\"] or [\"*@example.com\"]."
            )

    link_ttl_raw = reporting_raw.get("link_ttl", 3600)
    if not isinstance(link_ttl_raw, int) or not (60 <= link_ttl_raw <= 86400):
        raise ConfigError(
            "'[reporting].link_ttl' must be an integer between 60 and 86400 seconds"
        )
    link_max_raw = reporting_raw.get("link_max_reports", 20)
    if not isinstance(link_max_raw, int) or not (1 <= link_max_raw <= 500):
        raise ConfigError("'[reporting].link_max_reports' must be an integer between 1 and 500")

    download_urls_raw = reporting_raw.get("download_urls", True)
    if not isinstance(download_urls_raw, bool):
        raise ConfigError("'[reporting].download_urls' must be a boolean (true or false)")

    reporting_cfg = ReportingConfig(
        output_dir=output_dir,
        link_ttl=link_ttl_raw,
        link_max_reports=link_max_raw,
        download_urls=download_urls_raw,
        links_over_restart=_bool_setting(reporting_raw, "links_over_restart", True, "[reporting]"),
        email=email_cfg,
    )

    charts_raw = raw.get("charts", {}) or {}
    if not isinstance(charts_raw, dict):
        raise ConfigError("'[charts]' must be a table")
    chart_ttl_raw = charts_raw.get("link_ttl", 86400)
    if isinstance(chart_ttl_raw, bool) or not isinstance(chart_ttl_raw, int) \
            or not (chart_ttl_raw == 0 or 60 <= chart_ttl_raw <= 31536000):
        raise ConfigError(
            "'[charts].link_ttl' must be 0 (charts are kept) or an integer between 60 and "
            "31536000 seconds")
    chart_max_raw = charts_raw.get("max_charts", 200)
    if isinstance(chart_max_raw, bool) or not isinstance(chart_max_raw, int) or not (1 <= chart_max_raw <= 5000):
        raise ConfigError("'[charts].max_charts' must be an integer between 1 and 5000")
    chart_output_raw = str(charts_raw.get("default_output", "image") or "image").strip().lower()
    if chart_output_raw not in CHART_OUTPUTS:
        raise ConfigError("'[charts].default_output' must be \"image\" or \"url\"")
    charts_cfg = ChartsConfig(
        links=_bool_setting(charts_raw, "links", False, "[charts]"),
        link_ttl=chart_ttl_raw,
        max_charts=chart_max_raw,
        default_output=chart_output_raw,
    )

    # [limits]: every key optional; the list of options, their ranges and the
    # checks are in zabbix_mcp.limits. The values are put into the running
    # server at start and by the reload, not here: this loader also only
    # checks a file (--check-config, the portal before a save).
    limits_raw = raw.get("limits", {})
    if limits_raw is None:
        limits_raw = {}
    if not isinstance(limits_raw, dict):
        raise ConfigError("'[limits]' must be a table")
    limits_clean, limits_problems = validate_limits(limits_raw)
    if limits_problems:
        raise ConfigError(" ".join(limits_problems))

    config = AppConfig(
        server=server_config, zabbix_servers=zabbix_servers,
        admin_ai=admin_ai, oauth=oauth_cfg,
        skipped_zabbix_servers=dict(skipped_servers),
        reporting=reporting_cfg,
        charts=charts_cfg,
        telemetry=_telemetry_config(raw.get("telemetry")),
        limits=LimitsConfig(**limits_clean),
    )
    if transport != "stdio" and server_raw.get("auth_token") == "":
        # written out as "none": said as before, the endpoint is open unless
        # [tokens.*] or OAuth is configured
        import sys as _sys
        _message = (
            "[server].auth_token is set but empty. No token is required by it: unless "
            "[tokens.*] or OAuth is configured, the MCP endpoint accepts requests WITHOUT "
            "authentication."
        )
        logger.warning(_message)
        print(f"WARNING: {_message}", file=_sys.stderr)
    if auth_token_blank and _authenticates_without_auth_token(raw, oauth_cfg.enabled):
        if transport != "stdio":
            logger.warning(
                "[server].auth_token is set but empty (an empty environment variable?) and is "
                "ignored: clients authenticate with [tokens.*] or OAuth. Remove the auth_token "
                "line from config.toml.")
    elif auth_token_blank:
        # remembered for a start over HTTP that the command line asks for
        # (--transport) while the file says stdio: see refuse_blank_auth_token
        object.__setattr__(config, "_auth_token_blank", True)
        if transport != "stdio":
            refuse_blank_auth_token(config)
    return config
