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

"""Multi-token authentication for MCP clients.

Reads token definitions from config.toml [tokens.*] sections.
Each token has: name, token_hash, scopes, read_only, allowed_ips, expires_at.
"""

import contextvars
import re
import hashlib
import hmac
import logging
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from ipaddress import ip_address, ip_network
from collections.abc import Mapping
from typing import Any

from mcp.server.auth.provider import AccessToken

logger = logging.getLogger("zabbix_mcp.token_store")

# Context variable to hold the current token info during a request
current_token_info: contextvars.ContextVar[Any] = contextvars.ContextVar("current_token_info", default=None)
# Context variable to hold client IP for token IP allowlist checks
current_client_ip: contextvars.ContextVar[str | None] = contextvars.ContextVar("current_client_ip", default=None)
# Scheme + authority the current client actually reached us on ("https://mcp.example.com"),
# taken from the request Host (or X-Forwarded-Host/-Proto from a trusted proxy). Used to
# build report download links: the address the caller used is the only one it is known to
# be able to reach, whereas the local bind may be a loopback address behind a proxy.
# Never used for an authorization decision - the client controls Host, so a forged value
# can only mislead the client that sent it.
current_request_base: contextvars.ContextVar[str | None] = contextvars.ContextVar(
    "current_request_base", default=None)
# Zabbix API tokens the caller sent along with this request (header
# ``X-Zabbix-Token``), for servers with ``user_token`` switched on: the call
# then runs in Zabbix as that user instead of the shared ``api_token``.
# ``None`` = not an HTTP request of the MCP endpoint (stdio, the admin portal,
# background work), where the shared credential is the only one there is.
# A dict (possibly empty) = an MCP request; key ``"*"`` is a token sent
# without a server name.
current_zabbix_tokens: contextvars.ContextVar[dict[str, str] | None] = contextvars.ContextVar(
    "current_zabbix_tokens", default=None)
# True while a route looks at a token the endpoint has checked already: a
# refused one is counted once per request (TokenStore.rejected).
rejection_counted: contextvars.ContextVar[bool] = contextvars.ContextVar("rejection_counted", default=False)

ZABBIX_TOKEN_HEADER = "X-Zabbix-Token"
# What Zabbix issues is 64 hex characters; anything that could not be one is
# dropped here, so a header can never carry a line break or a second header
# into the request this server sends to Zabbix.
_ZABBIX_TOKEN_RE = re.compile(r"^[A-Za-z0-9._~+/-]{16,512}$")
_ZABBIX_SERVER_NAME_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")


def parse_zabbix_token_header(value: str | None) -> dict[str, str]:
    """``X-Zabbix-Token`` as a mapping of server name to token.

    Two forms: a bare token (key ``"*"``), or ``name=token`` pairs separated
    by commas for a caller that uses several Zabbix servers, so that a token
    is only ever sent to the server it belongs to. Malformed parts are
    dropped; the result may be empty.
    """
    tokens: dict[str, str] = {}
    if not value:
        return tokens
    for part in value.split(","):
        part = part.strip()
        if not part:
            continue
        name, sep, token = part.partition("=")
        if sep:
            name, token = name.strip(), token.strip()
            if not _ZABBIX_SERVER_NAME_RE.match(name):
                continue
        else:
            name, token = "*", part
        if _ZABBIX_TOKEN_RE.match(token):
            tokens[name] = token
    return tokens


#: what [telemetry] sends, and what a caller can be left out of one by one
TELEMETRY_SIGNALS = ("traces", "metrics", "logs")


def telemetry_switch(whose: str, table: Any, signal: str) -> bool:
    """``telemetry_<signal>`` of a token or an OAuth client: on unless switched off.

    A value that is no spelling of a switch leaves the caller out: somebody
    wrote it there to keep something from being sent.
    """
    from zabbix_mcp.config import parse_bool
    key = f"telemetry_{signal}"
    value = parse_bool(table.get(key), True)
    if value is None:
        logger.warning("%s has %s=%r in config, which is not true or false; treating as False",
                       whose, key, table.get(key))
        return False
    return value


#: attribute of a log record: True when it is about a caller whose
#: telemetry_logs is off although no request of that caller is being served
LOG_OWNER_OFF = "zmcp_log_owner_off"


def telemetry_includes(signal: str) -> bool:
    """Whether what is done for the caller of this request may be sent as
    *signal*. A caller without a token follows ``[telemetry]`` alone."""
    return getattr(current_token_info.get(), f"telemetry_{signal}", True) is not False


def check_token_authorization(
    server_name: str,
    *,
    tool_prefix: str = "",
    tool_prefixes: list[str] | tuple[str, ...] | None = None,
    is_write: bool = False,
) -> str | None:
    """Check current token's authorization for a server + tool + write operation.

    *tool_prefix* is the single-prefix form (legacy); *tool_prefixes* is a
    list of prefixes that must ALL be authorized - used by composite
    "view" tools (host_status_get etc.) that internally fan out to
    several Zabbix endpoints (host.get + problem.get + item.get + ...).
    Without the multi-prefix check a token scoped to only "host" could
    pull problems and items via the composite tool that it could not
    pull via problem_get / item_get directly.

    Returns an error message string if denied, or None if allowed.
    """
    token = current_token_info.get()
    if token is None:
        return None  # No token auth active (e.g. stdio mode)

    # Check allowed_servers
    if token.allowed_servers and "*" not in token.allowed_servers:
        if server_name not in token.allowed_servers:
            return f"Token '{token.name}' is not authorized for server '{server_name}'. Allowed: {', '.join(token.allowed_servers)}"

    # Check token-level read_only
    if is_write and token.read_only:
        return f"Token '{token.name}' is read-only. Write operations are not allowed."

    # Check scopes (if not wildcard)
    if token.scopes and "*" not in token.scopes:
        from zabbix_mcp.config import TOOL_GROUPS, _expand_tool_groups
        allowed_prefixes = set(_expand_tool_groups(token.scopes))

        # Multi-prefix form: every prefix the tool touches must be allowed.
        if tool_prefixes:
            missing = [p for p in tool_prefixes if p not in allowed_prefixes]
            if missing:
                return (
                    f"Token '{token.name}' scope does not include {missing!r} "
                    f"(this tool combines data from {sorted(set(tool_prefixes))!r}). "
                    f"Allowed scopes: {', '.join(token.scopes)}"
                )
        elif tool_prefix and tool_prefix not in allowed_prefixes:
            return f"Token '{token.name}' scope does not include '{tool_prefix}'. Allowed scopes: {', '.join(token.scopes)}"

    return None


def parse_expiry(value: str) -> datetime:
    """Parse a token's ``expires_at`` into an aware UTC datetime.

    The portal accepts ``YYYY-MM-DD``, ``YYYY-MM-DDTHH:MM:SS`` and the
    same with a trailing ``Z``, and stores the string as typed.
    ``datetime.fromisoformat`` only learned the ``Z`` suffix in Python
    3.11; on 3.10 it raised ValueError, which the runtime check used to
    log and then *ignore* - an expired token kept working. The suffix
    is normalised here so every supported interpreter parses the same
    strings, and a naive timestamp is read as UTC. Raises ValueError
    for anything else; callers treat that as "not valid", never as
    "no expiry".
    """
    text = value.strip()
    if text.endswith(("Z", "z")):
        text = text[:-1] + "+00:00"
    parsed = datetime.fromisoformat(text)
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed


@dataclass
class TokenInfo:
    """Parsed token definition from config."""

    id: str  # config key (e.g. "ci_pipeline")
    name: str  # display name
    token_hash: str  # "sha256:hexdigest"
    token_prefix: str = ""  # first 12 chars of hash for display
    scopes: list[str] = field(default_factory=lambda: ["*"])  # ["monitoring", "alerts"] or ["*"]
    read_only: bool = True
    allowed_ips: list[str] | None = None  # CIDR ranges
    allowed_servers: list[str] = field(default_factory=lambda: ["*"])  # ["production"] or ["*"] for all
    expires_at: str | None = None  # ISO 8601
    is_legacy: bool = False
    revoked: bool = False
    # Allow this token to call tools with raw_json=true, which strips the
    # [System: ...] prompt-injection mitigation preamble from responses.
    # Default off because the preamble is a defense-in-depth measure for
    # LLM clients - operators must explicitly opt a token in for use by
    # programmatic / non-LLM consumers (Python scripts, n8n workflows).
    allow_raw_json: bool = False
    # Reports (#109). report_generate reads with the token's own read rights and is
    # open to a read-only token unless an admin turns it off here; mailing the
    # report (to [reporting.email].allowed_recipients only) is a write that a
    # read-only token may do only when allowed here, without any other write.
    allow_report: bool = True
    allow_report_email: bool = False
    # GET /metrics (#127): what this server counted, with the names of all
    # tokens and OAuth clients in it. Only for a token an admin opts in.
    allow_metrics: bool = False
    # What [telemetry] sends of this token's calls, while it is switched on.
    telemetry_traces: bool = True
    telemetry_metrics: bool = True
    telemetry_logs: bool = True
    # When the portal created the token (ISO 8601, UTC); None for a token
    # written by hand. Shown on the token's page, nothing else reads it.
    created_at: str | None = None
    # The portal user who created the token or last gave it a new secret, so
    # that an admin can review the tokens of a user who leaves; None for a
    # token written by hand. Shown in the portal, nothing else reads it.
    created_by: str | None = None
    # Zone this token's caller lives in (issue #75): ``<field>_local``
    # renderings and zone-less date inputs use it. Wins over the Zabbix
    # entry's and ``[server]``'s ``timezone``. None = inherit.
    timezone: str | None = None
    # True when ``timezone`` was only reported by a browser at OAuth
    # consent, not written by an operator: it then ranks below the
    # Zabbix entry's and ``[server]``'s zone instead of above them.
    timezone_implicit: bool = False
    # What the token did: counted in memory and, over HTTP, kept over a
    # restart in state/token-activity.json (zabbix_mcp.token_activity).
    last_used_at: str | None = None
    last_used_ip: str | None = None
    use_count: int = 0
    # when the counting of use_count began (ISO 8601, UTC); None while 0
    use_count_since: str | None = None

    @property
    def is_expired(self) -> bool:
        """Whether this token's expires_at is in the past.

        Used by the admin portal token list to render an Expired
        badge instead of Active. Returns False when expires_at is
        unset or unparseable - the runtime auth check
        (is_authorized) is the canonical place we reject expired
        tokens; this is just a UX hint for the operator.
        """
        if not self.expires_at:
            return False
        try:
            return parse_expiry(self.expires_at) < datetime.now(timezone.utc)
        except (ValueError, TypeError):
            # Unparseable: the runtime check refuses such a token, so
            # "expired" is the honest badge.
            return True


class TokenStore:
    """In-memory token store loaded from config.

    Supports hot-reload: call load_from_config() to update tokens
    without restart.
    """

    def __init__(self) -> None:
        self._tokens: dict[str, TokenInfo] = {}  # hash -> TokenInfo
        self._by_id: dict[str, TokenInfo] = {}  # id -> TokenInfo
        #: called after the tokens were loaded again (server._Watch)
        self.on_loaded: Any = None
        #: called with the reason when a token is refused; None while nobody
        #: counts (zabbix_mcp.observability)
        self.on_rejected: Any = None
        # Last use over a restart (zabbix_mcp.token_activity). None: memory only.
        self._activity: Any = None
        #: token id -> entry of a token that is not loaded at the moment (read
        #: from the file, or gone at a reload): given back to a token with the
        #: same id and secret, forgotten after KEEP_UNKNOWN_SECONDS
        self._idle: dict[str, dict[str, Any]] = {}
        self._activity_dirty = False
        self._activity_stop = threading.Event()
        self._activity_thread: threading.Thread | None = None

    def rejected(self, reason: str) -> None:
        """A request came with a token that is refused, for the metrics."""
        if self.on_rejected is not None and not rejection_counted.get():
            self.on_rejected(reason)

    def load_from_config(self, tokens_config: dict[str, dict]) -> None:
        """Load/reload tokens from the [tokens.*] config sections.

        tokens_config is like:
        {
            "ci_pipeline": {"name": "CI", "token_hash": "sha256:abc...", ...},
            "claude": {"name": "Claude", "token_hash": "sha256:def...", ...},
        }

        Preserves runtime stats (use_count, last_used) for existing tokens.
        """
        new_tokens: dict[str, TokenInfo] = {}
        new_by_id: dict[str, TokenInfo] = {}

        # What is not a table is not a token. The callers used to build
        # {k: dict(v)} first, which raised on a stray `foo = "x"` under
        # [tokens] (or on tokens = "x") and left the store without any token:
        # at start the server then ran without authentication.
        if not isinstance(tokens_config, Mapping):
            logger.error("[tokens] is %s, not a table of tokens: no token is loaded from it",
                         type(tokens_config).__name__)
            tokens_config = {}

        for token_id, cfg in tokens_config.items():
            try:
                if not isinstance(cfg, Mapping):
                    logger.warning("[tokens].%s is %s, not a token table; skipping",
                                   token_id, type(cfg).__name__)
                    continue
                token_hash = cfg.get("token_hash", "")
                if not token_hash:
                    logger.warning("Token '%s' has no token_hash, skipping", token_id)
                    continue
                if not isinstance(token_hash, str):
                    # token_hash = 0x1234 / 1234 / true: one entry like that raised
                    # here and dropped every token - at start the server then ran
                    # without authentication, a reload kept a revoked token valid
                    logger.warning("Token '%s' has token_hash=%r, which is not a string; skipping",
                                   token_id, token_hash)
                    continue

                # Parse allowed_ips: accept string (newline/comma separated) or list
                raw_ips = cfg.get("allowed_ips")
                allowed_ips = None
                if raw_ips:
                    if isinstance(raw_ips, str):
                        allowed_ips = [
                            s.strip() for s in raw_ips.replace(",", "\n").split("\n")
                            if s.strip()
                        ]
                    elif isinstance(raw_ips, list):
                        allowed_ips = raw_ips

                hash_value = token_hash.split(":", 1)[1] if ":" in token_hash else token_hash
                # Last-4 suffix instead of first-12 prefix - reported
                # 2026-05-04 as a "this column is too wide" issue on
                # /tokens. Last 4 hex chars are still enough to tell
                # tokens apart at a glance, and the leading "..." flips
                # the visual cue so the eye reads the part that varies.
                token_prefix = "..." + hash_value[-4:]

                # allow_raw_json must be a real bool; reject string ``"true"`` /
                # ``"false"`` etc. that an operator might typo into config.toml.
                # bool("false") is True so a quiet bool() cast would silently
                # opt-in - default to False on anything that is not exactly
                # True or False, with a warning so the operator notices.
                raw_arj = cfg.get("allow_raw_json", False)
                if isinstance(raw_arj, bool):
                    allow_raw_json_val = raw_arj
                else:
                    logger.warning(
                        "Token '%s' has non-boolean allow_raw_json=%r in config; "
                        "treating as False (use plain `true` / `false`)",
                        token_id, raw_arj,
                    )
                    allow_raw_json_val = False

                def _strict_bool(key: str, default: bool) -> bool:
                    raw = cfg.get(key, default)
                    if isinstance(raw, bool):
                        return raw
                    logger.warning("Token '%s' has non-boolean %s=%r in config; treating as %s",
                                   token_id, key, raw, default)
                    return default
                allow_report_val = _strict_bool("allow_report", True)
                allow_report_email_val = _strict_bool("allow_report_email", False)
                allow_metrics_val = _strict_bool("allow_metrics", False)

                # read_only / is_active / is_legacy: a quoted "false" means false
                # (``not "false"`` kept a token the operator revoked by hand
                # working). Anything that is no spelling of a boolean takes the
                # closed side: read-only, revoked.
                from zabbix_mcp.config import parse_bool

                def _switch(key: str, default: bool, closed: bool) -> bool:
                    raw = cfg.get(key)
                    value = parse_bool(raw, default)
                    if value is None:
                        logger.warning("Token '%s' has %s=%r in config, which is not true or false; "
                                       "treating as %s", token_id, key, raw, closed)
                        return closed
                    return value
                read_only_val = _switch("read_only", True, True)
                is_active_val = _switch("is_active", True, False)
                is_legacy_val = _switch("is_legacy", False, False)

                # timezone: an unknown zone is ignored with a warning rather
                # than refusing the token - a typo here must not lock a
                # client out, it only falls back to the next level.
                tz_val: str | None = None
                raw_tz = cfg.get("timezone")
                if isinstance(raw_tz, str) and raw_tz.strip():
                    from zabbix_mcp.timezones import validate_timezone
                    try:
                        tz_val = validate_timezone(raw_tz)
                    except ValueError as e:
                        logger.warning("Token '%s': %s; ignoring its timezone", token_id, e)
                elif raw_tz not in (None, ""):
                    logger.warning("Token '%s' has non-string timezone=%r; ignoring", token_id, raw_tz)

                info = TokenInfo(
                    id=token_id,
                    name=cfg.get("name", token_id),
                    token_hash=token_hash,
                    token_prefix=token_prefix,
                    scopes=cfg.get("scopes", ["*"]),
                    read_only=read_only_val,
                    allowed_ips=allowed_ips,
                    allowed_servers=cfg.get("allowed_servers", ["*"]),
                    expires_at=cfg.get("expires_at"),
                    is_legacy=is_legacy_val,
                    revoked=not is_active_val,
                    allow_raw_json=allow_raw_json_val,
                    allow_report=allow_report_val,
                    allow_report_email=allow_report_email_val,
                    allow_metrics=allow_metrics_val,
                    **{f"telemetry_{signal}": telemetry_switch(f"Token '{token_id}'", cfg, signal)
                       for signal in TELEMETRY_SIGNALS},
                    created_at=(str(cfg.get("created_at")) if cfg.get("created_at") else None),
                    created_by=(str(cfg.get("created_by")) if cfg.get("created_by") else None),
                    timezone=tz_val,
                )

                # Preserve runtime stats from existing token
                existing = self._by_id.get(token_id)
                if existing is not None and existing.token_hash == token_hash:
                    info.last_used_at = existing.last_used_at
                    info.last_used_ip = existing.last_used_ip
                    info.use_count = existing.use_count
                    info.use_count_since = existing.use_count_since
                else:
                    self._give_back(info)

                new_tokens[token_hash] = info
                new_by_id[token_id] = info
            except Exception as exc:  # noqa: BLE001
                # One entry the loader does not get through (a value of a
                # type nobody thought of, a time zone the platform raises
                # OSError on) took every token with it: the callers logged
                # the exception and went on with an empty store, and at start
                # the endpoint was then served without authentication.
                logger.error("Token '%s' could not be loaded and is skipped: %s: %s",
                             token_id, type(exc).__name__, exc)

        if self._activity is not None:
            # A token that is gone from this load (deleted, or skipped for a
            # line that does not load) keeps its numbers for a while: they
            # are back when the same token is.
            for token_id, old in self._by_id.items():
                kept = new_by_id.get(token_id)
                if old.use_count and (kept is None or kept.token_hash != old.token_hash):
                    self._idle[token_id] = self._entry_of(old)
                    self._activity_dirty = True
        self._tokens = new_tokens
        self._by_id = new_by_id
        logger.info("Loaded %d tokens from config", len(new_tokens))
        if self.on_loaded is not None:
            self.on_loaded()

    def load_legacy_token(self, auth_token: str) -> None:
        """Import a legacy auth_token (raw value) as a token entry.

        Called during migration when [tokens] section doesn't exist yet.
        """
        hex_hash = hashlib.sha256(auth_token.encode()).hexdigest()
        token_hash = f"sha256:{hex_hash}"
        # Match the suffix-style display used by load_from_config -
        # legacy entries were the only place still showing the
        # leading-prefix pattern.
        prefix = "..." + hex_hash[-4:]
        info = TokenInfo(
            id="_legacy",
            name="Legacy Token",
            token_hash=token_hash,
            token_prefix=prefix,
            scopes=["*"],
            read_only=False,
            is_legacy=True,
        )
        existing = self._by_id.get("_legacy")
        if existing is not None and existing.token_hash == token_hash:
            info.last_used_at, info.last_used_ip = existing.last_used_at, existing.last_used_ip
            info.use_count, info.use_count_since = existing.use_count, existing.use_count_since
        else:
            self._give_back(info)
        self._tokens[token_hash] = info
        self._by_id["_legacy"] = info
        logger.info("Loaded legacy auth token")

    def verify(self, raw_token: str, client_ip: str | None = None) -> TokenInfo | None:
        """Verify a bearer token. Returns TokenInfo if valid, None if invalid.

        Checks:
        1. Hash matches a known token
        2. Token is not expired
        3. Client IP is in allowed_ips (if configured)

        Updates runtime stats on success.
        Uses constant-time comparison via hmac.compare_digest on hashes.
        """
        computed_hash = f"sha256:{hashlib.sha256(raw_token.encode()).hexdigest()}"

        # Look up by hash in dict (O(1) lookup, no timing leak on key presence)
        info = self._tokens.get(computed_hash)
        if info is None:
            self.rejected("invalid_token")
            return None

        # Constant-time comparison as an extra safety layer
        if not hmac.compare_digest(computed_hash, info.token_hash):
            return None

        # A refusal is written before the request belongs to the token, so the
        # log export cannot ask the request whose it is: the line carries the
        # token's own switch (telemetry_logs = false keeps it on this server).
        owner = {LOG_OWNER_OFF: info.telemetry_logs is False}

        # Check revoked
        if info.revoked:
            logger.warning("Token '%s' is revoked", info.id, extra=owner)
            self.rejected("revoked")
            return None

        # Check expiration
        if info.expires_at:
            try:
                expires = parse_expiry(info.expires_at)
            except (ValueError, TypeError):
                # Fail closed. An expiry the server cannot read is not
                # the same as no expiry - the operator set one.
                logger.warning("Token '%s' has an unreadable expires_at (%r); refusing it", info.id, info.expires_at, extra=owner)
                self.rejected("expired")
                return None
            if datetime.now(timezone.utc) > expires:
                logger.warning("Token '%s' has expired (at %s)", info.id, info.expires_at, extra=owner)
                self.rejected("expired")
                return None

        # Check allowed IPs. A token limited to addresses is refused when
        # the caller's address is unknown or is not an address: until v1.41
        # both cases skipped the check.
        if info.allowed_ips:
            try:
                addr = ip_address(client_ip) if client_ip else None
            except ValueError:
                addr = None
            if addr is None:
                logger.warning(
                    "Token '%s' rejected: it is limited to allowed_ips and the client address %r is not an IP address",
                    info.id, client_ip, extra=owner)
                self.rejected("ip_not_allowed")
                return None
            allowed = False
            for cidr in info.allowed_ips:
                try:
                    if addr in ip_network(cidr, strict=False):
                        allowed = True
                        break
                except ValueError:
                    logger.warning("Invalid CIDR in token '%s': %s", info.id, cidr, extra=owner)
            if not allowed:
                logger.warning(
                    "Token '%s' rejected: IP %s not in allowed_ips", info.id, client_ip, extra=owner)
                self.rejected("ip_not_allowed")
                return None

        # Update runtime stats
        info.use_count += 1
        info.last_used_at = datetime.now(timezone.utc).isoformat()
        if info.use_count_since is None:
            info.use_count_since = info.last_used_at
        if client_ip:
            info.last_used_ip = client_ip
        # written by the flush thread, never here: a request does not wait for the disk
        self._activity_dirty = True

        return info

    # -- last use over a restart ---------------------------------------------

    def keep_activity(self, activity_file: Any) -> None:
        """Keep last use, last address and the count of every token in
        *activity_file* (``token_activity.TokenActivityFile``) and take over
        what an earlier run of the server wrote there. Call it before the
        tokens are loaded, or after: both give the tokens their numbers."""
        self._activity = activity_file
        self._idle.update(activity_file.load())
        for info in list(self._by_id.values()):
            if not info.use_count:
                self._give_back(info)

    @staticmethod
    def _entry_of(info: TokenInfo) -> dict[str, Any]:
        from zabbix_mcp.token_activity import secret_mark
        return {"at": info.last_used_at, "ip": info.last_used_ip, "n": info.use_count,
                "since": info.use_count_since, "k": secret_mark(info.token_hash)}

    def _give_back(self, info: TokenInfo) -> None:
        """The numbers kept for the id of *info*, if they are of this very
        secret: a token that got a new secret, or another token created under
        the id of a deleted one, starts from nothing."""
        entry = self._idle.get(info.id)
        if entry is None:
            return
        from zabbix_mcp.token_activity import secret_mark
        if not hmac.compare_digest(str(entry.get("k", "")), secret_mark(info.token_hash)):
            return
        del self._idle[info.id]
        info.last_used_at = entry.get("at")
        info.last_used_ip = entry.get("ip")
        info.use_count = int(entry.get("n") or 0)
        info.use_count_since = entry.get("since")

    def activity_entries(self) -> dict[str, dict[str, Any]]:
        """What the file holds after the next write: every loaded token that
        was used, and for a while the tokens that are not loaded."""
        from zabbix_mcp.token_activity import KEEP_UNKNOWN_SECONDS, MAX_ENTRIES, parse_time
        oldest = datetime.now(timezone.utc).timestamp() - KEEP_UNKNOWN_SECONDS
        entries: dict[str, dict[str, Any]] = {}
        for token_id, entry in list(self._idle.items()):
            used = parse_time(entry.get("at"))
            if used is None or used.timestamp() < oldest:
                self._idle.pop(token_id, None)
            else:
                entries[token_id] = entry
        for info in list(self._by_id.values()):
            if info.use_count and info.last_used_at:
                entries[info.id] = self._entry_of(info)
            else:
                # the id belongs to a token that was never used: an older
                # entry under it is of another secret and is not shown again
                entries.pop(info.id, None)
        if len(entries) > MAX_ENTRIES:
            # the most recently used ones stay (ISO times of one zone sort as text)
            newest = sorted(entries, key=lambda token_id: str(entries[token_id].get("at")), reverse=True)
            entries = {token_id: entries[token_id] for token_id in newest[:MAX_ENTRIES]}
        return entries

    def flush_activity(self) -> None:
        """Write what changed since the last write. Never raises."""
        activity = self._activity
        if activity is None or not self._activity_dirty:
            return
        # cleared first: a request that comes during the write is written next time
        self._activity_dirty = False
        try:
            written = activity.write(self.activity_entries())
        except Exception:  # noqa: BLE001 - nothing about a token depends on this file
            logger.exception("Token activity: write failed")
            written = False
        if not written:
            self._activity_dirty = True

    def start_activity_flush(self, seconds: float | None = None) -> None:
        """Write the activity every *seconds* (default: the module's
        FLUSH_SECONDS) in a daemon thread, until ``stop_activity_flush``."""
        if self._activity is None or self._activity_thread is not None:
            return
        from zabbix_mcp.token_activity import FLUSH_SECONDS
        wait = FLUSH_SECONDS if seconds is None else seconds

        def _run() -> None:
            while not self._activity_stop.wait(wait):
                self.flush_activity()

        self._activity_thread = threading.Thread(target=_run, name="zabbix-mcp-token-activity", daemon=True)
        self._activity_thread.start()

    def stop_activity_flush(self) -> None:
        """End the thread and write what is left."""
        self._activity_stop.set()
        self.flush_activity()

    def list_tokens(self) -> list[TokenInfo]:
        """Return all tokens (for admin UI)."""
        return list(self._by_id.values())

    def get_token(self, token_id: str) -> TokenInfo | None:
        """Get a token by its config ID."""
        return self._by_id.get(token_id)

    @property
    def token_count(self) -> int:
        """Number of active tokens."""
        return len(self._by_id)

    @staticmethod
    def generate_token() -> tuple[str, str]:
        """Generate a new token. Returns (raw_token, hash_string).

        Format: zmcp_ + 64 hex chars (32 bytes)
        Hash: sha256:<hexdigest>

        The raw token is shown once to the user. Only the hash is stored.
        """
        import secrets

        raw = "zmcp_" + secrets.token_hex(32)
        hash_str = f"sha256:{hashlib.sha256(raw.encode()).hexdigest()}"
        return raw, hash_str


class MultiTokenVerifier:
    """MCP auth verifier using TokenStore.

    Replaces the old single-token _BearerTokenVerifier.
    Implements the same interface: async verify_token(token) -> AccessToken | None
    """

    def __init__(self, token_store: TokenStore) -> None:
        self._store = token_store

    async def verify_token(self, token: str) -> AccessToken | None:
        """Verify a bearer token for MCP authentication.

        Returns AccessToken with scopes from the token definition.
        """
        # Read client IP from context (set by ASGI middleware)
        client_ip = current_client_ip.get()
        info = self._store.verify(token, client_ip=client_ip)
        if info is None:
            return None
        # Store token info in context for server restriction checks in tool handlers
        current_token_info.set(info)
        return AccessToken(
            token=token,
            client_id=info.name,
            scopes=info.scopes,
            expires_at=int(time.time()) + 86400,
        )
