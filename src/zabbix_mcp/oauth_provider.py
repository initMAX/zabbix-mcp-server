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

"""OAuth 2.1 Authorization Server provider for the MCP server.

Implements the ``OAuthAuthorizationServerProvider`` protocol from the
MCP framework so that ChatGPT custom apps, Claude Desktop remote
connectors, and any other MCP 2025-11-25 compliant client can finish
their handshake against this server without operators having to bolt
on a separate IdP.

Architecture:

* The MCP server itself is the resource server (RS), the authorization
  server (AS), and the user identity backend, all in one process.
  Tokens are opaque (random hex), held in memory; since AS == RS,
  there is no need for JWT signing or JWKS to bridge a trust boundary.
* User authentication reuses the admin-portal users (scrypt hashes
  in ``/etc/zabbix-mcp/config.toml``).  Operators do not maintain a
  second identity store.
* Dynamic client registration (RFC 7591) is enabled by default;
  registered clients persist in ``[oauth_clients.<client_id>]``
  config sections so they survive a server restart.  Authorization
  codes (10-min TTL) and refresh tokens are in-memory only.
* The ``aud`` (resource indicator, RFC 8707) on every issued access
  token is bound to the canonical MCP URL declared via
  ``[server].public_url`` -- a token issued for one MCP deployment
  cannot be replayed against another.
* The legacy single-token / multi-token bearer mode keeps working:
  ``load_access_token`` first tries the OAuth-issued token cache and
  falls back to the existing ``TokenStore`` so a token configured as
  ``[tokens.<id>]`` can be used as a Bearer credential alongside
  OAuth tokens.

What it does NOT do (deferred):

* No JWT issuance / JWKS endpoint -- not required while AS == RS.
  If we later split the AS off the MCP host, swap opaque tokens for
  RS256 JWTs and add a ``/oauth/jwks.json`` route.
* No token introspection (RFC 7662) -- ``load_access_token`` is the
  in-process equivalent; clients never call introspection because the
  RS is local.
* No PAR (RFC 9126) -- not required by the MCP 2025-11-25 spec; can
  be added later if a client needs it.
"""

from __future__ import annotations

import contextlib
import hashlib
import logging
import secrets
import threading
import time
from collections import Counter, OrderedDict, deque
from typing import Any
import asyncio

from mcp.server.auth.provider import (
    AuthorizeError,
    RegistrationError,
    AccessToken,
    AuthorizationCode,
    AuthorizationParams,
    RefreshToken,
    TokenError,
    construct_redirect_uri,
)
from mcp.shared.auth import OAuthClientInformationFull, OAuthToken

logger = logging.getLogger("zabbix_mcp.oauth")

# ---------------------------------------------------------------------------
# Portal roles that may write through OAuth-issued tokens. ``viewer`` is
# documented as read-only everywhere (SECURITY.md, docs/OAUTH.md, the
# consent screen) and the scope cap already keeps it to ``monitoring``
# and ``extensions`` - but ``monitoring`` contains host / item / trigger
# create-update-delete, so the cap alone never made a viewer read-only.
# The role travels on the token and sets ``TokenInfo.read_only`` at
# every request; anything that is not a known writing role is read-only
# (an unknown or missing role fails closed).
_WRITE_ROLES = frozenset({"admin", "operator"})


def _read_only_for_role(role: str | None) -> bool:
    # The exact name, as the portal and the scope cap compare it: "Operator"
    # or "ADMIN" is a viewer there, so it is read-only here too.
    return role not in _WRITE_ROLES


def _timezone_or_none(name: Any) -> str | None:
    """The zone an OAuth token carries (issue #75), or None.

    The portal user's zone (or the one the browser reported at consent)
    rides on the authorization code, the access token and the refresh
    token next to ``_role``. Anything that is not a known zone resolves
    to None so a stale or hand-edited value can never break a call -
    the server then falls back to the Zabbix entry's and ``[server]``'s
    zone the way a ``[tokens.X]`` entry without ``timezone`` does.
    """
    text = str(name or "").strip()
    if not text:
        return None
    from zabbix_mcp.timezones import validate_timezone
    try:
        return validate_timezone(text)
    except ValueError:
        return None


# Lifetime defaults (operator-overridable via [oauth] in config.toml)
# ---------------------------------------------------------------------------

# Authorization codes are short-lived per OAuth 2.1 §4.1.3.
_AUTH_CODE_TTL_SECONDS = 600  # 10 minutes

# Default access-token lifetime (1 hour). Refresh-token rotation gives
# clients a way to extend without forcing the operator to log in again.
_ACCESS_TOKEN_TTL_SECONDS = 3600

# Refresh tokens last 30 days. Each use rotates to a new refresh token
# (per OAuth 2.1 public-client requirements).
_REFRESH_TOKEN_TTL_SECONDS = 30 * 24 * 3600

# Bound the in-memory tables so a misbehaving / abusive client cannot
# drive the server out of memory by churning codes or refresh tokens.
_MAX_LIVE_CODES = 10_000
_MAX_LIVE_REFRESH_TOKENS = 50_000
_MAX_LIVE_ACCESS_TOKENS = 50_000
# Token pairs one portal user may hold at a time. Every sign-in adds a pair
# and nothing took the earlier ones away, so one user who repeated the
# sign-in filled the tables above and pushed out the tokens of everybody
# else. A user with five MCP clients who signs in on each of them every day
# holds 150 pairs after the 30 days a refresh token lives. The limit is far
# above that, for the setup where one portal account is shared by every
# desktop of a mass rollout: 20,000 of them hold a pair each. Above it the
# user's own oldest pair goes; no single user can fill the tables.
_MAX_PAIRS_PER_SUBJECT = 20_000
# The shortest lifetime a code or a token may be configured with (seconds).
_MIN_TTL_SECONDS = 60


def _new_secret(num_bytes: int = 32) -> str:
    """Cryptographically secure URL-safe token, suitable for codes / tokens."""
    return secrets.token_urlsafe(num_bytes)



# What an unauthenticated registration may store (RFC 7591 needs no login).
_MAX_DYNAMIC_CLIENTS = 200
_MAX_CLIENT_NAME = 100
_MAX_REDIRECT_URIS = 10
_MAX_REDIRECT_URI_LENGTH = 2000
# every scope name there is (5 groups and their tool prefixes) is 89 names in
# under 1,000 characters; "*" is one
_MAX_SCOPE_LENGTH = 2000
_MAX_SCOPE_NAMES = 100
# The whole registration as it is stored. The fields above come to some
# 22,000 characters at their limits; the rest (contacts, jwks, the optional
# URIs, software_id) had no limit but the 4 MiB body, and 200 clients of that
# size stayed in memory and in config.toml.
_MAX_CLIENT_METADATA = 32 * 1024

# What one /authorize request may park until the login is finished. The request
# needs no login either, and its state and resource are kept as sent: the SDK
# passes them on whole, up to the body limit of the port.
_MAX_STATE_LENGTH = 4096
_MAX_RESOURCE_LENGTH = 2000
_MAX_CODE_CHALLENGE_LENGTH = 128      # RFC 7636 4.2: 43 to 128 characters
# Logins in flight of one client: half of the whole table (_MAX_LIVE_CODES).
# It was 40, which a flood of /authorize for one client id reached at once,
# and which one client id shared by every desktop of a rollout reaches on a
# Monday morning. Which request leaves when a client is at the limit is
# decided in ``_pending_victim``; the limit on the whole table takes from the
# client that holds the most, so one client's requests still cannot push out
# another's.
_MAX_PENDING_PER_CLIENT = 5_000
# Registrations one source address may make in an hour: as many as the table
# holds in all (_MAX_DYNAMIC_CLIENTS). A client registers once per
# installation; behind one address (a company proxy, the service of a hosted
# assistant) a whole team may set theirs up in the same hour. It bounds how
# often one address makes the server rewrite config.toml.
_MAX_REGISTRATIONS_PER_SOURCE = 200
_REGISTRATION_WINDOW_SECONDS = 3600
# Source addresses whose registrations are remembered before the ones that
# made none within the window are forgotten.
_MAX_REGISTRATION_SOURCES = 1_000
# Entries of the address list of one client (the portal form and the check at
# every request). A list is a handful of offices and proxies in practice.
_MAX_ALLOWED_IPS = 1_000


def _source_key(address: Any) -> str:
    """The party behind a source address, for sharing a table fairly: the
    address itself, or the /64 of an IPv6 address (one host has all of it).
    An unknown address is "", one party for all of them."""
    text = str(address or "").strip()
    if ":" in text:
        try:
            from ipaddress import IPv6Address, IPv6Network
            parsed = IPv6Address(text.split("%", 1)[0])
            if parsed.ipv4_mapped is not None:
                # an IPv4 client as a dual-stack listener or a proxy reports it
                # (::ffff:a.b.c.d): all of them shared the one key ::/64
                return str(parsed.ipv4_mapped)
            return str(IPv6Network((int(parsed) >> 64 << 64, 64)))
        except ValueError:
            return text
    return text


def _scopes_within(scopes: Any, client_scope: str | None) -> bool:
    """Whether a grant of *scopes* fits what a client registered with
    *client_scope* may be given. No registered scope, or ``*`` in it, is
    everything; a grant of nothing or of ``*`` is everything asked for. The
    names are compared as they are, as /authorize compares them."""
    allowed = set((client_scope or "").split())
    if not allowed or "*" in allowed:
        return True
    names = list(scopes or [])
    return bool(names) and all(name in allowed for name in names)


class _PendingAuthorization:
    """Holds an /authorize request that is awaiting user login + consent.

    The framework's authorize handler hands us validated AuthorizationParams
    and the resolved client; we stash them keyed by an opaque ``request_id``
    and return a redirect to our login page that carries that request_id.

    Lifecycle states (tracked via ``authenticated_subject``):

    - **Fresh** -- created by ``authorize()``; ``authenticated_subject`` is
      ``None``. The user-agent has been redirected to ``/oauth/login``.
    - **Authenticated, awaiting consent** -- the operator typed valid
      credentials; ``authenticated_subject`` is set to their username.
      The browser is on the consent screen which lists the scopes / tools
      the client is asking for.
    - **Completed** -- ``complete_pending`` consumed the entry, minted an
      authorization code, and 302'd the browser back to the client.

    The two-step (login -> consent) shape is what users expect from
    OAuth: at no point does the operator hand the keys over without
    seeing what the third-party client will be allowed to do.
    """

    __slots__ = (
        "client", "params", "expires_at", "authenticated_subject", "authenticated_role",
        "authenticated_timezone", "browser_timezone", "consent_nonce_hash",
        "authenticated_pwfp", "consent_form_hash", "foreign_consent_noted", "source",
    )

    def __init__(self, client: OAuthClientInformationFull, params: AuthorizationParams, ttl_seconds: int = _AUTH_CODE_TTL_SECONDS) -> None:
        self.client = client
        self.params = params
        self.expires_at = time.time() + ttl_seconds
        self.authenticated_subject: str | None = None
        # sha256 of the cookie the browser that logged in was given; the consent
        # step is accepted from that browser only
        self.consent_nonce_hash: str | None = None
        # sha256 of the value in a hidden field of the consent page: the consent
        # is accepted from that page only. The cookie alone also comes with a
        # form posted by a page of a sibling host (same site).
        self.consent_form_hash: str | None = None
        # a consent that came without that value is written to the audit log once
        self.foreign_consent_noted: bool = False
        # who sent the /authorize request (see _source_key); "" when unknown
        self.source: str = ""
        # Role of the operator who logged in (admin/operator/viewer);
        # caps which scopes this consent step can grant.
        self.authenticated_role: str | None = None
        # Fingerprint of the password hash the login was verified against. It goes
        # onto the code and the tokens, so a password changed after the login ends
        # what came of it, wherever in the flow the change falls.
        self.authenticated_pwfp: str | None = None
        # Zone of the operator who logged in (issue #75): the portal
        # user's explicit ``timezone`` and, separately, the one their
        # browser reported on the login form. Resolved at consent.
        self.authenticated_timezone: str | None = None
        self.browser_timezone: str | None = None


def _token_digest(key: Any) -> str:
    """The name of a refresh token in the file: the SHA-256 of the token. A
    token that came back from the file is keyed by its digest as ``bytes``
    until its client presents it, so the digest is at hand already."""
    if isinstance(key, bytes):
        return key.hex()
    return hashlib.sha256(str(key).encode("utf-8")).hexdigest()


class _Reported(OrderedDict):
    """A table that tells of every entry put in and taken out.

    The refresh tokens are changed in many places (rotation, revocation, a
    removed client, a narrowed scope, a deleted user, the limits). Reporting
    from the table itself means none of them can be missed, now or later:
    a removal that did not reach the file would bring a revoked token back
    at the next restart.
    """

    _MISSING = object()

    def __init__(self, on_set: Any, on_delete: Any) -> None:
        super().__init__()
        self._on_set = on_set
        self._on_delete = on_delete
        #: while True nothing is reported (entries read from the file itself)
        self.quiet = False

    def __setitem__(self, key: Any, value: Any) -> None:
        OrderedDict.__setitem__(self, key, value)
        if not self.quiet:
            self._on_set(key, value)

    def __delitem__(self, key: Any) -> None:
        OrderedDict.__delitem__(self, key)
        if not self.quiet:
            self._on_delete(key)

    def pop(self, key: Any, default: Any = _MISSING) -> Any:
        if key not in self:
            if default is self._MISSING:
                raise KeyError(key)
            return default
        value = OrderedDict.__getitem__(self, key)
        self.__delitem__(key)
        return value

    def popitem(self, last: bool = True) -> tuple[Any, Any]:
        if not self:
            raise KeyError("the table is empty")
        key = next(reversed(self)) if last else next(iter(self))
        return key, self.pop(key)

    def clear(self) -> None:
        for key in list(self):
            self.__delitem__(key)

    def setdefault(self, key: Any, default: Any = None) -> Any:
        if key not in self:
            self[key] = default
        return OrderedDict.__getitem__(self, key)

    def update(self, *args: Any, **kwargs: Any) -> None:
        for key, value in dict(*args, **kwargs).items():
            self[key] = value


class ZmcpOAuthProvider:
    """OAuth 2.1 AS+RS for the Zabbix MCP server.

    Methods on this class are awaited by the MCP framework's auth
    handlers in ``mcp.server.auth.handlers.*`` -- they implement the
    ``OAuthAuthorizationServerProvider`` Protocol.

    Args:
        public_url: Canonical https URL the MCP server is reachable on
            (e.g. ``https://mcp.example.com``).  Used as the issuer for
            metadata documents and as the ``aud`` value on every issued
            token.
        token_store: Existing legacy bearer-token store.  We never write
            to it; we use it as a fallback in ``load_access_token`` so
            clients that already authenticate with a static
            ``[tokens.<id>]`` bearer keep working when OAuth is enabled.
        login_path: Path on the same host the AS will redirect users to
            for credential entry, e.g. ``"/oauth/login"``.  The login
            view receives ``?request_id=...`` and is responsible for
            calling ``complete_pending`` once the user authenticates.
        registered_clients_loader: Callable returning a dict mapping
            ``client_id -> OAuthClientInformationFull``.  Called once at
            startup; subsequent ``register_client`` calls are persisted
            via ``register_client_persister``.
        register_client_persister: Callable that writes a newly
            registered client back to disk (config.toml).  Receives the
            full client information.
        register_client_remover: Callable that takes ``[oauth_clients.<id>]``
            out of config.toml again.  Receives the client id.  Without it
            no registration is ever given up for a new one.
        client_in_use_recorder: Callable that takes the mark "nobody has
            signed in on this client yet" off ``[oauth_clients.<id>]``.
            Receives the client id.
        registration_scope_ceiling: ``[oauth].default_scopes`` - the most a
            client that registers itself may have. A list with ``*`` in
            it, or none, is no ceiling. It also holds for the clients that
            registered themselves before it was narrowed (_hold_to_ceiling).
        refresh_token_file: A ``RefreshTokenFile`` the refresh tokens are
            kept in over a restart, as digests (``[oauth]
            persist_refresh_tokens``). None: they live in memory only.
    """

    def __init__(
        self,
        *,
        public_url: str,
        token_store: Any,
        login_path: str = "/oauth/login",
        registered_clients_loader: Any = None,
        register_client_persister: Any = None,
        register_client_remover: Any = None,
        client_in_use_recorder: Any = None,
        auth_code_ttl_seconds: int = _AUTH_CODE_TTL_SECONDS,
        access_token_ttl_seconds: int = _ACCESS_TOKEN_TTL_SECONDS,
        refresh_token_ttl_seconds: int = _REFRESH_TOKEN_TTL_SECONDS,
        subject_check: Any = None,
        subject_fingerprint: Any = None,
        registration_scope_ceiling: Any = None,
        refresh_token_file: Any = None,
    ) -> None:
        self._refresh_file = refresh_token_file
        self._public_url = public_url.rstrip("/")
        # (subject, role) -> whether that portal user still exists with that role. A
        # token of a user deleted or given another role stops working at once.
        self._subject_check = subject_check
        # subject -> fingerprint of the user's password now: stored on every token, so a
        # password changed since (by an admin, after a compromise) ends the user's tokens
        self._subject_fingerprint = subject_fingerprint
        self._token_store = token_store
        self._login_path = login_path
        self._persist_client = register_client_persister
        self._remove_persisted_client = register_client_remover
        self._record_client_in_use = client_in_use_recorder
        # The portal and a configuration reload run on their own threads. Removing
        # a client (or narrowing its scope) and minting for it are done under this
        # lock, so no token can be put in after the removal took its tokens out.
        self._lock = threading.RLock()
        #: why the last reload_clients changed nothing, or None
        self.reload_problem: str | None = None
        # blank entries are no scope: [""] must not become a ceiling of "",
        # which /authorize would read as "everything"
        # lower case: scope names are lower case everywhere they are compared
        ceiling = list(dict.fromkeys(
            str(s).strip().lower() for s in (registration_scope_ceiling or []) if str(s).strip()))
        self._registration_scope_ceiling = ceiling if ceiling and "*" not in ceiling else None
        self._auth_code_ttl = max(_MIN_TTL_SECONDS, int(auth_code_ttl_seconds))
        self._access_token_ttl = max(_MIN_TTL_SECONDS, int(access_token_ttl_seconds))
        self._refresh_token_ttl = max(self._access_token_ttl, int(refresh_token_ttl_seconds))

        self._clients_loader = registered_clients_loader
        # client_id -> OAuthClientInformationFull
        self._clients: dict[str, OAuthClientInformationFull] = {}
        #: the ids that came from config.toml at the last load (see reload_clients)
        self._file_client_ids: set[str] = set()
        # Clients that registered themselves and that nobody has signed in on
        # yet: client_id -> (source of the registration, when). Only these are
        # given up when the table is full (see _unused_registration_victim).
        self._never_authorized: dict[str, tuple[str, float]] = {}
        #: clients somebody signed in on since this process started
        self._authorized: set[str] = set()
        # source -> times of its registrations within the last hour
        self._registration_times: dict[str, deque[float]] = {}
        if registered_clients_loader is not None:
            try:
                self._clients = dict(registered_clients_loader() or {})
                self._file_client_ids = set(self._clients)
            except Exception as exc:  # pragma: no cover
                logger.exception("Could not load persisted OAuth clients: %s", exc)
        self._note_never_authorized()

        # request_id -> _PendingAuthorization (login-in-flight)
        self._pending: OrderedDict[str, _PendingAuthorization] = OrderedDict()

        # code -> AuthorizationCode (one-shot, 10-min TTL)
        self._codes: OrderedDict[str, AuthorizationCode] = OrderedDict()

        # token -> AccessToken (with subject metadata)
        self._access_tokens: OrderedDict[str, AccessToken] = OrderedDict()

        # refresh -> RefreshToken. With a file, a table that reports its
        # changes to it; a token read from the file is keyed by its digest
        # (bytes, which no presented token can equal) until it is presented.
        self._refresh_tokens: OrderedDict[Any, RefreshToken] = (
            _Reported(self._refresh_kept, self._refresh_gone) if refresh_token_file is not None
            else OrderedDict())

        # access_token -> refresh_token (so revoke cascades)
        self._access_to_refresh: dict[str, str] = {}
        # Refresh-token chain bookkeeping for reuse detection (RFC 6819
        # §5.2.2.3).  Each (client_id, subject) login starts a chain;
        # rotating the refresh token via /token bumps it forward.  When
        # an *already-rotated* refresh token is presented, that means
        # the legitimate client and the attacker each hold a copy and
        # one of them is replaying - the safest response is to revoke
        # the entire chain (every access + refresh under that family)
        # and force the operator to re-authorize.
        # consumed_refresh_token -> family_id
        self._consumed_refresh_tokens: OrderedDict[Any, str] = (
            _Reported(self._consumed_kept, self._consumed_gone) if refresh_token_file is not None
            else OrderedDict())
        # active_refresh_token -> family_id
        self._active_refresh_family: dict[str, str] = {}
        # live access_token -> family_id
        self._access_family: dict[str, str] = {}
        # family_id -> set of token strings (access + refresh) we should
        # nuke when reuse is detected.
        self._family_tokens: dict[str, set[str]] = {}
        #: clients already named in the log as cut down to the ceiling
        self._ceiling_noted: set[str] = set()
        #: refresh tokens taken over from the file at this start
        self.restored_refresh_tokens = 0
        self._restore_refresh_tokens()
        self._hold_to_ceiling()

    # ------------------------------------------------------------------
    # Refresh tokens kept over a restart (issue #132)
    # ------------------------------------------------------------------

    def _restore_refresh_tokens(self) -> None:
        """Take the refresh tokens of the file in, as far as they still hold:
        of a client that is registered, not expired. Who the token belongs to
        and with which password is checked when it is presented, as for a
        token that never left the memory."""
        store = getattr(self, "_refresh_file", None)
        if store is None:
            return
        active, used = store.load()
        now = int(time.time())
        tokens, consumed = self._refresh_tokens, self._consumed_refresh_tokens
        tokens.quiet = consumed.quiet = True
        try:
            for digest, family in list(used.items())[-_MAX_LIVE_REFRESH_TOKENS:]:
                consumed[bytes.fromhex(digest)] = family
            for digest, record in active.items():
                expires = record.get("e")
                if record["c"] not in self._clients or (expires and expires < now):
                    continue
                if len(tokens) >= _MAX_LIVE_REFRESH_TOKENS:
                    break
                key = bytes.fromhex(digest)
                tokens[key] = self._refresh_from_record("", record)
                family = record.get("f")
                if family:
                    self._active_refresh_family[key] = family
                    self._family_tokens.setdefault(family, set()).add(key)
        finally:
            tokens.quiet = consumed.quiet = False
        self.restored_refresh_tokens = len(tokens)
        # what was left out above leaves the file too, and a journal becomes short again
        store.replace(
            {_token_digest(key): self._record_of(key, token) for key, token in tokens.items()},
            OrderedDict((_token_digest(key), family) for key, family in consumed.items()))
        if tokens:
            logger.info("OAuth: %d sign-in(s) kept over the restart (%s); each client gets a new "
                        "access token with its refresh token.", len(tokens), store.path)

    @staticmethod
    def _refresh_from_record(token: str, record: dict[str, Any]) -> RefreshToken:
        refresh = RefreshToken(token=token, client_id=record["c"], scopes=list(record["s"]),
                               expires_at=record.get("e"))
        object.__setattr__(refresh, "_subject", record.get("u") or "anonymous")
        object.__setattr__(refresh, "_role", record.get("r") or "")
        object.__setattr__(refresh, "_pwfp", record.get("p"))
        object.__setattr__(refresh, "_timezone", _timezone_or_none(record.get("z")))
        object.__setattr__(refresh, "_timezone_implicit", bool(record.get("zi")))
        object.__setattr__(refresh, "_resource", record.get("a") or None)
        return refresh

    def _record_of(self, key: Any, refresh: RefreshToken) -> dict[str, Any]:
        """What the file keeps of a refresh token: all a refresh checks, and
        nothing that is a credential."""
        return {
            "c": str(refresh.client_id or ""),
            "s": [str(s) for s in (refresh.scopes or [])],
            "e": int(refresh.expires_at) if refresh.expires_at else None,
            "u": str(getattr(refresh, "_subject", "") or ""),
            "r": str(getattr(refresh, "_role", "") or ""),
            "p": getattr(refresh, "_pwfp", None),
            "z": getattr(refresh, "_timezone", None),
            "zi": bool(getattr(refresh, "_timezone_implicit", False)),
            "a": getattr(refresh, "_resource", None),
            "f": self._active_refresh_family.get(key),
        }

    def _refresh_kept(self, key: Any, refresh: RefreshToken) -> None:
        self._refresh_file.added(_token_digest(key), self._record_of(key, refresh))

    def _refresh_gone(self, key: Any) -> None:
        self._refresh_file.dropped(_token_digest(key))

    def _consumed_kept(self, key: Any, family: Any) -> None:
        self._refresh_file.used(_token_digest(key), family)

    def _consumed_gone(self, key: Any) -> None:
        self._refresh_file.forgotten(_token_digest(key))

    def _file_batch(self) -> Any:
        """Changes of the refresh tokens made inside reach the file together."""
        store = getattr(self, "_refresh_file", None)
        return store.batch() if store is not None else contextlib.nullcontext()

    def _present_restored(self, refresh_token: str) -> None:
        """A refresh token of before the restart is presented: put it under
        its own name, as if it had never left the memory. Until now only its
        digest was known."""
        if getattr(self, "_refresh_file", None) is None or not isinstance(refresh_token, str):
            return
        key = hashlib.sha256(refresh_token.encode("utf-8")).digest()
        with self._lock:
            tokens = self._refresh_tokens
            kept = tokens.get(key)
            if kept is None:
                return
            refresh = self._refresh_from_record(refresh_token, self._record_of(key, kept))
            tokens.quiet = True         # the file knows this token already
            try:
                del tokens[key]
                tokens[refresh_token] = refresh
            finally:
                tokens.quiet = False
            family = self._active_refresh_family.pop(key, None)
            if family is not None:
                self._active_refresh_family[refresh_token] = family
                members = self._family_tokens.get(family)
                if members is not None:
                    members.discard(key)
                    members.add(refresh_token)

    def _consumed_family(self, refresh_token: str) -> tuple[bool, str | None]:
        """(was used before, its family) of a presented refresh token, also
        for one that was used before the restart."""
        consumed = self._consumed_refresh_tokens
        if refresh_token in consumed:
            return True, consumed.get(refresh_token)
        if getattr(self, "_refresh_file", None) is not None and isinstance(refresh_token, str):
            key = hashlib.sha256(refresh_token.encode("utf-8")).digest()
            if key in consumed:
                return True, consumed.get(key)
        return False, None

    # ------------------------------------------------------------------
    # Pending authorization plumbing (called from our /oauth/login view)
    # ------------------------------------------------------------------

    def stash_pending(self, request_id: str, pending: _PendingAuthorization) -> None:
        """Cache an in-flight /authorize -- caller is the framework's authorize handler."""
        # An entry used to leave only when its own request_id was looked up or when
        # the table was full, so abandoned requests stayed for good and a burst of
        # them pushed out the logins in flight. Expired ones go first; then a client
        # at its limit gives up one of its own requests, and a full table takes one
        # from the client that holds the most (never from one that holds fewer).
        with self._lock:
            now = time.time()
            client_id = pending.client.client_id
            own: list[str] = []
            for key, entry in list(self._pending.items()):
                if entry.expires_at < now:
                    del self._pending[key]
                elif entry.client.client_id == client_id:
                    own.append(key)
            while len(own) >= _MAX_PENDING_PER_CLIENT:
                victim = self._pending_victim(own)
                own.remove(victim)
                del self._pending[victim]
            while len(self._pending) >= _MAX_LIVE_CODES:
                per_client = Counter(entry.client.client_id for entry in self._pending.values())
                heaviest = max(per_client, key=per_client.__getitem__)
                del self._pending[self._pending_victim(
                    [k for k, entry in self._pending.items() if entry.client.client_id == heaviest])]
            self._pending[request_id] = pending

    def _pending_victim(self, keys: list[str]) -> str:
        """Which of the requests *keys* (oldest first, all of one client) leaves.

        One nobody has logged in on, if there is one: a login waiting for
        consent is the last to go. Among those, the oldest request of the
        source address that holds the most. /authorize needs no login, and
        with "the oldest of the client" 40 requests for a client id anybody
        can read removed the request of a user who was typing a password.
        A flood from one address now removes its own requests; the request
        of a user at another address stays, however many arrive.
        """
        candidates = [k for k in keys if self._pending[k].authenticated_subject is None] or keys
        per_source = Counter(getattr(self._pending[k], "source", "") for k in candidates)
        most = max(per_source.values())
        return next(k for k in candidates
                    if per_source[getattr(self._pending[k], "source", "")] == most)

    def take_pending(self, request_id: str) -> _PendingAuthorization | None:
        """Pop a pending /authorize -- caller is our login completion view."""
        pending = self._pending.pop(request_id, None)
        if pending is None:
            return None
        if pending.expires_at < time.time():
            return None
        return pending

    def complete_pending(
        self,
        request_id: str,
        granted_scopes: list[str],
        subject: str,
        role: str = "",
        timezone: str | None = None,
        timezone_implicit: bool = False,
        password_fingerprint: str | None = None,
    ) -> str | None:
        """Finalize a logged-in user's consent; mint a code, return the redirect URL.

        Args:
            request_id: Token returned to the login view in ``?request_id=``.
            granted_scopes: Scopes the user actually consented to (subset of
                what the client asked for).
            subject: Username / token id of the authenticated user; embedded
                in issued access tokens so request handlers can attribute
                tool calls back to the operator.
            role: Admin-portal role of the user; sets ``read_only`` on the
                issued tokens.
            timezone: Zone the issued tokens resolve calls in (issue #75):
                the user's portal zone, else the browser's zone at consent.
                None = inherit from the Zabbix entry / ``[server]``.
            password_fingerprint: Fingerprint of the password the user logged
                in with; the code and the tokens made from it carry it.

        Returns:
            The full client redirect URL with ``code`` and ``state``
            query params, or ``None`` if the request_id was unknown
            or expired (caller renders an error).
        """
        with self._lock:
            return self._complete_pending(
                request_id, granted_scopes, subject, role, timezone, timezone_implicit, password_fingerprint)

    def _complete_pending(self, request_id, granted_scopes, subject, role, timezone,
                          timezone_implicit, password_fingerprint) -> str | None:
        pending = self.take_pending(request_id)
        if pending is None:
            return None
        # The client as it is registered now, not as it was when the request
        # came: it may have been revoked since, or its scope narrowed while
        # the consent page was open. Neither gets a code.
        client_id = str(pending.client.client_id or "")
        registered = self._clients.get(client_id)
        if registered is None or not _scopes_within(granted_scopes, getattr(registered, "scope", None)):
            logger.warning("OAuth consent for client %r not completed: the client was removed or its "
                           "scope no longer covers the grant", client_id)
            return None
        self._mark_authorized(client_id)

        code_str = _new_secret(32)
        code = AuthorizationCode(
            code=code_str,
            scopes=list(granted_scopes),
            expires_at=time.time() + self._auth_code_ttl,
            client_id=str(pending.client.client_id or ""),
            code_challenge=pending.params.code_challenge,
            redirect_uri=pending.params.redirect_uri,
            redirect_uri_provided_explicitly=pending.params.redirect_uri_provided_explicitly,
            resource=pending.params.resource,
        )
        # Park the authenticated subject so exchange_authorization_code
        # can carry it onto the access token.
        object.__setattr__(code, "_subject", subject)  # type: ignore[arg-type]
        object.__setattr__(code, "_role", role)  # type: ignore[arg-type]
        object.__setattr__(code, "_pwfp", password_fingerprint or None)  # type: ignore[arg-type]
        object.__setattr__(code, "_timezone", _timezone_or_none(timezone))  # type: ignore[arg-type]
        object.__setattr__(code, "_timezone_implicit", bool(timezone_implicit))  # type: ignore[arg-type]
        if len(self._codes) >= _MAX_LIVE_CODES:
            now = time.time()
            for key in [k for k, c in self._codes.items() if c.expires_at < now]:
                del self._codes[key]
        self._gc(self._codes, _MAX_LIVE_CODES)
        self._codes[code_str] = code

        # Use the framework helper for clean URL composition: it parses
        # the redirect_uri, preserves any existing query params, handles
        # fragments correctly, and re-encodes via urlunparse so we never
        # produce malformed output even when the registered redirect_uri
        # already carries a query string or hash fragment.
        # RFC 9207 (SEP-2468): the authorization response SHOULD carry
        # ``iss`` so the client can verify the code came from the
        # authorization server it started the flow with, defeating
        # mix-up attacks where a malicious AS replays a code obtained
        # elsewhere. Clients that do not know the parameter ignore it.
        return construct_redirect_uri(
            str(pending.params.redirect_uri),
            code=code_str,
            state=pending.params.state,
            iss=self._public_url,
        )

    # ------------------------------------------------------------------
    # OAuthAuthorizationServerProvider protocol implementation
    # ------------------------------------------------------------------

    def set_lifetimes(self, *, auth_code: int, access_token: int, refresh_token: int) -> None:
        """The [oauth] lifetimes after a configuration reload. Codes and tokens
        already issued keep the lifetime they were given."""
        self._auth_code_ttl = max(_MIN_TTL_SECONDS, int(auth_code))
        self._access_token_ttl = max(_MIN_TTL_SECONDS, int(access_token))
        self._refresh_token_ttl = max(self._access_token_ttl, int(refresh_token))

    def reload_clients(self, expected: set[str] | None = None) -> int:
        """Read [oauth_clients.*] again (a configuration reload).

        A loader that answers None (or fails) could not read the file: nothing
        is changed and ``reload_problem`` says so. Otherwise what it returns is
        what the file holds, also when that is nothing: a client that was in
        the file and is no longer there (or whose section no longer validates)
        is removed together with its tokens, as "Revoke" in the portal does.
        "No client loaded" used to be read as "file not readable", so removing
        the last valid section by hand removed nothing. A client that was
        never in the file (registered while config.toml could not be written)
        is kept. A client whose scope the file narrowed loses what was granted
        beyond it. *expected*, the ids the caller saw in the file, is not
        needed for any of this and is accepted for the callers that pass it.
        """
        if self._clients_loader is None:
            return len(self._clients)
        try:
            loaded = self._clients_loader()
        except Exception:  # noqa: BLE001 - a file that cannot be read changes nothing
            logger.exception("OAuth clients not reloaded: [oauth_clients.*] could not be read")
            loaded = None
        if loaded is None:
            self.reload_problem = ("OAuth clients were not reloaded: [oauth_clients.*] could not be read, "
                                   "the registered clients stay as they were.")
            logger.warning("OAuth clients not reloaded: [oauth_clients.*] could not be read")
            return len(self._clients)
        loaded = dict(loaded)
        with self._lock:
            self.reload_problem = None
            gone = [cid for cid in self._file_client_ids if cid not in loaded]
            rescoped = [cid for cid, client in loaded.items()
                        if cid in self._clients and (getattr(self._clients[cid], "scope", None) or "")
                        != (getattr(client, "scope", None) or "")]
            merged = {cid: c for cid, c in self._clients.items()
                      if cid not in self._file_client_ids and cid not in loaded}
            merged.update(loaded)
            self._clients = merged
            self._file_client_ids = set(loaded)
            for client_id in gone:
                self._drop_client_grants(client_id)
                logger.info("OAuth client %r is no longer in config.toml: removed with its tokens", client_id)
            for client_id in rescoped:
                dropped = self._drop_grants_outside_scope(client_id)
                if any(dropped.values()):
                    logger.info("OAuth client %r has another scope in config.toml: %s beyond it removed",
                                client_id, ", ".join(f"{n} {kind}" for kind, n in dropped.items() if n))
            self._note_never_authorized()
            self._hold_to_ceiling()
            return len(self._clients)

    def _hold_to_ceiling(self) -> None:
        """Cut the clients that registered themselves down to
        ``[oauth].default_scopes`` as it is now.

        The ceiling used to be applied at the registration only, so a client
        that registered with ``*`` kept it when the ceiling was narrowed
        afterwards, and could still put that request on the consent page.
        Left alone: a client written by hand (it has no
        ``client_id_issued_at``; its scope is the operator's own word) and a
        client whose scope was saved on its page in the portal since (the
        administrator's decision for that one client). The scope in
        config.toml is not rewritten; what is cut is what the server uses.
        """
        if self._registration_scope_ceiling is None:
            return
        ceiling = set(self._registration_scope_ceiling)
        for client_id, client in self._clients.items():
            if not getattr(client, "client_id_issued_at", None) or getattr(client, "_scope_set_in_portal", False):
                continue
            names = (getattr(client, "scope", None) or "").split()
            kept = [name for name in names if name in ceiling]
            if names and kept == names:
                continue
            was = " ".join(names) or "(none)"
            client.scope = " ".join(kept or self._registration_scope_ceiling)
            object.__setattr__(client, "_scope_cut_to_ceiling", True)
            self._drop_grants_outside_scope(client_id)
            if client_id not in self._ceiling_noted:
                self._ceiling_noted.add(client_id)
                logger.warning(
                    "OAuth client %r registered itself with the scope %r, which is beyond [oauth].default_scopes: "
                    "it is held to %r. To give this client more, save its scope on its page in the admin portal.",
                    client_id, was[:200], client.scope)

    def _note_never_authorized(self) -> None:
        """Bring the table of clients nobody has signed in on in line with the
        clients there are: what the file marks is added, what is gone leaves."""
        for client_id, client in self._clients.items():
            if getattr(client, "_never_authorized", False) and client_id not in self._authorized:
                self._never_authorized.setdefault(
                    client_id, ("", float(getattr(client, "client_id_issued_at", None) or 0)))
            elif client_id in self._file_client_ids:
                # the file is what counts for a client that is in it: without
                # the mark there, the registration is never given up
                self._never_authorized.pop(client_id, None)
        for client_id in [cid for cid in self._never_authorized if cid not in self._clients]:
            del self._never_authorized[client_id]
        self._authorized &= set(self._clients)

    def _mark_authorized(self, client_id: str) -> None:
        """Somebody signed in on *client_id* and allowed it: from now on the
        registration is kept like one the operator wrote."""
        self._authorized.add(client_id)
        was_unused = self._never_authorized.pop(client_id, None) is not None
        client = self._clients.get(client_id)
        if client is None or not (was_unused or getattr(client, "_never_authorized", False)):
            return
        object.__setattr__(client, "_never_authorized", False)
        if self._record_client_in_use is None:
            return

        def _store() -> None:
            try:
                self._record_client_in_use(client_id)
            except Exception:  # noqa: BLE001 - the sign-in goes on; the mark stays in memory
                logger.exception("Could not record in config.toml that OAuth client %r is in use", client_id)

        # rewriting config.toml is file work: not on the event loop
        try:
            asyncio.get_running_loop().run_in_executor(None, _store)
        except RuntimeError:
            _store()

    def _drop_client_grants(self, client_id: str) -> dict[str, int]:
        """Take out everything issued to *client_id*; how many of each kind."""
        return self._drop_grants(client_id, lambda scopes: True)

    def _drop_grants_outside_scope(self, client_id: str) -> dict[str, int]:
        """Take out what *client_id* was given beyond the scope it is registered
        with now: access tokens, refresh tokens, codes and logins in flight."""
        client = self._clients.get(client_id)
        scope = getattr(client, "scope", None)
        return self._drop_grants(client_id, lambda scopes: not _scopes_within(scopes, scope))

    def _drop_grants(self, client_id: str, goes: Any) -> dict[str, int]:
        dropped = {"access tokens": 0, "refresh tokens": 0, "authorization codes": 0, "sign-ins in progress": 0}
        with self._lock, self._file_batch():
            for token, access in list(self._access_tokens.items()):
                if access.client_id == client_id and goes(getattr(access, "scopes", None)):
                    self._drop_access(token)
                    dropped["access tokens"] += 1
            for token, refresh in list(self._refresh_tokens.items()):
                if refresh.client_id == client_id and goes(getattr(refresh, "scopes", None)):
                    self._drop_refresh(token)
                    dropped["refresh tokens"] += 1
            for key, code in list(self._codes.items()):
                if code.client_id == client_id and goes(code.scopes):
                    del self._codes[key]
                    dropped["authorization codes"] += 1
            for key, pending in list(self._pending.items()):
                # a request without a scope asks for everything
                if str(pending.client.client_id or "") == client_id and goes(pending.params.scopes):
                    del self._pending[key]
                    dropped["sign-ins in progress"] += 1
        return dropped

    def remove_client(self, client_id: str) -> dict[str, int]:
        """Forget *client_id* and everything issued to it ("Revoke" in the
        portal); how many of each kind went. Under the lock a token is minted
        under, so none can be put in after its tokens were taken out."""
        with self._lock:
            self._clients.pop(client_id, None)
            self._file_client_ids.discard(client_id)
            self._never_authorized.pop(client_id, None)
            self._authorized.discard(client_id)
            return self._drop_client_grants(client_id)

    def set_client_scope(self, client_id: str, scope: str, *, by_admin: bool = True) -> dict[str, int]:
        """Register *client_id* with *scope* from now on (saved on its page in
        the portal; by an administrator, so [oauth].default_scopes no longer cuts
        it). What it was given
        beyond the new scope is taken out: access and refresh tokens (which
        would otherwise be renewed with the old scope for as long as the client
        keeps refreshing), codes not yet exchanged and logins in flight.
        Returns how many of each kind went; all zero for an unknown client."""
        with self._lock:
            client = self._clients.get(client_id)
            if client is None:
                return self._drop_grants(client_id, lambda scopes: False)
            client.scope = scope
            if by_admin:
                # the ceiling is the administrator's, and so is the word that lifts it
                object.__setattr__(client, "_scope_set_in_portal", True)
            object.__setattr__(client, "_scope_cut_to_ceiling", False)
            return self._drop_grants_outside_scope(client_id)

    def beyond_ceiling(self, client_id: str, scopes: list[str]) -> list[str]:
        """The names in *scopes* that a role below administrator may not add to
        *client_id*: beyond [oauth].default_scopes and not held by the client
        already. Nothing for a client the ceiling does not apply to (written
        by hand) and where no ceiling is set."""
        client = self._clients.get(client_id)
        if self._registration_scope_ceiling is None or client is None \
                or not getattr(client, "client_id_issued_at", None):
            return []
        allowed = set(self._registration_scope_ceiling) | set((getattr(client, "scope", None) or "").split())
        return [name for name in scopes if name not in allowed]

    def _unused_registration_victim(self) -> str | None:
        """The registration that is given up for a new one when the table is
        full, or None. Only a client that registered itself and that nobody
        has ever signed in on; of those, the oldest one of the source address
        that made the most, and one with a login in flight last. Whoever
        fills the table with registrations thus loses their own, and a client
        somebody uses is never removed by it."""
        unused = [cid for cid in self._never_authorized if cid in self._clients]
        if not unused:
            return None
        in_flight = {str(p.client.client_id or "") for p in self._pending.values()}
        candidates = [cid for cid in unused if cid not in in_flight] or unused
        per_source = Counter(self._never_authorized[cid][0] for cid in candidates)
        most = max(per_source.values())
        heaviest = [cid for cid in candidates if per_source[self._never_authorized[cid][0]] == most]
        return min(heaviest, key=lambda cid: self._never_authorized[cid][1])

    async def _make_room_for_registration(self) -> bool:
        """Free one place in a full client table; False when there is none to free."""
        if self._remove_persisted_client is None:
            return False
        victim = self._unused_registration_victim()
        if victim is None:
            return False
        name = getattr(self._clients.get(victim), "client_name", None) or ""
        try:
            # out of config.toml first: a client removed in memory only is back at the next reload
            await asyncio.to_thread(self._remove_persisted_client, victim)
        except Exception:  # noqa: BLE001 - nothing was freed: the registration is refused as before
            logger.exception("Could not remove the unused OAuth client %r from config.toml", victim)
            return False
        self.remove_client(victim)
        logger.info("OAuth client %r (%r) removed: the client table is full and nobody ever signed in on it",
                    victim, name)
        try:
            from zabbix_mcp.admin.audit_writer import write_audit
            write_audit(
                action="oauth.client_unused_removed",
                user="(automatic)",
                target_type="oauth_client",
                target_id=victim,
                details={"client_name": name, "reason": "client table full, never signed in on"},
                ip="",
            )
        except Exception:
            logger.exception("Could not write oauth.client_unused_removed audit row")
        return True

    def _registration_allowed(self, source: str) -> bool:
        """Whether *source* may register one more client now (see
        _MAX_REGISTRATIONS_PER_SOURCE); a registration that is allowed is counted."""
        now = time.time()
        with self._lock:
            if len(self._registration_times) > _MAX_REGISTRATION_SOURCES:
                for key in [k for k, times in self._registration_times.items()
                            if not times or now - times[-1] > _REGISTRATION_WINDOW_SECONDS]:
                    del self._registration_times[key]
            times = self._registration_times.setdefault(source, deque())
            while times and now - times[0] > _REGISTRATION_WINDOW_SECONDS:
                times.popleft()
            if len(times) >= _MAX_REGISTRATIONS_PER_SOURCE:
                return False
            times.append(now)
            return True

    async def get_client(self, client_id: str) -> OAuthClientInformationFull | None:
        return self._clients.get(client_id)

    async def register_client(self, client_info: OAuthClientInformationFull) -> None:
        # Registration needs no login (RFC 7591), so what a caller may store is bounded:
        # every client is written to config.toml and listed in the portal.
        if len(client_info.client_name or "") > _MAX_CLIENT_NAME:
            raise RegistrationError("invalid_client_metadata", f"client_name is longer than {_MAX_CLIENT_NAME} characters")
        uris = [str(u) for u in (client_info.redirect_uris or [])]
        if len(uris) > _MAX_REDIRECT_URIS or any(len(u) > _MAX_REDIRECT_URI_LENGTH for u in uris):
            raise RegistrationError("invalid_redirect_uri",
                                    f"at most {_MAX_REDIRECT_URIS} redirect_uris of at most {_MAX_REDIRECT_URI_LENGTH} characters")
        for uri in uris:
            problem = _redirect_uri_problem(uri)
            if problem:
                logger.warning("OAuth client registration refused: redirect_uri %r %s", uri[:200], problem)
                raise RegistrationError("invalid_redirect_uri", f"redirect_uri {uri[:200]!r} {problem}")
        # The scope is kept with the client and read again on every
        # /authorize (split, searched once per name asked for, listed on the
        # sign-in page), so its size is bounded like the rest. Without this,
        # and without a ceiling below, 4 MiB of names were stored as sent.
        scope = client_info.scope or ""
        if len(scope) > _MAX_SCOPE_LENGTH or len(scope.split()) > _MAX_SCOPE_NAMES:
            logger.warning("OAuth client registration refused: scope of %d characters", len(scope))
            raise RegistrationError(
                "invalid_client_metadata",
                f"scope is longer than {_MAX_SCOPE_LENGTH} characters or names more than {_MAX_SCOPE_NAMES} scopes")
        try:
            stored_size = len(client_info.model_dump_json(exclude_none=True))
        except Exception:  # noqa: BLE001 - what cannot be written out is not stored
            stored_size = _MAX_CLIENT_METADATA + 1
        if stored_size > _MAX_CLIENT_METADATA:
            logger.warning("OAuth client registration refused: metadata of %d bytes", stored_size)
            raise RegistrationError(
                "invalid_client_metadata",
                f"the client metadata is larger than {_MAX_CLIENT_METADATA // 1024} KiB")
        # [oauth].default_scopes is the most a client that registers itself
        # may have, not only what a client that asked for nothing gets: a
        # client that sent scope "*" was stored with it. More than the
        # ceiling is cut down to it rather than refused, so a client that
        # sends its own scope string still registers; the answer to the
        # registration carries the scope it was given. Nothing of the
        # ceiling asked for = the whole ceiling, as for no scope at all
        # (an empty scope would read as "everything" at /authorize). Without
        # regard to case, as the option is read everywhere else.
        if self._registration_scope_ceiling is not None:
            # stored in lower case and once each, in the order asked: the SDK
            # compares scopes exactly, and so does the role cap at consent
            ceiling = set(self._registration_scope_ceiling)
            kept = list(dict.fromkeys(
                s.lower() for s in (client_info.scope or "").split() if s.lower() in ceiling))
            client_info.scope = " ".join(kept or self._registration_scope_ceiling)
        from zabbix_mcp.token_store import current_client_ip
        source = _source_key(current_client_ip.get())
        if not self._registration_allowed(source):
            logger.warning("OAuth client registration refused: %d registrations from %r within the last hour",
                           _MAX_REGISTRATIONS_PER_SOURCE, source)
            raise RegistrationError(
                "invalid_client_metadata",
                "too many clients were registered from this address within the last hour; try again later")
        # A full table gives up a registration nobody ever signed in on before
        # it refuses: 200 requests without a login used up the one limit all
        # clients share, and no new client could register until an
        # administrator removed some by hand.
        while len(self._clients) >= _MAX_DYNAMIC_CLIENTS:
            if await self._make_room_for_registration():
                continue
            logger.warning("OAuth client registration refused: %d clients are registered (limit). "
                           "Remove unused ones in the admin portal.", len(self._clients))
            raise RegistrationError("invalid_client_metadata",
                                    f"no more clients can register ({_MAX_DYNAMIC_CLIENTS} are registered); an administrator can remove unused ones in the portal")
        # Mint client_id if the client did not pre-supply one (RFC 7591 §3.2.1).
        if not client_info.client_id:
            client_info.client_id = _new_secret(16)
        # Public PKCE clients (e.g. Claude Desktop, ChatGPT browser flow)
        # do NOT get a client_secret. A confidential client is granted a
        # secret only when it asked for non-"none" auth.
        if (
            client_info.token_endpoint_auth_method
            and client_info.token_endpoint_auth_method != "none"
            and not client_info.client_secret
        ):
            client_info.client_secret = _new_secret(32)
        client_info.client_id_issued_at = int(time.time())
        # kept with the client in config.toml until somebody signs in on it
        object.__setattr__(client_info, "_never_authorized", True)
        with self._lock:
            self._clients[client_info.client_id] = client_info
            self._never_authorized[client_info.client_id] = (source, time.time())
        if self._persist_client is not None:
            try:
                # rewriting config.toml is file work: not on the event loop
                await asyncio.to_thread(self._persist_client, client_info)
            except Exception as exc:  # pragma: no cover
                logger.exception("Could not persist OAuth client %s: %s", client_info.client_id, exc)
            else:
                # It is in the file now, whether or not a reload followed the
                # write (none does while edits made by hand wait to be applied).
                # Without this, taking its section out of the file later did
                # not remove the client: it counted as "never in the file".
                with self._lock:
                    if client_info.client_id in self._clients:
                        self._file_client_ids.add(client_info.client_id)
        logger.info(
            "OAuth client registered: id=%s name=%r redirect_uris=%s",
            client_info.client_id,
            client_info.client_name,
            [str(u) for u in (client_info.redirect_uris or [])],
        )
        # Audit-log the registration so the operator has a paper trail of
        # which clients dynamically registered themselves and when.  RFC
        # 7591 lets any caller register; without an audit row, an operator
        # has no way to spot a malicious registration after the fact.
        try:
            from zabbix_mcp.admin.audit_writer import write_audit
            from zabbix_mcp.token_store import current_client_ip
            write_audit(
                action="oauth.client_register",
                user="(dynamic registration)",
                target_type="oauth_client",
                target_id=str(client_info.client_id or ""),
                details=_registration_audit_details(client_info),
                ip=current_client_ip.get() or "",
            )
        except Exception:
            logger.exception("Could not write oauth.client_register audit row")

    async def authorize(
        self,
        client: OAuthClientInformationFull,
        params: AuthorizationParams,
    ) -> str:
        """Hand the user-agent off to our login form; framework redirects them."""
        # No scope on /authorize means the scope the client is registered
        # with (RFC 6749 3.3: a default), not everything: a client registered
        # with "monitoring" was offered "*" on the consent page by leaving
        # the parameter out. A client without a registered scope (written by
        # hand) is offered everything, as before.
        if not params.scopes and (client.scope or "").split():
            params.scopes = client.scope.split()
        # Each name once. The SDK checks that every requested name is one the
        # client is registered with, not how often it comes: a megabyte of one
        # name repeated was kept here and written to the audit log at consent.
        if params.scopes:
            params.scopes = list(dict.fromkeys(params.scopes))
        # Refused rather than cut: a state cut short would not be the client's own.
        if len(params.state or "") > _MAX_STATE_LENGTH:
            raise AuthorizeError("invalid_request", f"state is longer than {_MAX_STATE_LENGTH} characters")
        if len(params.resource or "") > _MAX_RESOURCE_LENGTH:
            raise AuthorizeError("invalid_request", f"resource is longer than {_MAX_RESOURCE_LENGTH} characters")
        # A resource is a URI. It is kept on the token and named in the log
        # when it is not this server; with a line break in it, that log line
        # became two.
        if any(ch.isspace() or not ch.isprintable() for ch in str(params.resource or "")):
            raise AuthorizeError("invalid_request", "resource is not a URI")
        if len(params.code_challenge or "") > _MAX_CODE_CHALLENGE_LENGTH:
            raise AuthorizeError("invalid_request",
                                 f"code_challenge is longer than {_MAX_CODE_CHALLENGE_LENGTH} characters")
        request_id = _new_secret(24)
        pending = _PendingAuthorization(client, params, ttl_seconds=self._auth_code_ttl)
        from zabbix_mcp.token_store import current_client_ip
        pending.source = _source_key(current_client_ip.get())
        self.stash_pending(request_id, pending)
        return f"{self._public_url}{self._login_path}?request_id={request_id}"

    async def load_authorization_code(
        self,
        client: OAuthClientInformationFull,
        authorization_code: str,
    ) -> AuthorizationCode | None:
        code = self._codes.get(authorization_code)
        if code is None:
            return None
        if code.client_id != (client.client_id or ""):
            return None
        if code.expires_at < time.time():
            self._codes.pop(authorization_code, None)
            return None
        return code

    async def exchange_authorization_code(
        self,
        client: OAuthClientInformationFull,
        authorization_code: AuthorizationCode,
    ) -> OAuthToken:
        # IP allowlist enforcement (parity with [tokens.X].allowed_ips).
        # Read-only on the OAuthClientInformationFull object so the
        # allowlist persists in [oauth_clients.X] config.toml without
        # extending the framework's data model.
        self._enforce_client_ip_allowlist(client)
        # From taking the code to the mint under the lock a removal takes
        # (drop_subject, a revoked client): a code that was removed between
        # its lookup and this point is gone, and gives no token pair.
        with self._lock:
            # One-shot: code is consumed even on the happy path.
            if self._codes.pop(authorization_code.code, None) is None:
                raise TokenError("invalid_grant", "authorization code does not exist")
            # The code stands for a login: when the user was removed, given another
            # role or a new password since, it is worth nothing, as a token would be.
            # Without this a code held over a password reset became a token pair
            # bound to the new password.
            if not self._subject_still_valid(authorization_code):
                raise TokenError("invalid_grant", "the user who approved this authorization was removed or changed")
            subject = getattr(authorization_code, "_subject", "anonymous")
            role = str(getattr(authorization_code, "_role", "") or "")
            timezone = _timezone_or_none(getattr(authorization_code, "_timezone", None))
            timezone_implicit = bool(getattr(authorization_code, "_timezone_implicit", False))
            # Per-client TTL override (read off OAuthClientInformationFull
            # via the same private-attribute trick we use for subject).
            access_ttl = self._client_access_ttl(client)
            refresh_ttl = self._client_refresh_ttl(client)
            granted_for = str(authorization_code.resource or "")
            if granted_for and not _audience_matches(granted_for, self._public_url):
                # Not refused: the client asked for a token for another resource
                # server and gets one. It is said here, after the sign-in, because
                # the token and every token refreshed from it are refused by this
                # server; an operator whose public_url is not the address the
                # clients use finds the reason in the log.
                logger.warning(
                    "OAuth client %s was granted a token for the resource %r, which is not this MCP server (%s): "
                    "this server does not accept that token, also not after a refresh. If clients reach this "
                    "server under that address, set [server].public_url to it.",
                    client.client_id, granted_for[:200], self._public_url)
            return self._mint_token_pair(
                client_id=str(client.client_id or ""),
                # each name once, as on the consent page
                scopes=list(dict.fromkeys(authorization_code.scopes)),
                subject=str(subject),
                role=role,
                timezone=timezone,
                timezone_implicit=timezone_implicit,
                password_fingerprint=getattr(authorization_code, "_pwfp", None),
                resource=authorization_code.resource,
                access_ttl_override=access_ttl,
                refresh_ttl_override=refresh_ttl,
            )

    def _subject_still_valid(self, token: Any, log_extra: dict | None = None) -> bool:
        """Whether the portal user a token was issued to still exists with that role."""
        return self.subject_still_valid(
            str(getattr(token, "_subject", "") or ""),
            str(getattr(token, "_role", "") or "") or None,
            getattr(token, "_pwfp", None), log_extra=log_extra)

    def subject_still_valid(self, subject: str, role: str | None, fingerprint: str | None,
                            log_extra: dict | None = None) -> bool:
        """Whether portal user *subject* still exists with *role* and, when a
        fingerprint is given, with the password it was taken from."""
        if self._subject_check is None:
            return True
        # "anonymous" marks a token no portal user stands behind; it carries
        # no role. A portal user of that name has one and is checked.
        if not subject or (subject == "anonymous" and not role):
            return True
        try:
            ok = bool(self._subject_check(subject, role, fingerprint))
        except Exception:  # noqa: BLE001
            logger.exception("Could not check OAuth subject %s; its token is refused", subject)
            return False
        if not ok:
            logger.info("OAuth token of '%s' refused: the portal user was deleted or changed", subject,
                        extra=log_extra)
        return ok

    def drop_subject(self, subject: str) -> int:
        """Remove everything issued to portal user *subject*: access tokens,
        refresh tokens, codes and sign-ins that already carry the name.

        ``subject_still_valid`` only refuses a token while the user differs
        from what the token was issued for. A role that was lowered and put
        back made every token nobody had presented in between valid again;
        the portal calls this when it lowers a role or deletes a user.
        Returns how many entries were removed.
        """
        # Also for a portal user who is named "anonymous": the tokens of that
        # user carry the name and a role, and were skipped here by the name.
        if not subject:
            return 0
        removed = 0
        # Under the lock a mint takes: a pair minted while this ran was put in
        # after the tables were read, and outlived the removal. (An object
        # built without its constructor has no lock and nothing that mints.)
        with getattr(self, "_lock", None) or threading.RLock(), self._file_batch():
            for store in (self._access_tokens, self._refresh_tokens, self._codes):
                for key, entry in list(store.items()):
                    if str(getattr(entry, "_subject", "") or "") == subject:
                        if store.pop(key, None) is not None:
                            removed += 1
                        self._access_to_refresh.pop(key, None)
                        self._active_refresh_family.pop(key, None)
            for key, pending in list(self._pending.items()):
                if pending.authenticated_subject == subject:
                    if self._pending.pop(key, None) is not None:
                        removed += 1
        if removed:
            logger.info("OAuth: %d token(s), code(s) and sign-in(s) of '%s' removed", removed, subject)
        return removed

    def _enforce_client_ip_allowlist(self, client: OAuthClientInformationFull) -> None:
        """Raise TokenError if the calling IP is outside the client's allowlist.

        The allowlist is stored as a private attribute set in
        ``register_client`` from the optional ``allowed_ips`` field on
        the [oauth_clients.X] config row.  Empty / missing list = no
        restriction.  Same CIDR semantics as ``[tokens.X].allowed_ips``.
        """
        allowed_ips = getattr(client, "_allowed_ips", None) or []
        if not allowed_ips:
            return
        from zabbix_mcp.token_store import current_client_ip
        client_ip = current_client_ip.get()
        if not client_ip:
            raise TokenError("invalid_grant", "client IP allowlist is configured but caller IP is unknown")
        try:
            from ipaddress import ip_address, ip_network
            addr = ip_address(client_ip)
            # Parsed once per list, not at every request: this runs for each
            # call with a token of the client, on the event loop.
            key = tuple(allowed_ips)
            parsed = getattr(client, "_allowed_networks", None)
            if parsed is None or parsed[0] != key:
                parsed = (key, [ip_network(c, strict=False) for c in allowed_ips])
                object.__setattr__(client, "_allowed_networks", parsed)
            if not any(addr in network for network in parsed[1]):
                raise TokenError("invalid_grant", f"client IP {client_ip} not in allowlist")
        except (ValueError, TypeError) as exc:
            raise TokenError("invalid_grant", f"IP allowlist evaluation failed: {exc}")

    def _client_access_ttl(self, client: OAuthClientInformationFull) -> int:
        v = getattr(client, "_access_ttl", None)
        return int(v) if v else self._access_token_ttl

    def _client_refresh_ttl(self, client: OAuthClientInformationFull) -> int:
        v = getattr(client, "_refresh_ttl", None)
        return int(v) if v else self._refresh_token_ttl

    async def load_refresh_token(
        self,
        client: OAuthClientInformationFull,
        refresh_token: str,
    ) -> RefreshToken | None:
        # Reuse detection (RFC 6819 §5.2.2.3): if this refresh token has
        # already been consumed in a previous rotation, somebody is
        # replaying.  Nuke the entire family (every access + refresh
        # token derived from the original grant) so the legitimate
        # client is forced to re-authenticate alongside the attacker.
        was_used, family = self._consumed_family(refresh_token)
        if was_used:
            if family is not None:
                self._revoke_family(family, reason="refresh_token_reuse_detected")
            return None
        self._present_restored(refresh_token)
        rt = self._refresh_tokens.get(refresh_token)
        if rt is None:
            return None
        if rt.client_id != (client.client_id or ""):
            return None
        if rt.expires_at and rt.expires_at < int(time.time()):
            self._drop_refresh(refresh_token)
            return None
        if not self._subject_still_valid(rt):
            self._drop_refresh(refresh_token)
            return None
        return rt

    async def exchange_refresh_token(
        self,
        client: OAuthClientInformationFull,
        refresh_token: RefreshToken,
        scopes: list[str],
    ) -> OAuthToken:
        # Per OAuth 2.1 §4.3.1, rotate the refresh token; reject any scope
        # the client did not originally hold.
        # The client's IP allowlist holds for every token, not for the first one only.
        self._enforce_client_ip_allowlist(client)
        for s in scopes or []:
            if s not in refresh_token.scopes:
                raise TokenError("invalid_scope", f"scope '{s}' was not in the original grant")
        # the old token out, marked as used, and the new one in: on disk whole or not at all
        with self._lock, self._file_batch():
            return self._rotate_refresh_token(client, refresh_token, scopes)

    def _rotate_refresh_token(self, client: OAuthClientInformationFull, refresh_token: RefreshToken,
                              scopes: list[str]) -> OAuthToken:
        # Mark the incoming refresh token as consumed BEFORE minting the
        # next pair, so a concurrent replay enters the reuse-detection
        # path in load_refresh_token.
        if refresh_token.token not in self._refresh_tokens:
            # taken out since it was looked up: its client was revoked or re-scoped
            raise TokenError("invalid_grant", "refresh token does not exist")
        family = self._active_refresh_family.get(refresh_token.token)
        # with everything kept about it: the family used to keep the string of
        # every token it ever had, two more at each refresh, for good
        self._drop_refresh(refresh_token.token)
        if family is not None:
            self._gc(self._consumed_refresh_tokens, _MAX_LIVE_REFRESH_TOKENS)
            self._consumed_refresh_tokens[refresh_token.token] = family
        # Inherit subject from the previous access token for this refresh,
        # if we still have it; otherwise mark anonymous (the user logged
        # in long enough ago that the AT expired).  Also clear the stale
        # _access_to_refresh entry so the back-pointer table does not
        # accumulate dead rows on long-running sessions.
        subject = "anonymous"
        for at_str, at in list(self._access_tokens.items()):
            if self._access_to_refresh.get(at_str) == refresh_token.token:
                subject = getattr(at, "_subject", "anonymous")
                self._drop_access(at_str)
                break
        else:
            # AT was already evicted; sweep any orphan back-pointer.
            for at_str, rt_str in list(self._access_to_refresh.items()):
                if rt_str == refresh_token.token:
                    self._access_to_refresh.pop(at_str, None)
        # The refresh token carries subject and role itself since
        # v1.37.3, so a refresh after the access token expired does
        # not lose either - before, it only lost the subject; losing
        # the role would silently turn an operator read-only (or, with
        # a permissive default, a viewer writable).
        subject = str(getattr(refresh_token, "_subject", None) or subject)
        role = str(getattr(refresh_token, "_role", "") or "")
        # The zone rides the same way (issue #75); a refresh must not
        # silently move the client back to the server's zone.
        timezone = _timezone_or_none(getattr(refresh_token, "_timezone", None))
        timezone_implicit = bool(getattr(refresh_token, "_timezone_implicit", False))
        # Each name once: a request that repeats one name stored that list on
        # the new tokens, and the next refresh scanned it once per name.
        new_scopes = list(dict.fromkeys(scopes or refresh_token.scopes))
        return self._mint_token_pair(
            client_id=refresh_token.client_id,
            scopes=new_scopes,
            subject=str(subject),
            role=role,
            timezone=timezone,
            timezone_implicit=timezone_implicit,
            # the password the grant was made with, not the one of this moment
            password_fingerprint=getattr(refresh_token, "_pwfp", None),
            # the audience of the grant, not this server's by default (RFC 8707)
            resource=getattr(refresh_token, "_resource", None),
            family_id=family,  # rotate within the same family
            # the client's own lifetimes, as at the first exchange
            access_ttl_override=self._client_access_ttl(client),
            refresh_ttl_override=self._client_refresh_ttl(client),
        )

    def _note_rejected(self, reason: str) -> None:
        """For the metrics, where the refusals of both kinds of token are counted."""
        note = getattr(self._token_store, "rejected", None)
        if note is not None:
            note(reason)

    async def load_access_token(self, token: str) -> AccessToken | None:
        # 1. OAuth-issued tokens
        at = self._access_tokens.get(token)
        if at is not None:
            if at.expires_at and at.expires_at < int(time.time()):
                self._drop_access(token)
                self._note_rejected("expired")
                return None
            # Audience binding (RFC 8707 §2): refuse a token issued for
            # a different MCP deployment.
            from zabbix_mcp.token_store import LOG_OWNER_OFF
            # the record of a refused request follows the telemetry_logs switch of its client
            owner_off = {LOG_OWNER_OFF: (getattr(self._clients.get(at.client_id), "_telemetry", None)
                                         or {}).get("logs") is False}
            if at.resource and not _audience_matches(at.resource, self._public_url):
                # %r: the audience is what the client sent as "resource"
                logger.warning(
                    "Rejected access token: aud=%r does not match this MCP server (%s)",
                    str(at.resource)[:200], self._public_url, extra=owner_off,
                )
                self._note_rejected("invalid_token")
                return None
            if not self._subject_still_valid(at, log_extra=owner_off):
                self._drop_access(token)
                self._note_rejected("revoked")
                return None
            client = self._clients.get(at.client_id)
            if client is None:
                # A token stands for a registered client. One whose client is
                # gone used to be accepted here, and without the client's
                # address list, which was skipped together with the client.
                self._drop_access(token)
                self._note_rejected("revoked")
                return None
            try:
                self._enforce_client_ip_allowlist(client)
            except TokenError as exc:
                from zabbix_mcp.token_store import LOG_OWNER_OFF
                logger.warning("Rejected access token of client %s: %s", at.client_id, exc.error_description,
                               extra={LOG_OWNER_OFF: (getattr(client, "_telemetry", None) or {}).get("logs") is False})
                self._note_rejected("ip_not_allowed")
                return None
            # Portal role -> write permission. Before v1.37.3 every
            # OAuth token was published writable, so a viewer with the
            # "monitoring" scope could create, change and delete hosts,
            # items and triggers on any writable server.
            role = str(getattr(at, "_role", "") or "")
            self._publish_token_to_contextvar(
                token=token,
                client_id=at.client_id,
                scopes=list(at.scopes),
                subject=str(getattr(at, "_subject", "anonymous")),
                read_only=_read_only_for_role(role),
                source="oauth",
                timezone=_timezone_or_none(getattr(at, "_timezone", None)),
                timezone_implicit=bool(getattr(at, "_timezone_implicit", False)),
            )
            return at

        # 2. Legacy bearer fallback - existing config.toml [tokens.X] entries
        ts = self._token_store
        if ts is None:
            return None
        try:
            verify = ts.verify
        except AttributeError:
            return None
        # Read client IP from contextvar so legacy IP allowlists are honored
        # exactly like the original MultiTokenVerifier did.
        from zabbix_mcp.token_store import current_client_ip, current_token_info
        info = verify(token, client_ip=current_client_ip.get())
        if info is None or info.revoked:
            return None
        current_token_info.set(info)  # parity with MultiTokenVerifier.verify_token
        scopes = list(info.scopes) if info.scopes else ["*"]
        bridged = AccessToken(
            token=token,
            client_id=f"legacy:{info.id}",
            scopes=scopes,
            expires_at=None,
            resource=self._public_url,
        )
        return bridged

    def _publish_token_to_contextvar(
        self,
        *,
        token: str,
        client_id: str,
        scopes: list[str],
        subject: str,
        read_only: bool,
        source: str,
        timezone: str | None = None,
        timezone_implicit: bool = False,
    ) -> None:
        """Bridge an OAuth AccessToken into the legacy ``TokenInfo`` contextvar.

        The downstream tool dispatcher (``_make_tool_handler``) reads
        ``current_token_info`` via ``check_token_authorization`` to enforce
        server-binding, scope, and read-only restrictions.  Without this
        bridge, OAuth-authenticated requests would skip those checks entirely
        because the contextvar would still be ``None``.
        """
        from zabbix_mcp.token_store import current_token_info, TokenInfo
        info = TokenInfo(
            id=f"{source}:{client_id}",
            name=f"{source}:{client_id}:{subject}",
            token_hash="",  # OAuth tokens are opaque, no hash bookkeeping
            token_prefix="",
            scopes=scopes,
            read_only=read_only,
            allowed_ips=None,  # OAuth tokens are not bound to client IPs
            allowed_servers=["*"],
            expires_at=None,
            is_legacy=False,
            revoked=False,
            timezone=timezone,
            timezone_implicit=bool(timezone) and bool(timezone_implicit),
        )
        # [oauth_clients.<id>].telemetry_traces / _metrics / _logs
        for signal, included in (getattr(self._clients.get(client_id), "_telemetry", None) or {}).items():
            setattr(info, f"telemetry_{signal}", included)
        current_token_info.set(info)

    async def revoke_token(self, token: AccessToken | RefreshToken) -> None:
        # Revoke the access + refresh together regardless of which arrived.
        if isinstance(token, AccessToken):
            access_str = token.token
            refresh_str = self._access_to_refresh.pop(access_str, None)
            client_id = token.client_id
            kind = "access_token"
        else:
            refresh_str = token.token
            access_str = None
            client_id = token.client_id
            kind = "refresh_token"
            for a, r in list(self._access_to_refresh.items()):
                if r == refresh_str:
                    access_str = a
                    break
        with self._lock:
            if access_str is not None:
                self._drop_access(access_str)
            if refresh_str is not None:
                self._drop_refresh(refresh_str)
        # Audit the client-initiated revocation.  Per-revoke audit lets an
        # operator see when a client signed itself out vs. when an admin
        # nuked the registration from /oauth-clients.
        try:
            from zabbix_mcp.admin.audit_writer import write_audit
            from zabbix_mcp.token_store import current_client_ip
            write_audit(
                action="oauth.token_revoked_by_client",
                user="(oauth client)",
                target_type="oauth_client",
                target_id=str(client_id or ""),
                details={"token_type_hint": kind},
                ip=current_client_ip.get() or "",
            )
        except Exception:
            logger.exception("Could not write oauth.token_revoked_by_client audit row")

    # ------------------------------------------------------------------
    # Internals
    # ------------------------------------------------------------------

    def _mint_token_pair(
        self,
        *,
        client_id: str,
        scopes: list[str],
        subject: str,
        resource: str | None,
        role: str = "",
        timezone: str | None = None,
        timezone_implicit: bool = False,
        family_id: str | None = None,
        access_ttl_override: int | None = None,
        refresh_ttl_override: int | None = None,
        password_fingerprint: str | None = None,
    ) -> OAuthToken:
        with self._lock:
            return self._mint_token_pair_locked(
                client_id=client_id, scopes=scopes, subject=subject, resource=resource, role=role,
                timezone=timezone, timezone_implicit=timezone_implicit, family_id=family_id,
                access_ttl_override=access_ttl_override, refresh_ttl_override=refresh_ttl_override,
                password_fingerprint=password_fingerprint)

    def _mint_token_pair_locked(
        self,
        *,
        client_id: str,
        scopes: list[str],
        subject: str,
        resource: str | None,
        role: str,
        timezone: str | None,
        timezone_implicit: bool,
        family_id: str | None,
        access_ttl_override: int | None,
        refresh_ttl_override: int | None,
        password_fingerprint: str | None,
    ) -> OAuthToken:
        # The client as it is registered at this moment, under the lock its
        # removal and a change of its scope take: a pair minted while the
        # client was being revoked survived the revoke, and a code or refresh
        # token from before its scope was narrowed still gave the old scope.
        registered = self._clients.get(client_id)
        if registered is None:
            raise TokenError("invalid_client", "the client is no longer registered")
        if not _scopes_within(scopes, getattr(registered, "scope", None)):
            raise TokenError("invalid_scope", "the scope of this client was narrowed since the grant was made")
        now = int(time.time())
        access_str = _new_secret(32)
        refresh_str = _new_secret(32)
        access_ttl = int(access_ttl_override) if access_ttl_override else self._access_token_ttl
        refresh_ttl = int(refresh_ttl_override) if refresh_ttl_override else self._refresh_token_ttl
        access = AccessToken(
            token=access_str,
            client_id=client_id,
            scopes=scopes,
            expires_at=now + access_ttl,
            resource=resource or self._public_url,
            # Whom the SDK takes as the owner of an MCP session: the client
            # and this user. With the client alone, another user of the same
            # client who learned a session id could use and end the session.
            subject=subject if subject and subject != "anonymous" else None,
        )
        # Carry subject for downstream auth checks; not part of the
        # OAuth wire model so we attach it as a private attribute.
        # The fingerprint taken at the login when the caller has it. Read here, it
        # is the one of the password set since, and the token outlives the reset.
        fingerprint = password_fingerprint or None
        if fingerprint is None and self._subject_fingerprint is not None and subject and subject != "anonymous":
            try:
                fingerprint = self._subject_fingerprint(subject)
            except Exception:  # noqa: BLE001
                logger.exception("Could not read the password fingerprint of %s", subject)
        object.__setattr__(access, "_subject", subject)  # type: ignore[arg-type]
        object.__setattr__(access, "_role", role)  # type: ignore[arg-type]
        object.__setattr__(access, "_pwfp", fingerprint)  # type: ignore[arg-type]
        object.__setattr__(access, "_timezone", _timezone_or_none(timezone))  # type: ignore[arg-type]
        object.__setattr__(access, "_timezone_implicit", bool(timezone_implicit))  # type: ignore[arg-type]
        refresh = RefreshToken(
            token=refresh_str,
            client_id=client_id,
            scopes=scopes,
            expires_at=now + refresh_ttl,
        )
        object.__setattr__(refresh, "_subject", subject)  # type: ignore[arg-type]
        object.__setattr__(refresh, "_role", role)  # type: ignore[arg-type]
        object.__setattr__(refresh, "_pwfp", fingerprint)  # type: ignore[arg-type]
        object.__setattr__(refresh, "_timezone", _timezone_or_none(timezone))  # type: ignore[arg-type]
        object.__setattr__(refresh, "_timezone_implicit", bool(timezone_implicit))  # type: ignore[arg-type]
        # The audience the grant was made for, as the client sent it (None:
        # it sent none, the token is for this server). The rotation mints the
        # next pair for it: without it a token granted for another resource
        # server became one for this server at its first refresh.
        object.__setattr__(refresh, "_resource", resource or None)  # type: ignore[arg-type]
        # Track the refresh-token family so a stolen-then-replayed token
        # can be detected (RFC 6819 §5.2.2.3).  A new family_id is minted
        # at the start of each authorization-code grant; refresh-token
        # rotation reuses the parent family.
        if family_id is None:
            family_id = _new_secret(16)
        with self._file_batch():
            self._make_room_for_tokens(subject)
            # the family first: the table reports the token to the file with it,
            # and it is on disk before the pair is returned
            self._active_refresh_family[refresh_str] = family_id
            self._access_tokens[access_str] = access
            self._refresh_tokens[refresh_str] = refresh
        self._access_to_refresh[access_str] = refresh_str
        self._access_family[access_str] = family_id
        self._family_tokens.setdefault(family_id, set()).update({access_str, refresh_str})

        return OAuthToken(
            access_token=access_str,
            token_type="Bearer",
            expires_in=access_ttl,
            refresh_token=refresh_str,
            scope=" ".join(scopes) if scopes else None,
        )

    def _revoke_family(self, family_id: str, reason: str) -> int:
        """Nuke every access + refresh token tied to ``family_id``.

        Returns the count of tokens revoked.  Audited with the supplied
        ``reason`` so an operator can see "refresh-token reuse detected"
        rows in the audit log distinct from regular admin-initiated
        revokes.
        """
        with self._lock, self._file_batch():
            tokens = self._family_tokens.pop(family_id, set())
            n = 0
            for tok in tokens:
                if self._access_tokens.pop(tok, None) is not None:
                    n += 1
                if self._refresh_tokens.pop(tok, None) is not None:
                    n += 1
                self._access_to_refresh.pop(tok, None)
                self._active_refresh_family.pop(tok, None)
                self._access_family.pop(tok, None)
        try:
            from zabbix_mcp.admin.audit_writer import write_audit
            write_audit(
                action="oauth.token_family_revoked",
                user="(automatic)",
                target_type="oauth_family",
                target_id=family_id,
                details={"reason": reason, "tokens_killed": n},
                ip="",
            )
        except Exception:
            logger.exception("Could not write oauth.token_family_revoked audit row")
        return n

    def _drop_access(self, token: str) -> bool:
        """Take an access token out with everything kept about it."""
        found = self._access_tokens.pop(token, None) is not None
        self._access_to_refresh.pop(token, None)
        self._leave_family(token, self._access_family.pop(token, None))
        return found

    def _drop_refresh(self, token: str) -> bool:
        """Take a refresh token out with everything kept about it."""
        found = self._refresh_tokens.pop(token, None) is not None
        self._leave_family(token, self._active_refresh_family.pop(token, None))
        return found

    def _leave_family(self, token: str, family_id: str | None) -> None:
        # The family holds the tokens that are live, to end them all when a
        # used refresh token comes back. It used to keep every string it ever
        # held, and the two tables beside it kept the entries of tokens that
        # had expired or been pushed out: a client refreshing in a loop made
        # the process grow by two token strings a request, for good.
        members = self._family_tokens.get(family_id) if family_id is not None else None
        if members is not None:
            members.discard(token)
            if not members:
                del self._family_tokens[family_id]

    def _make_room_for_tokens(self, subject: str) -> None:
        """Room for one more access and one more refresh token of *subject*.

        The tables used to give up their oldest entry whoever it belonged to,
        so one portal user who repeated the sign-in pushed out the tokens of
        everybody else. Now a user at the limit of their own
        (_MAX_PAIRS_PER_SUBJECT) gives up their own oldest, and a full table
        gives up expired entries first and then the oldest one of the user
        who holds the most.
        """
        now = int(time.time())
        for table, drop, limit in (
            (self._access_tokens, self._drop_access, _MAX_LIVE_ACCESS_TOKENS),
            (self._refresh_tokens, self._drop_refresh, _MAX_LIVE_REFRESH_TOKENS),
        ):
            # a user can only be at the limit when the table holds that many
            if len(table) >= _MAX_PAIRS_PER_SUBJECT:
                own = [k for k, t in table.items() if getattr(t, "_subject", None) == subject]
                if len(own) >= _MAX_PAIRS_PER_SUBJECT:
                    for key in [k for k in own if table[k].expires_at and table[k].expires_at < now]:
                        drop(key)
                        own.remove(key)
                    for key in own[:max(0, len(own) - _MAX_PAIRS_PER_SUBJECT + 1)]:
                        drop(key)
            if len(table) >= limit:
                for key in [k for k, t in table.items() if t.expires_at and t.expires_at < now]:
                    drop(key)
            while len(table) >= limit:
                per_subject = Counter(getattr(t, "_subject", None) for t in table.values())
                heaviest = max(per_subject, key=per_subject.__getitem__)
                drop(next(k for k, t in table.items() if getattr(t, "_subject", None) == heaviest))

    @staticmethod
    def _gc(table: OrderedDict, limit: int) -> None:
        """Bound an in-memory table by evicting the oldest entries when full."""
        while len(table) >= limit:
            try:
                table.popitem(last=False)
            except KeyError:
                return


#: schemes a browser runs or reads locally instead of handing the code to an app
_REFUSED_REDIRECT_SCHEMES = frozenset({"javascript", "data", "vbscript", "file", "blob", "about"})


def _redirect_uri_problem(uri: str) -> str | None:
    """Why *uri* may not be registered as a redirect URI, or None.

    Web redirects (http, https) need a host. The custom schemes of native
    apps (cursor://, vscode://, com.example.app:/cb) are accepted.
    """
    from urllib.parse import urlsplit
    # A browser reads a backslash in a web address as "/", and what stands before an
    # "@" is a user name, not the host: both let an address show one host on
    # the consent page and lead to another.
    if "\\" in uri or any(ch.isspace() or not ch.isprintable() for ch in uri.strip()):
        return "contains a backslash, a space or a control character"
    try:
        parts = urlsplit(uri.strip())
    except ValueError:
        return "is not a valid URI"
    if "@" in parts.netloc:
        return "contains a user name (the part before '@'), which is not allowed"
    scheme = parts.scheme.lower()
    if not scheme:
        return "has no scheme"
    if scheme in _REFUSED_REDIRECT_SCHEMES:
        return f"uses the scheme '{scheme}:', which is not allowed"
    if scheme in ("http", "https") and not parts.hostname:
        return "has no host"
    return None


#: what the audit row of a registration holds of the client's own text: the
#: registration needs no login, and ten addresses of 2000 characters in every
#: row were how the audit log was filled
_AUDIT_REDIRECT_URIS = 5
_AUDIT_REDIRECT_URI_CHARS = 200
_AUDIT_SCOPE_CHARS = 256


def _registration_audit_details(client_info: Any) -> dict[str, Any]:
    """The details of an ``oauth.client_register`` row: the first redirect
    URIs, each cut as the log line of a refused registration cuts it, how
    many there are, and the start of the scope."""
    uris = [str(u) for u in (client_info.redirect_uris or [])]
    scope = str(client_info.scope or "")
    details: dict[str, Any] = {
        "client_name": client_info.client_name or "",
        "redirect_uris": [u if len(u) <= _AUDIT_REDIRECT_URI_CHARS else u[:_AUDIT_REDIRECT_URI_CHARS] + "..."
                          for u in uris[:_AUDIT_REDIRECT_URIS]],
        "token_endpoint_auth_method": str(client_info.token_endpoint_auth_method or "none")[:64],
        "scope": scope if len(scope) <= _AUDIT_SCOPE_CHARS else scope[:_AUDIT_SCOPE_CHARS] + "...",
    }
    if len(uris) > _AUDIT_REDIRECT_URIS:
        details["redirect_uri_count"] = len(uris)
    return details


def _audience_matches(aud: str, expected: str) -> bool:
    """RFC 8707 §2 audience matching.

    Compares scheme+host+port (the canonical resource identity);
    accepts an extra path on the token's audience as long as it is
    a prefix of, or equal to, the expected URL.
    """
    if aud == expected:
        return True
    a = aud.rstrip("/")
    e = expected.rstrip("/")
    if a == e:
        return True
    if a.startswith(e + "/"):
        return True
    # The same origin written another way (the host in another case, the
    # default port spelled out) is the same server: a client that sends the
    # address as its user typed it is not refused for the spelling.
    origin_a, path_a = _origin_and_path(a)
    origin_e, path_e = _origin_and_path(e)
    if origin_a is None or origin_a != origin_e:
        return False
    return path_a == path_e or path_a.startswith(path_e + "/")


_DEFAULT_PORTS = {"http": 80, "https": 443}


def _origin_and_path(url: str) -> tuple[tuple[str, str, int] | None, str]:
    """((scheme, host, port), path) of an http(s) *url*; (None, "") for anything else."""
    from urllib.parse import urlsplit
    try:
        parts = urlsplit(url)
        scheme = parts.scheme.lower()
        host = (parts.hostname or "").lower()
        port = parts.port or _DEFAULT_PORTS.get(scheme)
    except ValueError:
        return None, ""
    if scheme not in _DEFAULT_PORTS or not host or port is None or parts.username is not None:
        return None, ""
    return (scheme, host, port), parts.path.rstrip("/")
