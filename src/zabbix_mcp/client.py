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

"""Multi-server Zabbix API client manager."""

from __future__ import annotations

import logging
import re
import ssl
import threading
import time
from typing import Any

from zabbix_utils import ZabbixAPI
from zabbix_utils.api import APIObject as _APIObject, ZabbixAPI as _LibraryClient
from zabbix_utils.exceptions import APINotSupported, APIRequestError, ProcessingError

# OpenSSL 3.0 (RHEL 9, Ubuntu 22.04+) disables unsafe legacy
# renegotiation by default. Some older Zabbix HTTPS frontends still
# require it - see issue #51. Constant added in Python 3.12; older
# interpreters get the raw bit value.
_OP_LEGACY_SERVER_CONNECT = getattr(ssl, "OP_LEGACY_SERVER_CONNECT", 0x4)


def _build_ssl_context(verify_ssl: bool) -> ssl.SSLContext:
    """Build an SSL context that honours ``verify_ssl=false`` fully.

    When the operator turns verification off they want everything off
    for that backend: cert checks AND OpenSSL 3.0's refusal to
    renegotiate with legacy servers. Issue #51 reported the latter
    silently breaking RHEL 9 deployments talking to older Zabbix HTTPS
    frontends.
    """
    ctx = ssl.create_default_context()
    if not verify_ssl:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        ctx.options |= _OP_LEGACY_SERVER_CONNECT
    return ctx

# zabbix_utils ships with `User-Agent: zabbix_utils/<ver>` and no
# Origin / Referer. Cloudflare and similar WAFs that sit in front of
# many Zabbix frontends 403 those requests as "non-browser bot" -
# reported 2026-04-27 as Test Connection flapping ("obcas OK obcas ze
# to nejde, debilne"). Empirically, sending a Chrome-shaped
# User-Agent + same-origin Origin/Referer headers cleared 10/10
# probes against a Cloudflare-fronted Zabbix that was previously
# 9/10 blocked.
#
# The library has no constructor hook for headers, so we wrap
# `urllib.request.urlopen` inside the zabbix_utils.api module with a
# function that mutates the outgoing Request before forwarding.
#
# The library reads the whole answer with one `read()` and sends its
# credential as an ordinary header, which urllib passes on to wherever a
# redirect points. Both are put right here as well, for the calls the
# library makes (told by the module the call comes from): the credential
# does not follow a redirect, an answer that is somebody else's page is
# refused, and the answer is read up to a size and a time (`read_bounded`).


class ReplyLimitError(Exception):
    """An answer was not read to its end: it is larger than the size this
    server reads, or it did not arrive within the time given to it.

    Neither a ValueError nor an OSError on purpose: zabbix_utils turns the
    first into "Unable to parse json" and the callers of the second send the
    request again."""

    def __init__(self, kind: str, limit: float, what: str = "The answer") -> None:
        self.kind = kind            # "size" (limit in bytes) or "time" (limit in seconds)
        self.limit = limit
        if kind == "size":
            text = f"{what} is larger than {int(limit) // (1024 * 1024)} MiB and was not read to the end."
        else:
            text = f"{what} did not arrive in full within {int(limit)} s and was not read to the end."
        super().__init__(text)


#: The most that is read of one answer of the Zabbix API, in bytes. Zabbix
#: builds an answer in the memory of its PHP process (memory_limit, 128 MiB as
#: shipped, a few times that on a large installation), so a long history read
#: or the export of large templates stays far below this; it is here to stop
#: an answer without end.
ZABBIX_REPLY_MAX_BYTES = 1024 * 1024 * 1024
#: An answer has four times the request timeout to arrive in full, and never
#: less than ten minutes: the timeout itself is per socket operation, so a
#: peer that sends a byte now and then would never reach it.
REPLY_DEADLINE_FACTOR = 4
REPLY_DEADLINE_MIN_S = 600
_READ_PIECE = 64 * 1024


def reply_deadline_s(timeout: Any) -> float:
    """Seconds an answer may take as a whole, for a request sent with *timeout*."""
    try:
        seconds = float(timeout or 300)
    except (TypeError, ValueError):
        seconds = 300.0
    return max(REPLY_DEADLINE_FACTOR * seconds, float(REPLY_DEADLINE_MIN_S))


def read_bounded(response: Any, limit: int, *, deadline: float | None = None,
                 what: str = "The answer") -> bytes:
    """The body of *response*, or ``ReplyLimitError`` when it is longer than
    *limit* bytes or not complete at *deadline* (``time.monotonic()`` seconds).

    The body is taken in pieces as they arrive, so the time is looked at
    after every piece and a body without end is given up at the limit, not
    when the memory is gone. Anything that is not a real HTTP response (the
    stand-in of a test) is read in one go and measured afterwards."""
    import http.client
    if not isinstance(response, http.client.HTTPResponse):
        data = response.read()
        if isinstance(data, (bytes, bytearray)) and len(data) > limit:
            raise ReplyLimitError("size", limit, what)
        return data
    announced = getattr(response, "length", None)
    if isinstance(announced, int) and announced > limit:
        response.close()
        raise ReplyLimitError("size", limit, what)
    pieces: list[bytes] = []
    total = 0
    started = time.monotonic()
    while True:
        if deadline is not None and time.monotonic() > deadline:
            response.close()
            raise ReplyLimitError("time", max(0.0, deadline - started), what)
        piece = response.read1(_READ_PIECE)
        if not piece:
            break
        total += len(piece)
        if total > limit:
            response.close()
            raise ReplyLimitError("size", limit, what)
        pieces.append(piece)
    return b"".join(pieces)


class _BoundedReply:
    """The response zabbix_utils reads its answer from: everything is the
    response's own, except that ``read()`` stops at a size and a time."""

    def __init__(self, response: Any, limit: int, deadline: float) -> None:
        self._response = response
        self._limit = limit
        self._deadline = deadline

    def read(self, amt: int | None = None) -> bytes:
        if amt is not None:
            return self._response.read(amt)
        return read_bounded(self._response, self._limit, deadline=self._deadline,
                            what="The answer of Zabbix")

    def __getattr__(self, name: str) -> Any:
        return getattr(self._response, name)

    def __enter__(self) -> "_BoundedReply":
        return self

    def __exit__(self, *exc: Any) -> None:
        self._response.close()


def refuse_redirects(req: Any) -> None:
    """Make urllib answer a redirect to *req* with an HTTPError instead of
    following it.

    urllib follows a 301/302/303/307/308 by itself: it sends a GET to
    wherever the answer points, and only then can the caller see that the
    answer is not the one it asked for. The peer so chooses an address the
    MCP server sends a request to (an internal service, a metadata
    endpoint). urllib counts the redirects of a request in
    ``req.redirect_dict`` and gives up, before it sends anything, when
    there were ``max_redirections`` of them: a request that starts with
    that many is not redirected once. ``refused_redirect`` reads the error."""
    import urllib.request as request
    req.redirect_dict = dict.fromkeys(range(request.HTTPRedirectHandler.max_redirections), 1)


def refused_redirect(exc: BaseException, asked: str) -> str | None:
    """Where the redirect that *exc* stands for points to, or None when
    *exc* is not the error of a request made with ``refuse_redirects``."""
    import urllib.error
    from urllib.parse import urljoin
    if not isinstance(exc, urllib.error.HTTPError) or exc.code not in (301, 302, 303, 307, 308):
        return None
    headers = exc.headers
    target = (headers.get("Location") or headers.get("URI") or "") if headers is not None else ""
    return urljoin(asked, str(target))


try:
    import sys as _sys
    import zabbix_utils.api as _zb_api_mod
    import urllib.request as _ul

    _BROWSER_UA = (
        "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
        "(KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36"
    )
    _orig_urlopen = _zb_api_mod.ul.urlopen

    def _patched_urlopen(req, *args, **kwargs):
        # `ul` in the library is urllib.request itself, so every urlopen of
        # the process comes through here. What is done for the library's own
        # calls only is decided by where the call comes from.
        from_library = _sys._getframe(1).f_globals.get("__name__") == _zb_api_mod.__name__
        started = time.monotonic()
        # Only mutate Request objects (not bare URL strings).
        if isinstance(req, _ul.Request):
            req.add_header("User-Agent", _BROWSER_UA)
            req.add_header("Accept", "application/json, text/plain, */*")
            req.add_header("Accept-Language", "en-US,en;q=0.9")
            # Origin / Referer derived from the request URL host.
            try:
                from urllib.parse import urlsplit
                parts = urlsplit(req.full_url)
                origin = f"{parts.scheme}://{parts.netloc}"
                req.add_header("Origin", origin)
                req.add_header("Referer", origin + "/")
            except Exception:
                pass  # no usable URL on the request: it goes without Origin / Referer
            if from_library:
                # The shared API token (Zabbix 6.4+) is for the Zabbix at this
                # URL only: as an ordinary header urllib would send it on to
                # wherever a 301/302/303 points, another host or plain http
                # included (see _send_with_session).
                credential = req.headers.pop("Authorization", None)
                if credential is not None:
                    req.add_unredirected_header("Authorization", credential)
        if not from_library:
            return _orig_urlopen(req, *args, **kwargs)
        asked = req.full_url if isinstance(req, _ul.Request) else str(req)
        if isinstance(req, _ul.Request):
            # a redirect is not followed: no request goes to an address the peer names
            refuse_redirects(req)
        try:
            response = _orig_urlopen(req, *args, **kwargs)
        except Exception as exc:
            final_url = refused_redirect(exc, asked)
            if final_url is None:
                raise
            exc.close()
            response = None
        else:
            final_url = response.geturl() if hasattr(response, "geturl") else None
        # response is None: a redirect was answered and not followed, also one
        # that names the asked address itself or no address at all
        if response is None or (isinstance(final_url, str) and final_url.split("#")[0] != asked.split("#")[0]):
            # the answer is somebody else's page, not Zabbix's JSON
            if response is not None:
                response.close()
            raise RedirectedError(
                f"Zabbix at {_redirect_target(asked)} answered the API call with a redirect to "
                f"{_redirect_target(final_url or asked)} instead of an API answer. The credential of the MCP server "
                "was not sent there. Check the url of this [zabbix.<name>] entry: it has to be the address "
                "the Zabbix API answers on directly (no login page or SSO in front of api_jsonrpc.php).")
        return _BoundedReply(
            response, ZABBIX_REPLY_MAX_BYTES, started + reply_deadline_s(kwargs.get("timeout")))

    _zb_api_mod.ul.urlopen = _patched_urlopen
except Exception:
    pass  # zabbix_utils without this internal: requests go out with the library's own headers

from zabbix_mcp.config import AppConfig, ZabbixServerConfig

logger = logging.getLogger("zabbix_mcp.client")


class ReadOnlyError(Exception):
    """Raised when a write operation is attempted on a read-only server."""


class RateLimitError(Exception):
    """Raised when the rate limit is exceeded."""


# What the Zabbix calls of the current tool call actually used, for its audit
# row: the tool wrapper puts an empty dict here and ``ClientManager.call``
# fills it in. A dict, not a value: the calls run in worker threads with a
# copy of the context, and a copy shares the dict but not a rebinding.
import contextvars as _contextvars

current_call_record: "_contextvars.ContextVar[dict | None]" = _contextvars.ContextVar(
    "current_call_record", default=None)
# True while one tool call makes many Zabbix calls of its own (a report over a
# host group): the tool call was counted once against the caller's rate limit,
# its internal calls are not counted again (a report over 50 hosts made more
# than 300 of them and so could never be generated with the default limit).
rate_limit_counted: "_contextvars.ContextVar[bool]" = _contextvars.ContextVar(
    "rate_limit_counted", default=False)


class CallerTokenRequired(ValueError):
    """The Zabbix server takes the caller's own Zabbix API token and the request did not bring a usable one."""


class RedirectedError(ConnectionError):
    """Zabbix answered the API call with a redirect. Nothing was applied and
    the credential was not sent on: the call is neither repeated nor reported
    as a call with an unknown outcome."""


class UnknownOutcomeError(Exception):
    """The connection broke after a method that changes something had been
    sent: Zabbix may or may not have applied it, so it is not sent again."""


class ReplyTooLargeError(ValueError):
    """The answer of Zabbix to a read was given up at the size or the time
    this server reads (a ValueError: every tool reports its text to the caller)."""


# Methods a lost answer may simply be asked for again: they change nothing
# in Zabbix. Everything else (create, update, delete, mass*, import,
# execute, acknowledge, push, clear, generate ...) is sent once.
# (user.login and userdirectory.test are sent once too: a second login is a second
# password attempt, a second directory test a second connection to that host.)
_RESEND_SAFE_VERBS = frozenset({
    "get", "version", "export", "importcompare", "getsli",
    "getscriptsbyhosts", "getscriptsbyevents", "checkauthentication",
})


def resend_is_safe(method: str) -> bool:
    """True when *method* can be sent a second time without changing
    anything twice (``host.get``); False for a write (``script.execute``)."""
    return str(method).rpartition(".")[2].lower() in _RESEND_SAFE_VERBS


class _RateLimiter:
    """Per-client sliding window rate limiter (calls per minute).

    Each unique *client_id* gets its own independent counter.
    When *client_id* is ``None``, a shared "global" bucket is used.
    """

    _MAX_BUCKETS = 1000
    #: called when a call is refused; None while nobody counts (zabbix_mcp.observability)
    on_limited: Any = None

    def __init__(self, max_calls: int) -> None:
        self._max_calls = max_calls
        self._buckets: dict[str, list[float]] = {}
        self._lock = threading.Lock()

    def check(self, client_id: str | None = None) -> None:
        if self._max_calls <= 0:
            return
        key = client_id or "__global__"
        now = time.monotonic()
        with self._lock:
            # Periodic cleanup of stale buckets
            if len(self._buckets) > 50:
                stale = [k for k, v in self._buckets.items() if not v or now - v[-1] > 120.0]
                for k in stale:
                    del self._buckets[k]

            # Hard limit on bucket count to prevent memory exhaustion
            if key not in self._buckets and len(self._buckets) >= self._MAX_BUCKETS:
                # Evict the oldest bucket
                oldest_key = min(self._buckets, key=lambda k: self._buckets[k][-1] if self._buckets[k] else 0.0)
                del self._buckets[oldest_key]

            calls = self._buckets.get(key, [])
            calls = [t for t in calls if now - t < 60.0]
            if len(calls) >= self._max_calls:
                if self.on_limited is not None:
                    self.on_limited()
                raise RateLimitError(
                    f"Rate limit exceeded ({self._max_calls} calls/minute). "
                    f"Try again shortly or increase rate_limit in config."
                )
            calls.append(now)
            self._buckets[key] = calls


def _calling_client() -> str | None:
    """Whose call this is, for the rate limit: the MCP token; for OAuth, the portal user
    behind the registered client. It was one shared count always, so one token could use
    up the limit of all of them, and one count per OAuth client let one user of a client
    use up the limit of everybody who signed in through the same client. Without a token
    (stdio, or an unauthenticated server) it stays one shared count: a count per address
    would let a client that changes its address go past it."""
    from zabbix_mcp.token_store import current_token_info
    token = current_token_info.get()
    if token is not None and getattr(token, "id", None):
        token_id = str(token.id)
        name = str(getattr(token, "name", "") or "")
        if token_id.startswith("oauth:") and name.startswith(token_id + ":"):
            # an OAuth access token is published as "oauth:<client>" with the
            # name "oauth:<client>:<user>" (oauth_provider.py). A user can
            # register and authorise any number of clients: counted per
            # client, each of them would bring a limit of its own.
            subject = name[len(token_id) + 1:]
            if subject and subject != "anonymous":
                return f"token:oauth-user:{subject}"
            return f"token:{name}"
        return f"token:{token_id}"
    return None


def _refused_reply(method: str, exc: ReplyLimitError) -> Exception:
    """What the caller of *method* gets when its answer was given up (``read_bounded``)."""
    if not resend_is_safe(method):
        return UnknownOutcomeError(
            f"{exc} That was the answer to {method}, which had been sent: Zabbix may or may not "
            f"have applied it, so the call was not sent again. Read the object back with a get call "
            f"before repeating it.")
    return ReplyTooLargeError(
        f"{method} was given up: {exc} Narrow the call (a limit, fewer objects or output fields, "
        f"a shorter time range) and ask again.")


_NEWER_RE = re.compile(r"Version of Zabbix API \[(\d+)\.(\d+)[^\]]*\] was not tested")


def _newer_than_library(exc: BaseException) -> bool:
    """True when zabbix-utils refused a release above its tested maximum
    (its message names the version), not one below its minimum."""
    from zabbix_utils.version import __max_supported__
    if not isinstance(exc, APINotSupported):
        return False
    match = _NEWER_RE.search(str(exc))
    if not match:
        return False
    major, minor = int(match.group(1)), int(match.group(2))
    return (major, minor) > tuple(int(x) for x in str(__max_supported__).split("."))


def _redirect_target(url: str) -> str:
    """scheme://host[:port] of *url* for an error message (no path, no query)."""
    from urllib.parse import urlsplit
    try:
        parts = urlsplit(url)
        return f"{parts.scheme}://{parts.netloc}" if parts.netloc else "another address"
    except ValueError:
        return "another address"


class ClientManager:
    """Manages connections to multiple Zabbix servers with lazy connect and auto-reconnect.

    Thread-safety: tool handlers run under `asyncio.to_thread`, so two
    concurrent first-calls for the same server can race on dict
    assignment and leak a connection. We serialize connect/reconnect
    per server with an RLock. Read-only lookups (server_names,
    default_server, get_version) are intentionally lock-free because
    the underlying dicts are only mutated behind the lock and Python's
    GIL makes single reads atomic.
    """

    #: zabbix_mcp.observability.Observer while /metrics or [telemetry] is in use, else None
    observer: Any = None
    # Held for the moment a connection is put into (or taken out of) the
    # table of connections, never while one is made: ``forget`` must not wait
    # for a connect, and a connection made from a definition that ``forget``
    # has just ended must not be put back after it.
    _table_lock = threading.Lock()
    #: connects in a row to an entry that changed while the connect was under way
    _CONNECT_ATTEMPTS = 3

    def __init__(self, config: AppConfig) -> None:
        self._config = config
        self._clients: dict[str, ZabbixAPI] = {}
        self._versions: dict[str, str] = {}
        # when asking a server for its version last failed (monotonic seconds)
        self._version_probe_failed: dict[str, float] = {}
        # Zone Zabbix itself reports for a server (issue #75), cached per
        # server: the API user's own zone, else the frontend default.
        # "" = Zabbix had nothing explicit (user "default", frontend
        # "system") or refused the lookup; absent = not asked yet.
        self._zabbix_zones: dict[str, str] = {}
        self._rate_limiter = _RateLimiter(config.server.rate_limit)
        self._lock = threading.RLock()

    @property
    def server_names(self) -> list[str]:
        return list(self._config.zabbix_servers.keys())

    @property
    def skipped_servers(self) -> dict[str, str]:
        """[zabbix.X] sections skipped at config load (name -> reason).

        Empty on configs where every section validated. The admin
        portal uses this to show "config error" instead of a
        restart-cannot-fix-it "pending" state (issue #61).
        """
        return dict(getattr(self._config, "skipped_zabbix_servers", {}) or {})

    @property
    def default_server(self) -> str | None:
        return self._config.default_server

    def get_server_config(self, name: str) -> ZabbixServerConfig:
        if name not in self._config.zabbix_servers:
            available = ", ".join(self.server_names)
            raise ValueError(
                f"Unknown Zabbix server '{name}'. Available: {available}"
            )
        return self._config.zabbix_servers[name]

    def _connect(self, name: str) -> ZabbixAPI:
        """Create and authenticate a Zabbix API client."""
        srv = self.get_server_config(name)
        logger.info("Connecting to Zabbix server '%s' at %s", name, srv.url)

        # A hung Zabbix frontend must not stall the MCP thread pool
        # indefinitely. zabbix-utils accepts `timeout` seconds on the
        # ZabbixAPI constructor and plumbs it through to urllib. The
        # 300 s default matches Zabbix PHP frontend's max_execution_time
        # so expensive exports / long history.get ranges can complete.
        timeout = getattr(srv, "request_timeout", 300) or 300
        # zabbix-utils refuses anything below its __min_supported__ (6.0)
        # unless told not to. That gate is relaxed ONLY for an entry the
        # operator marked legacy_auth - the whole point of that flag is
        # Zabbix 5.0-5.2 - and never widened for token auth, which keeps
        # the operator-controlled skip_version_check as before.
        legacy = getattr(srv, "legacy_auth", False)
        try:
            api = ZabbixAPI(
                url=srv.url,
                ssl_context=_build_ssl_context(srv.verify_ssl),
                skip_version_check=srv.skip_version_check or legacy,
                timeout=timeout,
            )
        except APINotSupported as exc:
            # zabbix-utils also refuses a release NEWER than the one it was
            # tested with (2.0.4 stops at 7.4, Zabbix 8.0 is on its way).
            # This server carries its own 5.0 ... 8.0 catalog, so a newer
            # frontend is connected anyway, with a warning; the lower gate
            # (below 6.0) stays as it was.
            if not _newer_than_library(exc):
                raise
            logger.warning(
                "Zabbix server '%s' reports API version %s, newer than the zabbix-utils "
                "library was tested with; connecting anyway", name, _NEWER_RE.search(str(exc)).group(0).split("[")[1].split("]")[0],
            )
            api = ZabbixAPI(
                url=srv.url,
                ssl_context=_build_ssl_context(srv.verify_ssl),
                skip_version_check=True,
                timeout=timeout,
            )
        if legacy:
            # Hard version lock. Password login exists for releases that
            # have no API tokens; on anything that has them it is just a
            # password in a config file for no reason. The constructor
            # has already fetched apiinfo.version, so this costs nothing.
            if api.version >= 5.4:
                raise ValueError(
                    f"Zabbix server '{name}' reports version {api.version}, which "
                    f"supports API tokens. 'legacy_auth' is only accepted for "
                    f"Zabbix 5.0-5.2 - remove it and configure 'api_token'."
                )
            logger.warning(
                "Zabbix server '%s' (Zabbix %s) uses LEGACY password login. This "
                "Zabbix release is out of upstream support and the server holds a "
                "user password instead of a revocable API token. Treat this entry "
                "as a security risk and plan the upgrade.%s", name, api.version,
                (" The URL is plain http://, so the password crosses the network "
                 "in clear text on every login.") if srv.url.startswith("http://") else "",
            )
            api.login(user=srv.username, password=srv.password)
        else:
            api.login(token=srv.api_token)

        version = api.api_version()
        logger.info("Connected to '%s' - Zabbix %s", name, version)
        return api

    def _get_client(self, name: str) -> ZabbixAPI:
        """Get or create a client for the given server."""
        # Fast path: already connected, return without taking the lock.
        client = self._clients.get(name)
        if client is not None:
            return client
        # Slow path: at most one thread creates the connection.
        with self._lock:
            client = self._clients.get(name)
            if client is None:
                client = self._connect_current(name)
            return client

    def connected(self, name: str) -> ZabbixAPI:
        """``_get_client`` for a tool that needs the connection before its
        first ``call``. With a Zabbix that cannot be reached the tool ends
        here and no request is ever made, so the failure is counted here."""
        if self.observer is None or self._clients.get(name) is not None:
            return self._get_client(name)
        return self.observer.connection(name, lambda: self._get_client(name))

    def _connect_current(self, name: str) -> ZabbixAPI:
        """``_connect`` to the entry as it is configured when the connection
        is there, and keep that connection for the calls to come. A
        configuration reload may replace the entry while a slow connect to
        the old one is under way; that connection is dropped and one to the
        new definition is made. An entry that changes every time serves this
        one call and nothing is kept."""
        client = None
        for _attempt in range(self._CONNECT_ATTEMPTS):
            definition = self._config.zabbix_servers.get(name)
            client = self._connect(name)
            if self._keep(name, client, definition, replace=True):
                break
        return client

    def _keep(self, name: str, client: ZabbixAPI, definition: Any, *, replace: bool) -> bool:
        """Put *client* into the table of connections when *definition*, the
        entry it was made from, is still the configured one. The comparison
        and the insert are one step for ``forget``, which a reload calls
        after it replaced the entry: a connection made before the change is
        either refused here or taken out there, never left behind."""
        with self._table_lock:
            if self._config.zabbix_servers.get(name) != definition:
                return False
            if replace:
                self._clients[name] = client
            else:
                self._clients.setdefault(name, client)
            return True

    def _reconnect(self, name: str) -> ZabbixAPI:
        """Force reconnect to a server."""
        logger.warning("Reconnecting to Zabbix server '%s'", name)
        with self._lock:
            self._clients.pop(name, None)
            client = self._connect_current(name)
            # A reconnect sees the server as it is NOW - most visibly a
            # Zabbix upgrade behind the same URL. Refresh the cached
            # version alongside the cached connection, otherwise
            # get_version() (and the admin pages reading it) keep
            # reporting the pre-upgrade release even after Test
            # Connection already logged the new one (issue #89).
            self._versions[name] = str(client.api_version())
            self._zabbix_zones.pop(name, None)
            return client

    def forget(self, names: list[str]) -> None:
        """Drop the connection and what was learned about *names*: the entry
        changed or was removed in a configuration reload. The next call
        connects with the definition that is configured now. A session
        opened with a password (legacy_auth) is logged out, a token needs none.

        Without the lock: a connect to a server that does not answer holds it
        for its whole timeout (up to 300 s), and a save in the portal must not
        wait for that. The pops are single dictionary operations; a connect
        that finishes later notices the entry changed (``_connect_current``).
        The logout is a request of its own and runs in the background."""
        sessions = []
        import sys
        # the frontend session graph_render keeps for a server, when that
        # module is in use: it was opened at the address and with the
        # credentials of the definition that ends here
        graphs = getattr(sys.modules.get("zabbix_mcp.api.extensions"), "_GRAPH_SESSION_CACHE", None)
        for name in names:
            with self._table_lock:
                client = self._clients.pop(name, None)
            self._versions.pop(name, None)
            self._zabbix_zones.pop(name, None)
            if graphs is not None:
                graphs.pop(name, None)
            if client is not None and getattr(client, "_ZabbixAPI__use_token", True) is False:
                sessions.append(client)

        def _logout() -> None:
            for client in sessions:
                try:
                    client.logout()
                except Exception:  # noqa: BLE001 - the server may be gone
                    pass
        if sessions:
            threading.Thread(target=_logout, name="zabbix-mcp-logout", daemon=True).start()

    def set_rate_limit(self, max_calls: int) -> None:
        """[server].rate_limit after a configuration reload; the counts of the
        running minute are kept."""
        self._rate_limiter._max_calls = int(max_calls)

    def get_zabbix_timezone(self, server: str) -> str:
        """Zone Zabbix reports for *server*: the API user's own ``timezone``
        when it is not ``default``, else the frontend ``default_timezone``
        when it is not ``system``, else ``""``. Cached until a reconnect.

        ``settings.get`` is readable by every user type on 7.x, but an
        older or locked-down server may refuse it; a refusal is cached as
        ``""`` so it is not retried on every call. A connection failure
        is not cached and also yields ``""`` - the caller falls back to
        the host zone for this one call.
        """
        cached = self._zabbix_zones.get(server)
        if cached is not None:
            return cached
        from zabbix_mcp.timezones import ZABBIX_INHERIT
        try:
            # Outside the caching block on purpose: a server that cannot be
            # reached right now must not be remembered as "has no zone".
            client = self._get_client(server)
        except Exception as e:  # noqa: BLE001
            logger.warning("Could not read the time zone from '%s': %s", server, e)
            return ""
        zone = ""
        try:
            # The user behind the session. zabbix_utils sends
            # user.checkAuthentication without the Authorization header
            # (Zabbix 7.x rejects it otherwise) and returns the user object.
            session = getattr(client, "_ZabbixAPI__session_id", None)
            if session:
                srv = self._config.zabbix_servers.get(server)
                legacy = bool(getattr(srv, "legacy_auth", False)) if srv else False
                try:
                    me = client.user.checkAuthentication(
                        **({"sessionid": session} if legacy else {"token": session})
                    )
                    user_zone = str((me or {}).get("timezone", "") or "")
                    if user_zone.strip().lower() not in ZABBIX_INHERIT:
                        zone = user_zone.strip()
                except Exception as e:  # noqa: BLE001
                    if self._is_connection_error(e):
                        raise
                    logger.debug("checkAuthentication timezone lookup failed on '%s': %s", server, e)
            if not zone:
                from zabbix_mcp.api.versions import unavailable_reason
                version = self._versions.get(server)
                if unavailable_reason("settings.get", version):
                    logger.info("No settings.get on '%s' (Zabbix %s); no frontend zone to read", server, version)
                else:
                    try:
                        settings = self._do_call(client, "settings.get", {"output": ["default_timezone"]})
                        default_zone = str((settings or {}).get("default_timezone", "") or "")
                        if default_zone.strip().lower() not in ZABBIX_INHERIT:
                            zone = default_zone.strip()
                    except Exception as e:  # noqa: BLE001
                        if self._is_connection_error(e):
                            raise
                        logger.info("settings.get refused on '%s' (%s); no Zabbix zone, falling back", server, e)
        except Exception as e:  # noqa: BLE001 - connection-class failure: do not cache
            logger.warning("Could not read the time zone from '%s': %s", server, e)
            return ""
        self._zabbix_zones[server] = zone
        return zone

    @staticmethod
    def _is_connection_error(exc: BaseException) -> bool:
        """True for a failure to reach the server at all (as opposed to an
        API-level refusal). zabbix_utils wraps ``URLError`` into
        ``ProcessingError("Unable to connect to ...")``, so the message is
        the only reliable signal for that path."""
        if isinstance(exc, (ConnectionError, TimeoutError, ssl.SSLError, OSError)):
            return True
        if isinstance(exc, ProcessingError) and "unable to connect" in str(exc).lower():
            return True
        return False

    @property
    def config(self) -> AppConfig:
        return self._config

    def cached_versions(self) -> dict[str, str]:
        """Versions already learned, without connecting (see ``warm_versions``)."""
        return dict(self._versions)

    def warm_versions(self) -> threading.Thread:
        """Learn every server's version in a daemon thread so tools/list and
        the admin pages can use it without a Zabbix round trip.

        Connects *outside* ``_lock``: a server that is black-holed would
        otherwise hold the lock for its whole request timeout and stall
        the first call to every healthy server. A server that is down
        is just left unknown; nothing here blocks startup or callers.
        """
        def _run() -> None:
            for name in self.server_names:
                if name in self._versions:
                    continue
                definition = self._config.zabbix_servers.get(name)
                try:
                    client = self._connect(name)
                except Exception as e:  # noqa: BLE001 - startup warm-up, never fatal
                    logger.info("Version of '%s' not known yet: %s", name, e)
                    continue
                with self._lock:
                    # Compared at the moment of the insert, not before the wait
                    # for the lock (another thread may hold it for a whole
                    # connect): the entry changed or went while this connect was
                    # under way (a configuration reload), and the connection is
                    # to what is no longer configured.
                    if not self._keep(name, client, definition, replace=False):
                        continue
                    self._versions.setdefault(name, str(client.api_version()))
        t = threading.Thread(target=_run, name="zabbix-mcp-version-warmup", daemon=True)
        t.start()
        return t

    def resolve_server(self, server: str | None) -> str:
        """Resolve server name, falling back to default."""
        if server:
            if server not in self._config.zabbix_servers:
                available = ", ".join(self.server_names)
                raise ValueError(
                    f"Unknown Zabbix server '{server}'. Available: {available}"
                )
            return server
        default = self.default_server
        if default is None:
            raise ValueError("No Zabbix servers configured")
        return default

    def _masks_secrets(self) -> bool:
        """Whether the answer of the call that is about to be made has its
        credentials masked: ``[server].mask_secrets`` is on (off by default,
        read at each call so a reload applies) and the call is not one the
        server makes for its own work (zabbix_mcp/secret_mask.py)."""
        if not getattr(getattr(self._config, "server", None), "mask_secrets", False):
            return False
        from zabbix_mcp import secret_mask
        return not secret_mask.is_internal()

    def call_with_session(self, server: str, method: str, params: Any, sessionid: str) -> Any:
        """Execute a Zabbix API call authenticated with an arbitrary session id.

        The standard ``call()`` path always uses the configured
        ``api_token`` for ``[zabbix.<name>]`` - which works for every
        regular tool. ``user.logout`` / ``user.checkAuthentication``
        / ``userdirectory.test`` are special: they verify or
        invalidate the session belonging to the CALLER. Using the
        configured api_token on those would either invalidate that
        token (logout) or always fail (checkAuthentication looks up
        the ``sessions`` table which has no row for an api_token).

        This helper bypasses the cached ``zabbix_utils.ZabbixAPI``
        client and posts a raw JSON-RPC request to ``api_jsonrpc.php``
        with the supplied ``sessionid`` in the ``auth`` field. Used
        only by tools that explicitly opt in via an ``auth_sessionid``
        argument from the caller (typically the value returned by a
        prior ``user.login`` call).
        """
        if self._masks_secrets():
            # [server].mask_secrets, as in call()
            from zabbix_mcp import secret_mask
            return secret_mask.guarded(
                method, params, lambda: self.call_with_session(server, method, params, sessionid))
        if not rate_limit_counted.get():
            # A call that comes here directly (user_logout, user_checkauthentication
            # and userdirectory_test with auth_sessionid) is counted against the
            # caller's rate limit as every other; one that call() passed on under
            # the caller's own token was counted there.
            limiter = getattr(self, "_rate_limiter", None)
            if limiter is not None:
                limiter.check(_calling_client())
            # ... and its audit row says which server it went to and under
            # whose Zabbix identity, as call() says it for every other
            record = current_call_record.get()
            if record is not None:
                record["server"] = server
                record["identity"] = "caller's session"
        if self.observer is not None:
            return self.observer.request(
                server, method, [params, sessionid],
                lambda: self._send_with_session(server, method, params, sessionid))
        return self._send_with_session(server, method, params, sessionid)

    def _send_with_session(self, server: str, method: str, params: Any, sessionid: str) -> Any:
        """The request of ``call_with_session``."""
        import json as _json
        import urllib.request as _urllib_request
        srv = self.get_server_config(server)
        url = srv.url.rstrip("/") + "/api_jsonrpc.php"
        # Zabbix 6.4 moved auth out of the body and onto the
        # ``Authorization: Bearer`` header (the body ``auth`` is gone in
        # 7.2). Releases before 6.4 do not read the header at all: a
        # session sent only there is answered "Not authorized", so they
        # get it in the body. An unknown version takes the header.
        # ``user.checkAuthentication`` validates a session id passed in
        # the body as ``sessionid``. The MCP wrapper exposes this via
        # the ``auth_sessionid`` arg for ergonomic reasons (one place
        # to put the session id), so when the caller omits the body
        # ``sessionid`` we copy ``auth_sessionid`` into it. Otherwise
        # the call would fail with "missing parameter sessionid".
        if method == "user.checkAuthentication":
            params = dict(params or {})
            if not params.get("token"):
                # an API token is checked instead of a session; Zabbix takes
                # one of the two ("Session ID or token is expected")
                params.setdefault("sessionid", sessionid)
        from zabbix_mcp.api.versions import parse_version
        release = parse_version(self._versions.get(server))
        auth_in_body = release is not None and release < (6, 4)
        request: dict[str, Any] = {
            "jsonrpc": "2.0",
            "method": method,
            "params": params,
            "id": 1,
        }
        if auth_in_body and method != "user.checkAuthentication":
            request["auth"] = sessionid
        body = _json.dumps(request).encode("utf-8")
        ctx = _build_ssl_context(srv.verify_ssl)
        # ``user.checkAuthentication`` is the one method Zabbix REJECTS
        # when called WITH an Authorization header ("must be called
        # without authorization header"). The session id goes only
        # into the body params for that method; for everything else
        # we still forward it as a Bearer header.
        headers = {"Content-Type": "application/json-rpc"}
        bearer = None
        if method != "user.checkAuthentication" and not auth_in_body:
            bearer = f"Bearer {sessionid}"
        if method in ("user.login", "apiinfo.version"):
            # Zabbix refuses these two when they come with credentials
            bearer = None
            request.pop("auth", None)
            body = _json.dumps(request).encode("utf-8")
        # The same browser-shaped headers the shared connection sends (see
        # _patched_urlopen above): a WAF in front of Zabbix refuses most
        # requests without them, and this path (a caller's own session or
        # API token) went out bare.
        try:
            from urllib.parse import urlsplit as _urlsplit
            _parts = _urlsplit(url)
            _origin = f"{_parts.scheme}://{_parts.netloc}"
            headers.update({
                "User-Agent": globals().get("_BROWSER_UA", "Mozilla/5.0"),
                "Accept": "application/json, text/plain, */*",
                "Accept-Language": "en-US,en;q=0.9",
                "Origin": _origin,
                "Referer": _origin + "/",
            })
        except Exception:  # noqa: BLE001 - the call goes out without them
            pass
        req = _urllib_request.Request(url, data=body, headers=headers)
        if bearer:
            # Not a header that follows a redirect: urllib sends a request's
            # ordinary headers on to wherever a 301/302/303 points, another
            # host included. The credential here is a caller's own session or
            # API token, and it is for the Zabbix at this URL only (a login
            # page of an SSO or a WAF in front of Zabbix answers with such a
            # redirect).
            req.add_unredirected_header("Authorization", bearer)
        # the same rule as _connect: 0 (or nothing) is the 300 s default. urllib reads
        # timeout=0 as "do not wait at all" and fails before the request is sent.
        timeout = getattr(srv, "request_timeout", 300) or 300
        deadline = time.monotonic() + reply_deadline_s(timeout)
        def _redirected(target: str) -> RedirectedError:
            return RedirectedError(
                f"Zabbix server '{server}' answered {method} with a redirect to "
                f"{_redirect_target(target)} instead of an API answer. The credential of this call "
                f"was not sent there. Check [zabbix.{server}].url: it has to be the address the Zabbix "
                f"API answers on directly (no login page or SSO in front of api_jsonrpc.php).")

        # a redirect is not followed: no request goes to an address the peer names
        refuse_redirects(req)
        try:
            opened = _urllib_request.urlopen(req, timeout=timeout, context=ctx)
        except Exception as exc:
            target = refused_redirect(exc, url)
            if target is None:
                raise
            exc.close()
            raise _redirected(target) from None
        with opened as resp:
            final_url = resp.geturl() if hasattr(resp, "geturl") else None
            if isinstance(final_url, str) and final_url.split("#")[0] != url:
                # the answer is somebody else's page, not Zabbix's JSON
                raise _redirected(final_url)
            try:
                raw = read_bounded(resp, ZABBIX_REPLY_MAX_BYTES, deadline=deadline,
                                   what="The answer of Zabbix")
            except ReplyLimitError as exc:
                raise _refused_reply(method, exc) from None
            data = _json.loads(raw.decode("utf-8"))
        if "error" in data:
            err = data["error"]
            from zabbix_utils.exceptions import APIRequestError
            # zabbix_utils ``APIRequestError.__init__`` reaches into a
            # nested ``body`` field for masking; satisfy that contract.
            raise APIRequestError({
                "code": err.get("code"),
                "message": err.get("message", ""),
                "data": err.get("data", ""),
                "body": {"method": method, "params": params},
            })
        return data.get("result")

    def call(self, server: str, method: str, params: Any) -> Any:
        """Execute a Zabbix API call with rate limiting and auto-reconnect.

        Auto-reconnect now covers TWO error classes:
        - auth / session errors from ProcessingError (server bounced
          us with re-login required): Zabbix refused the call, so it
          is sent again after the new login, whatever the method
        - connection-class errors (ConnectionError, TimeoutError,
          OSError, ssl.SSLError) - these mean the cached TCP/TLS
          socket was killed (NAT idle timeout, server restart, TLS
          session expiry) and the next call needs a fresh connect.
          They arrive after the request went out (zabbix_utils wraps
          what fails before that into ProcessingError), most often as
          a timeout while Zabbix is still working. A read is asked
          again; a write is NOT: sending ``script.execute`` or
          ``configuration.import`` a second time would run it twice.
          The caller gets UnknownOutcomeError and checks first.
          Without this retry the cached broken client kept poisoning
          every subsequent call until process restart - reported as
          "validation flaky / sometimes OK sometimes fails".

        Every tool gets its data here (the generated tools,
        zabbix_raw_api_call, the extension tools, the resources), so this
        is the one place ``[server].mask_secrets`` is applied. With the
        option off, which is the default, the answer of Zabbix is handed
        on as it is: the same object, nothing copied, nothing looked at.
        """
        if self._masks_secrets():
            # The credentials in the answer are masked and a write that
            # carries the marker is refused (zabbix_mcp/secret_mask.py).
            # guarded() makes the call itself by calling this method again,
            # marked as its own, so the second time it runs the lines below.
            from zabbix_mcp import secret_mask
            return secret_mask.guarded(method, params, lambda: self.call(server, method, params))
        if str(method).lower() == "user.logout":
            # This path signs every call with the server's own credentials, so
            # user.logout here ends the one Zabbix session all other calls use
            # (legacy_auth; an API token Zabbix refuses to log out). A caller's
            # own session goes through call_with_session (user_logout with a
            # non-empty auth_sessionid); zabbix_raw_api_call and an empty
            # auth_sessionid used to end up here.
            raise ValueError(
                "user.logout was not sent: without a session id it would log out the MCP "
                "server's own Zabbix connection and break every later call. Use the user_logout "
                "tool with auth_sessionid set to the session id that user_login returned."
            )
        if not rate_limit_counted.get():
            self._rate_limiter.check(_calling_client())
        caller_token = self.caller_token(server)
        record = current_call_record.get()
        if record is not None:
            record["server"] = server
            record["identity"] = "caller's token" if caller_token is not None else "shared token"
        if caller_token is not None:
            # counted above: call_with_session, which sends it, does not count it again
            counted = rate_limit_counted.set(True)
            try:
                return self._call_as_caller(server, method, params, caller_token)
            finally:
                rate_limit_counted.reset(counted)
        if self.observer is not None:
            return self.observer.request(
                server, method, params, lambda: self._call_shared(server, method, params))
        return self._call_shared(server, method, params)

    def _call_shared(self, server: str, method: str, params: Any) -> Any:
        """One call over the shared connection, connecting and reconnecting
        as ``call`` describes."""
        client = self._get_client(server)
        try:
            return self._do_call(client, method, params)
        except ProcessingError as e:
            error_msg = str(e).lower()
            if "not authorised" in error_msg or "session" in error_msg or "re-login" in error_msg:
                client = self._reconnect(server)
                return self._do_call(client, method, params)
            raise
        except APIRequestError as e:
            # An expired or killed Zabbix session (user autologout, a
            # logout, a password change) comes back as an API error,
            # "Session terminated, re-login, please.", not as
            # ProcessingError. Zabbix refused the call, so after a fresh
            # login it is sent again whatever the method; any other API
            # error is the caller's. Only the exact text of Zabbix counts:
            # a script's output or an echoed parameter may say "re-login"
            # too, and that call did run.
            data = getattr(e, "data", None)
            phrase = "Session terminated, re-login, please."
            # the data of the error is that sentence and nothing else: a
            # longer text that ends with it is the output of something that ran
            if isinstance(data, str) and data.strip():
                terminated = data.strip() == phrase
            else:
                # no data on the error: the sentence after the short message
                # of Zabbix ("Invalid params.", "Not authorised.")
                whole = str(e).strip()
                terminated = whole.endswith(phrase) and len(whole) <= len(phrase) + 40
            if not terminated:
                raise
            client = self._reconnect(server)
            return self._do_call(client, method, params)
        except RedirectedError:
            # nothing was applied and nothing is sent again: the address is
            # answered by something that is not the Zabbix API
            raise
        except (ConnectionError, TimeoutError, ssl.SSLError, OSError) as e:
            if not resend_is_safe(method):
                try:
                    self._reconnect(server)   # the next call starts on a fresh connection
                except Exception:
                    logger.debug("Reconnect to '%s' after a lost answer failed", server, exc_info=True)
                raise UnknownOutcomeError(
                    f"The connection to Zabbix broke while {method} was waiting for its answer "
                    f"({type(e).__name__}: {e}). Zabbix may or may not have applied it, so the call "
                    f"was not sent again. Read the object back with a get call before repeating it."
                ) from e
            client = self._reconnect(server)
            return self._do_call(client, method, params)

    # -- the caller's own Zabbix token ([zabbix.<name>].user_token) ---------

    def caller_token(self, server: str) -> str | None:
        """The Zabbix API token this request brought for *server*, or None
        when the shared credential is to be used.

        Raises ``CallerTokenRequired`` when the server is set to
        ``user_token = "required"`` and the request has none. Outside an MCP
        HTTP request (stdio, the admin portal, background work) there is no
        caller, so the shared credential is used whatever the mode.
        """
        srv = self._config.zabbix_servers.get(server)
        mode = getattr(srv, "user_token", "off") if srv is not None else "off"
        if mode == "off":
            return None
        from zabbix_mcp.token_store import ZABBIX_TOKEN_HEADER, current_zabbix_tokens
        sent = current_zabbix_tokens.get()
        if sent is None:
            return None
        if not getattr(self._config.server, "allow_user_token", False):
            # switched off for the whole installation ([server].allow_user_token)
            if mode == "required":
                raise CallerTokenRequired(
                    f"Zabbix server '{server}' is set to serve calls only under the caller's own "
                    f"Zabbix API token (user_token = \"required\"), and that is switched off for this "
                    f"MCP server as a whole ([server].allow_user_token is not true; in the admin portal: "
                    f"Settings - TLS & Network Security - Caller's Zabbix token). An administrator has "
                    f"to change one of the two; until then this Zabbix server takes no tool calls.")
            return None
        token = sent.get(server)
        if token is None and "*" in sent:
            enabled = [n for n, c in self._config.zabbix_servers.items()
                       if getattr(c, "user_token", "off") != "off"]
            if len(enabled) > 1:
                # a token without a name would be sent to whichever of them
                # is called, and so shown to a Zabbix it was not issued by
                raise CallerTokenRequired(
                    f"{ZABBIX_TOKEN_HEADER} carries a token without a server name, and more than "
                    f"one Zabbix server here takes a caller's token ({', '.join(sorted(enabled))}). "
                    f"Send it as '{ZABBIX_TOKEN_HEADER}: <server>=<token>' (several pairs separated "
                    f"by commas), so each token only reaches the Zabbix it belongs to.")
            token = sent["*"]
        if token is None and mode == "required":
            raise CallerTokenRequired(
                f"Zabbix server '{server}' only serves calls made with the caller's own Zabbix API "
                f"token. Create an API token for your user in Zabbix (Users - API tokens) and send it "
                f"with every request in the header '{ZABBIX_TOKEN_HEADER}: <token>' "
                f"(or '{ZABBIX_TOKEN_HEADER}: {server}=<token>').")
        return token

    def acts_as_caller(self, server: str) -> bool:
        """Whether a call to *server* in this request runs under the caller's token (for the audit log)."""
        try:
            return self.caller_token(server) is not None
        except CallerTokenRequired:
            return False

    def _call_as_caller(self, server: str, method: str, params: Any, token: str) -> Any:
        """One Zabbix call signed with the caller's token instead of the shared one.

        Nothing is cached and nothing is retried under another identity: a
        token Zabbix refuses is the caller's error to read. A read is asked
        once more when the connection broke; a write is not (see ``call``).
        """
        import socket
        import ssl
        import urllib.error
        if not self._METHOD_RE.fullmatch(method):
            raise ValueError(
                f"Invalid API method format: '{method}'. "
                f"Expected 'object.method' (e.g. 'host.get')."
            )
        if str(method) == "user.checkAuthentication":
            # an API token is checked as "token", a session id as "sessionid":
            # call_with_session fills in the latter, which Zabbix answers with
            # "Session terminated" for a token
            params = dict(params or {})
            if not params.get("sessionid"):
                params.setdefault("token", token)
        failed_at = self._version_probe_failed.get(server)
        if server not in self._versions and (failed_at is None or time.monotonic() - failed_at > 30):
            # Where the token goes depends on the release (the body before
            # 6.4, the header from then on) and an unknown release gets the
            # header. The version is known once a generic tool was called, but
            # not after a start while Zabbix was down when the first call is a
            # resource or an extension tool: a Zabbix 5.4-6.2 then answered a
            # valid token with "Not authorized". apiinfo.version carries no
            # credential, so asking costs nobody's identity.
            try:
                version = self.call_with_session(server, "apiinfo.version", {}, "")
                if isinstance(version, str) and version:
                    self._versions[server] = version
                    self._version_probe_failed.pop(server, None)
            except Exception:  # noqa: BLE001 - the call below reports what is wrong
                # Not asked again for half a minute: with Zabbix down or slow,
                # every call would otherwise wait for request_timeout twice.
                self._version_probe_failed[server] = time.monotonic()
        try:
            return self.call_with_session(server, method, params, token)
        except (urllib.error.HTTPError, RedirectedError):
            raise
        except urllib.error.URLError as e:
            reason = getattr(e, "reason", None)
            if isinstance(reason, (ConnectionRefusedError, socket.gaierror)):
                # nothing was sent: the connection was never made, so there is
                # no doubt about the outcome (it used to be reported as unknown)
                raise ConnectionError(
                    f"Zabbix server '{server}' could not be reached ({reason}); {method} was not sent.") from e
            if not resend_is_safe(method):
                raise UnknownOutcomeError(
                    f"The connection to Zabbix broke while {method} was waiting for its answer "
                    f"({type(e).__name__}: {e}). Zabbix may or may not have applied it, so the call "
                    f"was not sent again. Read the object back with a get call before repeating it."
                ) from e
            return self.call_with_session(server, method, params, token)
        except (ConnectionError, TimeoutError, ssl.SSLError, OSError) as e:
            if not resend_is_safe(method):
                raise UnknownOutcomeError(
                    f"The connection to Zabbix broke while {method} was waiting for its answer "
                    f"({type(e).__name__}: {e}). Zabbix may or may not have applied it, so the call "
                    f"was not sent again. Read the object back with a get call before repeating it."
                ) from e
            return self.call_with_session(server, method, params, token)

    # Strict format: "object.method" — only ASCII letters, single dot separator.
    _METHOD_RE = re.compile(r"^[a-zA-Z]+\.[a-zA-Z]+$")

    def _do_call(self, client: ZabbixAPI, method: str, params: Any) -> Any:
        """Execute the actual API call by traversing the method path."""
        if not self._METHOD_RE.fullmatch(method):
            raise ValueError(
                f"Invalid API method format: '{method}'. "
                f"Expected 'object.method' (e.g. 'host.get')."
            )
        parts = method.split(".")
        obj: Any = client
        for part in parts:
            # zabbix_utils makes an API object for any name it does not know
            # (__getattr__). A name the client or the API object has for itself
            # (url, timeout, version, login, parent) is not a Zabbix API name:
            # "url.strip" would return the configured address of the server.
            if isinstance(obj, (_LibraryClient, _APIObject)) and (
                    part in getattr(obj, "__dict__", {}) or hasattr(type(obj), part)):
                raise ValueError(
                    f"Unknown Zabbix API method '{method}': '{part}' is not an object or a method "
                    f"of the Zabbix API. Expected 'object.method' (e.g. 'host.get')."
                )
            obj = getattr(obj, part)
        try:
            # Array-based methods (delete, history.clear, etc.) need positional arg
            if isinstance(params, list):
                return obj(params)
            return obj(**params)
        except ReplyLimitError as exc:
            raise _refused_reply(method, exc) from None

    def check_connection(self, server: str) -> dict:
        """Verify connectivity and auth (API token or user/password) to a Zabbix server.

        Returns dict with 'api_ok' and 'token_ok' status.
        Raises on connection failure.

        - Always uses a fresh client (force-reconnect) so the result
          reflects the *current* state of the Zabbix server, not a
          cached connection broken by TLS session expiry, NAT idle
          timeout, or a Zabbix daemon restart.
        - Retries up to 3 times on transient 403 / 429 / 5xx because
          Cloudflare-style WAFs in front of Zabbix randomly challenge
          direct JSON-RPC POSTs (no browser cookies, no JA3 match).
          The user-visible symptom was Test Connection flapping
          between OK and Error - reported 2026-04-27 as "obcas OK
          obcas ze to nejde, debilne". 1 + 1.5 + 2.5 s back-off
          gives the WAF time to cool off without making the user
          wait forever for a genuinely-unreachable server.
        """
        import time as _time
        delays = (0.0, 1.0, 1.5, 2.5)  # 4 attempts total
        last_exc: Exception | None = None
        for delay in delays:
            if delay:
                _time.sleep(delay)
            try:
                client = self._reconnect(server)
                client.api_version()
                try:
                    client.host.get(limit=1, output=["hostid"])
                    return {"api_ok": True, "token_ok": True}
                except Exception:
                    return {"api_ok": True, "token_ok": False}
            except Exception as exc:
                last_exc = exc
                msg = str(exc).lower()
                # Only retry on transient WAF-style hiccups. Genuine
                # config errors (DNS, TLS cert, refused) fail fast.
                if not ("403" in msg or "429" in msg or "502" in msg or "503" in msg or "504" in msg or "timed out" in msg or "timeout" in msg):
                    raise
        assert last_exc is not None
        raise last_exc

    def get_version(self, server: str) -> str:
        """Return the Zabbix API version string for the given server (cached)."""
        if server not in self._versions:
            client = self.connected(server)
            self._versions[server] = str(client.api_version())
        return self._versions[server]

    def check_write(self, server: str) -> None:
        """Raise ReadOnlyError if the server is read-only."""
        srv = self.get_server_config(server)
        if srv.read_only:
            raise ReadOnlyError(
                f"Server '{server}' is configured as read-only. "
                f"Set read_only = false in config to allow write operations."
            )

    def close(self) -> None:
        """Close all client connections. Skip logout for token-based auth."""
        for name, client in self._clients.items():
            try:
                # Token-based auth does not use sessions — logout is a no-op
                # that would generate a warning. Only logout for session-based auth.
                if not self.get_server_config(name).api_token:
                    client.logout()
                logger.info("Disconnected from '%s'", name)
            except Exception:
                logger.warning("Failed to disconnect from '%s'", name, exc_info=True)
        self._clients.clear()
