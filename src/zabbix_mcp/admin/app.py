#
# Zabbix MCP Server
# Copyright (C) 2026 initMAX s.r.o.
#
# This program is free software: you can redistribute it and/or modify it under
# the terms of the GNU Affero General Public License as published by the Free
# Software Foundation, version 3.
#

"""Admin portal Starlette application — route registration and middleware."""

from __future__ import annotations

import hmac as _hmac
import logging
import secrets as _secrets
import time as _time
from datetime import datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any

from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import HTMLResponse, JSONResponse, RedirectResponse, Response
from starlette.routing import Mount, Route
from starlette.staticfiles import StaticFiles

import jinja2

from zabbix_mcp import __version__
from zabbix_mcp.admin.audit_writer import write_audit
from zabbix_mcp.admin.auth import SessionManager, LoginRateLimiter
from zabbix_mcp.admin.log_text import log_safe
from zabbix_mcp.config import FORWARDED_BY, ignored_forwarded_warner, resolve_forwarded, trusted_proxy_matcher

if TYPE_CHECKING:
    from zabbix_mcp.config import AppConfig
    from zabbix_mcp.client import ClientManager
    from zabbix_mcp.token_store import TokenStore

logger = logging.getLogger("zabbix_mcp.admin")

#: a flash message: at most this many characters, and fewer than this many bytes
#: once percent-encoded into its cookie (a browser drops a cookie over 4 KB)
_FLASH_MAX_CHARS = 500
_FLASH_MAX_ENCODED = 3000

TEMPLATE_DIR = Path(__file__).parent / "templates"
STATIC_DIR = Path(__file__).parent / "static"

# A flash message travels in a cookie, and a cookie can be set from outside
# (a sibling subdomain, a plain-HTTP origin of the same site): only a message
# this process signed is shown. The key lives as long as the process; a
# message is read within seconds of being written.
_FLASH_KEY = _secrets.token_bytes(32)
#: how long a sign-in form stays valid (see AdminApp._login_form_token)
_LOGIN_FORM_SECONDS = 24 * 3600
#: what the logs show in place of a name typed at a failed sign-in that is no account
UNKNOWN_LOGIN_NAME = "(unknown user)"


def _flash_signature(encoded: str, flash_type: str) -> str:
    return _hmac.new(_FLASH_KEY, f"{flash_type}\n{encoded}".encode("utf-8", "replace"), "sha256").hexdigest()


def _same_origin(headers: dict) -> bool | None:
    """Whether a browser sent this request from a page of the portal itself.

    None when nothing says the request comes from a browser (no ``Origin``,
    no ``Sec-Fetch-Site``): a script. ``Sec-Fetch-Site`` is the browser's own
    statement and is believed; it is only sent to HTTPS and localhost
    origins. Without it the ``Origin`` is compared with the ``Host`` the
    request names, which differ behind a proxy that rewrites ``Host``.
    """
    site = headers.get(b"sec-fetch-site", b"").decode("latin-1").strip().lower()
    origin = headers.get(b"origin", b"").decode("latin-1").strip().lower()
    if site:
        return site in ("same-origin", "none")
    if not origin:
        return None
    from urllib.parse import urlsplit
    try:
        return urlsplit(origin).netloc == headers.get(b"host", b"").decode("latin-1").strip().lower()
    except ValueError:
        return False


def _peer_ip(scope: dict) -> str:
    """The client address of a request, for the POST rate limit.

    The portal's outermost layer (``_ForwardedMiddleware``) has already put
    the address a trusted proxy reports into the scope. A scope that did not
    pass through it is resolved here the same way: for a peer in
    ``[server].trusted_proxies`` the right-most ``X-Forwarded-For`` entry
    that is not a trusted proxy, for anybody else the TCP peer. Never the
    entries a client can put in front of the proxy's own - that would let
    any client claim any IP.
    """
    if scope.get(FORWARDED_BY) is None:
        admin_state = scope.get("app") and getattr(scope["app"], "state", None)
        adm = getattr(admin_state, "admin_app", None) if admin_state is not None else None
        if adm is not None:
            # addresses and networks, as on the MCP endpoint: string equality
            # never matched "10.0.0.0/24", so every user behind such a proxy
            # shared the proxy's rate-limit bucket
            is_trusted = getattr(adm, "is_trusted_proxy", None)
            if is_trusted is None:
                is_trusted = trusted_proxy_matcher(getattr(adm, "trusted_proxies", []) or [], warn=False)
            scope = resolve_forwarded(scope, is_trusted)
    client = scope.get("client") or ("", 0)
    return client[0] or "unknown"


class _ForwardedMiddleware:
    """Outermost layer of the portal: who the client is and which scheme it used.

    For a request through a proxy in ``[server].trusted_proxies`` the scope
    carries the client and the scheme that proxy reports
    (``config.resolve_forwarded``), so the login limit, the audit log, the
    session and the ``Secure`` flag of the cookie all go by the same values
    as the MCP endpoint. From anybody else ``X-Forwarded-*`` is not read:
    uvicorn runs without its own proxy handling, which believed every
    loopback peer whether it was listed or not.
    """

    def __init__(self, app, is_trusted) -> None:
        self.app = app
        self.state = app.state
        self._is_trusted = is_trusted
        self._note_ignored = ignored_forwarded_warner(is_trusted)

    async def __call__(self, scope, receive, send):
        resolved = resolve_forwarded(scope, self._is_trusted)
        if resolved.get(FORWARDED_BY) is None:
            self._note_ignored(scope)          # a local or private peer whose headers were not believed
        await self.app(resolved, receive, send)


def _same_text(expected: str, given: str) -> bool:
    """Whether *given* (a cookie, a header or a form field) is *expected*, in
    constant time. ``hmac.compare_digest`` raises TypeError for a str with a
    character outside ASCII: one such cookie, planted from a sibling
    subdomain, made every page answer 500, the sign-in page included.
    Compared as bytes, such a value is simply not the expected one."""
    import hmac as _hmac_mod
    return _hmac_mod.compare_digest(str(expected).encode("utf-8", "replace"),
                                    str(given).encode("utf-8", "replace"))


class _BodyTooLarge(Exception):
    """The request body passed the limit of its route while it was read."""


class _BodyLimitMiddleware:
    """Refuse a request body larger than its route can use (HTTP 413).

    Nothing limited the body: Starlette caps one form field at 1 MB but takes
    a thousand of them, and the login form is parsed before the credentials
    are looked at, so one unauthenticated POST of a few hundred megabytes was
    held in memory by the process that also serves MCP.

    The body is counted while the application reads it and is never held
    here. This layer used to read the whole body up to the limit before it
    called the application, so it sat in memory before the rate limit and
    before any handler had looked at the session: a few hundred slow
    connections without a session held 8 MB each. Now a body is read only
    when a handler asks for it, and the handlers ask after the session check.

    A request without a valid session gets the small limit on every path:
    the only form such a request may post is a sign-in.

    The limit holds for every method: it used to look at POST, PUT and PATCH
    only, and a HEAD with a body reached the form parser of a GET+POST route.
    """

    LOGIN = 64 * 1024
    FORM = 1024 * 1024
    UPLOAD = 8 * 1024 * 1024          # logo (5 MB) and report templates

    def __init__(self, app: Any) -> None:
        self.app = app
        self.state = app.state     # the layers hand the Starlette state outwards

    def _limit(self, path: str) -> int:
        if path in ("/login", "/oauth/login"):
            return self.LOGIN
        if path.startswith(("/settings/upload/", "/templates")):
            return self.UPLOAD
        return self.FORM

    def _has_session(self, scope: Any) -> bool:
        """Whether the request carries a session the portal knows.

        Without a portal behind this layer (it is built around a bare
        application in places) there is nobody to ask, and the limit of the
        route holds."""
        admin_app = getattr(self.state, "admin_app", None)
        if admin_app is None:
            return True
        try:
            from starlette.requests import cookie_parser
            cookie = b"; ".join(v for k, v in scope.get("headers", []) if k == b"cookie").decode("latin-1")
            token = cookie_parser(cookie).get("admin_session", "")
            return bool(token) and admin_app.sessions.validate_session(token) is not None
        except Exception:
            return False

    @staticmethod
    async def _refuse(send: Any) -> None:
        body = b"Request body too large"
        await send({"type": "http.response.start", "status": 413, "headers": [
            (b"content-type", b"text/plain; charset=utf-8"),
            (b"content-length", str(len(body)).encode()),
            (b"connection", b"close"),
        ]})
        await send({"type": "http.response.body", "body": body})

    async def __call__(self, scope: Any, receive: Any, send: Any) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        route_limit = self._limit(scope.get("path", ""))
        for name, value in scope.get("headers", []):
            if name == b"content-length":
                try:
                    if int(value) > route_limit:
                        await self._refuse(send)
                        return
                except ValueError:
                    pass  # not a number: the body itself is counted below
        # What a handler may read. A request without a session is still handed
        # on when it declares more than the small limit: its handler answers
        # with the way to the sign-in page and reads nothing.
        limit = route_limit if self._has_session(scope) else min(route_limit, self.LOGIN)
        state = {"size": 0, "started": False, "refused": False}

        async def counted_receive() -> Any:
            if state["refused"]:
                raise _BodyTooLarge()
            message = await receive()
            if message["type"] == "http.request":
                state["size"] += len(message.get("body", b""))
                if state["size"] > limit:
                    state["refused"] = True
                    if not state["started"]:
                        await self._refuse(send)
                    raise _BodyTooLarge()
            return message

        async def guarded_send(message: Any) -> None:
            if state["refused"]:
                return             # the 413 is the answer; whatever a handler still says is dropped
            if message["type"] == "http.response.start":
                state["started"] = True
            await send(message)

        try:
            await self.app(scope, counted_receive, guarded_send)
        except _BodyTooLarge:
            pass
        except Exception:
            if not state["refused"]:
                raise              # an error of the application, not of the limit


class _HeadAsGetMiddleware:
    """Hand a HEAD request to the routes as the GET it stands for.

    Starlette adds HEAD to every route that lists GET, and the form pages
    tell "show the form" from "save it" by ``method == "GET"``. A HEAD was
    therefore handled as a submission, and neither the CSRF check nor the POST
    rate limit counts a HEAD. The server leaves the body out of the answer to
    a HEAD by itself; it goes by the method the client sent, which is why the
    scope is copied here and not changed.
    """

    def __init__(self, app: Any) -> None:
        self.app = app
        self.state = app.state     # the layers hand the Starlette state outwards

    async def __call__(self, scope: Any, receive: Any, send: Any) -> None:
        if scope["type"] == "http" and scope.get("method") == "HEAD":
            scope = dict(scope, method="GET")
        await self.app(scope, receive, send)


class _PostRateLimitMiddleware:
    """ASGI middleware: rate-limit POST requests per client IP.

    Keyed by client IP (not session cookie prefix) - rotating the cookie
    must not create a fresh bucket.

    Test-connection probes (`/servers/<name>/test`) are exempt because
    `/servers` fan-outs one POST per server card on page load via
    `hx-trigger="load"`. With 30+ servers (or a quick reload) this would
    eat the bucket and silently leave half the cards stuck in "Checking..."
    They are idempotent reads, no auth-state mutation, no write to disk.
    """

    # Path predicates evaluated against scope["path"]. The endpoint is
    # `/servers/<server_name>/test` so we match by suffix.
    EXEMPT_SUFFIXES = ("/test", "/test-new")

    def __init__(self, app: Starlette, max_requests: int = 30, window: int = 60) -> None:
        self.app = app
        self.state = app.state  # Forward state access for Starlette compatibility
        self.max_requests = max_requests
        self.window = window
        self._requests: dict[str, list[float]] = {}

    async def __call__(self, scope, receive, send):
        if scope["type"] == "http":
            method = scope.get("method", "GET")
            path = scope.get("path", "")
            if method == "POST" and dict(scope.get("headers", [])).get(
                    b"sec-fetch-site", b"").strip().lower() == b"cross-site":
                # A form another site makes the browser send. No page of the
                # portal is posted to from elsewhere, and counted here such
                # posts used up the limit of the address they came from: the
                # people at that address then got 429 on every form.
                resp = Response("This request was sent by a page of another site and was not accepted. "
                                "Open the portal and use its own pages.", status_code=403)
                await resp(scope, receive, send)
                return
            if method == "POST" and not (
                path.startswith("/servers/") and path.endswith(self.EXEMPT_SUFFIXES)
            ):
                import time
                key = _peer_ip(scope)
                now = time.time()
                if key not in self._requests:
                    self._requests[key] = []
                self._requests[key] = [t for t in self._requests[key] if now - t < self.window]
                # Periodic cleanup: remove stale keys to prevent memory leak
                if len(self._requests) > 1000:
                    stale = [k for k, v in self._requests.items() if not v or now - v[-1] > self.window]
                    for k in stale:
                        del self._requests[k]
                if len(self._requests[key]) >= self.max_requests:
                    resp = Response("Rate limit exceeded. Max 30 POST requests per minute.", status_code=429)
                    await resp(scope, receive, send)
                    return
                self._requests[key].append(now)
        await self.app(scope, receive, send)


# No plugins, no <base> pointing elsewhere, not framed by another site.
# (Scripts stay inline in the templates for now.)
_PORTAL_CSP = b"object-src 'none'; base-uri 'self'; frame-ancestors 'self'"


class _SecurityHeadersMiddleware:
    """ASGI middleware that adds the standard hardening headers to
    every response. Cheap defense-in-depth on top of the existing
    CSRF / SameSite / rate-limit protections.

    - Cache-Control: no-store on authenticated HTML so browser back
      buttons / forward proxies cannot replay an admin page that
      contains an API token (e.g. /servers/create after validation
      failure now re-renders with the typed token in the input).
    - X-Content-Type-Options: nosniff stops IE/old-browser MIME
      guessing tricks.
    - X-Frame-Options: DENY blocks clickjacking by refusing to be
      embedded in another site's iframe.
    - Referrer-Policy: same-origin keeps token names / URL paths
      out of the Referer header on outbound clicks.
    - Strict-Transport-Security (only when TLS is on) tells the
      browser HTTPS for next 6 months.
    """

    def __init__(self, app: Starlette, *, tls_enabled: bool = False) -> None:
        self.app = app
        self.state = app.state
        self.tls_enabled = tls_enabled

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        path = scope.get("path", "") or ""
        # Static files can be cached normally - they are public, no
        # secrets, and forcing no-store would tank performance.
        is_static = path.startswith("/static/")

        async def _wrapped_send(event):
            if event["type"] == "http.response.start":
                headers = list(event.get("headers", []))
                # Don't double-add - some endpoints already set
                # specific cache directives (login redirect, etc.).
                seen = {h[0].lower() for h in headers}
                add: list[tuple[bytes, bytes]] = []
                if not is_static:
                    if b"cache-control" not in seen:
                        add.append((b"cache-control", b"no-store, no-cache, must-revalidate"))
                if b"x-content-type-options" not in seen:
                    add.append((b"x-content-type-options", b"nosniff"))
                if b"x-frame-options" not in seen:
                    add.append((b"x-frame-options", b"DENY"))
                if b"referrer-policy" not in seen:
                    add.append((b"referrer-policy", b"same-origin"))
                if b"content-security-policy" not in seen:
                    # what holds for every page; the template previews set a stricter one
                    add.append((b"content-security-policy", _PORTAL_CSP))
                if self.tls_enabled and b"strict-transport-security" not in seen:
                    # 6 months, no preload / subdomains - safe default
                    # for self-hosted deployments behind their own DNS.
                    add.append((b"strict-transport-security", b"max-age=15552000"))
                event = dict(event)
                event["headers"] = headers + add
            await send(event)

        await self.app(scope, receive, _wrapped_send)


def _wants_html(headers: dict) -> bool:
    """True for a page navigation or a plain form post of a browser.

    A script (fetch, htmx, anything that asks for JSON) keeps the JSON answer.
    """
    accept = headers.get(b"accept", b"").decode("latin-1").lower()
    if "application/json" in accept or b"hx-request" in headers or b"x-requested-with" in headers:
        return False
    return "text/html" in accept


def _csrf_expired_page(headers: dict) -> str:
    """The standalone page for a form whose CSRF token is stale or missing."""
    import html as _html
    from urllib.parse import urlsplit
    back = "/"
    try:
        referer = urlsplit(headers.get(b"referer", b"").decode("latin-1"))
        host = headers.get(b"host", b"").decode("latin-1")
        path = referer.path
        if (path.startswith("/") and not path.startswith("//") and "\\" not in path
                and (not referer.netloc or referer.netloc == host)):
            back = path
    except ValueError:
        pass  # an unparseable Referer: the link goes back to the start page
    return (
        '<!DOCTYPE html>\n<html lang="en">\n<head>\n<meta charset="utf-8">\n'
        '<meta name="viewport" content="width=device-width, initial-scale=1">\n'
        '<title>This form expired - Zabbix MCP</title>\n'
        '<style>body{font-family:system-ui,sans-serif;max-width:34rem;margin:15vh auto;padding:0 1.5rem;'
        'line-height:1.5;color:#0d142d;background:#fff}'
        '@media (prefers-color-scheme:dark){body{color:#e6e9f0;background:#0d142d}a{color:#8fb4ff}}</style>\n'
        '</head>\n<body>\n<main>\n<h1>This form expired</h1>\n'
        '<p>The page was open too long, or you signed in again in another tab. Nothing was changed.</p>\n'
        f'<p><a href="{_html.escape(back, quote=True)}">Go back and reload the page</a></p>\n'
        '</main>\n</body>\n</html>\n'
    )


class _CsrfMiddleware:
    """ASGI middleware: validate CSRF token on unsafe methods.

    SameSite=Strict session cookies are our first line of defense, but on
    older browsers and in subdomain-overlap scenarios they are not
    sufficient. This double-submit token check requires every unsafe
    request (POST/PUT/PATCH/DELETE) to carry a `csrf_token` form field
    (or `X-CSRF-Token` header) that matches the authenticated session's
    token. Unauthenticated POSTs (login) and health endpoints are
    allowed through.
    """

    EXEMPT_PATHS = {"/login", "/health", "/api/mcp-status", "/api/server-status"}
    UNSAFE_METHODS = {"POST", "PUT", "PATCH", "DELETE"}

    def __init__(self, app: Starlette) -> None:
        self.app = app
        self.state = app.state

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        method = scope.get("method", "GET")
        path = scope.get("path", "")
        if method not in self.UNSAFE_METHODS or path in self.EXEMPT_PATHS:
            await self.app(scope, receive, send)
            return

        # Extract session cookie + its CSRF token (if authenticated)
        admin_app = self.state.admin_app if hasattr(self.state, "admin_app") else None
        headers = dict(scope.get("headers", []))
        cookie = b"; ".join(v for k, v in scope.get("headers", []) if k == b"cookie").decode("latin-1")
        # The handlers read the cookie as Starlette does (the last of a name wins); this
        # check must judge the same session. Two admin_session cookies are refused: one
        # planted from a sibling subdomain in front of the real one passed this check
        # unchecked while the handler acted on the real session.
        from starlette.requests import cookie_parser
        sent = [part.strip().partition("=")[0].strip() for part in cookie.split(";")]
        if sent.count("admin_session") > 1:
            await send({"type": "http.response.start", "status": 403,
                        "headers": [(b"content-type", b"text/plain; charset=utf-8")]})
            await send({"type": "http.response.body",
                        "body": b"More than one admin_session cookie; clear the cookies of this site and log in again."})
            return
        session_token = cookie_parser(cookie).get("admin_session", "")

        session = None
        if admin_app is not None and session_token:
            session = admin_app.sessions.validate_session(session_token)

        if session is None:
            # Unauthenticated POST to a protected endpoint - let the
            # downstream auth check return 401/303, no CSRF to validate.
            await self.app(scope, receive, send)
            return

        # Extract submitted token from header or form body.
        submitted = headers.get(b"x-csrf-token", b"").decode("utf-8", "replace")
        if not submitted:
            # Read body for form submissions. We have to buffer the body
            # and re-emit it to downstream so form handlers still see it.
            body = b""
            more_body = True
            while more_body:
                msg = await receive()
                if msg["type"] == "http.request":
                    body += msg.get("body", b"")
                    more_body = msg.get("more_body", False)
                else:
                    break
            content_type = headers.get(b"content-type", b"").decode().split(";")[0].strip()
            if content_type == "application/x-www-form-urlencoded":
                from urllib.parse import parse_qs
                try:
                    fields = parse_qs(body.decode("utf-8", errors="replace"))
                    submitted = fields.get("csrf_token", [""])[0]
                except Exception:
                    submitted = ""
            elif content_type == "multipart/form-data":
                # Cheap scan for the csrf_token field without fully
                # parsing the multipart body (that is done downstream).
                marker = b'name="csrf_token"'
                idx = body.find(marker)
                if idx != -1:
                    tail = body[idx + len(marker):]
                    # Skip CRLF CRLF separating headers from value
                    sep = tail.find(b"\r\n\r\n")
                    if sep != -1:
                        val_start = sep + 4
                        val_end = tail.find(b"\r\n", val_start)
                        if val_end != -1:
                            submitted = tail[val_start:val_end].decode(errors="replace")

            # Re-emit the buffered body to downstream handlers.
            async def replay() -> dict:
                return {"type": "http.request", "body": body, "more_body": False}

            original_receive = receive
            sent = {"done": False}

            async def new_receive():
                if not sent["done"]:
                    sent["done"] = True
                    return await replay()
                return await original_receive()

            receive = new_receive

        import hmac as _hmac
        if not submitted or not _same_text(session.csrf_token, submitted):
            logger.warning("CSRF validation failed for user '%s' path=%s", session.user, path)
            if _wants_html(headers):
                # a form posted by a browser: a page, not raw JSON
                resp: Response = HTMLResponse(_csrf_expired_page(headers), status_code=403)
            else:
                resp = JSONResponse(
                    {"error": "csrf_token_invalid", "error_description": "CSRF token missing or invalid"},
                    status_code=403,
                )
            await resp(scope, receive, send)
            return

        await self.app(scope, receive, send)


# Handle to the running AdminApp, set in AdminApp.__init__. Lets code
# outside the admin package (the OAuth client persister in server.py)
# refresh the restart-drift baseline after a runtime config write that
# does not actually require a restart. None when the admin portal is
# disabled - callers treat that as a no-op.
_LIVE_ADMIN_APP: "AdminApp | None" = None


def refresh_config_baseline() -> None:
    """The process has already taken what it just wrote to config.toml
    (a dynamically registered OAuth client): the file is not "changed
    outside the portal" and nothing waits for a restart because of it.

    No-op when the admin portal is not running. See issue #69.
    """
    app = _LIVE_ADMIN_APP
    if app is not None:
        app._snapshot_config()


class AdminApp:
    """Admin portal application.

    Wraps a Starlette app with session auth and Jinja2 template rendering.
    CSRF protection via SameSite=Strict session cookies.
    """

    def __init__(
        self,
        config: AppConfig,
        config_path: str,
        client_manager: ClientManager,
        token_store: TokenStore,
        oauth_provider: object | None = None,
        reloader: object | None = None,
        health_monitor: object | None = None,
        session_file: object | None = None,
    ) -> None:
        self.config = config
        self.config_path = config_path
        self.client_manager = client_manager
        self.token_store = token_store
        # Optional reference to the in-process OAuth 2.1 provider so the
        # admin UI can list / revoke registered clients and see live
        # access-token / refresh-token counts.  ``None`` when [oauth] is
        # disabled - the OAuth Clients page handles that by showing an
        # informational empty state instead of failing.
        self.oauth_provider = oauth_provider

        # Session management
        import secrets
        signing_key = secrets.token_hex(32)
        # With a file ([admin] sessions_over_restart, handed in by the server)
        # the sign-ins outlive a restart; each one from the file is checked
        # against the user in config.toml when its cookie comes back.
        self.sessions = SessionManager(signing_key, session_file=session_file, config_path=config_path)
        self.rate_limiter = LoginRateLimiter()
        if oauth_provider is not None:
            # One count for both doors: the OAuth sign-in on the MCP port checks
            # the same passwords, and with a counter of its own it doubled the
            # guesses an address had.
            from zabbix_mcp import oauth_login
            oauth_login.share_login_limiter(self.rate_limiter)
        self._flash_signing_key = _FLASH_KEY
        self._login_form_key = secrets.token_bytes(32)

        # Trusted reverse proxies from config; X-Forwarded-* is only
        # honored when the direct peer is in this list (_ForwardedMiddleware).
        trusted_cfg = getattr(config.server, "trusted_proxies", None) or []
        self.trusted_proxies = list(trusted_cfg)
        # the MCP endpoint logs an entry that is not an address or a network;
        # a configuration reload puts a new list in (_on_config_applied)
        from zabbix_mcp.config import LiveProxyMatcher
        self.is_trusted_proxy = LiveProxyMatcher(self.trusted_proxies, warn=False)

        # What a changed config.toml means for the running server: most of it
        # is applied when it is saved, the rest waits for a restart and is
        # listed (zabbix_mcp.reload). The server hands its reloader in; one
        # of our own serves a portal built without a server (tests).
        if reloader is None:
            from zabbix_mcp.reload import ConfigReloader
            reloader = ConfigReloader(config, config_path)
        self.reloader = reloader
        self.reloader.on_apply("The admin portal", self._on_config_applied)
        self.health_monitor = health_monitor
        # Kept for the views that still set it; the banner goes by
        # reloader.pending (see _compute_restart_needed).
        self.restart_needed = False
        # Expose the live instance so runtime config writers that do NOT
        # need a restart (OAuth dynamic client registration) can refresh
        # the baseline instead of tripping the drift detector - issue #69.
        global _LIVE_ADMIN_APP
        _LIVE_ADMIN_APP = self
        self.start_time = datetime.now()

        # Jinja2 environment
        self.jinja = jinja2.Environment(
            loader=jinja2.FileSystemLoader(str(TEMPLATE_DIR)),
            autoescape=True,
        )

        # Build Starlette app
        self.app = self._build_app()

        # Background update checker - polls GitHub releases hourly,
        # surfaces "vX.Y available" banner. Operator can disable via
        # [admin].update_check_enabled = false in config.toml.
        try:
            from zabbix_mcp.admin.update_check import get_checker
            update_check_enabled = True
            try:
                from zabbix_mcp.admin.config_writer import load_config_document, TOMLKIT_AVAILABLE
                if TOMLKIT_AVAILABLE:
                    doc = load_config_document(self.config_path)
                    # a quoted "false" is off too, as for every other switch
                    from zabbix_mcp.config import parse_bool
                    update_check_enabled = parse_bool(
                        doc.get("admin", {}).get("update_check_enabled", True), True) is not False
            except Exception:
                logger.debug("Update check: [admin].update_check_enabled could not be read; it stays on", exc_info=True)
            get_checker().start(enabled=update_check_enabled)
        except Exception as exc:
            logger.debug("Update checker not started: %s", exc)

    def _snapshot_config(self) -> None:
        """The running process already holds what was just written to
        config.toml (issue #69: dynamic OAuth client registration appends an
        ``[oauth_clients.<id>]`` section so the client survives the next
        boot - the provider has it in memory, so neither a restart nor an
        "apply" is owed for it).
        """
        try:
            # not while the file holds edits made by hand that were never applied:
            # marking it "applied" would hide them, and the next save would then
            # apply them on the quiet
            if not self.reloader.outside_pending:
                self.reloader.mark_applied()
        except Exception:
            # Never let this break startup or a registration.
            pass

    def _compute_restart_needed(self) -> bool:
        """Whether a saved setting waits for a restart.

        Since v1.45 a change is applied when it is saved, and only the
        settings that cannot be changed in a running process (the listen
        address and port, the tool catalog, ...) wait. Which ones wait is
        compared against what the server started with, so putting the old
        value back clears the banner without a restart (reported
        2026-04-17: "I removed changes that required restart. Why ask me
        to still do that").
        """
        return bool(self.reloader.pending)

    def config_state(self) -> dict:
        """What the header, the banners and the dashboard say about the configuration."""
        r = self.reloader
        try:
            file_changed = r.file_changed()
            file_error = r.file_broken()
        except Exception:
            file_changed, file_error = False, ""
        last = r.last
        return {
            "pending": list(r.pending),
            "file_changed": file_changed and not file_error,
            "file_error": file_error,
            "last_at": datetime.fromtimestamp(last.at).strftime("%Y-%m-%d %H:%M:%S") if last else "",
            "last_source": (last.source if last else ""),
            "last_user": (last.user if last else ""),
            "last_ok": (last.ok if last else True),
            "last_summary": (last.summary() if last else ""),
        }

    def apply_config(self, user: str = "", source: str = "portal", ip: str = ""):
        """Take config.toml as it is now into the running server.

        Every view that writes the file calls this afterwards. Returns the
        ``ReloadResult``; ``saved_message`` turns it into what the operator reads.
        """
        result = self.reloader.apply(source=source, user=user)
        if source != "portal" or not result.ok:
            try:
                from zabbix_mcp.admin.audit_writer import write_audit
                write_audit(
                    "config_reload", user=user, target_type="config",
                    details={"ok": result.ok, "source": source, "summary": result.summary()[:400]}, ip=ip)
            except Exception:
                logger.debug("Could not audit the configuration reload", exc_info=True)
        return result

    def saved_message(self, text: str, user: str = "", ip: str = "") -> tuple[str, str]:
        """Apply the file just saved and say what became of it: (message, flash type).

        *text* is what was done ("Server 'x' added."). Appended: nothing when
        it is all in effect, what waits for a restart, or why it was not applied.
        """
        r = self.reloader
        if r.outside_pending:
            # the save itself is on disk, but the file also holds edits made by hand
            # that nobody asked to apply: nothing is applied until "Apply Now"
            return (f"{text} config.toml also holds changes made outside the portal that were "
                    "never applied, so this save waits with them (a token change is in effect). "
                    "\"Apply now\" at the top of the page applies all of it."), "warning"
        if r.last is not None and r.last.source == "save" and not r.file_changed():
            # the server applied this save when the file was written (config_writer's
            # listener); its result is the one to report, a second apply would find nothing
            result = r.last
            if not result.ok:
                self.apply_config(user=user, ip=ip)      # for the audit entry of the failure
        else:
            result = self.apply_config(user=user, ip=ip)
        if not result.ok:
            message, kind = f"{text} Saved, but not applied: {result.error}", "warning"
        elif result.pending:
            waiting = ", ".join(c.label for c in result.pending)
            message, kind = f"{text} Waiting for a restart: {waiting}.", "warning"
        else:
            message, kind = f"{text} In effect now, no restart needed.", "success"
        if result.ok and result.warnings:
            message, kind = message + " " + " ".join(result.warnings), "warning"
        # render() drops a flash cookie longer than 500 characters
        return (message if len(message) <= 480 else message[:477] + "..."), kind

    def _on_config_applied(self, result: object, info: dict) -> None:
        """The portal's own part of a configuration reload."""
        changed = info.get("changed", set())
        if "server.trusted_proxies" in changed:
            self.trusted_proxies = list(self.config.server.trusted_proxies or [])
            self.is_trusted_proxy.update(self.trusted_proxies)
        if "admin.update_check_enabled" in changed:
            try:
                from zabbix_mcp.admin.update_check import get_checker
                from zabbix_mcp.config import parse_bool
                enabled = parse_bool(((info.get("raw") or {}).get("admin") or {}).get("update_check_enabled", True),
                                     True) is not False
                get_checker().start(enabled=enabled)
            except Exception:
                logger.debug("Update checker not switched", exc_info=True)
        if getattr(result, "source", "") == "SIGHUP":
            # A reload by signal (systemctl reload, install.sh reload). One asked
            # for in the portal is audited by apply_config, with the user and the
            # address; a save in the portal has an audit entry of its own.
            try:
                from zabbix_mcp.admin.audit_writer import write_audit
                write_audit("config_reload", user=getattr(result, "user", "") or "", target_type="config",
                            details={"ok": True, "source": result.source, "summary": result.summary()[:400]})
            except Exception:
                logger.debug("Could not audit the configuration reload", exc_info=True)

    def _build_app(self) -> Starlette:
        from zabbix_mcp.admin.views.dashboard import dashboard
        from zabbix_mcp.admin.views.tokens import token_list, token_create, token_detail, token_revoke, token_delete, token_bulk_delete, token_regenerate
        from zabbix_mcp.admin.views.users import user_list, user_create, user_detail, user_delete, user_bulk_delete
        from zabbix_mcp.admin.views.servers import servers_view, server_create, server_edit, server_delete, server_test, server_restart, server_test_new
        from zabbix_mcp.admin.views.templates import template_list, template_create, template_edit, template_preview, template_delete, template_generate, template_bulk_delete
        from zabbix_mcp.admin.views.settings import settings_view, settings_update
        from zabbix_mcp.admin.views.uploads import upload_logo, upload_tls_cert, upload_tls_key
        from zabbix_mcp.admin.views.audit import audit_view, audit_export
        from zabbix_mcp.admin.views.wizard import wizard_view
        from zabbix_mcp.admin.views.usage import usage_api, usage_export, usage_view
        from zabbix_mcp.admin.views.charts import (
            chart_delete, chart_expire, chart_image, chart_keep, charts_delete_many, charts_view,
        )
        from zabbix_mcp.admin.views.oauth_clients import (
            oauth_clients_list, oauth_client_detail, oauth_client_revoke,
            oauth_client_scope_update, oauth_client_settings_update, oauth_disable, oauth_enable, oauth_keep_on,
        )

        routes = [
            Route("/health", self._admin_health, methods=["GET"]),
            Route("/api/mcp-status", self._mcp_status, methods=["GET"]),
            Route("/api/server-status", self._server_status, methods=["GET"]),
            Route("/api/check-updates", self._check_updates, methods=["POST"]),
            Route("/api/health", self._health_api, methods=["GET"]),
            Route("/usage", usage_view, methods=["GET"]),
            Route("/usage/export", usage_export, methods=["GET"]),
            Route("/api/usage", usage_api, methods=["GET"]),
            Route("/config/reload", self._config_reload, methods=["POST"]),
            Route("/login", self._login, methods=["GET", "POST"]),
            Route("/logout", self._logout, methods=["POST"]),
            Route("/", dashboard),
            Route("/wizard", wizard_view, methods=["GET"]),
            Route("/tokens", token_list),
            Route("/tokens/create", token_create, methods=["GET", "POST"]),
            Route("/tokens/bulk-delete", token_bulk_delete, methods=["POST"]),
            Route("/tokens/{token_id}", token_detail, methods=["GET", "POST"]),
            Route("/tokens/{token_id}/revoke", token_revoke, methods=["POST"]),
            Route("/tokens/{token_id}/regenerate", token_regenerate, methods=["POST"]),
            Route("/tokens/{token_id}/delete", token_delete, methods=["POST"]),
            Route("/users", user_list),
            Route("/users/create", user_create, methods=["GET", "POST"]),
            Route("/users/bulk-delete", user_bulk_delete, methods=["POST"]),
            Route("/users/{username}", user_detail, methods=["GET", "POST"]),
            Route("/users/{username}/delete", user_delete, methods=["POST"]),
            Route("/servers", servers_view),
            Route("/servers/create", server_create, methods=["POST"]),
            Route("/servers/{server_name}/edit", server_edit, methods=["GET", "POST"]),
            Route("/servers/{server_name}/delete", server_delete, methods=["POST"]),
            Route("/servers/restart", server_restart, methods=["POST"]),
            Route("/servers/test-new", server_test_new, methods=["POST"]),
            Route("/servers/{server_name}/test", server_test, methods=["POST"]),
            Route("/templates", template_list),
            Route("/templates/create", template_create, methods=["GET", "POST"]),
            Route("/templates/bulk-delete", template_bulk_delete, methods=["POST"]),
            Route("/templates/generate", template_generate, methods=["POST"]),
            Route("/templates/preview", template_preview, methods=["POST"]),
            Route("/templates/{template_id}", template_edit, methods=["GET", "POST"]),
            Route("/templates/{template_id}/preview", template_preview, methods=["GET", "POST"]),
            Route("/templates/{template_id}/delete", template_delete, methods=["POST"]),
            Route("/settings", settings_view, methods=["GET"]),
            Route("/settings/upload/logo", upload_logo, methods=["POST"]),
            Route("/settings/upload/tls_cert", upload_tls_cert, methods=["POST"]),
            Route("/settings/upload/tls_key", upload_tls_key, methods=["POST"]),
            Route("/settings/{section}", settings_update, methods=["POST"]),
            Route("/charts", charts_view, methods=["GET"]),
            Route("/charts/delete-many", charts_delete_many, methods=["POST"]),
            Route("/charts/{chart_id}/image", chart_image, methods=["GET"]),
            Route("/charts/{chart_id}/delete", chart_delete, methods=["POST"]),
            Route("/charts/{chart_id}/keep", chart_keep, methods=["POST"]),
            Route("/charts/{chart_id}/expire", chart_expire, methods=["POST"]),
            Route("/audit", audit_view),
            Route("/audit/export", audit_export),
            Route("/oauth-clients", oauth_clients_list, methods=["GET"]),
            Route("/oauth-clients/enable", oauth_enable, methods=["POST"]),
            Route("/oauth-clients/disable", oauth_disable, methods=["POST"]),
            Route("/oauth-clients/keep-on", oauth_keep_on, methods=["POST"]),
            Route("/oauth-clients/{client_id}", oauth_client_detail, methods=["GET"]),
            Route("/oauth-clients/{client_id}/scope", oauth_client_scope_update, methods=["POST"]),
            Route("/oauth-clients/{client_id}/settings", oauth_client_settings_update, methods=["POST"]),
            Route("/oauth-clients/{client_id}/revoke", oauth_client_revoke, methods=["POST"]),
            Route("/favicon.ico", self._favicon, methods=["GET"]),
            Mount("/static", app=StaticFiles(directory=str(STATIC_DIR)), name="static"),
        ]

        async def not_found(request: Request, exc: Exception) -> Response:
            """Redirect 404s to dashboard (if logged in) or login."""
            # only a navigation: a subresource a signed-in browser asks for on its
            # own (an icon, a source map) set the flash, and the next page showed it
            navigation = ("text/html" in request.headers.get("accept", "").lower()
                          and "hx-request" not in request.headers)
            if request.method == "GET" and not navigation:
                return Response("Not Found", status_code=404, media_type="text/plain")
            if request.method == "GET":
                session = self._get_session(request)
                if session:
                    # say so: a mistyped or outdated address used to land on
                    # the dashboard without a word
                    path = request.url.path
                    shown = path if len(path) <= 80 else path[:77] + "..."
                    return self.flash_redirect("/", f"There is no page at {shown}. This is the dashboard.", "warning")
                return RedirectResponse("/login", status_code=303)
            return HTMLResponse("Not Found", status_code=404)

        app = Starlette(routes=routes, exception_handlers={404: not_found})
        app.state.admin_app = self

        # Wrap (innermost first):
        #   0. a HEAD is routed as a GET, never as a form submission
        #   1. CSRF validates the body
        #   2. POST rate limit rejects before body decode
        #   3. Security headers add Cache-Control / X-Frame / nosniff
        #      / Referrer-Policy / HSTS to every response (and short-
        #      circuit doesn't strip them - the wrapped send hook
        #      runs after the inner app produces the response).
        tls_on = bool(getattr(self.config.server, "tls_cert_file", None))
        csrf_app = _CsrfMiddleware(_HeadAsGetMiddleware(app))
        rate_app = _PostRateLimitMiddleware(csrf_app)
        #   4. Body size: nothing reads more of a request than its form may hold
        limited_app = _BodyLimitMiddleware(rate_app)
        headers_app = _SecurityHeadersMiddleware(limited_app, tls_enabled=tls_on)
        #   5. outermost: the client and the scheme a trusted proxy reports
        return _ForwardedMiddleware(headers_app, self.is_trusted_proxy)

    def render(self, template_name: str, request: Request, context: dict | None = None, status_code: int = 200) -> HTMLResponse:
        """Render a Jinja2 template with common context."""
        ctx: dict[str, Any] = {
            "version": __version__,
            "server_name": "MCP: {}:{}/{}".format(
                getattr(self.config, "_runtime_host", None) or self.config.server.host,
                getattr(self.config, "_runtime_port", None) or self.config.server.port,
                "sse" if (getattr(self.config, "_runtime_transport", None) or self.config.server.transport) == "sse" else "mcp",
            ),
            "current_user": "",
            "active": "",
            "flash_message": None,
            "flash_type": "info",
            "year": datetime.now().year,
            "restart_needed": self._compute_restart_needed(),
            "config_state": self.config_state(),
        }
        try:
            from zabbix_mcp.admin.update_check import get_checker
            ctx["update_info"] = get_checker().to_context()
        except Exception:
            ctx["update_info"] = {"available": False}
        # Detect "host = 0.0.0.0 + no public_url" misconfig - on every
        # page render so the operator sees the banner until they fix
        # it. Cheap (just attribute reads, no I/O). When triggered we
        # also pre-compute the bogus URL the server is currently
        # advertising so the banner can quote it concretely.
        srv = self.config.server
        ctx["public_url_missing"] = (
            srv.transport in ("http", "sse")
            and srv.host in ("0.0.0.0", "::")
            and not (getattr(srv, "public_url", "") or "").strip()
        )
        if ctx["public_url_missing"]:
            scheme = "https" if srv.tls_cert_file else "http"
            ctx["public_url_missing_advertised"] = f"{scheme}://{srv.host}:{srv.port}/"

        # Session user
        session = self._get_session(request)
        if session:
            ctx["current_user"] = session.user
            ctx["current_user_role"] = session.role
            ctx["csrf_token"] = session.csrf_token
        else:
            ctx["csrf_token"] = ""

        # Consume flash message from cookie (set by redirects)
        flash_cookie = request.cookies.get("_flash")
        flash_type_cookie = request.cookies.get("_flash_type")
        flash_fits = bool(flash_cookie) and len(flash_cookie) < _FLASH_MAX_ENCODED
        if flash_cookie and not _same_text(
                _flash_signature(flash_cookie, flash_type_cookie or "info"),
                request.cookies.get("_flash_sig", "")):
            # not written by this server (or by one before a restart): not shown, and cleared below
            flash_fits = False
        if flash_cookie:
            from urllib.parse import unquote as _unquote
            flash_cookie = _unquote(flash_cookie)
        if flash_cookie and not ctx.get("flash_message"):
            # Validate: only accept reasonable flash messages (prevents cookie injection XSS).
            # The same two limits flash_redirect writes within.
            if flash_fits and len(flash_cookie) <= _FLASH_MAX_CHARS and flash_type_cookie in (None, "info", "success", "warning", "danger"):
                ctx["flash_message"] = flash_cookie
                ctx["flash_type"] = flash_type_cookie or "info"

        if context:
            ctx.update(context)

        template = self.jinja.get_template(template_name)
        html = template.render(**ctx)
        response = HTMLResponse(html, status_code=status_code)
        # Clear flash cookies after consuming
        if flash_cookie:
            response.delete_cookie("_flash")
            response.delete_cookie("_flash_type")
            response.delete_cookie("_flash_sig")
        return response

    @staticmethod
    def flash_redirect(url: str, message: str, flash_type: str = "success", status_code: int = 303) -> RedirectResponse:
        """Redirect with a flash message stored in a cookie."""
        response = RedirectResponse(url, status_code=status_code)
        if len(message) > _FLASH_MAX_CHARS:
            # the reader of this cookie drops anything longer, and a message
            # that long (a validation error quoting a value) was then lost whole
            message = message[:_FLASH_MAX_CHARS - 3] + "..."
        # percent-encoded: a cookie value is Latin-1, and a message that quotes
        # a file name or an address with any other character (c with a caron,
        # an ellipsis) raised UnicodeEncodeError - the user got a 500 instead
        from urllib.parse import quote as _quote
        encoded = _quote(message, safe=" ")
        if len(encoded) >= _FLASH_MAX_ENCODED:
            # 500 characters of non-Latin text are more than 4 KB encoded, and a
            # browser drops a cookie that large: cut by the encoded size, on a
            # character boundary
            kept, size = [], 3
            for char in message[:_FLASH_MAX_CHARS - 3]:
                size += len(_quote(char, safe=" "))
                if size >= _FLASH_MAX_ENCODED:
                    break
                kept.append(char)
            encoded = _quote("".join(kept) + "...", safe=" ")
        response.set_cookie("_flash", encoded, max_age=10, httponly=True, samesite="strict")
        response.set_cookie("_flash_type", flash_type, max_age=10, httponly=True, samesite="strict")
        response.set_cookie("_flash_sig", _flash_signature(encoded, flash_type), max_age=10, httponly=True,
                            samesite="strict")
        return response

    def refuse(self, session: Any, back: str, need: str) -> RedirectResponse:
        """The answer to a request the signed-in role may not make.

        It was a bare redirect to the list page: whoever pressed Save, Delete
        or Add as a viewer or an operator saw the page come back as if nothing
        had happened, with their input gone and no reason given.
        """
        if not session:
            return RedirectResponse("/login", status_code=303)
        article = "an" if need[:1] in "aeio" else "a"
        return self.flash_redirect(
            back,
            f"Not done: this needs {article} {need} account, and you are signed in as "
            f"'{session.user}' with the role {session.role}. Nothing was changed.",
            "danger",
        )

    def _get_session(self, request: Request):
        """Extract and validate session from cookie.

        The session is checked against config.toml on every request: a user that was
        deleted, given another role, or whose password was changed is logged out at
        once. Before, the session lived on for its 8 hours with the role it was
        created with (a deleted admin could create a new admin).
        """
        token = request.cookies.get("admin_session")
        if not token:
            return None
        session = self.sessions.validate_session(token)
        if session is None:
            return None
        from zabbix_mcp.admin.auth import portal_users, user_still_valid
        if self.config_path and portal_users(self.config_path) is None:
            # config.toml cannot be read right now (a syntax error, or an editor
            # in the middle of writing it): nobody is vouched for, so this
            # request is not let in - but the session is kept. Ending it meant
            # that one unreadable moment logged every administrator out, and
            # that after a syntax error was fixed everybody had to sign in again.
            return None
        if not user_still_valid(self.config_path, session.user, session.role, session.password_fingerprint or None):
            self.sessions.destroy_session(token)
            logger.info("Session of '%s' ended: the user was deleted or changed", session.user)
            return None
        return session

    def require_auth(self, request: Request):
        """Check auth, return session or raise redirect."""
        session = self._get_session(request)
        if not session:
            return None
        return session

    async def _config_reload(self, request: Request) -> Response:
        """Apply config.toml as it is on disk (it was edited outside the portal)."""
        session = self.require_auth(request)
        if not session or session.role != "admin":
            return RedirectResponse("/", status_code=303)
        client_ip = request.client.host if request.client else ""
        import asyncio
        result = await asyncio.to_thread(self.apply_config, session.user, "portal: reload", client_ip)
        back = request.headers.get("referer") or "/"
        from urllib.parse import urlsplit
        back = urlsplit(back).path or "/"
        if not result.ok:
            return self.flash_redirect(back, "Not applied. " + result.summary()[:440], "danger")
        text = "Configuration reloaded. " + result.summary()
        return self.flash_redirect(back, text if len(text) <= 480 else text[:477] + "...",
                                   "warning" if result.pending or result.warnings else "success")

    async def _favicon(self, request: Request) -> Response:
        """The icon every browser asks for: the logo symbol, or nothing (never a 404)."""
        icon = STATIC_DIR / "logo-symbol-color.svg"
        try:
            body = icon.read_bytes()
        except OSError:
            return Response(status_code=204)
        return Response(body, media_type="image/svg+xml", headers={"Cache-Control": "public, max-age=86400"})

    async def _health_api(self, request: Request) -> Response:
        """Health of the Zabbix servers for the dashboard (everything the monitor knows)."""
        session = self._get_session(request)
        if not session:
            return JSONResponse({"error": "Unauthorized"}, status_code=401)
        if self.health_monitor is None:
            return JSONResponse({"health": "unknown", "zabbix_servers": {}})
        import asyncio
        return JSONResponse(await asyncio.to_thread(self.health_monitor.report))

    async def _admin_health(self, request: Request) -> Response:
        """Health check endpoint — no auth required."""
        from zabbix_mcp import stopping
        if stopping.restarting():
            # The restart dialog polls this to learn that the server is back.
            # The process that is stopping gets a few seconds to finish its
            # calls and must not be taken for the new one.
            return JSONResponse({"status": "restarting", "portal": "admin", "version": __version__},
                                status_code=503, headers={"Retry-After": "2"})
        return JSONResponse({"status": "ok", "portal": "admin", "version": __version__})

    async def _mcp_status(self, request: Request) -> Response:
        """Proxy health check to MCP server — returns status for header indicator."""
        session = self._get_session(request)
        if not session:
            return JSONResponse({"error": "Unauthorized"}, status_code=401)
        import urllib.request
        mcp_port = getattr(self.config, '_runtime_port', None) or self.config.server.port or 8080
        # The MCP server speaks TLS when a certificate is configured: a plain
        # http probe then showed "offline" for a server that was up. The
        # certificate is for the public name, not for 127.0.0.1, and this is
        # a probe of our own process, so it is not verified.
        open_kwargs: dict[str, Any] = {"timeout": 3}
        if self.config.server.tls_cert_file:
            import ssl
            url = f"https://127.0.0.1:{mcp_port}/health"
            open_kwargs["context"] = ssl._create_unverified_context()
        else:
            url = f"http://127.0.0.1:{mcp_port}/health"
        try:
            req = urllib.request.Request(url, method="GET")
            with urllib.request.urlopen(req, **open_kwargs) as resp:
                import json
                data = json.loads(resp.read())
                # Calculate uptime
                uptime_delta = datetime.now() - self.start_time
                total_secs = int(uptime_delta.total_seconds())
                days, remainder = divmod(total_secs, 86400)
                hours, remainder = divmod(remainder, 3600)
                minutes, _ = divmod(remainder, 60)
                if days > 0:
                    uptime_str = f"{days}d {hours}h {minutes}m"
                elif hours > 0:
                    uptime_str = f"{hours}h {minutes}m"
                else:
                    uptime_str = f"{minutes}m"
                return JSONResponse({"status": "ok", "mcp": data, "uptime": uptime_str})
        except Exception as e:
            return JSONResponse({"status": "error", "error": str(e)}, status_code=503)

    async def _server_status(self, request: Request) -> Response:
        """Check all Zabbix servers in background — returns JSON for dashboard dots."""
        session = self._get_session(request)
        if not session:
            return JSONResponse({"error": "Unauthorized"}, status_code=401)

        import asyncio
        results = {}
        monitor = self.health_monitor
        if monitor is not None:
            # What the health monitor already knows (zabbix_mcp.health): no
            # new connection per page load. A server it has not seen yet
            # (just added) is checked now.
            def _known() -> list:
                from zabbix_mcp.health import UNKNOWN
                return [h if h.status != UNKNOWN else monitor.check(h.name) for h in monitor.servers()]
            from zabbix_mcp.health import AUTH_FAILED, OK, _REASON_TEXT
            for h in await asyncio.to_thread(_known):
                if h.status == OK:
                    results[h.name] = {"status": "online", "version": h.version}
                elif h.status == AUTH_FAILED:
                    results[h.name] = {
                        "status": "token_error", "version": h.version,
                        "error": "API online but authentication failed ("
                                 + (_REASON_TEXT.get(h.reason) or "invalid token or credentials") + ")"}
                else:
                    text = _REASON_TEXT.get(h.reason, "")
                    results[h.name] = {"status": "error",
                                       "error": (f"{text}: {h.error}" if text else h.error)[:160]}
                if h.status == OK and h.warnings():
                    results[h.name]["warning"] = "; ".join(h.warnings())
        else:
            for name in self.client_manager.server_names:
                try:
                    result = await asyncio.to_thread(self.client_manager.check_connection, name)
                    version = self.client_manager.get_version(name)
                    if result.get("token_ok"):
                        results[name] = {"status": "online", "version": version}
                    else:
                        results[name] = {"status": "token_error", "version": version, "error": "API online but authentication failed (invalid token or credentials)"}
                except Exception as e:
                    results[name] = {"status": "error", "error": str(e)[:100]}
        # Sections skipped at config load: report the validation error
        # instead of leaving the dashboard to guess "not configured".
        # A restart cannot load these - the config has to be fixed
        # first (issue #61).
        try:
            for name, reason in self.client_manager.skipped_servers.items():
                results[name] = {"status": "config_error", "error": reason[:300]}
        except Exception:
            pass  # best effort: the status of the loaded servers is returned either way
        return JSONResponse(results)

    async def _check_updates(self, request: Request) -> Response:
        """Force a fresh GitHub release poll, bypassing the throttle.

        Wired to the "Check Now" button on the admin portal header.
        Any logged-in user may trigger it - the GitHub API is public
        and the result is the same for every operator. CSRF check is
        enforced by ``_CsrfMiddleware`` since this is a POST.
        """
        session = self._get_session(request)
        if not session:
            return JSONResponse({"error": "Unauthorized"}, status_code=401)
        try:
            from zabbix_mcp.admin.update_check import get_checker
        except Exception as exc:
            return JSONResponse({"ok": False, "reason": "import_failed", "error": str(exc)[:200]}, status_code=500)
        # Run the synchronous force-check on a worker thread so the
        # event loop is not blocked for HTTP_TIMEOUT_SECONDS.
        import asyncio
        result = await asyncio.to_thread(get_checker().force_check)
        return JSONResponse(result)

    async def _login(self, request: Request) -> Response:
        """Handle login GET (form) and POST (submit)."""
        if request.method != "POST":
            # Already logged in?
            if self._get_session(request):
                return RedirectResponse("/", status_code=303)
            return self._login_page(request)

        # POST — process login
        form = await request.form()
        username = str(form.get("username", ""))
        password = str(form.get("password", ""))
        client_ip = request.client.host if request.client else "unknown"

        # A sign-in form posted by a page of another site, with any name and
        # password: every such post was a failed attempt of the address of
        # whoever had that page open, and five of them kept that address out
        # of the portal. A post from a browser has to come from the portal's
        # own sign-in page; nothing is counted for one that does not. A script
        # (no Origin, no Sec-Fetch-Site) signs in as before.
        same_origin = _same_origin(dict(request.scope.get("headers", [])))
        if same_origin is False and not self._login_form_valid(request, form, client_ip):
            if request.headers.get("sec-fetch-site", "").strip().lower() in ("cross-site", "same-site"):
                return Response("This sign-in was sent by a page of another site and was not accepted. "
                                "Open the portal and sign in there.", status_code=403)
            # Origin and Host differ (a proxy that rewrites Host) and the form's
            # own token is missing or old: the page again, with a new one
            return self._login_page(request, {
                "username": username[:64],
                "error": "The sign-in form expired. Enter your password again.",
            }, status_code=403)
        if len(username) > 64 or len(password) > 1024:
            # No account has such a name. Refused before it is logged: the
            # name of a failed login goes to the audit log and the server
            # log, and a megabyte of it per attempt pushed real entries out.
            self.rate_limiter.check(client_ip)
            return self._login_page(request, {
                "username": username[:64],       # what was typed stays in the field
                "error": "Invalid username or password.",
            }, status_code=401)

        # Rate limit check
        if not self.rate_limiter.check(client_ip, username):
            return self._login_page(request, {
                "username": username[:64],       # what was typed stays in the field
                "error": "Too many login attempts. Please wait 5 minutes.",
            }, status_code=429)

        # Validate credentials against config
        from zabbix_mcp.admin.auth import verify_password
        admin_users = getattr(self.config, "_admin_users", {})

        # Also check raw config for [admin.users.*]
        if not admin_users:
            from zabbix_mcp.admin.config_writer import load_config_document, TOMLKIT_AVAILABLE
            if TOMLKIT_AVAILABLE:
                try:
                    doc = load_config_document(self.config_path)
                    admin_section = doc.get("admin", {})
                    users_section = admin_section.get("users", {})
                    admin_users = {k: dict(v) for k, v in users_section.items()}
                except Exception:
                    logger.debug("Login: [admin.users] could not be read from the config file", exc_info=True)

        user_data = admin_users.get(username)
        from zabbix_mcp.admin.auth import verify_password_timed
        from zabbix_mcp.config import user_disabled
        # A disabled user is refused here, with the same words as a wrong
        # password: the session check would end the session on the next
        # request anyway, after a "login_success" row that was not one.
        # The check is one scrypt run (about 0.4 s and 128 MB). It ran here,
        # on the event loop: every page of the portal waited for each attempt.
        # Now on the threads the OAuth sign-in checks passwords on, with the
        # same bound on how many may wait.
        stored_hash = (user_data or {}).get("password_hash") or None
        with self.rate_limiter.checking(client_ip):
            matches = await self._off_the_loop(lambda: verify_password_timed(password, stored_hash))
        if matches is None:
            response = self._login_page(request, {
                "username": username[:64],
                "error": "The server is checking many sign-ins at the moment. Try again in a few seconds.",
            }, status_code=503)
            response.headers["Retry-After"] = "10"
            return response
        if not matches or not user_data or user_disabled(user_data):
            # counted for the address, and remembered with the account it was
            # for: a sign-in to another account does not wipe it (see reset below)
            self.rate_limiter.record_attempt(client_ip, username)
            # People type their password into the name field. A name that is
            # no account of this portal is therefore written to neither log:
            # the server log is exported, and the audit log is read by every
            # portal role. The name of an existing account is no secret there.
            shown = username if user_data else UNKNOWN_LOGIN_NAME
            logger.warning("Failed login attempt for user '%s' from %s", log_safe(shown), client_ip,
                           extra={"not_sent": (0,)})
            write_audit("login_failure", user=shown, ip=client_ip)
            return self._login_page(request, {
                "username": username[:64],       # what was typed stays in the field
                "error": "Invalid username or password.",
            }, status_code=401)

        # Success - rotate the session ID. If an attacker pre-planted an
        # `admin_session` cookie on the victim's browser (subdomain or
        # MITM-before-TLS scenario), destroy that old server-side entry
        # before we set the new one so they cannot "resume" as us.
        old_token = request.cookies.get("admin_session")
        if old_token:
            self.sessions.destroy_session(old_token)

        # Only the failures for this account are forgiven. All of them were:
        # whoever had any account signed in after every four guesses at
        # another one, and the limit of five never counted.
        self.rate_limiter.reset(client_ip, username)
        from zabbix_mcp.admin.auth import password_fingerprint, portal_role
        written_role = user_data.get("role", "viewer")
        role = portal_role(written_role)
        if role != written_role:
            logger.warning(
                "Admin user '%s' has the role %r in config.toml, which is not admin, operator or viewer: "
                "signed in as a viewer. Correct it in [admin.users.%s].",
                username, str(written_role)[:40], username)
        session_token = self.sessions.create_session(
            username, role, client_ip, password_fingerprint(user_data.get("password_hash", "")))
        logger.info("Admin login: user '%s' from %s (role: %s)", username, client_ip, role)
        write_audit("login_success", user=username, details={"role": role}, ip=client_ip)

        # Fire a fresh GitHub release poll on every successful login
        # (no-op if the feature is disabled or the cache is younger
        # than CHECK_INTERVAL_SECONDS). The check runs in a daemon
        # thread so the login redirect response doesn't wait for it.
        try:
            from zabbix_mcp.admin.update_check import get_checker
            get_checker().trigger_async()
        except Exception:
            pass  # the update check is optional and must never fail a login

        response = RedirectResponse("/", status_code=303)
        # Defense-in-depth: SameSite=Strict blocks most CSRF. The
        # _CsrfMiddleware adds a per-session double-submit token check
        # for unsafe methods. HttpOnly keeps the token out of JS.
        response.set_cookie(
            "admin_session",
            session_token,
            httponly=True,
            samesite="strict",
            secure=request.url.scheme == "https",
            max_age=self.sessions.SESSION_DURATION,
        )
        return response

    @staticmethod
    async def _off_the_loop(check: Any) -> bool | None:
        """The answer of *check* (a password check) run on a worker thread;
        None when too many sign-ins wait already (see
        oauth_login._verify_off_the_loop, whose threads and whose count of
        waiting checks these are)."""
        import asyncio
        from zabbix_mcp import oauth_login as _door
        with _door._verify_count_lock:
            if _door._verify_in_flight >= _door._VERIFY_THREADS + _door._MAX_VERIFY_WAITING:
                return None
            _door._verify_in_flight += 1
        try:
            return bool(await asyncio.get_running_loop().run_in_executor(_door._verify_threads(), check))
        finally:
            with _door._verify_count_lock:
                _door._verify_in_flight -= 1

    def _login_form_token(self, client_ip: str) -> str:
        """The value a sign-in form carries, in a hidden field and in a cookie.

        ``<time>.<nonce>.<signature>``, signed with a key of this process over
        the time, the nonce and the address the form was sent to. It is asked
        for only where the browser does not say by itself that the post comes
        from the portal's own page (see ``_login``). Bound to the address: a
        value somebody else fetched and planted as a cookie does not fit.
        """
        issued = str(int(_time.time()))
        nonce = _secrets.token_urlsafe(16)
        signature = _hmac.new(self._login_form_key, f"{issued}.{nonce}.{client_ip}".encode(), "sha256").hexdigest()
        return f"{issued}.{nonce}.{signature}"

    def _login_form_valid(self, request: Request, form: Any, client_ip: str) -> bool:
        token = str(form.get("login_token", "") or "")
        cookie = request.cookies.get("login_form", "")
        if not token or not cookie or not _same_text(cookie, token):
            return False
        issued, _, rest = token.partition(".")
        nonce, _, signature = rest.partition(".")
        expected = _hmac.new(self._login_form_key, f"{issued}.{nonce}.{client_ip}".encode(), "sha256").hexdigest()
        if not _same_text(expected, signature):
            return False
        return issued.isdigit() and 0 <= _time.time() - int(issued) <= _LOGIN_FORM_SECONDS

    def _login_page(self, request: Request, context: dict | None = None, status_code: int = 200) -> Response:
        """The sign-in page, with a form token of its own (``_login_form_token``)."""
        client_ip = request.client.host if request.client else "unknown"
        token = self._login_form_token(client_ip)
        response = self.render("login.html", request, {**(context or {}), "login_token": token},
                               status_code=status_code)
        response.set_cookie("login_form", token, max_age=_LOGIN_FORM_SECONDS, httponly=True, samesite="strict",
                            secure=request.url.scheme == "https", path="/login")
        return response

    async def _logout(self, request: Request) -> Response:
        """Handle logout."""
        token = request.cookies.get("admin_session")
        if token:
            session = self.sessions.validate_session(token)
            if session:
                write_audit("logout", user=session.user, ip=request.client.host if request.client else "")
            self.sessions.destroy_session(token)
        response = RedirectResponse("/login", status_code=303)
        response.delete_cookie("admin_session")
        return response
