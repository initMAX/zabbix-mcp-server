#
# Zabbix MCP Server
# Copyright (C) 2026 initMAX s.r.o.
#
# This program is free software: you can redistribute it and/or modify
# it under the terms of the GNU Affero General Public License as published by
# the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU Affero General Public License for more details.
#
# You should have received a copy of the GNU Affero General Public License
# along with this program.  If not, see <https://www.gnu.org/licenses/>.
#

"""Health of the Zabbix servers behind this MCP server (issue #117).

A background thread asks every configured Zabbix server two things at a
fixed interval: does the API answer (``apiinfo.version``, no credentials),
and are the configured credentials still accepted (one ``host.get`` for a
single id). The answers are kept per server: status, what kind of failure
it is (name resolution, connection, TLS, timeout, HTTP, authentication),
the response time, when it was last checked and when it last worked, and,
where Zabbix tells, when the API token expires.

The checks are made with their own short timeout and their own requests, so
a Zabbix that hangs does not block a tool call, and nothing here restarts
or stops the server: an outage is reported, not acted upon.

Who may read it: ``/health`` without a token says ``{"status": "ok"}`` and
nothing else, as before. With a valid MCP token it adds what is described
above, for the servers that token may use. The admin portal shows all of it.
"""

from __future__ import annotations

import copy
import json
import logging
import re
import socket
import ssl
import threading
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from typing import Any

logger = logging.getLogger(__name__)

OK = "ok"
AUTH_FAILED = "auth_failed"
UNREACHABLE = "unreachable"
ERROR = "error"
UNKNOWN = "unknown"

HEALTHY = "healthy"
DEGRADED = "degraded"
UNHEALTHY = "unhealthy"

#: An API token that expires within this many days is pointed out.
TOKEN_EXPIRY_WARNING_DAYS = 14

_REASON_TEXT = {
    "dns": "the host name does not resolve",
    "refused": "the connection was refused",
    "network": "the server cannot be reached",
    "timeout": "no answer within the health check timeout",
    "tls": "the TLS handshake or the certificate check failed",
    "http": "the web server answered with an HTTP error",
    "not_zabbix": "the address does not answer like a Zabbix API",
    "auth": "Zabbix refused the configured credentials",
    "token_expired": "the API token has expired",
    "api": "the Zabbix API returned an error",
}

_STATUS_TEXT = {
    AUTH_FAILED: "refuses the configured credentials",
    UNREACHABLE: "is unreachable",
    ERROR: "does not answer as it should",
}

_BROWSER_UA = (
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36"
)


class _ApiError(Exception):
    """A JSON-RPC error object from Zabbix."""

    def __init__(self, message: str, data: str = "") -> None:
        super().__init__(f"{message} {data}".strip())
        self.message = message
        self.data = data


@dataclass
class ServerHealth:
    name: str
    status: str = UNKNOWN
    reason: str = ""              # key of _REASON_TEXT
    error: str = ""               # the message, for people who may see it
    version: str = ""
    response_ms: int | None = None
    checked_at: float | None = None
    last_ok_at: float | None = None
    since: float | None = None    # when the current status began
    failures: int = 0             # checks in a row that did not end "ok"
    token_expires_at: int | None = None   # Unix time; 0 = never; None = not known
    token_name: str = ""
    #: internal: the token id found for the configured API token
    _tokenid: str = field(default="", repr=False)

    def token_days_left(self, now: float | None = None) -> int | None:
        if not self.token_expires_at:
            return None
        return int((self.token_expires_at - (now or time.time())) // 86400)

    def warnings(self, now: float | None = None) -> list[str]:
        days = self.token_days_left(now)
        if self.status == OK and days is not None and days <= TOKEN_EXPIRY_WARNING_DAYS:
            return [f"the API token expires in {max(days, 0)} day(s)"]
        return []

    def as_dict(self, *, detail: bool = True) -> dict[str, Any]:
        out: dict[str, Any] = {
            "status": self.status,
            "checked_at": _iso(self.checked_at),
            "last_ok_at": _iso(self.last_ok_at),
            "response_ms": self.response_ms,
        }
        if self.version:
            out["zabbix_version"] = self.version
        if self.status not in (OK, UNKNOWN):
            out["reason"] = self.reason
            out["reason_text"] = _REASON_TEXT.get(self.reason, "")
            if detail and self.error:
                out["error"] = self.error
            out["failing_since"] = _iso(self.since)
        if self.token_expires_at is not None:
            # "never", or the time; left out when Zabbix does not tell
            out["api_token_expires_at"] = _iso(self.token_expires_at) if self.token_expires_at else "never"
            days = self.token_days_left()
            if days is not None:
                out["api_token_days_left"] = days
        warnings = self.warnings()
        if warnings:
            out["warnings"] = warnings
        return out


def _iso(ts: float | int | None) -> str | None:
    if not ts:
        return None
    try:
        return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(ts))
    except (OverflowError, OSError, ValueError):
        return None                 # not a time any clock shows


def overall(servers: list[ServerHealth]) -> str:
    """healthy: every server answers and takes the credentials. unhealthy:
    none does. degraded: some do. A server not checked yet counts as neither."""
    known = [s for s in servers if s.status != UNKNOWN]
    if not known:
        return HEALTHY if not servers else UNKNOWN
    good = sum(1 for s in known if s.status == OK)
    if good == len(known):
        return HEALTHY
    return UNHEALTHY if good == 0 else DEGRADED


def classify(exc: BaseException) -> tuple[str, str]:
    """(status, reason) for what a check tripped over."""
    if isinstance(exc, _ApiError):
        text = str(exc).lower()
        if "token expired" in text:
            return AUTH_FAILED, "token_expired"
        if any(w in text for w in ("not authori", "session terminated", "incorrect user name",
                                   "login name or password", "re-login", "no permissions to call",
                                   "api token", "blocked", "disabled")):
            return AUTH_FAILED, "auth"
        return ERROR, "api"
    if isinstance(exc, urllib.error.HTTPError):
        return ERROR, "http"
    reason = getattr(exc, "reason", None)
    inner = reason if isinstance(reason, BaseException) else exc
    if isinstance(inner, socket.gaierror):
        return UNREACHABLE, "dns"
    if isinstance(inner, ssl.SSLError):
        return UNREACHABLE, "tls"
    if isinstance(inner, (socket.timeout, TimeoutError)):
        return UNREACHABLE, "timeout"
    if isinstance(inner, ConnectionRefusedError):
        return UNREACHABLE, "refused"
    if isinstance(inner, (ValueError, json.JSONDecodeError)):
        return ERROR, "not_zabbix"
    if isinstance(inner, OSError):
        if "timed out" in str(inner).lower():
            return UNREACHABLE, "timeout"
        return UNREACHABLE, "network"
    return ERROR, "api"


def _message(exc: BaseException) -> str:
    """The error as text, without the credentials a library may have put into it."""
    if isinstance(exc, urllib.error.HTTPError):
        text = f"HTTP {exc.code} {exc.reason}"
    else:
        reason = getattr(exc, "reason", None)
        text = str(reason if reason else exc) or type(exc).__name__
    return " ".join(text.split())[:300]


def api_url(url: str) -> str:
    url = url.rstrip("/")
    return url if url.endswith("/api_jsonrpc.php") else url + "/api_jsonrpc.php"


# What apiinfo.version answers: "7.0.0", "6.4.21", "8.0.0alpha1", "7.2.0rc2".
# The answer needs no credentials, so anything at that URL can give it; it is
# kept, shown in the portal and written to the log, and so has to be a version.
_VERSION_RE = re.compile(r"\d{1,3}\.\d{1,3}(\.\d{1,5})?[0-9A-Za-z.+_-]{0,24}")

#: the largest API answer the health check reads
_MAX_ANSWER_BYTES = 2_000_000


def _version_tuple(version: str) -> tuple[int, int]:
    try:
        major, minor = version.split(".")[:2]
        return int(major), int("".join(ch for ch in minor if ch.isdigit()) or 0)
    except (ValueError, IndexError):
        return (0, 0)


#: a token's expires_at at or past this (the year 4147) is no time
_EXPIRES_AT_MAX = 2 ** 36


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """A redirect is the answer, it is not followed. urllib's own handler
    requested the address a 301/302/303 names (any http, https or ftp one, at
    every check) before the answer could be told to be somebody else's."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: D102
        raise ValueError("the answer came from another address (a redirect)")


#: the body of one answer is read for at most this many times the timeout
_READ_DEADLINE_FACTOR = 3

#: One check of one server ends after this many times health_check_timeout,
#: whatever the server does. A check is up to four requests, each with one
#: repeat, and the timeout bounds a single socket operation only: ten times
#: it is more than a server that answers at all ever needs.
TOTAL_DEADLINE_FACTOR = 10


class _Rpc:
    """Raw JSON-RPC to one Zabbix API with a timeout of its own."""

    def __init__(self, url: str, verify_ssl: bool, timeout: float, retry_pause: float | None = None) -> None:
        #: seconds before the one repeat of a request that got HTTP 403 / 429 /
        #: 5xx (None: no repeat). A WAF in front of Zabbix answers a share of
        #: plain JSON-RPC posts that way; one such answer is not an outage.
        self.retry_pause = retry_pause
        from zabbix_mcp.client import _build_ssl_context
        self.url = api_url(url)
        self.timeout = timeout
        self._context = _build_ssl_context(verify_ssl) if self.url.startswith("https://") else None
        handlers: list[Any] = [_NoRedirect()]
        if self._context is not None:
            handlers.append(urllib.request.HTTPSHandler(context=self._context))
        self._opener = urllib.request.build_opener(*handlers)
        from urllib.parse import urlsplit
        parts = urlsplit(self.url)
        self._origin = f"{parts.scheme}://{parts.netloc}"

    def call(self, method: str, params: Any, *, token: str = "", in_body: bool = False) -> Any:
        try:
            return self._call(method, params, token=token, in_body=in_body)
        except urllib.error.HTTPError as e:
            if self.retry_pause is None or e.code not in (403, 429, 502, 503, 504):
                raise
            time.sleep(self.retry_pause)
            return self._call(method, params, token=token, in_body=in_body)

    def _call(self, method: str, params: Any, *, token: str = "", in_body: bool = False) -> Any:
        body: dict[str, Any] = {"jsonrpc": "2.0", "method": method, "params": params, "id": 1}
        headers = {
            "Content-Type": "application/json-rpc",
            "User-Agent": _BROWSER_UA,
            "Accept": "application/json, text/plain, */*",
            "Accept-Language": "en-US,en;q=0.9",
            "Origin": self._origin,
            "Referer": self._origin + "/",
        }
        if token and in_body:
            body["auth"] = token
        request = urllib.request.Request(self.url, json.dumps(body).encode(), headers)
        if token and not in_body:
            # Not a header that follows a redirect: urllib sends a request's
            # ordinary headers on to wherever a 301/302/303 points, another
            # host included, and this is the server's own Zabbix API token
            # (the same rule as in ClientManager).
            request.add_unredirected_header("Authorization", f"Bearer {token}")
        # The timeout of urlopen is per socket operation: an answer that
        # arrives a few bytes at a time, each within the timeout, never ended.
        # The body is read against a deadline of its own.
        deadline = time.monotonic() + self.timeout * _READ_DEADLINE_FACTOR
        try:
            with self._opener.open(request, timeout=self.timeout) as response:
                final_url = response.geturl() if hasattr(response, "geturl") else None
                if isinstance(final_url, str) and final_url.split("#")[0] != self.url:
                    # somebody else's page: not the health of this Zabbix server
                    raise ValueError("the answer came from another address (a redirect)")
                chunks: list[bytes] = []
                size = 0
                while size < _MAX_ANSWER_BYTES:
                    if time.monotonic() > deadline:
                        raise TimeoutError("timed out")
                    # read1: what has arrived, not "wait until this much has"
                    reader = getattr(response, "read1", None) or response.read
                    chunk = reader(min(65536, _MAX_ANSWER_BYTES - size))
                    if not chunk:
                        break
                    chunks.append(chunk)
                    size += len(chunk)
                raw = b"".join(chunks)
        except urllib.error.HTTPError as e:
            e.close()       # the body of an error page is not read, and not left open
            raise
        try:
            answer = json.loads(raw)
        except ValueError as e:
            raise ValueError("the answer is not JSON") from e
        if not isinstance(answer, dict) or ("result" not in answer and "error" not in answer):
            raise ValueError("the answer is not a JSON-RPC answer")
        if "error" in answer:
            err = answer["error"] or {}
            raise _ApiError(str(err.get("message", "")), str(err.get("data", "")))
        return answer["result"]


class HealthMonitor:
    """Keeps the health of every configured Zabbix server up to date."""

    #: with the background check off, an answer this old is refreshed when somebody asks
    ON_DEMAND_MAX_AGE = 30.0
    #: before the one repeat of a check that got HTTP 403 / 429 / 5xx
    RETRY_PAUSE = 1.0
    #: after a password login that Zabbix refused, the next one is tried this much later
    LEGACY_LOGIN_RETRY = 900.0

    def __init__(self, client_manager: Any) -> None:
        self._cm = client_manager
        self._state: dict[str, ServerHealth] = {}
        self._lock = threading.Lock()
        self._check_lock = threading.Lock()
        self._wake = threading.Event()
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._login_retry_at: dict[str, float] = {}
        #: name -> the thread of a check that did not end by its deadline
        self._overdue: dict[str, threading.Thread] = {}
        #: name -> the thread of a password-login check that did not end in time
        self._legacy_waiting: dict[str, threading.Thread] = {}
        self._on_demand: dict[str, threading.Lock] = {}
        self.started_at = time.time()
        self.last_run_at: float | None = None

    # -- configuration, read each time so a reload takes effect -----------

    @property
    def interval(self) -> int:
        return int(getattr(self._cm.config.server, "health_check_interval", 60) or 0)

    @property
    def timeout(self) -> int:
        return int(getattr(self._cm.config.server, "health_check_timeout", 10) or 10)

    # -- lifecycle ---------------------------------------------------------

    def start(self) -> None:
        if self._thread is not None:
            return
        self._thread = threading.Thread(target=self._run, name="zabbix-mcp-health", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        self._wake.set()

    def refresh(self, forget: list[str] | None = None) -> None:
        """The configuration changed: drop what is known about *forget* and check now."""
        with self._lock:
            for name in forget or []:
                self._state.pop(name, None)
                self._login_retry_at.pop(name, None)
        self._wake.set()

    def _run(self) -> None:
        while not self._stop.is_set():
            interval = self.interval
            if interval > 0:
                try:
                    self.check_all()
                except Exception:  # noqa: BLE001 - the monitor must outlive whatever a check raises
                    logger.exception("Health check run failed")
            self._wake.wait(interval if interval > 0 else 5)
            self._wake.clear()

    # -- checking ------------------------------------------------------------

    def check_all(self) -> None:
        names = list(self._cm.server_names)
        with self._check_lock:
            with self._lock:
                for gone in [n for n in self._state if n not in names]:
                    del self._state[gone]
            if names:
                with ThreadPoolExecutor(max_workers=min(8, len(names)),
                                        thread_name_prefix="zabbix-mcp-health") as pool:
                    list(pool.map(self.check, names))
            self.last_run_at = time.time()

    def check(self, name: str) -> ServerHealth:
        """Check one server now and record the result."""
        with self._lock:
            previous = self._state.get(name)
        current = ServerHealth(name=name)
        if previous is not None:
            current.last_ok_at = previous.last_ok_at
            current.version = previous.version
            current.token_expires_at = previous.token_expires_at
            current.token_name = previous.token_name
            current._tokenid = previous._tokenid
        started = time.monotonic()
        try:
            srv = self._cm.get_server_config(name)
            self._probe_by_deadline(srv, current)
            current.status = OK
        except Exception as exc:  # noqa: BLE001 - every failure is a result
            current.status, current.reason = classify(exc)
            current.error = _message(exc)
        now = time.time()
        current.checked_at = now
        if current.response_ms is None:
            current.response_ms = int((time.monotonic() - started) * 1000)
        if current.status == OK:
            current.last_ok_at = now
            current.failures = 0
        else:
            current.failures = (previous.failures if previous else 0) + 1
        same = previous is not None and previous.status == current.status and previous.reason == current.reason
        current.since = previous.since if same and previous.since else now
        if not same:
            self._log_transition(previous, current)
        with self._lock:
            if name in self._cm.server_names:
                self._state[name] = current
        return current

    def _probe_by_deadline(self, srv: Any, health: ServerHealth) -> None:
        """``_probe`` with an end: the check of one server must not hold up
        the check of all the others (``check_all`` waits for every one).

        The probe runs in a thread of its own on a copy of *health*, which is
        taken over only when the probe ended in time. A probe that is still
        waiting when its server is checked again is not joined by a second
        one: the server is reported as timed out until that thread is gone.
        """
        name = getattr(srv, "name", "")
        waiting = self._overdue.get(name)
        if waiting is not None:
            if waiting.is_alive():
                raise TimeoutError("timed out (the previous check is still waiting for an answer)")
            self._overdue.pop(name, None)
        scratch = copy.copy(health)
        done: list[BaseException | None] = []
        worker = threading.Thread(target=lambda: done.append(_capture(lambda: self._probe(srv, scratch))),
                                  name="zabbix-mcp-health-probe", daemon=True)
        worker.start()
        worker.join(self.timeout * TOTAL_DEADLINE_FACTOR)
        if not done:
            self._overdue[name] = worker
            raise TimeoutError("timed out")
        vars(health).update(vars(scratch))
        if done[0] is not None:
            raise done[0]

    def _probe(self, srv: Any, health: ServerHealth) -> None:
        rpc = _Rpc(srv.url, srv.verify_ssl, self.timeout, retry_pause=self.RETRY_PAUSE)
        started = time.monotonic()
        version = str(rpc.call("apiinfo.version", {}))
        if not _VERSION_RE.fullmatch(version):
            raise ValueError("the answer to apiinfo.version is not a Zabbix version")
        health.response_ms = int((time.monotonic() - started) * 1000)
        health.version = version
        if getattr(srv, "legacy_auth", False):
            # password login (Zabbix 5.0 - 5.2): the session the server already
            # holds is used, a login per check would pile sessions up in Zabbix
            self._legacy_probe(srv.name)
            return
        in_body = _version_tuple(version) < (6, 4)
        rpc.call("host.get", {"output": ["hostid"], "limit": 1}, token=srv.api_token, in_body=in_body)
        self._token_expiry(rpc, srv, health, in_body)

    def _legacy_probe(self, name: str) -> None:
        """Password login (Zabbix 5.0 - 5.2): ask through the session the server holds.

        A login is made only when there is no session, and after one that
        Zabbix refused not again for LEGACY_LOGIN_RETRY seconds: a wrong
        password tried at every check would block the user in Zabbix (five
        failed logins) and fill its audit log. A session that ended is
        opened again once; any other failure is reported, not retried.
        """
        now = time.time()
        if self._cm._clients.get(name) is None and now < self._login_retry_at.get(name, 0):
            raise _ApiError(
                "Not authorized: the last login was refused; the next one is tried in "
                f"{int((self._login_retry_at[name] - now) // 60) + 1} min "
                "(a login at every check would block the user in Zabbix)")

        def _ask() -> None:
            try:
                self._cm._get_client(name).host.get(limit=1, output=["hostid"])
            except Exception as exc:  # noqa: BLE001
                text = str(exc).lower()
                if self._cm._clients.get(name) is not None and (
                        "re-login" in text or "session terminated" in text or "not authori" in text):
                    self._cm._reconnect(name).host.get(limit=1, output=["hostid"])
                else:
                    raise
        # A check that is still waiting is not joined by a second one: each
        # waits for the connection lock of all servers, and one more was left
        # behind at every check for as long as the login did not answer.
        waiting = self._legacy_waiting.get(name)
        if waiting is not None:
            if waiting.is_alive():
                raise TimeoutError("timed out (the previous check is still waiting for an answer)")
            self._legacy_waiting.pop(name, None)
        done: list[BaseException | None] = []
        worker = threading.Thread(target=lambda: done.append(_capture(_ask)), daemon=True)
        worker.start()
        worker.join(self.timeout)
        if not done:
            self._legacy_waiting[name] = worker
            raise TimeoutError("timed out")
        if done[0] is not None:
            failure = _ApiError(str(done[0]))
            if classify(failure)[0] == AUTH_FAILED:
                self._login_retry_at[name] = time.time() + self.LEGACY_LOGIN_RETRY
            raise failure
        self._login_retry_at.pop(name, None)

    def _token_expiry(self, rpc: _Rpc, srv: Any, health: ServerHealth, in_body: bool) -> None:
        """When the configured API token expires, where Zabbix tells.

        Zabbix does not say which token a request came with. Among the tokens
        of the token's own user it is the one used last: the request just made
        stamped it. Two of them used within the same second leave it unknown
        until the next check. Found once, it is then asked for by its id.
        Whatever goes wrong here leaves the expiry unknown, never the check failed.
        """
        if _version_tuple(health.version) < (5, 4):
            return
        fields = ["tokenid", "name", "expires_at", "status", "lastaccess", "userid"]
        try:
            if health._tokenid:
                rows = rpc.call("token.get", {"output": fields, "tokenids": [health._tokenid]},
                                token=srv.api_token, in_body=in_body)
                row = rows[0] if rows else None
            else:
                query: dict[str, Any] = {"output": fields, "filter": {"status": 0}}
                try:
                    # whose token it is, so that an administrator's token is not
                    # looked for among the tokens of every user
                    owner = rpc.call("user.checkAuthentication", {"token": srv.api_token})
                    query["userids"] = [str(owner["userid"])]
                except Exception:  # noqa: BLE001 - a release that does not take a token here
                    pass
                rows = rpc.call("token.get", query, token=srv.api_token, in_body=in_body)
                row = _own_token(rows)
            if not row:
                health._tokenid = ""
                health.token_expires_at = None
                health.token_name = ""
                return
            health._tokenid = str(row["tokenid"])
            expires_at = int(row.get("expires_at") or 0)
            if not 0 <= expires_at < _EXPIRES_AT_MAX:
                # not a time: /health would fail on it at every request
                raise ValueError("expires_at is out of range")
            health.token_expires_at = expires_at
            health.token_name = str(row.get("name", ""))
        except Exception as exc:  # noqa: BLE001
            logger.debug("Token expiry of '%s' not known: %s", srv.name, exc)
            health.token_expires_at = None

    def _log_transition(self, previous: ServerHealth | None, current: ServerHealth) -> None:
        if current.status == OK:
            if previous is not None and previous.status not in (OK, UNKNOWN):
                logger.info("Health: Zabbix server '%s' is back (Zabbix %s, %s ms)",
                            current.name, current.version, current.response_ms)
            return
        logger.warning("Health: Zabbix server '%s' %s - %s: %s", current.name,
                       _STATUS_TEXT.get(current.status, current.status),
                       _REASON_TEXT.get(current.reason, current.reason), current.error)

    # -- reading --------------------------------------------------------------

    def servers(self, names: list[str] | None = None) -> list[ServerHealth]:
        """What is known about *names* (all servers when None), fresh enough."""
        wanted = list(self._cm.server_names) if names is None else [n for n in names if n in self._cm.server_names]
        if self.interval <= 0 or self._thread is None:
            for name in wanted:
                if self._stale(name):
                    # one check per server at a time: forty requests that arrive
                    # together wait for the one check, they do not make forty
                    with self._lock:
                        gate = self._on_demand.setdefault(name, threading.Lock())
                    with gate:
                        if self._stale(name):
                            self.check(name)
        with self._lock:
            return [self._state.get(name) or ServerHealth(name=name) for name in wanted]

    def known(self) -> list[ServerHealth]:
        """What is known right now, without checking anything (a page render)."""
        with self._lock:
            return [self._state.get(name) or ServerHealth(name=name) for name in self._cm.server_names]

    def _stale(self, name: str) -> bool:
        with self._lock:
            known = self._state.get(name)
        return known is None or not known.checked_at or time.time() - known.checked_at > self.ON_DEMAND_MAX_AGE

    def report(self, names: list[str] | None = None, *, detail: bool = True) -> dict[str, Any]:
        servers = self.servers(names)
        return {
            "health": overall(servers),
            "checked_at": _iso(max((s.checked_at or 0 for s in servers), default=0)),
            "check_interval": self.interval,
            "zabbix_servers": {s.name: s.as_dict(detail=detail) for s in servers},
        }


def _capture(fn: Any) -> BaseException | None:
    try:
        fn()
    except BaseException as exc:  # noqa: BLE001
        return exc
    return None


def _own_token(rows: Any) -> dict | None:
    """The token the request was made with: the one used last, when that is unambiguous."""
    if not isinstance(rows, list) or not rows:
        return None
    if len(rows) == 1:
        return rows[0]
    ranked = sorted(rows, key=lambda r: int(r.get("lastaccess") or 0), reverse=True)
    first, second = int(ranked[0].get("lastaccess") or 0), int(ranked[1].get("lastaccess") or 0)
    if first == 0 or first == second:
        return None
    return ranked[0]
