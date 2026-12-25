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

"""MCP extension tools providing server-side analytics beyond the Zabbix API.

These functions are standalone — each receives a ClientManager instance and
server name, performs its work via Zabbix API calls, and returns a JSON string.
They are registered as MCP tools directly via MCPServer decorators in server.py.
"""

from __future__ import annotations

import base64
import json
import logging
import math
import re
import ssl
import time
import http.cookiejar
import urllib.error
import urllib.parse
import urllib.request

from zabbix_mcp.timezones import resolve_zone
from datetime import datetime, timezone
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from zabbix_mcp.client import ClientManager

from zabbix_mcp.charts import ChartStoreError

logger = logging.getLogger("zabbix_mcp.extensions")

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

_PERIOD_RE = re.compile(r"^(\d+)([hdmHDM])$")

_PERIOD_MULTIPLIERS = {
    "h": 3600,
    "d": 86400,
    "m": 2592000,  # 30 days
}


def _parse_period(period: str) -> int:
    """Convert a human period string like '7d' or '6h' to seconds.

    Supported suffixes: h (hours), d (days), m (months ≈ 30 days).

    Raises:
        ValueError: If the period string is not in a recognised format.
    """
    m = _PERIOD_RE.match(period.strip())
    if not m:
        raise ValueError(
            f"Invalid period format: '{period}'. "
            f"Use a number followed by h/d/m (e.g. '1h', '7d', '30d')."
        )
    value = int(m.group(1))
    unit = m.group(2).lower()
    if value <= 0:
        raise ValueError(f"Period value must be positive, got {value}.")
    return value * _PERIOD_MULTIPLIERS[unit]


def _error_json(error: str) -> str:
    """Return a standardised JSON error response."""
    return json.dumps({"error": error})


# ---------------------------------------------------------------------------
# 1. Graph Image Export
# ---------------------------------------------------------------------------

# Cache: server_name -> (what the session was opened for, signed ``Cookie``
# value for chart2.php). Populated by graph_render's user.login fallback when
# frontend credentials are present. Cookie validity is bounded by Zabbix's
# session ttl (default 14 days), so caching for the lifetime of the
# MCP server process is fine - for as long as the entry points at the same
# frontend with the same credentials: the session is used only for the
# address and the user it was opened with, and ``ClientManager.forget`` drops
# it when the entry changes in a configuration reload.
_GRAPH_SESSION_CACHE: dict[str, tuple[str, str]] = {}

#: The most that is read of the frontend's answer to chart2.php, in bytes.
#: The largest picture the tool asks for (4096 x 2048) is a few MiB as a PNG.
GRAPH_REPLY_MAX_BYTES = 32 * 1024 * 1024
#: Seconds one socket operation of the fetch may take (as before) ...
GRAPH_TIMEOUT_S = 30
#: ... and seconds the whole answer has to arrive in.
GRAPH_REPLY_DEADLINE_S = 120


def _one_line(text: object) -> str:
    """Text a peer sent, for a log line: control characters and line breaks
    become spaces, so it cannot start a line of its own in the log."""
    return "".join(ch if ch.isprintable() else " " for ch in str(text))


def _frontend_session_for(base_url: str, username: str, password: str) -> str:
    """What a cached frontend session belongs to, without keeping the password a second time."""
    import hashlib
    return hashlib.sha256("\x00".join((base_url, username, password)).encode("utf-8")).hexdigest()


def _same_origin(url: str, base_url: str) -> bool:
    """Whether *url* is on the scheme, host and port of *base_url*."""
    one, other = urllib.parse.urlsplit(url), urllib.parse.urlsplit(base_url)
    default = {"http": 80, "https": 443}
    try:
        return (one.scheme.lower(), (one.hostname or "").lower(), one.port or default.get(one.scheme.lower())) == (
            other.scheme.lower(), (other.hostname or "").lower(), other.port or default.get(other.scheme.lower()))
    except ValueError:
        return False


def _cached_frontend_session(server_name: str, base_url: str, username: str, password: str) -> str | None:
    """The signed session cookie kept for *server_name*, when it was opened
    at this address with these credentials. Without frontend credentials
    (none configured, or withheld because the address is plain http) there
    is no session to use: one opened earlier is not sent either."""
    if not (username and password):
        return None
    entry = _GRAPH_SESSION_CACHE.get(server_name)
    if isinstance(entry, tuple) and len(entry) == 2 \
            and entry[0] == _frontend_session_for(base_url, username, password):
        return entry[1]
    if entry is not None:
        _GRAPH_SESSION_CACHE.pop(server_name, None)
    return None


def graph_render(
    client_manager: ClientManager,
    server_name: str,
    **kwargs: Any,
) -> str:
    """Render a Zabbix graph as a base64-encoded PNG image.

    Connects to the Zabbix frontend to fetch a pre-rendered chart image using
    the same authentication credentials as the API connection.

    Args:
        client_manager: The ClientManager instance for Zabbix API access.
        server_name: Name of the target Zabbix server.
        **kwargs: Must include ``graphid`` (str).  Optional: ``period`` (str,
            default ``"1h"``), ``width`` (int, default 800), ``height`` (int,
            default 200), ``store`` (callable, see below).

    Returns:
        JSON string with ``image`` (data-URI), ``graphid``, and ``period``
        keys, or an ``error`` key on failure. With ``store`` given, the PNG
        is handed to ``store(png_bytes, meta)`` instead of being encoded, and
        what that returns (the link and its expiry) takes the place of
        ``image``; the picture then never enters the answer.
    """
    try:
        # --- Parameter extraction & validation ---
        graphid = str(kwargs.get("graphid", ""))
        if not graphid or not graphid.isdigit():
            return _error_json("graphid is required and must be numeric.")

        period = str(kwargs.get("period", "1h"))
        # Validate period format
        _parse_period(period)
        # What chart2.php is asked for. The frontend's relative time is case
        # sensitive and reads "m" as MINUTES (months are "M"), while a period
        # here is hours, days or months of 30 days in either case: "1m" sent
        # as it came drew the last minute, "6H" was not a time at all.
        _number, _unit = _PERIOD_RE.match(period.strip()).groups()
        frontend_span = f"{int(_number) * 30}d" if _unit.lower() == "m" else f"{int(_number)}{_unit.lower()}"

        width = int(kwargs.get("width", 800))
        height = int(kwargs.get("height", 200))

        if not 100 <= width <= 4096:
            return _error_json(f"width must be between 100 and 4096, got {width}.")
        if not 50 <= height <= 2048:
            return _error_json(f"height must be between 50 and 2048, got {height}.")

        # With [zabbix.<server>].user_token on and a token from the caller,
        # the picture itself is still fetched with the server's frontend
        # credentials (chart2.php takes no API token on Zabbix 6.0+), so the
        # caller's right to see this graph is asked of Zabbix first, under
        # the caller's own token. Raises when the mode is "required" and the
        # request has no token.
        if client_manager.caller_token(server_name) is not None:
            visible = client_manager.call(
                server_name, "graph.get", {"graphids": [graphid], "output": ["graphid"]})
            if not visible:
                return _error_json(
                    f"Graph {graphid} does not exist or your Zabbix user has no permission to it.")
        else:
            # The frontend draws a small picture for a graph ID that does not
            # exist (an empty PNG of some 700 bytes, with Content-Type
            # image/png), so the graph is asked for first. An empty answer is
            # "no such graph, or no permission"; a check that cannot be made
            # (Zabbix does not answer) does not stand in the way of the
            # picture, which then fails or not on its own.
            # Only that: a lookup that was refused (the caller is over its
            # rate limit, Zabbix denies the API user the graph) ends the call,
            # or the picture would be fetched without the call being counted
            # and without the check it stands for.
            try:
                exists = client_manager.call(
                    server_name, "graph.get", {"graphids": [graphid], "output": ["graphid"]})
            except Exception as exc:  # noqa: BLE001
                from zabbix_mcp.client import ClientManager as _ClientManager, RateLimitError
                if isinstance(exc, RateLimitError):
                    return _error_json(str(exc))
                if not _ClientManager._is_connection_error(exc):
                    logger.info("graph_render: the lookup of graph %s was refused, nothing is rendered: %s",
                                graphid, type(exc).__name__)
                    return _error_json(
                        f"Graph {graphid} was not rendered: Zabbix refused the lookup of the graph "
                        f"({type(exc).__name__}: {exc}).")
                logger.debug("graph_render: graph %s could not be looked up before rendering", graphid, exc_info=True)
                exists = True
            if not exists:
                return _error_json(
                    f"Graph {graphid} does not exist on server '{server_name}', or the Zabbix user of the MCP "
                    "server has no permission to it. Find graph IDs with graph_get (hostids, or search on name).")

        # --- Resolve Zabbix frontend URL ---
        srv_config = client_manager.get_server_config(server_name)
        base_url = srv_config.url.rstrip("/")
        # Strip /api_jsonrpc.php if present — we need the frontend root.
        base_url = re.sub(r"/api_jsonrpc\.php$", "", base_url)

        chart_url = (
            f"{base_url}/chart2.php"
            f"?graphid={graphid}"
            f"&from=now-{frontend_span}"
            f"&to=now"
            f"&width={width}"
            f"&height={height}"
            f"&profileIdx=web.graphs.filter"
        )

        # --- Build HTTP request with auth ---
        # Auth strategy:
        #   1. Bearer ``Authorization`` (Zabbix 5.4 - legacy frontend
        #      that still honoured tokens on chart2.php).
        #   2. ``zbx_sessionid=<api_token>`` cookie (older path -
        #      Zabbix 5.x stored the API token straight as the session
        #      id).
        #   3. NEW (Zabbix 6.0+): a signed session produced by
        #      ``user.login`` with a username + password set in
        #      ``[zabbix.<server>].frontend_username/_password``. The
        #      token-only paths above are quietly ignored by 6.0+, so
        #      this is the only path that actually returns a PNG on
        #      modern installs.
        req = urllib.request.Request(chart_url)

        api_token = srv_config.api_token
        # None of the credentials below is a header that follows a redirect:
        # urllib sends a request's ordinary headers on to wherever a
        # 301/302/303 points, another host included (the login page of an SSO
        # or a WAF in front of the frontend answers with such a redirect).
        # They are for the Zabbix at this URL only.
        if api_token:
            req.add_unredirected_header("Authorization", f"Bearer {api_token}")

        client = client_manager._get_client(server_name)
        now_config = client_manager.get_server_config(server_name)
        if now_config is not srv_config and (
                getattr(now_config, "url", None), getattr(now_config, "api_token", None)) != (
                srv_config.url, srv_config.api_token):
            # A reload replaced the entry while the connection was made: the
            # address above is the earlier definition's and the session of
            # this connection is the new one's. Neither goes to the other.
            return _error_json(
                f"The definition of server '{server_name}' was changed while the graph was being rendered. "
                "Ask again.")
        session_id = getattr(client, "_ZabbixAPI__session_id", None)
        if session_id:
            req.add_unredirected_header("Cookie", f"zbx_sessionid={session_id}")

        # If the operator gave us frontend credentials, log in through
        # the BROWSER login form (``index.php?login=1``). This is the
        # only way to get the signed ``zbx_session`` cookie that Zabbix
        # 6.0+ requires on chart2.php - the ``user.login`` JSON-RPC
        # method only returns a bare session id string, while the
        # frontend session needs the HMAC-signed wrapped cookie that
        # the PHP login flow produces. Cache the cookie per server in
        # a module-level dict (the zabbix_utils client overrides
        # __setattr__ for attribute caching, so we cannot stash extra
        # state on it directly).
        fe_user = getattr(srv_config, "frontend_username", "") or ""
        fe_pass = getattr(srv_config, "frontend_password", "") or ""
        # Refuse to send the frontend password over plain HTTP. The
        # Zabbix login form posts ``name``/``password`` as form-data;
        # without TLS it is recoverable from any LAN sniffer.
        if fe_user and fe_pass and not base_url.lower().startswith("https://"):
            logger.warning(
                "graph_render: refusing to send frontend credentials "
                "over plain HTTP for server %r; configure https:// or "
                "leave frontend_username/_password empty.",
                server_name,
            )
            fe_user = fe_pass = ""
        signed_cookie = _cached_frontend_session(server_name, base_url, fe_user, fe_pass)
        if fe_user and fe_pass and not signed_cookie:
            try:
                cj = http.cookiejar.CookieJar()
                login_handlers: list = [urllib.request.HTTPCookieProcessor(cj)]
                if not srv_config.verify_ssl:
                    skip_ssl = ssl.create_default_context()
                    skip_ssl.check_hostname = False
                    skip_ssl.verify_mode = ssl.CERT_NONE
                    login_handlers.append(urllib.request.HTTPSHandler(context=skip_ssl))
                login_opener = urllib.request.build_opener(*login_handlers)
                login_form = urllib.parse.urlencode({
                    "name": fe_user,
                    "password": fe_pass,
                    "autologin": "1",
                    "enter": "Sign in",
                }).encode("utf-8")
                login_url = f"{base_url}/index.php?login=1"
                # The form answers with a redirect to the dashboard. It is
                # followed while it stays on the frontend; one that leaves it
                # is not sent, and no cookie is taken from another host.
                from zabbix_mcp.client import refuse_redirects, refused_redirect
                login_request = urllib.request.Request(login_url, data=login_form)
                for _hop in range(5):
                    refuse_redirects(login_request)
                    try:
                        with login_opener.open(login_request, timeout=10) as _r:
                            break
                    except urllib.error.HTTPError as _moved:
                        _target = refused_redirect(_moved, login_request.full_url)
                        if _target is None:
                            raise
                        _moved.close()
                        if not _same_origin(_target, base_url):
                            break
                        login_request = urllib.request.Request(_target)
                cookie_pairs = []
                for c in cj:
                    if c.name in ("zbx_session", "zbx_sessionid"):
                        cookie_pairs.append(f"{c.name}={c.value}")
                if cookie_pairs:
                    signed_cookie = "; ".join(cookie_pairs)
                    _GRAPH_SESSION_CACHE[server_name] = (
                        _frontend_session_for(base_url, fe_user, fe_pass), signed_cookie)
            except Exception as _login_err:
                logger.debug("frontend login fallback failed: %s", _login_err)
        if signed_cookie:
            req.add_unredirected_header("Cookie", signed_cookie)

        # --- SSL context ---
        ssl_ctx: ssl.SSLContext | None = None
        if not srv_config.verify_ssl:
            ssl_ctx = ssl.create_default_context()
            ssl_ctx.check_hostname = False
            ssl_ctx.verify_mode = ssl.CERT_NONE

        # --- Fetch the image ---
        logger.debug("Fetching graph image: %s", chart_url)
        fetch_deadline = time.monotonic() + GRAPH_REPLY_DEADLINE_S
        # a redirect is not followed: no request goes to an address the peer names
        from zabbix_mcp.client import refuse_redirects, refused_redirect
        refuse_redirects(req)
        try:
            response = urllib.request.urlopen(req, timeout=GRAPH_TIMEOUT_S, context=ssl_ctx)
            final_url = response.geturl() if hasattr(response, "geturl") else None
        except urllib.error.HTTPError as _moved:
            final_url = refused_redirect(_moved, chart_url)
            if final_url is None:
                raise
            _moved.close()
            response = None
        if response is None or (isinstance(final_url, str) and final_url.split("#")[0] != chart_url):
            # the answer is somebody else's page, not the frontend's picture
            if response is not None:
                response.close()
            from zabbix_mcp.client import _redirect_target
            return _error_json(
                f"The Zabbix frontend of server '{server_name}' answered the request for the graph with a "
                f"redirect to {_redirect_target(final_url or chart_url)} instead of a picture. The credentials of the MCP "
                f"server were not sent there. Check [zabbix.{server_name}].url: it has to be the address the "
                "Zabbix frontend answers on directly (no login page or SSO in front of chart2.php)."
            )
        from zabbix_mcp.client import ReplyLimitError, read_bounded
        try:
            data = read_bounded(response, GRAPH_REPLY_MAX_BYTES, deadline=fetch_deadline,
                                what="The answer of the Zabbix frontend")
        except ReplyLimitError as exc:
            logger.warning("graph_render: the answer of the frontend of '%s' was given up: %s", server_name, exc)
            return _error_json(f"{exc} That is not the picture of a graph; nothing was returned.")

        content_type = response.headers.get("Content-Type", "")
        if "image" not in content_type:
            # Probably an HTML error / login page. Drop the cached
            # frontend cookie so the next call re-logs-in instead of
            # reusing a session that the Zabbix frontend has already
            # invalidated (rotated cookie, idle timeout, password
            # change, ...).
            _GRAPH_SESSION_CACHE.pop(server_name, None)
            snippet = data[:500].decode("utf-8", errors="replace")
            logger.warning(
                "Graph fetch returned non-image Content-Type '%s': %s",
                _one_line(content_type),
                _one_line(snippet),
                extra={"not_sent": (1,)},       # an answer: in the log file, not in [telemetry].logs
            )
            return _error_json(
                f"Zabbix frontend did not return an image (Content-Type: {content_type}). "
                f"Check that the graphid exists and frontend auth is valid."
            )

        store = kwargs.get("store")
        link_refused = ""
        if store is not None:
            meta: dict[str, Any] = {
                "server": server_name, "graphid": graphid, "period": period,
                "width": width, "height": height,
            }
            try:        # what the portal shows next to the picture; the link works without it
                found = client_manager.call(server_name, "graph.get", {
                    "graphids": [graphid], "output": ["graphid", "name"],
                    "selectHosts": ["name"],
                })
                if found:
                    meta["name"] = found[0].get("name", "")
                    hosts = found[0].get("hosts") or []
                    meta["host"] = ", ".join(str(h.get("name", "")) for h in hosts[:3])
            except Exception:  # noqa: BLE001
                logger.debug("graph_render: the name of graph %s could not be read", graphid, exc_info=True)
            try:
                stored = store(data, meta)
            except ChartStoreError as exc:
                # The caller asked for a link: say why there is none. The link
                # was only the server's default: the picture is in hand and
                # always works, so the call does not fail over the store.
                if not kwargs.get("store_fallback"):
                    raise
                logger.warning("graph_render: the chart was not stored, the picture is returned instead: %s", exc)
                link_refused = str(exc)
            else:
                return json.dumps({"graphid": graphid, "period": period, **stored}, ensure_ascii=False)

        encoded = base64.b64encode(data).decode("ascii")
        answer = {
            "image": f"data:image/png;base64,{encoded}",
            "graphid": graphid,
            "period": period,
        }
        if link_refused:
            answer["note"] = f"The picture is returned in place of a chart link: {link_refused}"
        return json.dumps(answer)

    except urllib.error.HTTPError as exc:
        # 401 / 403 typically means the cached frontend cookie is no
        # longer valid; drop it so the next call re-logs-in instead
        # of looping on the same dead cookie.
        if exc.code in (401, 403):
            _GRAPH_SESSION_CACHE.pop(server_name, None)
        logger.error("HTTP error fetching graph: %s %s", exc.code, exc.reason)
        return _error_json(
            f"HTTP {exc.code} from Zabbix frontend: {exc.reason}. "
            f"Check graphid and authentication."
        )
    except urllib.error.URLError as exc:
        logger.error("URL error fetching graph: %s", exc.reason)
        return _error_json(f"Cannot connect to Zabbix frontend: {exc.reason}")
    except ChartStoreError as exc:
        return _error_json(str(exc))
    except Exception as exc:
        logger.exception("Unexpected error in graph_render")
        return _error_json(f"Unexpected error: {exc}")


# ---------------------------------------------------------------------------
# 2. Anomaly Detection
# ---------------------------------------------------------------------------


#: how many of a host's groups are sized when one has to be picked
_BASELINE_GROUPS_MAX = 20


def _baseline_group(client_manager: ClientManager, server_name: str, hostid: str) -> dict[str, Any]:
    """The host group a single host is compared with when the call names none.

    The smallest of the host's groups that has at least three enabled hosts
    (two hosts always sit at z = +1 and -1, which says nothing); when no group
    is that large, the largest one. Returns ``groupid``, ``name``,
    ``enabled_hosts`` and ``chosen`` (a sentence for the answer), or ``error``.
    Read through host.get only, so the tool needs no scope it did not need.
    """
    from zabbix_mcp.api.versions import parse_version
    version = None
    try:
        version = client_manager.get_version(server_name)
    except Exception:  # noqa: BLE001 - without the version the newer name is asked for
        logger.debug("anomaly_detect: the Zabbix version could not be read", exc_info=True)
    parsed = parse_version(version)
    # host.get calls the list "hostgroups" (selectHostGroups) since 6.2, "groups" before
    select, key = ("selectGroups", "groups") if parsed is not None and tuple(parsed[:2]) < (6, 2) \
        else ("selectHostGroups", "hostgroups")
    found = client_manager.call(server_name, "host.get", {
        "output": ["hostid", "host", "name", "status"],
        "hostids": [hostid],
        select: ["groupid", "name"],
    })
    if not found:
        return {"error": f"Host {hostid} does not exist or is not visible to the Zabbix user of this server."}
    if str(found[0].get("status", "0")) != "0":
        return {"error": f"Host {hostid} is disabled: it has no current data to compare."}
    groups = [g for g in (found[0].get(key) or []) if isinstance(g, dict) and g.get("groupid")]
    if not groups:
        return {"error": f"The host groups of host {hostid} could not be read; pass hostgroupid."}
    sized: list[tuple[int, dict[str, Any]]] = []
    for group in groups[:_BASELINE_GROUPS_MAX]:
        count = client_manager.call(server_name, "host.get", {
            "countOutput": True, "groupids": [str(group["groupid"])], "filter": {"status": 0},
        })
        try:
            sized.append((int(count), group))
        except (TypeError, ValueError):
            continue
    if not sized:
        return {"error": f"The host groups of host {hostid} could not be sized; pass hostgroupid."}
    large_enough = sorted((s for s in sized if s[0] >= 3), key=lambda s: (s[0], int(s[1]["groupid"])
                          if str(s[1]["groupid"]).isdigit() else 0))
    count, group = large_enough[0] if large_enough else max(sized, key=lambda s: s[0])
    if count < 2:
        return {"error": (
            f"Host {hostid} is the only enabled host in its host group(s) "
            f"({', '.join(str(g.get('name', g['groupid'])) for _c, g in sized)}): there is nothing to compare it "
            "with. Pass the hostgroupid of a group of comparable hosts.")}
    others = [f"{g.get('name', '')} ({g['groupid']}, {c} enabled hosts)" for c, g in sized if g is not group]
    chosen = (
        f"hostid was given without hostgroupid: the host is compared with the enabled hosts of "
        f"'{group.get('name', '')}', the smallest of its groups with at least 3 enabled hosts"
        if large_enough else
        f"hostid was given without hostgroupid: the host is compared with the enabled hosts of "
        f"'{group.get('name', '')}', the largest of its groups (none has 3 enabled hosts)")
    chosen += (f". Its other groups: {'; '.join(others)}. Pass hostgroupid to choose the baseline."
               if others else ".")
    return {"groupid": str(group["groupid"]), "name": str(group.get("name", "")),
            "enabled_hosts": count, "chosen": chosen}


def anomaly_detect(
    client_manager: ClientManager,
    server_name: str,
    **kwargs: Any,
) -> str:
    """Detect anomalous hosts by comparing item trend data across a group.

    For each host matching the criteria, fetches trend data for the specified
    item key and computes the z-score relative to the group mean.  Hosts whose
    average value deviates by more than *threshold* standard deviations are
    reported as anomalies.

    Args:
        client_manager: The ClientManager instance for Zabbix API access.
        server_name: Name of the target Zabbix server.
        **kwargs: ``item_key`` (str, required), plus ``hostgroupid`` (str:
            every enabled host of the group), ``hostid`` (str: this host
            against one of its own groups, see ``_baseline_group``) or both
            (this host against that group).  Optional: ``period`` (str,
            default ``"7d"``), ``threshold`` (float, default 2.0).

    Returns:
        JSON string with ``anomalies`` list, ``hosts_analyzed`` count, and
        ``period``, or an ``error`` key on failure.
    """
    try:
        # --- Parameter extraction & validation ---
        item_key = str(kwargs.get("item_key", ""))
        if not item_key:
            return _error_json("item_key is required (e.g. 'system.cpu.util').")

        hostgroupid = kwargs.get("hostgroupid")
        hostid = kwargs.get("hostid")
        if not hostgroupid and not hostid:
            return _error_json(
                "Either hostgroupid or hostid is required."
            )

        period = str(kwargs.get("period", "7d"))
        period_sec = _parse_period(period)

        threshold = float(kwargs.get("threshold", 2.0))
        if threshold <= 0:
            return _error_json("threshold must be positive.")

        now = int(time.time())
        time_from = now - period_sec

        # --- Resolve hosts ---
        # A host is compared with the other hosts of a group: the one the
        # call names, else one of the host's own groups. (hostid used to
        # narrow the group down to that one host, and one host has no
        # baseline: every such call ended in "need at least 2 hosts".)
        group_info: dict[str, Any] | None = None
        if hostid and not hostgroupid:
            group_info = _baseline_group(client_manager, server_name, str(hostid))
            if "error" in group_info:
                return _error_json(group_info["error"])
            hostgroupid = group_info["groupid"]
        host_params: dict[str, Any] = {
            "output": ["hostid", "host", "name"],
            "filter": {"status": 0},  # enabled hosts only
            "groupids": [str(hostgroupid)],
        }

        hosts = client_manager.call(server_name, "host.get", host_params)
        if not hosts:
            return _error_json("No enabled hosts found matching the criteria.")
        if hostid and str(hostid) not in {str(h["hostid"]) for h in hosts}:
            return _error_json(
                f"Host {hostid} is not an enabled host of host group {hostgroupid}: it cannot be compared "
                "with that group. Pass a group the host is in, or hostid alone to use one of its own groups.")

        host_map: dict[str, dict[str, str]] = {
            h["hostid"]: {"host": h["host"], "name": h.get("name", h["host"])}
            for h in hosts
        }
        host_ids = list(host_map.keys())

        # --- Fetch matching items ---
        items = client_manager.call(server_name, "item.get", {
            "output": ["itemid", "hostid", "key_", "name"],
            "hostids": host_ids,
            "search": {"key_": item_key},
            "searchByAny": True,
            "filter": {"status": 0},
        })
        if not items:
            return _error_json(
                f"No enabled items matching key '{item_key}' found on the selected hosts."
            )

        # Map hostid -> itemid (take first match per host)
        host_item: dict[str, str] = {}
        item_names: dict[str, str] = {}
        for item in items:
            hid = item["hostid"]
            if hid not in host_item:
                host_item[hid] = item["itemid"]
                item_names[hid] = item.get("name", item["key_"])

        if not host_item:
            return _error_json("No items matched after filtering.")

        # --- Fetch trend data per host ---
        host_averages: dict[str, float] = {}
        for hid, iid in host_item.items():
            trends = client_manager.call(server_name, "trend.get", {
                "output": ["clock", "value_avg", "num"],
                "itemids": [iid],
                "time_from": time_from,
                "time_till": now,
                "limit": 10000,
            })
            if not trends:
                continue

            # Weighted average across trend entries
            total_value = 0.0
            total_count = 0
            for t in trends:
                num = int(t.get("num", 1))
                avg = float(t["value_avg"])
                total_value += avg * num
                total_count += num

            if total_count > 0:
                host_averages[hid] = total_value / total_count

        if len(host_averages) < 2:
            return _error_json(
                f"Need at least 2 hosts with trend data to detect anomalies "
                f"(got {len(host_averages)})."
            )

        # --- Compute global statistics ---
        values = list(host_averages.values())
        n = len(values)
        global_mean = sum(values) / n
        variance = sum((v - global_mean) ** 2 for v in values) / n
        global_stddev = math.sqrt(variance) if variance > 0 else 0.0

        # --- Identify anomalies ---
        anomalies: list[dict[str, Any]] = []
        if global_stddev > 0:
            for hid, avg_val in host_averages.items():
                z_score = (avg_val - global_mean) / global_stddev
                if abs(z_score) >= threshold:
                    anomalies.append({
                        "hostid": hid,
                        "host": host_map[hid]["host"],
                        "name": host_map[hid]["name"],
                        "item": item_names.get(hid, item_key),
                        "avg_value": round(avg_val, 4),
                        "z_score": round(z_score, 4),
                        "global_mean": round(global_mean, 4),
                        "global_stddev": round(global_stddev, 4),
                    })

        anomalies.sort(key=lambda a: abs(a["z_score"]), reverse=True)

        answer: dict[str, Any] = {
            "anomalies": anomalies,
            "hosts_analyzed": len(host_averages),
            "period": period,
            "global_mean": round(global_mean, 4),
            "global_stddev": round(global_stddev, 4),
            "threshold": threshold,
        }
        # With n hosts no z-score can be larger than sqrt(n - 1): a threshold
        # above that finds nothing however far one host is from the others.
        max_z = math.sqrt(n - 1)
        if threshold > max_z:
            answer["note"] = (
                f"With {n} hosts the largest possible z-score is {round(max_z, 2)} (sqrt(n - 1)), below the "
                f"threshold {threshold}: no host can be reported. Use a lower threshold for a group this small.")
        if hostid:
            hid = str(hostid)
            if hid in host_averages:
                z = (host_averages[hid] - global_mean) / global_stddev if global_stddev > 0 else 0.0
                answer["host"] = {
                    "hostid": hid,
                    "host": host_map[hid]["host"],
                    "name": host_map[hid]["name"],
                    "item": item_names.get(hid, item_key),
                    "avg_value": round(host_averages[hid], 4),
                    "z_score": round(z, 4),
                    "anomalous": abs(z) >= threshold and global_stddev > 0,
                }
            else:
                answer["host"] = {
                    "hostid": hid,
                    "host": host_map[hid]["host"],
                    "name": host_map[hid]["name"],
                    "note": f"No trend data for an enabled item matching '{item_key}' on this host in the period; "
                            "the figures describe the other hosts of the group.",
                }
        if group_info is not None:
            answer["group"] = {k: group_info[k] for k in ("groupid", "name", "enabled_hosts")}
            answer["group_chosen"] = group_info["chosen"]
        elif hostid:
            answer["group"] = {"groupid": str(hostgroupid)}
        return json.dumps(answer, ensure_ascii=False)

    except ValueError as exc:
        return _error_json(str(exc))
    except Exception as exc:
        logger.exception("Unexpected error in anomaly_detect")
        return _error_json(f"Unexpected error: {exc}")


# ---------------------------------------------------------------------------
# 3. Capacity Forecast
# ---------------------------------------------------------------------------


def capacity_forecast(
    client_manager: ClientManager,
    server_name: str,
    **kwargs: Any,
) -> str:
    """Forecast when a monitored metric will reach a given threshold.

    Uses linear regression on historical trend data to project future values
    and estimate the date when the threshold will be breached.

    Args:
        client_manager: The ClientManager instance for Zabbix API access.
        server_name: Name of the target Zabbix server.
        **kwargs: ``hostid`` (str, required), ``item_key`` (str, required).
            Optional: ``threshold`` (float, default 90.0), ``period`` (str,
            default ``"30d"``).

    Returns:
        JSON string with forecast details including ``days_until_threshold``,
        ``forecast_date``, ``daily_change``, ``r_squared``, etc., or an
        ``error`` key on failure.
    """
    try:
        # --- Parameter extraction & validation ---
        hostid = str(kwargs.get("hostid", ""))
        if not hostid:
            return _error_json("hostid is required.")

        item_key = str(kwargs.get("item_key", ""))
        if not item_key:
            return _error_json("item_key is required (e.g. 'vfs.fs.size[/,pused]').")

        threshold = float(kwargs.get("threshold", 90.0))
        period = str(kwargs.get("period", "30d"))
        period_sec = _parse_period(period)

        now = int(time.time())
        time_from = now - period_sec

        # --- Resolve host ---
        hosts = client_manager.call(server_name, "host.get", {
            "output": ["hostid", "host", "name"],
            "hostids": [hostid],
        })
        if not hosts:
            return _error_json(f"Host with id '{hostid}' not found.")
        host_info = hosts[0]

        # --- Resolve item ---
        items = client_manager.call(server_name, "item.get", {
            "output": ["itemid", "key_", "name", "lastvalue", "units"],
            "hostids": [hostid],
            "search": {"key_": item_key},
            "searchByAny": True,
            "filter": {"status": 0},
            "limit": 1,
        })
        if not items:
            return _error_json(
                f"No enabled item matching key '{item_key}' found on host '{hostid}'."
            )
        item = items[0]

        # --- Fetch trend data ---
        trends = client_manager.call(server_name, "trend.get", {
            "output": ["clock", "value_avg", "num"],
            "itemids": [item["itemid"]],
            "time_from": time_from,
            "time_till": now,
            "limit": 50000,
        })
        if not trends:
            return _error_json(
                f"No trend data available for item '{item_key}' on host "
                f"'{host_info['host']}' in the last {period}."
            )

        # --- Build data points (x = time in days from first point, y = value) ---
        raw_points = [
            (int(t["clock"]), float(t["value_avg"]))
            for t in trends
            if t.get("value_avg") is not None
        ]
        if len(raw_points) < 2:
            return _error_json(
                f"Insufficient trend data points ({len(raw_points)}). "
                f"Need at least 2 for regression."
            )

        raw_points.sort(key=lambda p: p[0])
        t0 = raw_points[0][0]
        # Normalise time to days from first data point
        points: list[tuple[float, float]] = [
            ((clock - t0) / 86400.0, value)
            for clock, value in raw_points
        ]

        # --- Linear regression (least squares) ---
        n = len(points)
        sum_x = sum(x for x, _y in points)
        sum_y = sum(y for _x, y in points)
        sum_xy = sum(x * y for x, y in points)
        sum_x2 = sum(x * x for x, _y in points)

        denom = n * sum_x2 - sum_x * sum_x
        if abs(denom) < 1e-12:
            return _error_json(
                "Cannot compute regression — all data points have the same timestamp."
            )

        slope = (n * sum_xy - sum_x * sum_y) / denom
        intercept = (sum_y - slope * sum_x) / n

        # --- R-squared (coefficient of determination) ---
        mean_y = sum_y / n
        ss_tot = sum((y - mean_y) ** 2 for _x, y in points)
        ss_res = sum((y - (slope * x + intercept)) ** 2 for x, y in points)
        r_squared = 1.0 - (ss_res / ss_tot) if ss_tot > 0 else 0.0

        # --- Current value & daily change ---
        total_days = (now - t0) / 86400.0
        current_value = slope * total_days + intercept
        daily_change = slope  # slope is already per day

        # Prefer the actual last value from Zabbix if available
        lastvalue = item.get("lastvalue")
        if lastvalue is not None:
            try:
                current_value = float(lastvalue)
            except (ValueError, TypeError):
                pass  # keep the regression estimate

        # --- Days until threshold ---
        days_until: float | None = None
        forecast_date: str | None = None

        if abs(slope) > 1e-12 and slope > 0:
            # Extrapolate from current point
            days_until = (threshold - current_value) / slope
            if days_until > 0:
                forecast_ts = now + int(days_until * 86400)
                forecast_date = datetime.fromtimestamp(
                    forecast_ts, tz=timezone.utc
                ).strftime("%Y-%m-%d")
            else:
                # Already past threshold or decreasing toward it
                days_until = None
        elif abs(slope) > 1e-12 and slope < 0:
            # Value is decreasing — threshold for a high value will not be hit
            days_until = None

        return json.dumps({
            "hostid": hostid,
            "host": host_info["host"],
            "name": host_info.get("name", host_info["host"]),
            "item_key": item["key_"],
            "item_name": item.get("name", item["key_"]),
            "current_value": round(current_value, 4),
            "daily_change": round(daily_change, 6),
            "threshold": threshold,
            "days_until_threshold": round(days_until, 1) if days_until is not None else None,
            "forecast_date": forecast_date,
            "data_points": n,
            "r_squared": round(r_squared, 6),
            "period": period,
        })

    except ValueError as exc:
        return _error_json(str(exc))
    except Exception as exc:
        logger.exception("Unexpected error in capacity_forecast")
        return _error_json(f"Unexpected error: {exc}")


# ---------------------------------------------------------------------------
# 4. Item Threshold Search
# ---------------------------------------------------------------------------


# item.get parameters item_threshold_search cannot work with: it needs the item
# rows themselves, as a list
ITEM_THRESHOLD_UNSUPPORTED = ("countOutput", "preservekeys", "groupCount")


def item_threshold_unsupported(extra_params: Any) -> str | None:
    """The refusal for an ``extra_params`` key the tool cannot work with."""
    if not isinstance(extra_params, dict):
        return None
    for key in ITEM_THRESHOLD_UNSUPPORTED:
        if extra_params.get(key):
            return (
                f"extra_params '{key}' is not supported by item_threshold_search: it filters "
                f"a list of items by lastvalue and reports scanned / matched counts itself."
            )
    return None


def item_threshold_search(
    client_manager: ClientManager,
    server_name: str,
    **kwargs: Any,
) -> str:
    """Search items whose current lastvalue satisfies numeric threshold conditions.

    Fetches all items matching the query (via ``item.get``), then filters
    client-side by ``lastvalue``.  Items with non-numeric lastvalues (strings,
    empty, None) are silently skipped.  Results are sorted by lastvalue
    descending (highest first) by default.

    Use this instead of ``item_get`` + manual post-processing when you want to
    find items above or below a threshold — e.g. "SNAT pool usage >= 50%",
    "interface discard counter > 0", or "disk usage >= 80%".

    Args:
        client_manager: The ClientManager instance for Zabbix API access.
        server_name: Name of the target Zabbix server.
        **kwargs:
            Threshold conditions (at least one recommended):

            - ``lastvalue_gt`` (float): keep items where lastvalue > X.
            - ``lastvalue_ge`` (float): keep items where lastvalue >= X.
            - ``lastvalue_lt`` (float): keep items where lastvalue < X.
            - ``lastvalue_le`` (float): keep items where lastvalue <= X.

            Item query (all optional):

            - ``search`` (dict): Zabbix substring search, e.g.
              ``{"key_": "discards"}`` or ``{"key_": ".usage"}``.
              Zabbix matches substrings by default, so ``"discards"`` matches
              ``net.if.in.discards[eth0]``.  For wildcard matching, set
              ``extra_params={"searchWildcardsEnabled": True}`` and use
              ``{"key_": "*.usage"}``-style patterns.
            - ``filter`` (dict): exact-match filter, e.g. ``{"type": 0}``.
            - ``hostids`` (list[str]): restrict to these host IDs.
            - ``groupids`` (list[str]): restrict to these host group IDs.
            - ``output`` (str): fields to include per result item.
              Default: ``"itemid,name,key_,lastvalue"``.  ``"extend"`` returns
              all fields.  ``lastvalue`` is always injected when missing,
              as it is required for threshold filtering.
            - ``extra_params`` (dict): additional Zabbix item.get parameters,
              e.g. ``{"selectHosts": ["host"]}`` to embed the host name.

            Result control:

            - ``sort_desc`` (bool): sort by lastvalue descending (default:
              True — highest values first).
            - ``result_limit`` (int): max matched items to return after
              filtering and sorting.

    Returns:
        JSON string ``{"scanned": N, "matched": M, "returned": R, "items": [...]}``,
        where *scanned* is the total items from ``item.get``, *matched* is the
        count passing the threshold filter, and *returned* is the number of items
        actually included (equal to *matched* unless ``result_limit`` is set).
        On error, returns ``{"error": "..."}``.
    """
    try:
        sort_desc = bool(kwargs.get("sort_desc", True))
        result_limit = kwargs.get("result_limit")
        extra_params: dict[str, Any] = kwargs.get("extra_params") or {}

        # the threshold is applied to a list of item rows
        unsupported = item_threshold_unsupported(extra_params)
        if unsupported:
            return _error_json(unsupported)

        # extra_params merged first so explicit arguments take precedence on conflict
        params: dict[str, Any] = dict(extra_params)
        # a Zabbix switch is on as soon as it is present: webitems=false would
        # add the web items, so false is left out as the description says
        # (the get tools do the same in the server)
        from zabbix_mcp.api.contracts import contract_for, false_means_unset
        contract = contract_for("item.get")
        if contract is not None:
            for name in [k for k, v in params.items()
                         if isinstance(v, (bool, int)) and not v and false_means_unset(contract, k)]:
                del params[name]

        output = kwargs.get("output") or "itemid,name,key_,lastvalue"
        if output == "count":
            return _error_json(
                "output='count' is not supported by item_threshold_search. "
                "The tool reports scanned/matched counts separately in its response."
            )
        if output != "extend":
            names = output if isinstance(output, list) else str(output).split(",")
            fields = [str(f).strip() for f in names if str(f).strip()]
            if "lastvalue" not in fields:
                fields.append("lastvalue")
            params["output"] = fields
        else:
            params["output"] = output

        for key in ("filter", "search", "hostids", "groupids"):
            val = kwargs.get(key)
            if val is not None:
                params[key] = val

        items: list[dict[str, Any]] = client_manager.call(server_name, "item.get", params)
        scanned = len(items)

        raw_gt = kwargs.get("lastvalue_gt")
        raw_ge = kwargs.get("lastvalue_ge")
        raw_lt = kwargs.get("lastvalue_lt")
        raw_le = kwargs.get("lastvalue_le")
        gt = float(raw_gt) if raw_gt is not None else None
        ge = float(raw_ge) if raw_ge is not None else None
        lt = float(raw_lt) if raw_lt is not None else None
        le = float(raw_le) if raw_le is not None else None

        matched_with_vals: list[tuple[float, dict[str, Any]]] = []
        for item in items:
            raw = item.get("lastvalue")
            if raw is None or raw == "":
                continue
            try:
                val = float(raw)
            except (ValueError, TypeError):
                continue
            if gt is not None and val <= gt:
                continue
            if ge is not None and val < ge:
                continue
            if lt is not None and val >= lt:
                continue
            if le is not None and val > le:
                continue
            matched_with_vals.append((val, item))

        matched_with_vals.sort(key=lambda x: x[0], reverse=sort_desc)
        matched = [item for _, item in matched_with_vals]
        total_matched = len(matched)

        if result_limit is not None:
            matched = matched[: int(result_limit)]

        return json.dumps({
            "scanned": scanned,
            "matched": total_matched,
            "returned": len(matched),
            "items": matched,
        }, ensure_ascii=False)

    except Exception as exc:
        logger.exception("Unexpected error in item_threshold_search")
        return _error_json(f"Unexpected error: {exc}")


# ---------------------------------------------------------------------------
# 5. Active problems view
# ---------------------------------------------------------------------------
#
# Original concept and implementation by @fenbays
# (https://github.com/fenbays/zabbix-mcp-server, commit b38eeb2).
# Ported and adapted to initMAX style: English-only, hostgroup/severity
# overrides, no Zabbix-version compatibility fallbacks (we target 6.4+),
# reuses _filter_active_problems so problem_get(monitored=True) and
# problem_active_get share the same filter pass.

_SEVERITY_LABELS: dict[str, str] = {
    "0": "not classified",
    "1": "information",
    "2": "warning",
    "3": "average",
    "4": "high",
    "5": "disaster",
}


def _filter_active_problems(
    problems: list[dict[str, Any]],
    client_manager: ClientManager,
    server_name: str,
) -> tuple[list[dict[str, Any]], dict[str, dict[str, str]]]:
    """Drop problems whose trigger or host is disabled.

    Used by both ``problem_get(monitored=True)`` and ``problem_active_get``.

    Returns a tuple of:
        - kept: the subset of *problems* whose objectid (triggerid) maps to
          an enabled trigger AND has at least one enabled host.
        - host_by_trigger: mapping triggerid -> {"host": <name>, "hostid": <id>}
          for the enabled host of each kept trigger. Empty for callers that do
          not need it (the auto-handler ignores it).
    """
    if not problems:
        return [], {}

    trigger_ids = sorted({str(p["objectid"]) for p in problems if p.get("objectid")})
    if not trigger_ids:
        return [], {}

    triggers = client_manager.call(server_name, "trigger.get", {
        "output": ["triggerid", "status"],
        "triggerids": trigger_ids,
        "selectHosts": ["hostid", "host", "name", "status"],
        "filter": {"status": 0},  # enabled triggers only
    })

    host_by_trigger: dict[str, dict[str, str]] = {}
    for t in triggers:
        enabled_hosts = [h for h in t.get("hosts", []) if str(h.get("status", "1")) == "0"]
        if enabled_hosts:
            h = enabled_hosts[0]
            host_by_trigger[str(t["triggerid"])] = {
                "host": h.get("name") or h.get("host", ""),
                "hostid": str(h.get("hostid", "")),
            }

    kept = [p for p in problems if str(p.get("objectid", "")) in host_by_trigger]
    return kept, host_by_trigger


_BUILTIN_SEVERITIES = [2, 3, 4, 5]


def _resolve_severities(client_manager: Any, server_name: str, asked: Any) -> tuple[list[int], str]:
    """Which severities a problem tool asks Zabbix for, and why.

    What the call names is used as it is. Otherwise the floor configured for
    the server ([zabbix.<name>].problem_min_severity, then
    [server].problem_min_severity), otherwise warning and above. The second
    value says which of the three it was, for the answer: a model that got a
    filtered list has to be able to tell.
    """
    if asked:
        return [int(v) for v in asked], "the call"
    try:
        from zabbix_mcp.config import problem_min_severity_for, severities_from
        floor, where = problem_min_severity_for(getattr(client_manager, "config", None), server_name)
        if floor:
            return severities_from(floor), f"{where} = \"{floor}\""
    except Exception:  # noqa: BLE001 - a default that cannot be read must not fail the call
        logger.debug("problem_min_severity could not be read", exc_info=True)
    return list(_BUILTIN_SEVERITIES), "built-in default (warning and above)"


def _duration_human(seconds: int) -> str:
    seconds = max(0, int(seconds))
    days, rest = divmod(seconds, 86400)
    hours, rest = divmod(rest, 3600)
    minutes, secs = divmod(rest, 60)
    if days:
        return f"{days}d {hours}h"
    if hours:
        return f"{hours}h {minutes}m"
    if minutes:
        return f"{minutes}m {secs}s"
    return f"{secs}s"


def _ts_to_human(ts: Any, tz: Any = None) -> str:
    """Render a Zabbix Unix timestamp for a reader: in *tz* as
    ``YYYY-MM-DDTHH:MM:SS+HH:MM`` when a zone is given (issue #75), else
    the legacy ``YYYY-MM-DD HH:MM UTC``."""
    try:
        if tz is not None:
            return datetime.fromtimestamp(int(ts), tz).isoformat(timespec="seconds")
        return datetime.fromtimestamp(int(ts), tz=timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    except (ValueError, TypeError, OSError):
        return ""


def problem_active_get(
    client_manager: ClientManager,
    server_name: str,
    **kwargs: Any,
) -> str:
    """Active problems on enabled triggers and hosts, with LLM-friendly fields.

    Wraps ``problem.get`` with three opinionated filters baked in:

    1. Drop problems whose trigger is disabled.
    2. Drop problems whose host is disabled.
    3. Default ``severities = [2, 3, 4, 5]`` - Warning and above only, or
       the floor set by ``problem_min_severity`` in config.toml.

    Returns each problem augmented with ``host``, ``hostid``, ``time`` (human
    readable, in the zone resolved for the call - see ``timezones``),
    ``severity_label`` and ``suppressed`` (true for a problem Zabbix holds
    back: host in maintenance, or suppressed by hand).

    Args:
        client_manager: ClientManager instance.
        server_name: Target Zabbix server name.
        **kwargs:
            - ``severities`` (list[int]): Override the default severity floor.
              Default: [2, 3, 4, 5]. Pass [0,1,2,3,4,5] to include Information.
            - ``hostids`` (list[str]): Restrict to these hosts.
            - ``groupids`` (list[str]): Restrict to these host groups.
            - ``limit`` (int): Max problems to return after filtering.
              Default: 50.
            - ``sortfield`` (str): Sort key (default "eventid").
            - ``sortorder`` (str): "ASC" or "DESC" (default "DESC").

    Returns:
        JSON ``{"problems": [...], "count": N, "filtered_out": M}`` where
        *count* is kept problems and *filtered_out* is the number dropped due
        to disabled trigger/host. On error, ``{"error": "..."}``.
    """
    try:
        severities, severities_from_ = _resolve_severities(
            client_manager, server_name, kwargs.get("severities"))
        limit = int(kwargs.get("limit", 50))
        sortfield = kwargs.get("sortfield", "eventid")
        sortorder = kwargs.get("sortorder", "DESC")

        params: dict[str, Any] = {
            "output": "extend",
            "selectAcknowledges": "count",
            "severities": severities,
            "sortfield": sortfield,
            "sortorder": sortorder,
            # Pull a wider set than `limit` so the post-filter still has room
            # to return `limit` valid rows when a chunk is on disabled hosts.
            "limit": max(limit * 4, limit + 50),
        }
        for k in ("hostids", "groupids"):
            if kwargs.get(k):
                params[k] = kwargs[k]

        problems: list[dict[str, Any]] = client_manager.call(server_name, "problem.get", params)
        total = len(problems)

        kept, host_map = _filter_active_problems(problems, client_manager, server_name)

        enriched = []
        zone = resolve_zone(client_manager, server_name)
        for p in kept[:limit]:
            tid = str(p.get("objectid", ""))
            sev = str(p.get("severity", "0"))
            host_info = host_map.get(tid, {"host": "", "hostid": ""})
            enriched.append({
                "eventid": p.get("eventid", ""),
                "triggerid": tid,
                "host": host_info["host"],
                "hostid": host_info["hostid"],
                "name": p.get("name", ""),
                "severity": sev,
                "severity_label": _SEVERITY_LABELS.get(sev, sev),
                "clock": p.get("clock", ""),
                "time": _ts_to_human(p.get("clock"), zone),
                "acknowledged": int(p.get("acknowledged", 0) or 0),
                # problem.get returns suppressed problems (maintenance, or
                # suppressed by hand) next to the others; the field is part
                # of the row already
                "suppressed": str(p.get("suppressed", "0") or "0") == "1",
            })

        return json.dumps({
            "problems": enriched,
            "count": len(enriched),
            "suppressed_count": sum(1 for row in enriched if row["suppressed"]),
            "filtered_out": total - len(kept),
            "severities": severities,
            "severities_from": severities_from_,
        }, ensure_ascii=False)

    except Exception as exc:
        logger.exception("Unexpected error in problem_active_get")
        return _error_json(f"Unexpected error: {exc}")


HISTORY_STATUSES = ("all", "resolved", "unresolved")
HISTORY_MAX_LIMIT = 1000


def problem_history_get(
    client_manager: ClientManager,
    server_name: str,
    **kwargs: Any,
) -> str:
    """Problems of a past time range, resolved ones included (issue #121).

    ``problem_active_get`` and ``problem.get`` answer "what is wrong now": a
    problem that was resolved is gone from them. This reads the problem
    events (``event.get``, trigger events with value 1) that STARTED in the
    range and says for each whether and when it was resolved.

    Args:
        client_manager: ClientManager instance.
        server_name: Target Zabbix server name.
        **kwargs:
            - ``period`` (str): how far back from ``time_till`` (now when that
              is not given), e.g. "24h" (default), "7d", "1m". Ignored when
              ``time_from`` is given.
            - ``time_from`` / ``time_till`` (int): Unix timestamps of the range.
            - ``status`` (str): "all" (default), "resolved" or "unresolved".
            - ``severities`` (list[int]): as in problem_active_get.
            - ``hostids`` / ``groupids`` (list[str]): restrict to hosts / groups.
            - ``limit`` (int): rows returned, default 100, at most 1000.
            - ``sortorder`` (str): "DESC" (newest first, default) or "ASC".
            - ``max_chars`` (int): the size the answer may have (the server's
              response_max_chars); rows that do not fit are left out and
              ``truncated`` says so.

    Returns:
        JSON ``{"problems": [...], "count": N, "returned": N, "time_from": ...,
        "time_till": ..., "resolved": R, "unresolved": U, "truncated": bool}``.
        ``count``, ``resolved`` and ``unresolved`` are counted on the rows
        returned; a truncated answer says so in ``counts_note``. On error,
        ``{"error": "..."}``.
    """
    try:
        status = str(kwargs.get("status") or "all").strip().lower()
        if status not in HISTORY_STATUSES:
            return _error_json('status must be "all", "resolved" or "unresolved".')
        limit = kwargs.get("limit")
        limit = 100 if limit is None else int(limit)
        if not 1 <= limit <= HISTORY_MAX_LIMIT:
            return _error_json(f"limit must be between 1 and {HISTORY_MAX_LIMIT}, got {limit}.")
        sortorder = str(kwargs.get("sortorder") or "DESC").upper()
        if sortorder not in ("ASC", "DESC"):
            return _error_json('sortorder must be "ASC" or "DESC".')

        now = int(time.time())
        time_till = kwargs.get("time_till")
        time_till = now if time_till in (None, "") else int(time_till)
        time_from = kwargs.get("time_from")
        if time_from in (None, ""):
            time_from = time_till - _parse_period(str(kwargs.get("period") or "24h"))
        else:
            time_from = int(time_from)
        if time_from < 0 or time_till < 0:
            return _error_json("time_from and time_till must be Unix timestamps (seconds).")
        if time_from > 100_000_000_000 or time_till > 100_000_000_000:
            return _error_json("time_from and time_till must be Unix timestamps in seconds, not milliseconds.")
        # the same second on both ends is a range of one second, which Zabbix
        # answers like any other
        if time_from > time_till:
            return _error_json("time_from must be before time_till (or equal to it, for a single second).")

        severities, severities_from_ = _resolve_severities(
            client_manager, server_name, kwargs.get("severities"))

        # status is decided after the read (Zabbix has no filter for it), so
        # more rows than `limit` are asked for; `truncated` says when even
        # that was not the whole range.
        fetch = limit if status == "all" else min(limit * 4 + 50, HISTORY_MAX_LIMIT * 5)
        params: dict[str, Any] = {
            "output": ["eventid", "objectid", "clock", "name", "severity", "acknowledged", "r_eventid"],
            "source": 0,
            "object": 0,
            "value": 1,
            "time_from": time_from,
            "time_till": time_till,
            "severities": severities,
            "selectHosts": ["hostid", "name"],
            "sortfield": ["clock", "eventid"],
            "sortorder": sortorder,
            "limit": fetch + 1,
        }
        for k in ("hostids", "groupids"):
            if kwargs.get(k):
                params[k] = kwargs[k]

        events: list[dict[str, Any]] = client_manager.call(server_name, "event.get", params)
        more = len(events) > fetch
        events = events[:fetch]
        # The status filter below sees only these rows. Where the range holds
        # more, the answer says how far it looked (the clock of the last one).
        examined_to = events[-1].get("clock") if more and status != "all" and events else None

        def _resolved(event: dict[str, Any]) -> bool:
            return str(event.get("r_eventid") or "0") not in ("", "0")

        if status == "resolved":
            events = [e for e in events if _resolved(e)]
        elif status == "unresolved":
            events = [e for e in events if not _resolved(e)]
        cut_by_limit = len(events) > limit
        if cut_by_limit:
            more = True
            events = events[:limit]

        recovery_ids = sorted({str(e["r_eventid"]) for e in events if _resolved(e)})
        recovery_clock: dict[str, int] = {}
        # The user who closed a problem by hand is on its RECOVERY event. Checked
        # live on Zabbix 5.0 to 8.0: event.get answers userid 0 for the problem
        # event and the closing user for the event its r_eventid points to.
        closed_by_user: set[str] = set()
        for start in range(0, len(recovery_ids), 500):
            for r in client_manager.call(server_name, "event.get", {
                "output": ["eventid", "clock", "userid"],
                "eventids": recovery_ids[start:start + 500],
            }):
                try:
                    recovery_clock[str(r["eventid"])] = int(r["clock"])
                except (KeyError, TypeError, ValueError):
                    continue
                if str(r.get("userid") or "0") not in ("", "0"):
                    closed_by_user.add(str(r["eventid"]))

        zone = resolve_zone(client_manager, server_name)
        rows = []
        resolved_count = 0
        for e in events:
            sev = str(e.get("severity", "0"))
            hosts = e.get("hosts") or []
            host = hosts[0] if hosts else {}
            row: dict[str, Any] = {
                "eventid": e.get("eventid", ""),
                "triggerid": str(e.get("objectid", "")),
                "host": host.get("name", ""),
                "hostid": str(host.get("hostid", "")),
                "name": e.get("name", ""),
                "severity": sev,
                "severity_label": _SEVERITY_LABELS.get(sev, sev),
                "clock": e.get("clock", ""),
                "time": _ts_to_human(e.get("clock"), zone),
                "acknowledged": int(e.get("acknowledged", 0) or 0),
            }
            if _resolved(e):
                resolved_count += 1
                row["status"] = "resolved"
                r_clock = recovery_clock.get(str(e["r_eventid"]))
                if r_clock is not None:
                    row["resolved_clock"] = str(r_clock)
                    row["resolved_time"] = _ts_to_human(r_clock, zone)
                    try:
                        seconds = max(0, r_clock - int(e.get("clock") or 0))
                        row["duration_s"] = seconds
                        row["duration"] = _duration_human(seconds)
                    except (TypeError, ValueError):
                        pass  # a clock that is not a number: the row goes without a duration
                if r_clock is not None:
                    row["closed_manually"] = str(e["r_eventid"]) in closed_by_user
            else:
                row["status"] = "unresolved"
            rows.append(row)

        # The answer has to fit the response limit whole: a list cut in the
        # middle by the size limit is not JSON any more. What is counted is
        # the row as it leaves the server (indented, with the local time
        # fields added on the way out), so the estimate errs on the large side.
        cut_by_size = False
        max_chars = kwargs.get("max_chars")
        if max_chars:
            budget = int(max_chars) - 2000
            used = 0
            for index, row in enumerate(rows):
                used += len(json.dumps(row, ensure_ascii=False, indent=2)) + 160
                if used > budget:
                    rows = rows[:max(index, 1)]
                    cut_by_size = more = True
                    break
            resolved_count = sum(1 for r in rows if r["status"] == "resolved")

        answer: dict[str, Any] = {
            "problems": rows,
            "count": len(rows),
            "returned": len(rows),
            "resolved": resolved_count,
            "unresolved": len(rows) - resolved_count,
            "time_from": str(time_from),
            "time_till": str(time_till),
            "range": f"{_ts_to_human(time_from, zone)} - {_ts_to_human(time_till, zone)}",
            "severities": severities,
            "severities_from": severities_from_,
            "truncated": more,
        }
        if more:
            # count / resolved / unresolved are counted on the rows of this
            # answer: without this a reader takes them for the range
            answer["counts_note"] = (
                f"count, resolved and unresolved describe the {len(rows)} problems returned, not the whole "
                "range: the range holds more.")
        # The end of the range that moves from page to page, and the one that
        # has to stay where it is: a page asked for with 'period' and a new
        # time_till alone would start 'period' before that time_till, outside
        # the range this answer is about.
        page_with = "time_from" if sortorder == "ASC" else "time_till"
        keep = f"time_till = {time_till}" if sortorder == "ASC" else f"time_from = {time_from}"
        if cut_by_size:
            answer["truncated_reason"] = (
                f"{len(rows)} rows fit the server's response size limit; narrow the time range "
                f"or the filters, or page with {page_with} (the clock of the last problem returned), "
                f"keeping {keep} (give both ends, not period).")
        if examined_to is not None:
            # Rows left out by the limit or the size lie inside what was
            # examined: the next page starts at the last row then. Otherwise
            # it starts where the examined rows end, which no row may show.
            go_on = "the clock of the last problem returned" if cut_by_limit or cut_by_size else examined_to
            answer["truncated_reason"] = (
                (answer["truncated_reason"] + " " if cut_by_size else "")
                + f'status "{status}" was looked for only in the {"oldest" if sortorder == "ASC" else "newest"} '
                f"{fetch} problems of the range, more may match beyond them: narrow the time range "
                f"or the filters, or go on with {keep} (give both ends, not period) and {page_with} = {go_on}.")
        return json.dumps(answer, ensure_ascii=False)

    except (ValueError, TypeError) as exc:
        return _error_json(f"Invalid argument: {exc}")
    except Exception as exc:
        logger.exception("Unexpected error in problem_history_get")
        return _error_json(f"Unexpected error: {exc}")


# ---------------------------------------------------------------------------
# 6. Pre-correlated views for chat-style operator questions
# ---------------------------------------------------------------------------
#
# Local-LLM users (Ollama / Open WebUI / Goose with a local model) reported
# in the v1.29 review thread that exposing raw `host.get` / `item.get` /
# `problem.get` and asking the model to chain them by ID often loses
# correlation - the model forgets which trigger belongs to which host
# halfway through a multi-step prompt.  These tools pre-correlate the
# common "what is wrong with X?" / "show me Y status" queries server-side
# and return a single self-contained JSON payload, so a one-shot LLM
# prompt can answer the question without follow-up tool calls.


_INTERFACE_TYPES = {"1": "agent", "2": "SNMP", "3": "IPMI", "4": "JMX"}
_INTERFACE_AVAILABLE = {"0": "unknown", "1": "available", "2": "unavailable"}


def host_status_get(
    client_manager: ClientManager,
    server_name: str,
    **kwargs: Any,
) -> str:
    """Return one host's full operational status: identity, interfaces,
    enabled-state, currently-firing problems, and last history values for
    the most-watched item.

    Replaces the typical 3-4 raw tool chain (host.get -> hostinterface.get
    -> trigger.get -> problem.get -> history.get) operators have to write
    when an LLM asks "what is the status of <hostname>?".

    Args:
        host_id (str, optional): Zabbix host ID to look up.
        host (str, optional): Zabbix host name (preferred when the LLM
            quotes a name from chat); resolved to host_id via host.get
            with `filter={"host": ...}` first, falls back to
            `search={"host": ...}` if no exact match.

        Either host_id or host MUST be supplied.

    Returns:
        JSON ``{"host": {...}, "interfaces": [...], "active_problems":
        [...], "active_problem_count_by_severity": {...},
        "last_values": [...]}``.  On error: ``{"error": "..."}``.

        Availability: Zabbix 5.4 and later keep it per interface, so each
        entry of ``interfaces`` has ``available`` (0 unknown, 1 available,
        2 unavailable), ``available_label`` and ``error``, and ``host`` has
        no ``available``. Zabbix 5.0 / 5.2 keep it on the host:
        ``host.available`` as before, no availability in ``interfaces``.
    """
    try:
        host_id = kwargs.get("host_id")
        host_name = kwargs.get("host")
        if not host_id and not host_name:
            return _error_json("host_status_get requires either host_id or host (the host name).")

        # Availability is a property of the host until 5.2 and of each
        # interface from 5.4 on, where the host has none ("available" came
        # back empty there on every call).
        from zabbix_mcp.api.versions import parse_version
        try:
            _parsed = parse_version(client_manager.get_version(server_name))
        except Exception:  # noqa: BLE001 - without the version the current form is asked for
            _parsed = None
        per_interface = _parsed is None or tuple(_parsed[:2]) >= (5, 4)
        host_output = ["hostid", "host", "name", "status", "description"]
        interface_output = ["interfaceid", "ip", "dns", "port", "type", "main", "useip"]
        if per_interface:
            interface_output += ["available", "error"]
        else:
            host_output.append("available")
        lookup: dict[str, Any] = {
            "output": host_output,
            "selectInterfaces": interface_output,
            "selectInventory": ["os", "hardware", "location"],
        }

        # Resolve host to a single record.
        if host_id:
            hosts = client_manager.call(server_name, "host.get", {**lookup, "hostids": [str(host_id)]})
        else:
            hosts = client_manager.call(server_name, "host.get", {**lookup, "filter": {"host": host_name}})
            if not hosts:
                hosts = client_manager.call(server_name, "host.get", {**lookup, "search": {"host": host_name}})
        if not hosts:
            return _error_json(f"No host matched the query (host_id={host_id!r}, host={host_name!r}).")
        host = hosts[0]

        # Active problems on this host (severity Warning+, monitored only).
        problems_raw = client_manager.call(server_name, "problem.get", {
            "output": "extend",
            "hostids": [host["hostid"]],
            "severities": [2, 3, 4, 5],
            "sortfield": "eventid",
            "sortorder": "DESC",
            "limit": 50,
        })
        kept_problems, host_map = _filter_active_problems(problems_raw, client_manager, server_name)
        active_problems: list[dict[str, Any]] = []
        sev_count = {"warning": 0, "average": 0, "high": 0, "disaster": 0}
        zone = resolve_zone(client_manager, server_name)
        for p in kept_problems[:25]:
            sev = str(p.get("severity", "0"))
            label = _SEVERITY_LABELS.get(sev, sev)
            if label in sev_count:
                sev_count[label] += 1
            active_problems.append({
                "eventid": p.get("eventid", ""),
                "triggerid": str(p.get("objectid", "")),
                "name": p.get("name", ""),
                "severity": sev,
                "severity_label": label,
                "time": _ts_to_human(p.get("clock"), zone),
                "acknowledged": int(p.get("acknowledged", 0) or 0),
            })

        # 8 monitored items on the host. Zabbix item.get sortfield
        # only accepts a small allowlist (itemid / name / key_ / delay /
        # history / trends / type / status) - "lastclock" is rejected
        # with "Sorting by field 'lastclock' not allowed". Sort by
        # name so the LLM gets a stable order; the response still
        # carries lastclock so the model can read recency itself.
        items = client_manager.call(server_name, "item.get", {
            "output": ["itemid", "name", "key_", "lastvalue", "lastclock", "units", "value_type"],
            "hostids": [host["hostid"]],
            "filter": {"status": 0},  # enabled
            "sortfield": "name",
            "sortorder": "ASC",
            "limit": 8,
        })
        last_values = []
        for it in items:
            last_values.append({
                "itemid": it.get("itemid", ""),
                "name": it.get("name", ""),
                "key": it.get("key_", ""),
                "lastvalue": it.get("lastvalue", ""),
                "units": it.get("units", ""),
                "lastclock_human": _ts_to_human(it.get("lastclock"), zone),
            })

        host_answer: dict[str, Any] = {
            "hostid": host["hostid"],
            "host": host.get("host", ""),
            "name": host.get("name", ""),
            "status": "enabled" if str(host.get("status", "1")) == "0" else "disabled",
        }
        if not per_interface:
            host_answer["available"] = host.get("available", "")
        host_answer["description"] = host.get("description", "")
        host_answer["inventory"] = host.get("inventory") if isinstance(host.get("inventory"), dict) else {}
        interfaces_answer = []
        for i in (host.get("interfaces") or []):
            entry: dict[str, Any] = {
                "ip": i.get("ip", ""), "dns": i.get("dns", ""),
                "port": i.get("port", ""), "type": i.get("type", ""),
                "main": int(i.get("main", 0) or 0),
                "useip": int(i.get("useip", 0) or 0),
            }
            if per_interface:
                available = str(i.get("available", ""))
                entry["type_label"] = _INTERFACE_TYPES.get(str(i.get("type", "")), "")
                entry["available"] = available
                entry["available_label"] = _INTERFACE_AVAILABLE.get(available, "")
                entry["error"] = i.get("error", "")
            interfaces_answer.append(entry)

        return json.dumps({
            "host": host_answer,
            "interfaces": interfaces_answer,
            "active_problem_count_by_severity": sev_count,
            "active_problems": active_problems,
            "last_values": last_values,
        }, ensure_ascii=False)
    except Exception as exc:
        logger.exception("Unexpected error in host_status_get")
        return _error_json(f"Unexpected error: {exc}")


def hostgroup_overview_get(
    client_manager: ClientManager,
    server_name: str,
    **kwargs: Any,
) -> str:
    """Return a host group's health: member host count, count of hosts
    with problems, problem count broken down by severity, and the top-N
    most-problematic hosts within the group.

    Replaces the typical "hostgroup.get + host.get(groupids=) +
    problem.get(hostids=)" chain operators have to script for a daily
    health report.

    Args:
        groupid (str, optional): Zabbix host-group ID.
        group (str, optional): Host-group name; resolved to groupid via
            ``hostgroup.get(filter)``.

        Either groupid or group MUST be supplied.

        top_n (int, optional): Number of most-problematic hosts to list
            (default 5).
    """
    try:
        groupid = kwargs.get("groupid")
        group = kwargs.get("group")
        top_n = int(kwargs.get("top_n", 5))

        if not groupid and not group:
            return _error_json("hostgroup_overview_get requires either groupid or group.")

        if groupid:
            groups = client_manager.call(server_name, "hostgroup.get", {
                "output": ["groupid", "name"],
                "groupids": [str(groupid)],
            })
        else:
            groups = client_manager.call(server_name, "hostgroup.get", {
                "output": ["groupid", "name"],
                "filter": {"name": group},
            })
        if not groups:
            return _error_json(f"No host group matched (groupid={groupid!r}, group={group!r}).")
        g = groups[0]

        hosts = client_manager.call(server_name, "host.get", {
            "output": ["hostid", "host", "name", "status"],
            "groupids": [g["groupid"]],
        })
        host_count = len(hosts)
        enabled = sum(1 for h in hosts if str(h.get("status", "1")) == "0")
        host_index = {h["hostid"]: h for h in hosts}

        problems_raw = client_manager.call(server_name, "problem.get", {
            "output": "extend",
            "hostids": list(host_index.keys()),
            "severities": [2, 3, 4, 5],
            "limit": 1000,
        })
        kept_problems, host_map = _filter_active_problems(problems_raw, client_manager, server_name)

        sev_count = {"warning": 0, "average": 0, "high": 0, "disaster": 0}
        per_host: dict[str, int] = {}
        for p in kept_problems:
            sev = str(p.get("severity", "0"))
            label = _SEVERITY_LABELS.get(sev, sev)
            if label in sev_count:
                sev_count[label] += 1
            tid = str(p.get("objectid", ""))
            hid = host_map.get(tid, {}).get("hostid", "")
            if hid:
                per_host[hid] = per_host.get(hid, 0) + 1

        top_hosts = sorted(per_host.items(), key=lambda kv: kv[1], reverse=True)[:top_n]
        top_hosts_pretty = [
            {
                "hostid": hid,
                "host": (host_index.get(hid) or {}).get("host", ""),
                "name": (host_index.get(hid) or {}).get("name", ""),
                "active_problem_count": cnt,
            }
            for hid, cnt in top_hosts
        ]

        return json.dumps({
            "group": {"groupid": g["groupid"], "name": g["name"]},
            "host_count": host_count,
            "enabled_host_count": enabled,
            "hosts_with_problems_count": len(per_host),
            "active_problem_count_by_severity": sev_count,
            "active_problem_count": sum(sev_count.values()),
            "top_hosts_by_problem_count": top_hosts_pretty,
        }, ensure_ascii=False)
    except Exception as exc:
        logger.exception("Unexpected error in hostgroup_overview_get")
        return _error_json(f"Unexpected error: {exc}")


def infrastructure_summary_get(
    client_manager: ClientManager,
    server_name: str,
    **kwargs: Any,
) -> str:
    """One-shot dashboard summary: host / item / trigger counts plus
    active-problem severity breakdown plus the top-N hosts by active
    problem count, across the entire Zabbix server.

    Items and triggers are counted three ways: ``monitored_item_count``
    (enabled items on enabled hosts) and ``enabled_trigger_count`` (enabled
    triggers of hosts), ``host_item_count`` / ``host_trigger_count`` (on
    hosts, disabled ones included) and ``item_count`` / ``trigger_count`` (everything, the
    items and triggers of templates included - the only figures before).

    Designed for "show me the overall status" prompts that would
    otherwise require five separate tool calls and an LLM correlation
    step that local models often get wrong.
    """
    try:
        top_n = int(kwargs.get("top_n", 5))
        # Counts via countOutput=true - one cheap query each. Zabbix
        # returns the count as a string ("1753"). Note: output="count"
        # is NOT a valid API value - Zabbix silently ignores it and
        # returns a list of ids, which is why issue #54 saw zeros.
        def _count(method: str, extra: dict | None = None) -> int:
            try:
                params: dict[str, Any] = {"countOutput": True}
                if extra:
                    params.update(extra)
                v = client_manager.call(server_name, method, params)
                return int(v) if isinstance(v, (int, str)) else 0
            except Exception:
                return 0

        host_count = _count("host.get")
        # Enabled hosts only - status=0 in Zabbix means monitored.
        host_enabled = _count("host.get", {"filter": {"status": 0}})
        # item.get / trigger.get count the items and triggers of TEMPLATES
        # too unless told otherwise (9085 against 196 on hosts in a test
        # lab): what runs is counted apart, the old totals keep their keys.
        # The trigger count does not use "monitored" (nor "active"): on a
        # freshly created Zabbix 7.0 database trigger.get with either one took
        # over a minute (no statistics yet for the join to hosts and items),
        # with 3300 triggers. Enabled triggers of hosts are counted instead,
        # which needs no join; a trigger of a disabled host is in the figure.
        monitored_item_count = _count("item.get", {"monitored": True, "templated": False})
        enabled_trigger_count = _count("trigger.get", {"templated": False, "filter": {"status": 0}})
        host_item_count = _count("item.get", {"templated": False})
        host_trigger_count = _count("trigger.get", {"templated": False})
        item_count = _count("item.get")
        trigger_count = _count("trigger.get")
        template_count = _count("template.get")

        # Active problems broken down by severity.
        problems_raw = client_manager.call(server_name, "problem.get", {
            "output": "extend",
            "severities": [0, 1, 2, 3, 4, 5],
            "limit": 5000,
        })
        kept, host_map = _filter_active_problems(problems_raw, client_manager, server_name)
        sev_count = {"not_classified": 0, "information": 0, "warning": 0, "average": 0, "high": 0, "disaster": 0}
        per_host: dict[str, int] = {}
        for p in kept:
            sev = str(p.get("severity", "0"))
            label = _SEVERITY_LABELS.get(sev, sev).replace(" ", "_")
            if label in sev_count:
                sev_count[label] += 1
            tid = str(p.get("objectid", ""))
            hid = host_map.get(tid, {}).get("hostid", "")
            if hid:
                per_host[hid] = per_host.get(hid, 0) + 1

        top_hosts_pretty: list[dict[str, Any]] = []
        if per_host:
            top = sorted(per_host.items(), key=lambda kv: kv[1], reverse=True)[:top_n]
            ids = [h for h, _ in top]
            host_rows = client_manager.call(server_name, "host.get", {
                "output": ["hostid", "host", "name"],
                "hostids": ids,
            })
            host_lookup = {h["hostid"]: h for h in host_rows}
            top_hosts_pretty = [
                {
                    "hostid": hid,
                    "host": (host_lookup.get(hid) or {}).get("host", ""),
                    "name": (host_lookup.get(hid) or {}).get("name", ""),
                    "active_problem_count": cnt,
                }
                for hid, cnt in top
            ]

        return json.dumps({
            "host_count": host_count,
            "enabled_host_count": host_enabled,
            "monitored_item_count": monitored_item_count,
            "enabled_trigger_count": enabled_trigger_count,
            "host_item_count": host_item_count,
            "host_trigger_count": host_trigger_count,
            "item_count": item_count,
            "trigger_count": trigger_count,
            "template_count": template_count,
            "counts_note": (
                "monitored_item_count = enabled items on enabled hosts (what Zabbix collects); "
                "enabled_trigger_count = enabled triggers of hosts (those of a disabled host included); "
                "host_* = all items / triggers that belong to hosts, disabled ones included; "
                "item_count / trigger_count = everything Zabbix stores, the items and triggers of templates included."),
            "active_problem_count_by_severity": sev_count,
            "active_problem_count": sum(sev_count.values()),
            "top_hosts_by_problem_count": top_hosts_pretty,
        }, ensure_ascii=False)
    except Exception as exc:
        logger.exception("Unexpected error in infrastructure_summary_get")
        return _error_json(f"Unexpected error: {exc}")


def item_history_summary_get(
    client_manager: ClientManager,
    server_name: str,
    **kwargs: Any,
) -> str:
    """Item metadata + last N data points + min/max/avg, in one call.

    Replaces the "item.get + history.get + manual statistics" loop the
    LLM has to write to answer "what was the average load on host X
    over the last hour?".

    Args:
        itemid (str, optional): Zabbix item ID to look up.
        host (str, optional): Host name (used together with key).
        key (str, optional): Item key (used together with host).

        Either itemid or (host + key) MUST be supplied.

        period (str, optional): Time window, format ``Nh / Nd / Nm``
            (default ``"1h"``).
        limit (int, optional): Max history points to include (default
            100).

    The statistics are computed on the points returned, the newest
    ``limit`` of the period: ``stats.covers_period`` says whether that is
    the whole period, ``stats.from_clock`` / ``to_clock`` what they span,
    and ``stats_note`` is there when it is not.
    """
    try:
        period = kwargs.get("period", "1h")
        limit = int(kwargs.get("limit", 100))
        seconds = _parse_period(period)
        time_from = int(time.time()) - seconds

        itemid = kwargs.get("itemid")
        host = kwargs.get("host")
        key = kwargs.get("key")
        if not itemid and not (host and key):
            return _error_json("item_history_summary_get requires itemid OR (host + key).")

        if itemid:
            items = client_manager.call(server_name, "item.get", {
                "output": ["itemid", "name", "key_", "lastvalue", "units", "value_type", "hostid"],
                "itemids": [str(itemid)],
            })
        else:
            host_rows = client_manager.call(server_name, "host.get", {
                "output": ["hostid"],
                "filter": {"host": host},
            })
            if not host_rows:
                return _error_json(f"No host matched host={host!r}.")
            items = client_manager.call(server_name, "item.get", {
                "output": ["itemid", "name", "key_", "lastvalue", "units", "value_type", "hostid"],
                "hostids": [host_rows[0]["hostid"]],
                "filter": {"key_": key},
            })
        if not items:
            return _error_json("No item matched the query.")
        it = items[0]
        value_type = int(it.get("value_type", 0))
        # Only numeric value_types support history aggregation.
        more = False
        if value_type not in (0, 3):
            history = []
            stats = None
        else:
            history = client_manager.call(server_name, "history.get", {
                "output": "extend",
                "history": value_type,
                "itemids": [it["itemid"]],
                "time_from": time_from,
                "sortfield": "clock",
                "sortorder": "DESC",
                # one more than is returned: tells whether the period holds more
                "limit": limit + 1,
            })
            more = len(history) > limit
            history = history[:limit]
            values: list[float] = []
            for h in history:
                try:
                    values.append(float(h.get("value", 0)))
                except (TypeError, ValueError):
                    pass  # a value that is not a number is left out of the statistics
            if values:
                stats = {
                    "samples": len(values),
                    "min": min(values),
                    "max": max(values),
                    "avg": sum(values) / len(values),
                    "first_value": values[-1],
                    "last_value": values[0],
                    # what the figures above were computed on: the points
                    # returned, which are the whole period only when
                    # covers_period is true
                    "from_clock": history[-1].get("clock", ""),
                    "to_clock": history[0].get("clock", ""),
                    "covers_period": not more,
                }
            else:
                stats = None

        return json.dumps({
            "item": {
                "itemid": it.get("itemid", ""),
                "hostid": it.get("hostid", ""),
                "name": it.get("name", ""),
                "key": it.get("key_", ""),
                "units": it.get("units", ""),
                "lastvalue": it.get("lastvalue", ""),
                "value_type": value_type,
            },
            "period": period,
            "stats": stats,
            **({"stats_note": (
                f"The period '{period}' holds more than limit = {limit} values: min, max and avg cover only the "
                f"newest {len(history)} of them (from_clock to to_clock), not the whole period. For the whole "
                "period raise limit or shorten the period; for days or more use trend_get (hourly min / avg / max)."
            )} if more else {}),
            "history": [
                {"clock": h.get("clock", ""), "value": h.get("value", "")}
                for h in (history or [])
            ],
        }, ensure_ascii=False)
    except ValueError as exc:
        return _error_json(str(exc))
    except Exception as exc:
        logger.exception("Unexpected error in item_history_summary_get")
        return _error_json(f"Unexpected error: {exc}")
