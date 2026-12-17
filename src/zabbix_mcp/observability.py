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

"""What watches tool calls and Zabbix API requests while ``/metrics`` (issue
#127) or ``[telemetry]`` (issue #128) is in use.

``server._Watch`` makes one ``Observer`` the first time something wants it and
puts it where the calls come through: the tool dispatcher, ``ClientManager``,
the rate limiter and the token check. While nothing wants it, those places
hold None and this module is not imported.

No method raises: a call does not fail over the count of it.
"""

from __future__ import annotations

import contextvars
import logging
import time
from typing import Any, Callable

from zabbix_utils.exceptions import APIRequestError

from zabbix_mcp.metrics import Metrics, caller_labels
from zabbix_mcp.token_store import current_token_info, telemetry_includes
from zabbix_mcp.usage import UNKNOWN_TOOL

logger = logging.getLogger(__name__)

#: how many texts of one call are collected that must not be sent (Call.hidden)
_HIDDEN_MAX = 1000


class Call:
    """One tool call while it runs: what its spans and log records are made with.

    Found through ``current_call``. The worker threads of the call run with a
    copy of its context, so they see this same object, and two calls at the
    same time never see each other's.
    """

    def __init__(self, name: str, tool: str, caller: str, kind: str, record: dict) -> None:
        self.name = name
        self.tool = tool
        self.caller = caller
        self.kind = kind
        self._record = record
        #: Zabbix servers whose connection failed and was counted before a
        #: request was made: the request that fails over the same is not counted again
        self.unreachable: set[str] = set()
        #: the Zabbix server the caller named, when that is a configured one
        self.asked = ""
        #: every text of the arguments, and of the requests made to Zabbix for
        #: them (a file that was imported is in no argument)
        self.hidden: list[str] = []
        #: False when there was more than that: then every quoted text is left out
        self.complete = True

    def hide(self, value: Any) -> None:
        from zabbix_mcp.server import _argument_strings
        if not self.complete:
            return
        found: list[str] = []
        self.complete = _argument_strings(value, found) and len(self.hidden) + len(found) <= _HIDDEN_MAX
        self.hidden += found[:_HIDDEN_MAX - len(self.hidden)]

    @property
    def server(self) -> str:
        """The Zabbix server the call went to; before its first request the one it asked for."""
        return str(self._record.get("server") or self.asked)


def _said_by_caller(params: Any) -> Any:
    """The parameters of a request without the names of fields it asks for:
    "host" or "name" taken out of every text would leave nothing to read. One
    the caller named is in the arguments of the call as well, and stays hidden."""
    if not isinstance(params, dict):
        return params
    return {key: value for key, value in params.items()
            if key not in ("output", "sortfield", "sortorder") and not str(key).startswith("select")}


current_call: "contextvars.ContextVar[Call | None]" = contextvars.ContextVar("current_call", default=None)


class Observer:
    """Hands what happened to the counters and to the traces, whichever is on."""

    def __init__(self, parameters: Callable[[str], set[str] | None], server_names: Callable[[], list[str]],
                 server_url: Callable[[str], str]) -> None:
        self.metrics: Metrics | None = None
        #: zabbix_mcp.telemetry.Telemetry while it sends traces
        self.traces: Any = None
        #: whether spans or log records are sent, which need to know what to leave out
        self.texts = False
        #: the names of the parameters a tool declares; None for a tool that does not exist
        self._parameters = parameters
        self._server_names = server_names
        self._server_url = server_url

    # -- a tool call (zabbix_mcp.server.ZabbixMCPServer.call_tool) ---------

    def tool_begin(self, name: str, arguments: Any, record: dict) -> Any:
        try:
            declared = self._parameters(name)
            caller, kind = caller_labels(current_token_info.get())
            call = Call(name, UNKNOWN_TOOL if declared is None else name, caller, kind, record)
            if self.texts:
                # as in the audit log: the values, and the names this server
                # does not know, are the text of the caller
                call.hide(arguments)
                if isinstance(arguments, dict):
                    call.hide([k for k in arguments if k not in (declared or ())])
                    server = arguments.get("server")
                    if server in self._server_names():
                        call.asked = server
                if declared is None:
                    call.hide(name)
        except Exception:  # noqa: BLE001
            logger.debug("Telemetry: a tool call is not watched", exc_info=True)
            return None
        token = current_call.set(call)
        traces, span = self.traces, None
        if traces is not None:
            try:
                span = traces.begin_tool(call.tool)
            except Exception:  # noqa: BLE001
                logger.debug("Telemetry: no span for a tool call", exc_info=True)
        return call, token, traces, span

    def tool_end(self, state: Any, ok: bool, failure: BaseException | None, seconds: float) -> None:
        if state is None:
            return
        call, token, traces, span = state
        metrics = self.metrics
        if metrics is not None:
            try:
                metrics.tool_call(call.caller, call.kind, call.tool, ok, seconds, telemetry_includes("metrics"))
            except Exception:  # noqa: BLE001
                logger.debug("Metrics: a tool call was not counted", exc_info=True)
        if span is not None:
            try:
                traces.end_tool(span, call, ok, failure)
            except Exception:  # noqa: BLE001
                logger.debug("Telemetry: the span of a tool call was not completed", exc_info=True)
        try:
            current_call.reset(token)
        except ValueError:
            pass        # ended in another context than it began in: that one goes away with its task

    # -- a Zabbix API request (zabbix_mcp.client.ClientManager) -------------

    def request(self, server: str, method: str, hide: Any, send: Callable[[], Any], *,
                began: int | None = None) -> Any:
        """Make the request with *send*. *hide* is what its error text must not show."""
        traces, span = self.traces, None
        call = current_call.get()
        if isinstance(hide, list):
            hide = [_said_by_caller(part) for part in hide]
        else:
            hide = _said_by_caller(hide)
        if self.texts and call is not None:
            try:
                call.hide(hide)
            except Exception:  # noqa: BLE001
                call.complete = False
        if traces is not None:
            try:
                span = traces.begin_request(server, self._server_url(server), method, began)
            except Exception:  # noqa: BLE001
                logger.debug("Telemetry: no span for a Zabbix API request", exc_info=True)
        failure: BaseException | None = None
        try:
            return send()
        except BaseException as exc:
            failure = exc
            raise
        finally:
            metrics = self.metrics
            if call is not None and server in call.unreachable:
                call.unreachable.discard(server)
                if failure is not None:
                    metrics = span = None
            if metrics is not None:
                try:
                    metrics.zabbix_request(server, failure is None, telemetry_includes("metrics"))
                except Exception:  # noqa: BLE001
                    logger.debug("Metrics: a Zabbix API request was not counted", exc_info=True)
            if span is not None:
                try:
                    traces.end_request(span, failure, hide)
                except Exception:  # noqa: BLE001
                    logger.debug("Telemetry: the span of a Zabbix API request was not completed", exc_info=True)

    def connection(self, server: str, connect: Callable[[], Any]) -> Any:
        """Open the connection a tool call needs before its first request.

        A failure counts as a failed request to that server, with a span of
        its own. One that works is not counted: it is the server's own, and
        the request of the caller comes after it. So is every one outside a
        tool call (the start, the health check, a page of the portal).
        """
        call = current_call.get()
        if call is None:
            return connect()
        began = time.time_ns()
        try:
            return connect()
        except Exception as exc:
            def failed() -> Any:
                raise exc
            # a login is only made with a password (legacy_auth), a token is not checked here
            method = "user.login" if isinstance(exc, APIRequestError) else "apiinfo.version"
            try:
                return self.request(server, method, None, failed, began=began)
            finally:
                call.unreachable.add(server)

    # -- refusals ------------------------------------------------------------

    def rate_limited(self) -> None:
        metrics = self.metrics
        if metrics is not None:
            try:
                metrics.rate_limited(*caller_labels(current_token_info.get()), telemetry_includes("metrics"))
            except Exception:  # noqa: BLE001
                logger.debug("Metrics: a rate limit refusal was not counted", exc_info=True)

    def auth_rejected(self, reason: str) -> None:
        metrics = self.metrics
        if metrics is not None:
            try:
                metrics.auth_rejected(reason)
            except Exception:  # noqa: BLE001
                logger.debug("Metrics: a refused token was not counted", exc_info=True)


def instance_id(*parts: Any) -> str:
    """``service.instance.id``: the same after a restart, so that the series of
    a server go on, and without naming the host it is made from."""
    import socket
    import uuid
    return str(uuid.uuid5(uuid.NAMESPACE_URL, "|".join(["zabbix-mcp-server", socket.gethostname(),
                                                        *(str(p) for p in parts)])))
