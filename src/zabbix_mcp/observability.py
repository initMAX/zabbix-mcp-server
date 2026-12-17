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

import logging
from typing import Any, Callable

from zabbix_mcp.metrics import Metrics, caller_labels
from zabbix_mcp.token_store import current_token_info
from zabbix_mcp.usage import UNKNOWN_TOOL

logger = logging.getLogger(__name__)


class Observer:
    """Hands what happened to the counters and to the traces, whichever is on."""

    def __init__(self, parameters: Callable[[str], set[str] | None], server_names: Callable[[], list[str]],
                 server_url: Callable[[str], str]) -> None:
        self.metrics: Metrics | None = None
        #: zabbix_mcp.telemetry.Telemetry while it sends traces
        self.traces: Any = None
        #: the names of the parameters a tool declares; None for a tool that does not exist
        self._parameters = parameters
        self._server_names = server_names
        self._server_url = server_url

    # -- a tool call (zabbix_mcp.server.ZabbixMCPServer.call_tool) ---------

    def tool_begin(self, name: str) -> Any:
        traces = self.traces
        if traces is None:
            return None
        try:
            return traces, traces.begin_tool(UNKNOWN_TOOL if self._parameters(name) is None else name)
        except Exception:  # noqa: BLE001
            logger.debug("Telemetry: no span for a tool call", exc_info=True)
            return None

    def tool_end(self, state: Any, name: str, arguments: Any, ok: bool, failure: BaseException | None,
                 seconds: float, record: dict | None) -> None:
        try:
            caller, kind = caller_labels(current_token_info.get())
        except Exception:  # noqa: BLE001
            logger.debug("Telemetry: caller not known", exc_info=True)
            caller, kind = "-", "none"
        metrics = self.metrics
        if metrics is not None:
            try:
                tool = UNKNOWN_TOOL if self._parameters(name) is None else name
                metrics.tool_call(caller, kind, tool, ok, seconds)
            except Exception:  # noqa: BLE001
                logger.debug("Metrics: a tool call was not counted", exc_info=True)
        if state is not None:
            traces, span = state
            try:
                server = str((record or {}).get("server") or "")
                if not server and isinstance(arguments, dict) and arguments.get("server") in self._server_names():
                    server = arguments["server"]        # a configured name, not the caller's text
                hide: list[Any] = []
                if not ok:
                    # as in the audit log: the values, and the names this server
                    # does not know, are the text of the caller
                    declared = self._parameters(name)
                    hide = [arguments, [k for k in arguments if k not in (declared or ())]
                            if isinstance(arguments, dict) else [], [] if declared is not None else name]
                traces.end_tool(span, caller=caller, kind=kind, server=server, ok=ok, failure=failure, hide=hide)
            except Exception:  # noqa: BLE001
                logger.debug("Telemetry: the span of a tool call was not completed", exc_info=True)

    # -- a Zabbix API request (zabbix_mcp.client.ClientManager) -------------

    def request(self, server: str, method: str, hide: Any, send: Callable[[], Any]) -> Any:
        """Make the request with *send*. *hide* is what its error text must not show."""
        traces, span = self.traces, None
        if traces is not None:
            try:
                span = traces.begin_request(server, self._server_url(server), method)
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
            if metrics is not None:
                try:
                    metrics.zabbix_request(server, failure is None)
                except Exception:  # noqa: BLE001
                    logger.debug("Metrics: a Zabbix API request was not counted", exc_info=True)
            if span is not None:
                try:
                    traces.end_request(span, failure, hide)
                except Exception:  # noqa: BLE001
                    logger.debug("Telemetry: the span of a Zabbix API request was not completed", exc_info=True)

    # -- refusals ------------------------------------------------------------

    def rate_limited(self) -> None:
        metrics = self.metrics
        if metrics is not None:
            try:
                metrics.rate_limited(*caller_labels(current_token_info.get()))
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
