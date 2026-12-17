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

"""Traces and metrics sent to an OpenTelemetry collector (issue #128).

``[telemetry].enabled = true`` sends, over OTLP (HTTP or gRPC, plain or TLS):

* spans: the MCP library already wraps every message it receives in a span,
  which goes nowhere while no OpenTelemetry SDK is set up. This module sets
  one up, adds to the span of a tool call who called and which Zabbix server
  was asked, and makes a child span for every request to the Zabbix API;
* metrics: the numbers of ``zabbix_mcp.metrics``, the same ones
  ``GET /metrics`` shows.

Three rules:

* A tool call never waits for telemetry. A span that ended goes into a
  bounded queue, a thread of its own sends it, and what does not fit or
  cannot be sent is dropped. Nothing here raises into a call.
* What leaves is a list of allowed attributes (``_clean_span``), not whatever
  a library recorded: the MCP library writes the text of an exception and the
  tool name as the client sent it. No arguments, no answers, no tokens.
* Stopping the server does not wait for a collector that does not answer.

Everything can be changed while the server runs (a configuration reload).
OpenTelemetry takes one tracer provider per process, so that one stays, and
the parts behind it (sampler, queue, exporter) are replaced.

This module is imported only while telemetry is switched on, and the packages
it needs are the optional extra ``otel``.
"""

from __future__ import annotations

import logging
import os
import re
import threading
import time
from typing import Any, Callable
from urllib.parse import unquote, urlsplit

from zabbix_mcp.metrics import BUCKETS, COUNTER, HISTOGRAM, Metrics
from zabbix_mcp.secret_mask import _CREDENTIAL_NAME, MASK
from zabbix_mcp.usage import UNKNOWN_TOOL

logger = logging.getLogger(__name__)

HTTP = "http/protobuf"
GRPC = "grpc"
DEFAULT_SERVICE_NAME = "zabbix-mcp-server"

#: one attempt to send, repeats included (OTEL_EXPORTER_OTLP_TIMEOUT changes it)
EXPORT_TIMEOUT = 5.0
#: how long a stop waits for the last batch to go out, when the collector answered so far
STOP_WAIT = 0.5
#: how often a collector that cannot be reached is written to the log
FAILURE_LOG_SECONDS = 300.0
METRIC_INTERVAL = 60.0

SCOPE = "zabbix_mcp"
#: the tracer of the MCP library (mcp.shared._otel)
_SDK_SCOPE = "mcp-python-sdk"


class TelemetryError(Exception):
    """Telemetry cannot be started; the text says what to do about it."""


# -- what may leave the server -------------------------------------------------

_NAME = re.compile(r"[A-Za-z0-9_.\-]{1,100}")
_REQUEST_ID = re.compile(r"\d{1,20}|[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", re.IGNORECASE)
_PROTOCOL_VERSION = re.compile(r"\d{4}-\d{2}-\d{2}")
_API_METHOD = re.compile(r"[A-Za-z]{1,64}\.[A-Za-z]{1,64}")
UNKNOWN_METHOD = "(unknown method)"

#: methods of the protocol; anything else in a span name is the client's text
_MCP_METHODS = frozenset({
    "initialize", "ping", "server/discover", "subscriptions/listen",
    "tools/list", "tools/call", "prompts/list", "prompts/get", "completion/complete", "logging/setLevel",
    "resources/list", "resources/read", "resources/templates/list", "resources/subscribe", "resources/unsubscribe",
    "tasks/get", "tasks/result", "tasks/list", "tasks/cancel", "tasks/update",
    "notifications/initialized", "notifications/cancelled", "notifications/progress",
    "notifications/roots/list_changed", "notifications/tasks/status",
    "sampling/createMessage", "elicitation/create", "roots/list",
})

_SECRET_TEXT = (
    # a token of this server, a Zabbix API token or session id, a hash
    (re.compile(r"zmcp_[0-9A-Za-z]+"), MASK),
    (re.compile(r"\b[0-9a-fA-F]{32,}\b"), MASK),
    (re.compile(r"\b(bearer|basic)\s+[^\s,;'\"]+", re.IGNORECASE), rf"\1 {MASK}"),
    # https://user:password@host
    (re.compile(r"(://)[^/\s@]+@"), rf"\1{MASK}@"),
    # password=..., "api_token": "...", X-Secret: ...
    (re.compile(rf"([\w.\-]*(?:{_CREDENTIAL_NAME.pattern})[\w.\-]*[\"']?\s*[:=]\s*)"
                r"(\"[^\"]*\"|'[^']*'|[^\s,;]+)", re.IGNORECASE), rf"\1{MASK}"),
)


def mask_text(text: str) -> str:
    """*text* without what looks like a credential. Always applied to what
    leaves over OTLP, whatever ``[server].mask_secrets`` says."""
    for pattern, replacement in _SECRET_TEXT:
        text = pattern.sub(replacement, text)
    return text


def error_text(error: BaseException, hide: Any, keep: set[str]) -> str:
    """Why a call failed: the rules of the audit log (nothing of the arguments
    in *hide*, names in *keep* stay), then credentials masked."""
    from zabbix_mcp.server import _audit_error_text
    return mask_text(_audit_error_text(error, hide, keep))


def _matching(pattern: re.Pattern[str]) -> Callable[[Any], Any]:
    return lambda value: value if isinstance(value, str) and pattern.fullmatch(value) else None


#: attribute -> what of its value leaves (None: the attribute is left out).
#: An attribute that is not here is left out.
_ATTRIBUTES: dict[str, Callable[[Any], Any]] = {
    # set by the MCP library
    "mcp.method.name": lambda value: value if value in _MCP_METHODS else UNKNOWN_METHOD,
    "mcp.protocol.version": _matching(_PROTOCOL_VERSION),
    "jsonrpc.request.id": _matching(_REQUEST_ID),
    "gen_ai.operation.name": _matching(_NAME),
    "error.type": _matching(_NAME),
    "rpc.response.status_code": _matching(_NAME),
    # set here, from values this server chose
    "zabbix_mcp.caller": lambda value: value,
    "zabbix_mcp.caller_kind": lambda value: value,
    "zabbix.server": lambda value: value,
    "error.message": lambda value: value,
    "rpc.system": lambda value: value,
    "rpc.method": lambda value: value,
    "server.address": lambda value: value,
    "server.port": lambda value: value,
}


def _clean_span(span: Any, resource: Any, known_tool: Callable[[str], bool]) -> Any:
    """A copy of *span* that holds only what may leave the server."""
    from opentelemetry.sdk.trace import ReadableSpan
    from opentelemetry.trace import SpanContext, Status

    raw = span.attributes or {}
    attributes = {}
    for key, allowed in _ATTRIBUTES.items():
        if key in raw:
            value = allowed(raw[key])
            if value is not None:
                attributes[key] = value
    method = attributes.get("mcp.method.name")
    if method is None:
        name = attributes.get("rpc.method") or UNKNOWN_METHOD
    else:
        name = method
        if method == "tools/call":
            tool = raw.get("gen_ai.tool.name")
            tool = tool if isinstance(tool, str) and known_tool(tool) else UNKNOWN_TOOL
            attributes["gen_ai.tool.name"] = tool
            name = f"{method} {tool}"

    def bare(context: Any) -> Any:
        # without the tracestate, which is text of the client
        return None if context is None else SpanContext(
            context.trace_id, context.span_id, context.is_remote, context.trace_flags)

    code = span.status.status_code
    # Events are left out: the only ones are exceptions the MCP library
    # recorded, with the text and the stack trace. Type and cleaned text are
    # in error.type and error.message.
    return ReadableSpan(
        name=name, context=bare(span.context), parent=bare(span.parent), resource=resource, attributes=attributes,
        kind=span.kind, status=Status(code, attributes.get("error.message") if code.name == "ERROR" else None),
        start_time=span.start_time, end_time=span.end_time, instrumentation_scope=span.instrumentation_scope)


# -- sending ---------------------------------------------------------------------

class _Delivery:
    """Whether one signal gets through, and the one line in the log about it."""

    def __init__(self, signal: str, where: str, secrets: list[str]) -> None:
        self.signal = signal
        self.where = where
        self._secrets = secrets
        self.failed = 0
        self._told_at: float | None = None

    @property
    def failing(self) -> bool:
        return self.failed > 0

    def result(self, ok: bool) -> None:
        if ok:
            if self._told_at is not None:
                logger.info("Telemetry: %s reach %s again (%d export(s) were lost)",
                            self.signal, self.where, self.failed)
            self.failed, self._told_at = 0, None
            return
        self.failed += 1
        now = time.monotonic()
        if self._told_at is None or now - self._told_at >= FAILURE_LOG_SECONDS:
            self._told_at = now
            logger.warning("Telemetry: %s cannot be sent to %s and are dropped (%d export(s) so far): %s. "
                           "Tool calls are not affected; the next message about this comes in %d minutes at the "
                           "earliest.", self.signal, self.where, self.failed, self._reason(),
                           int(FAILURE_LOG_SECONDS // 60))

    def _reason(self) -> str:
        text = _library_log.last or "no reason given"
        for secret in self._secrets:
            text = text.replace(secret, MASK)
        return mask_text(text)[:300]


class _LibraryLog(logging.Handler):
    """What the OpenTelemetry packages log: they write a line per failed
    export and per dropped span. The last one is kept as the reason for our
    own line, which is written once in a while."""

    def __init__(self) -> None:
        super().__init__(logging.INFO)
        # per thread: each signal is sent, and its result noted, by a thread of its own
        self._thread = threading.local()

    @property
    def last(self) -> str:
        return getattr(self._thread, "last", "")

    def emit(self, record: logging.LogRecord) -> None:
        try:
            text = " ".join(record.getMessage().split())
            if record.exc_info and record.exc_info[1] is not None:
                text = f"{text} ({type(record.exc_info[1]).__name__}: {record.exc_info[1]})"
            if record.levelno >= logging.WARNING and "shutdown" not in text.lower() and "Queue full" not in text:
                self._thread.last = text
        except Exception:  # noqa: BLE001 - a log line must not break an export
            pass

    def install(self) -> None:
        library = logging.getLogger("opentelemetry")
        if self not in library.handlers:
            library.addHandler(self)
            library.propagate = False


_library_log = _LibraryLog()


def _env(*names: str) -> str:
    for name in names:
        value = (os.environ.get(name) or "").strip()
        if value:
            return value
    return ""


def _shown(endpoint: str) -> str:
    """*endpoint* as the log may print it: no credentials, no query."""
    try:
        parts = urlsplit(endpoint if "://" in endpoint else f"//{endpoint}")
        host = parts.netloc.rpartition("@")[2]
        return f"{parts.scheme}://{host}{parts.path}" if parts.scheme else host
    except ValueError:
        return "the configured address"


class _Target:
    """Where one signal goes: ``[telemetry]`` first, the standard
    ``OTEL_EXPORTER_OTLP_*`` variables for what it leaves open."""

    def __init__(self, config: Any, signal: str) -> None:
        upper = signal.upper()
        self.signal = signal
        self.protocol = (config.protocol or _env(
            f"OTEL_EXPORTER_OTLP_{upper}_PROTOCOL", "OTEL_EXPORTER_OTLP_PROTOCOL") or HTTP).lower()
        if self.protocol not in (HTTP, GRPC):
            raise TelemetryError(
                f"the protocol {self.protocol!r} (OTEL_EXPORTER_OTLP_PROTOCOL) is not supported; "
                f"use \"{HTTP}\" or \"{GRPC}\"")
        # None leaves it to the exporter, which reads the variables itself
        self.endpoint: str | None = None
        if config.otlp_endpoint:
            base = config.otlp_endpoint.rstrip("/")
            self.endpoint = base if self.protocol == GRPC else f"{base}/v1/{signal}"
        self.where = _shown(self.endpoint or _env(
            f"OTEL_EXPORTER_OTLP_{upper}_ENDPOINT", "OTEL_EXPORTER_OTLP_ENDPOINT")
            or ("http://localhost:4317" if self.protocol == GRPC else "http://localhost:4318"))
        # gRPC takes lower-case names only; HTTP does not care
        self.headers = {name.lower(): value for name, value in config.headers.items()} or None
        self.certificate = config.certificate_file or None
        self.timeout = None if _env(
            f"OTEL_EXPORTER_OTLP_{upper}_TIMEOUT", "OTEL_EXPORTER_OTLP_TIMEOUT") else EXPORT_TIMEOUT
        self.secrets = sorted({v for v in self._header_values(upper) if len(v) >= 4}, key=len, reverse=True)

    def _header_values(self, upper: str) -> list[str]:
        values = list((self.headers or {}).values())
        for name in (f"OTEL_EXPORTER_OTLP_{upper}_HEADERS", "OTEL_EXPORTER_OTLP_HEADERS"):
            for pair in _env(name).split(","):
                value = pair.partition("=")[2].strip()
                values += [value, unquote(value)]
        return values

    def exporter(self) -> Any:
        if self.certificate and not os.access(self.certificate, os.R_OK):
            raise TelemetryError(f"[telemetry].certificate_file {self.certificate} does not exist or cannot be read")
        if self.protocol == GRPC:
            # the gRPC core writes to stderr by itself, a line per failed handshake
            os.environ.setdefault("GRPC_VERBOSITY", "NONE")
            if self.signal == "traces":
                from opentelemetry.exporter.otlp.proto.grpc.trace_exporter import OTLPSpanExporter as Exporter
            else:
                from opentelemetry.exporter.otlp.proto.grpc.metric_exporter import OTLPMetricExporter as Exporter
            credentials = None
            if self.certificate:
                import grpc
                with open(self.certificate, "rb") as f:
                    credentials = grpc.ssl_channel_credentials(root_certificates=f.read())
            # insecure=None: the variables decide, as they do about the address
            insecure = None if self.endpoint is None else self.endpoint.startswith("http://")
            return Exporter(endpoint=self.endpoint, insecure=insecure, credentials=credentials,
                            headers=self.headers, timeout=self.timeout)
        if self.signal == "traces":
            from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter as Exporter
        else:
            from opentelemetry.exporter.otlp.proto.http.metric_exporter import OTLPMetricExporter as Exporter
        return Exporter(endpoint=self.endpoint, certificate_file=self.certificate, headers=self.headers,
                        timeout=self.timeout)


class _MetricSender:
    """Sends the numbers of ``zabbix_mcp.metrics`` at a fixed interval, and once more at the end.

    The SDK's own instruments are not used: they would be a second count of
    the same calls.
    """

    def __init__(self, metrics: Metrics, exporter: Any, resource: Any, version: str, delivery: _Delivery) -> None:
        self._metrics = metrics
        self._exporter = exporter
        self._resource = resource
        self._version = version
        self._delivery = delivery
        try:
            self.interval = max(1.0, float(_env("OTEL_METRIC_EXPORT_INTERVAL")) / 1000)
        except ValueError:
            self.interval = METRIC_INTERVAL
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._run, name="zabbix-mcp-otlp-metrics", daemon=True)
        self._thread.start()

    def _run(self) -> None:
        last = False
        while not last:
            last = self._stop.wait(self.interval)
            self.send()

    def send(self) -> None:
        from opentelemetry.sdk.metrics.export import MetricExportResult
        try:
            ok = self._exporter.export(self.data()) is MetricExportResult.SUCCESS
        except Exception:  # noqa: BLE001 - whatever an export trips over, the next one is tried
            logger.debug("Telemetry: metrics export failed", exc_info=True)
            ok = False
        self._delivery.result(ok)

    def data(self) -> Any:
        from opentelemetry.sdk.metrics import export as sdk
        from opentelemetry.sdk.util.instrumentation import InstrumentationScope
        start, now = int(self._metrics.started_at * 1e9), time.time_ns()
        cumulative = sdk.AggregationTemporality.CUMULATIVE
        out = []
        for family in self._metrics.families():
            if not family.points:
                continue
            if family.kind == HISTOGRAM:
                data: Any = sdk.Histogram([sdk.HistogramDataPoint(
                    attributes=dict(p.labels), start_time_unix_nano=start, time_unix_nano=now, count=p.count,
                    sum=float(p.value), bucket_counts=list(p.buckets), explicit_bounds=list(BUCKETS),
                    min=None, max=None) for p in family.points], cumulative)
            else:
                points = [sdk.NumberDataPoint(dict(p.labels), start, now, p.value) for p in family.points]
                data = sdk.Sum(points, cumulative, True) if family.kind == COUNTER else sdk.Gauge(points)
            out.append(sdk.Metric(family.name, family.help, family.unit, data))
        return sdk.MetricsData([sdk.ResourceMetrics(
            self._resource, [sdk.ScopeMetrics(InstrumentationScope(SCOPE, self._version), out, "")], "")])

    def close(self) -> None:
        """Send what is there now and end. May take as long as an export."""
        self._stop.set()
        self._thread.join()
        self.abort()

    def abort(self) -> None:
        self._exporter.shutdown()


# -- the tracer provider of the process -------------------------------------------

_provider: Any = None
_switch: Any = None


def _tracer_provider() -> tuple[Any, Any]:
    """The one tracer provider of this process and the switch behind it."""
    global _provider, _switch
    if _provider is not None:
        return _provider, _switch
    from opentelemetry import trace
    from opentelemetry.sdk.resources import Resource
    from opentelemetry.sdk.trace import SpanProcessor, TracerProvider
    from opentelemetry.sdk.trace.sampling import ALWAYS_OFF, Sampler

    class Switch(Sampler, SpanProcessor):
        """The sampler and the queue in use; both are replaced by a reload."""

        def __init__(self) -> None:
            self.sampler: Any = ALWAYS_OFF
            self.queue: Any = None

        def should_sample(self, *args: Any, **kwargs: Any) -> Any:
            return self.sampler.should_sample(*args, **kwargs)

        def get_description(self) -> str:
            return "ZabbixMCP"

        def on_end(self, span: Any) -> None:
            queue = self.queue
            scope = span.instrumentation_scope
            if queue is not None and scope is not None and scope.name in (SCOPE, _SDK_SCOPE):
                queue.on_end(span)

    existing = trace.get_tracer_provider()
    if not isinstance(existing, trace.ProxyTracerProvider):
        raise TelemetryError(
            "another OpenTelemetry tracer provider is set up in this process (opentelemetry-instrument or "
            "OTEL_PYTHON_TRACER_PROVIDER); traces cannot be sent by [telemetry] next to it")
    switch = Switch()
    # the resource is put on a span when it is sent (_clean_span); shutdown_on_exit
    # would wait for the collector when the process ends
    provider = TracerProvider(sampler=switch, resource=Resource.get_empty(), shutdown_on_exit=False)
    provider.add_span_processor(switch)
    trace.set_tracer_provider(provider)
    _provider, _switch = provider, switch
    return provider, switch


class _SpanSender:
    """Queue, cleaning and exporter of the spans."""

    def __init__(self, exporter: Any, resource: Any, sample_ratio: float, known_tool: Callable[[str], bool],
                 delivery: _Delivery) -> None:
        from opentelemetry.sdk.trace.export import BatchSpanProcessor, SpanExporter, SpanExportResult
        from opentelemetry.sdk.trace.sampling import ParentBased, TraceIdRatioBased

        class Clean(SpanExporter):
            def export(self, spans: Any) -> Any:
                result = SpanExportResult.FAILURE
                try:
                    result = exporter.export([_clean_span(span, resource, known_tool) for span in spans])
                finally:
                    delivery.result(result is SpanExportResult.SUCCESS)
                return result

            def shutdown(self) -> None:
                exporter.shutdown()

        self._exporter = exporter
        _provider_, self._switch = _tracer_provider()
        self._queue = BatchSpanProcessor(Clean())       # bounded; OTEL_BSP_* applies
        self._switch.queue = self._queue
        self._switch.sampler = ParentBased(TraceIdRatioBased(sample_ratio))

    def detach(self) -> None:
        """No new span comes in (unless a newer sender took the place already)."""
        if self._switch.queue is self._queue:
            from opentelemetry.sdk.trace.sampling import ALWAYS_OFF
            self._switch.sampler = ALWAYS_OFF
            self._switch.queue = None

    def close(self) -> None:
        """Send what is queued and end. May take as long as an export."""
        self._queue.shutdown()

    def abort(self) -> None:
        self._exporter.shutdown()


def _resource(config: Any, version: str, instance_id: str) -> Any:
    """service.name, service.version, service.instance.id, and what
    OTEL_RESOURCE_ATTRIBUTES adds."""
    from opentelemetry.sdk.resources import Resource
    environment = Resource.create({}).attributes
    attributes: dict[str, Any] = {"service.version": version}
    if "service.instance.id" not in environment:
        attributes["service.instance.id"] = instance_id
    name = environment.get("service.name", "")
    if config.service_name:
        attributes["service.name"] = config.service_name
    elif not name or str(name).startswith("unknown_service"):
        attributes["service.name"] = DEFAULT_SERVICE_NAME
    return Resource.create(attributes)


class Telemetry:
    """One running export, made from one ``[telemetry]`` section. A changed
    section makes a new one; the old one is closed."""

    def __init__(self, config: Any, metrics: Metrics | None, *, version: str, instance_id: str,
                 known_tool: Callable[[str], bool], server_names: Callable[[], list[str]]) -> None:
        self._server_names = server_names
        self._tracer: Any = None
        self._senders: list[Any] = []
        self._deliveries: list[_Delivery] = []
        self._addresses: dict[str, tuple[str, int | None]] = {}
        if _env("OTEL_SDK_DISABLED").lower() == "true":
            raise TelemetryError("OTEL_SDK_DISABLED=true is set in the environment")
        try:
            resource = _resource(config, version, instance_id)
            traces = _Target(config, "traces") if config.traces else None
            numbers = _Target(config, "metrics") if config.metrics and metrics is not None else None
            exporters = {t.signal: t.exporter() for t in (traces, numbers) if t is not None}
            _library_log.install()
            if traces is not None:
                provider, _ = _tracer_provider()
                delivery = _Delivery("traces", traces.where, traces.secrets)
                self._senders.append(_SpanSender(
                    exporters["traces"], resource, config.sample_ratio, known_tool, delivery))
                self._deliveries.append(delivery)
                self._tracer = provider.get_tracer(SCOPE, version)
            if numbers is not None:
                delivery = _Delivery("metrics", numbers.where, numbers.secrets)
                self._senders.append(_MetricSender(metrics, exporters["metrics"], resource, version, delivery))
                self._deliveries.append(delivery)
        except ImportError as exc:
            import sys
            raise TelemetryError(
                f"the OpenTelemetry packages are not installed ({exc}). Install them with: "
                f"{sys.executable} -m pip install \"zabbix-mcp-server[otel]\" and restart the server") from exc
        for target in (traces, numbers):
            if target is not None:
                logger.info("Telemetry: %s are sent to %s over %s", target.signal, target.where,
                            "gRPC" if target.protocol == GRPC else "HTTP")
        if config.headers and config.otlp_endpoint.startswith("http://"):
            logger.warning("Telemetry: [telemetry].headers are sent in clear text: otlp_endpoint is an http:// address")

    @property
    def traces(self) -> bool:
        return self._tracer is not None

    def close(self, wait: float = STOP_WAIT) -> None:
        """End within *wait* seconds. What a collector that answers has not
        received yet is sent; one that does not answer is not waited for."""
        for sender in self._senders:
            if isinstance(sender, _SpanSender):
                sender.detach()
        if any(d.failing for d in self._deliveries):
            wait = min(wait, 0.05)
        until = time.monotonic() + wait
        # daemon threads: one that hangs in a connect does not keep the process
        closing = [threading.Thread(target=sender.close, name="zabbix-mcp-otlp-close", daemon=True)
                   for sender in self._senders]
        for thread in closing:
            thread.start()
        for thread, sender in zip(closing, self._senders):
            thread.join(max(0.0, until - time.monotonic()))
            if thread.is_alive():
                # ends a wait between two attempts at once
                threading.Thread(target=sender.abort, name="zabbix-mcp-otlp-abort", daemon=True).start()

    # -- spans ------------------------------------------------------------

    def begin_tool(self, tool: str) -> tuple[Any, Any]:
        """The span of a tool call: the one the MCP library made for the
        message, or one of our own when there is none (a release of the
        library without it, or with it taken out) or when it has ended (a
        call that goes on as a task after its message was answered)."""
        from opentelemetry import context, trace
        span = trace.get_current_span()
        above = span.get_span_context()
        if span.is_recording() or (above.is_valid and not above.trace_flags.sampled):
            return span, None
        kind = trace.SpanKind.INTERNAL if above.is_valid else trace.SpanKind.SERVER
        span = self._tracer.start_span(f"tools/call {tool}", kind=kind, attributes={
            "mcp.method.name": "tools/call", "gen_ai.operation.name": "execute_tool", "gen_ai.tool.name": tool})
        return span, context.attach(trace.set_span_in_context(span))

    def end_tool(self, state: tuple[Any, Any], *, caller: str, kind: str, server: str, ok: bool,
                 failure: BaseException | None, hide: Any) -> None:
        span, token = state
        if span.is_recording():
            span.set_attributes({"zabbix_mcp.caller": caller, "zabbix_mcp.caller_kind": kind})
            if server:
                span.set_attribute("zabbix.server", server)
            if not ok:
                self._failed(span, failure, hide, "tool_error")
        if token is not None:
            from opentelemetry import context
            context.detach(token)
            span.end()

    def begin_request(self, server: str, url: str, method: str) -> Any:
        """The span of one request to the Zabbix API. Only inside a message of
        a client: what the server asks for itself is not a trace of anything."""
        from opentelemetry import trace
        if not trace.get_current_span().get_span_context().is_valid:
            return None
        method = method if isinstance(method, str) and _API_METHOD.fullmatch(method) else UNKNOWN_METHOD
        attributes: dict[str, Any] = {"rpc.system": "jsonrpc", "rpc.method": method, "zabbix.server": server}
        host, port = self._address(url)
        if host:
            attributes["server.address"] = host
        if port:
            attributes["server.port"] = port
        return self._tracer.start_span(method, kind=trace.SpanKind.CLIENT, attributes=attributes)

    def end_request(self, span: Any, failure: BaseException | None, hide: Any) -> None:
        if span is None:
            return
        try:
            if failure is not None and span.is_recording():
                code = getattr(failure, "code", None)       # of a Zabbix API error (-32602), or an HTTP status
                if isinstance(code, (int, str)) and not isinstance(code, bool) and code != "":
                    span.set_attribute("rpc.response.status_code", str(code))
                self._failed(span, failure, hide, type(failure).__name__)
        finally:
            span.end()

    def _failed(self, span: Any, failure: BaseException | None, hide: Any, error_type: str) -> None:
        from opentelemetry.trace import StatusCode
        span.set_status(StatusCode.ERROR)
        span.set_attribute("error.type", error_type)
        if failure is not None:
            span.set_attribute("error.message", error_text(failure, hide, set(self._server_names())))

    def _address(self, url: str) -> tuple[str, int | None]:
        known = self._addresses.get(url)
        if known is None:
            try:
                parts = urlsplit(url)
                known = (parts.hostname or "", parts.port or {"http": 80, "https": 443}.get(parts.scheme))
            except ValueError:
                known = ("", None)
            if len(self._addresses) < 1000:
                self._addresses[url] = known
        return known
