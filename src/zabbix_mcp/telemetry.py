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

"""Traces, metrics and logs sent to an OpenTelemetry collector (issue #128).

``[telemetry].enabled = true`` sends, over OTLP (HTTP or gRPC, plain or TLS):

* spans: the MCP library already wraps every message it receives in a span,
  which goes nowhere while no OpenTelemetry SDK is set up. This module sets
  one up, adds to the span of a tool call who called and which Zabbix server
  was asked, and makes a child span for every request to the Zabbix API;
* metrics: the numbers of ``zabbix_mcp.metrics``, the same ones
  ``GET /metrics`` shows;
* logs: the records of this server's own loggers (``zabbix_mcp.*``), INFO and
  above, as far as ``[server].log_level`` lets them through.

A token or an OAuth client can be left out of each of the three
(``token_store.telemetry_includes``).

Three rules:

* A tool call never waits for telemetry. A span that ended goes into a
  bounded queue, a thread of its own sends it, and what does not fit or
  cannot be sent is dropped. Nothing here raises into a call.
* What leaves is a list of allowed attributes (``_clean_span``), not whatever
  a library recorded: the MCP library writes the text of an exception and the
  tool name as the client sent it. No arguments, no answers, no tokens. A log
  line is taken apart for that: its wording is this server's own, the values
  put into it are cleaned one by one (``_clean_record``).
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
from typing import Any, Callable, Iterable
from urllib.parse import unquote, urlsplit

from zabbix_mcp.config import TELEMETRY_PROTOCOLS
from zabbix_mcp.metrics import BUCKETS, COUNTER, HISTOGRAM, Metrics, caller_labels
from zabbix_mcp.observability import Call, current_call
from zabbix_mcp.secret_mask import _CREDENTIAL_NAME, MASK
from zabbix_mcp.token_store import LOG_OWNER_OFF, current_token_info, current_zabbix_tokens, telemetry_includes
from zabbix_mcp.usage import UNKNOWN_TOOL

logger = logging.getLogger(__name__)

HTTP = "http/protobuf"
GRPC = "grpc"
TRANSPORT_LABELS = {"http": "HTTP", "https": "HTTPS", "grpc": "gRPC", "grpc+tls": "gRPC with TLS"}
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
    # Tried at the start of a name only, and only for a name that a value
    # follows. It finds what it found without the two conditions, but without
    # them every position of a long run of name characters was a start, and a
    # run that repeats "key" took minutes for a few thousand characters.
    (re.compile(r"(?<![\w.\-])(?=[\w.\-]+[\"']?\s*[:=]\s*[^\s,;])"
                rf"([\w.\-]*(?:{_CREDENTIAL_NAME.pattern})[\w.\-]*[\"']?\s*[:=]\s*)"
                r"(\"[^\"]*\"|'[^']*'|[^\s,;]+)", re.IGNORECASE), rf"\1{MASK}"),
)


def mask_text(text: str) -> str:
    """*text* without what looks like a credential. Always applied to what
    leaves over OTLP, whatever ``[server].mask_secrets`` says."""
    for pattern, replacement in _SECRET_TEXT:
        text = pattern.sub(replacement, text)
    return text


class _Cleaner:
    """Takes out of a text what must not leave the server."""

    def __init__(self, server_names: Callable[[], Iterable[str]], secrets: Callable[[], Iterable[str]]) -> None:
        self._server_names = server_names
        self._secrets = secrets
        self._methods: frozenset[str] | None = None

    def keep(self) -> set[str]:
        """What stays although the caller said it as well: the names of the
        Zabbix servers and of the API methods."""
        if self._methods is None:
            from zabbix_mcp.api import ALL_METHODS
            self._methods = frozenset(method.api_method for method in ALL_METHODS)
        return {*self._server_names(), *self._methods}

    def mask(self, text: str) -> str:
        """Without the credentials of the configuration and what looks like one."""
        # shorter ones would tear words apart, and are no credentials anybody should have
        for secret in sorted((s for s in self._secrets() if len(s) >= 6), key=len, reverse=True):
            text = text.replace(secret, MASK)
        return mask_text(text)

    def text(self, text: str, values: list[str], complete: bool) -> str:
        """By the rules of the audit log (nothing of the arguments in
        *values*), then credentials masked."""
        from zabbix_mcp.server import _cut_error_text, _without_arguments
        keep = self.keep()
        # Only the start of a long text is looked at, as in the audit log: the
        # patterns below ran over all of it, and it is as long as its writer
        # made it. Cut before a credential or an argument, never inside one.
        text, cut = _cut_error_text(text, [*values, *(s for s in self._secrets() if len(s) >= 6)], keep)
        # masked first as well: the second step shortens the text, and half a
        # credential is not recognised as one
        return self.mask(_without_arguments(self.mask(text), values, complete, keep, cut=cut))

    def error(self, error: BaseException, hide: Any) -> str:
        from zabbix_mcp.server import _argument_strings
        values: list[str] = []
        complete = _argument_strings(hide, values)
        return self.text(str(error), values, complete)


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

    def __init__(self, target: "_Target") -> None:
        self.signal = target.signal
        self.where = target.where
        self.transport = target.transport
        self._secrets = target.secrets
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


class _Note:
    """One log record as it was written: what the thread that wrote it has to
    put down at once. Cleaning and sending is done by the thread that sends."""

    __slots__ = ("name", "template", "args", "not_sent", "error", "caller", "kind", "server", "hidden", "complete")

    def __init__(self, record: logging.LogRecord, call: Call | None) -> None:
        self.name = record.name
        self.template = record.msg if isinstance(record.msg, str) else "%s"
        args = record.args if isinstance(record.msg, str) else (record.msg,)
        if isinstance(args, dict):
            # %(name)s: no place of this server writes that; as one text then
            args, self.template = (record.getMessage(),), "%s"
        #: numbers as they are (a template may say %d), everything else as a
        #: text: an object kept until it is sent could change, and an exception
        #: would keep the whole call alive
        self.args = tuple(a if isinstance(a, (int, float)) else str(a)[:_NOTE_MAX] for a in args or ())
        self.not_sent = tuple(getattr(record, "not_sent", ()))
        self.error = None
        if record.exc_info and record.exc_info[1] is not None:
            error = record.exc_info[1]
            self.error = (type(error).__name__, str(error)[:_NOTE_MAX] if _worded_here(error) else "",
                          _frames(error.__traceback__))
        self.caller = self.kind = self.server = ""
        info = current_token_info.get()
        if call is not None:
            self.caller, self.kind, self.server = call.caller, call.kind, call.server
        elif info is not None:
            self.caller, self.kind = caller_labels(info)
        self.hidden = list(call.hidden) if call is not None else []
        self.complete = call is None or call.complete
        tokens = current_zabbix_tokens.get()
        if tokens:
            self.hidden += tokens.values()


_NOTE_MAX = 4000
_FRAMES_MAX = 30


def _frames(trace: Any) -> str:
    """Where an error came from: files, lines and functions. Not the stack
    trace as Python prints it, which ends with the text of the error."""
    out = []
    while trace is not None:
        code = trace.tb_frame.f_code
        path = "/".join(code.co_filename.replace("\\", "/").split("/")[-2:])
        out.append(f"{path}:{trace.tb_lineno} in {code.co_name}")
        trace = trace.tb_next
    if len(out) > _FRAMES_MAX:
        out = out[:5] + [f"... {len(out) - _FRAMES_MAX} more ..."] + out[5 - _FRAMES_MAX:]
    return "\n".join(out)


NOT_SENT = "[not sent]"


def _clean_record(note: _Note, cleaner: _Cleaner) -> tuple[str, dict[str, Any]]:
    """(body, attributes) of a log record as it may leave the server.

    The template is a constant of the source and stays. Each value put into it
    is cleaned: an argument of the call that was served becomes
    ``[argument]``, a credential ``********``, and a value the place that
    writes the line marks with ``extra={"not_sent": (index,)}`` (a piece of an
    answer, a name typed at a failed login) ``[not sent]``.
    """
    asked = {v.lower() for v in note.hidden}
    keep = cleaner.keep()

    def value(index: int, arg: Any) -> Any:
        if index in note.not_sent:
            return NOT_SENT
        if isinstance(arg, (int, float)):
            return arg
        if arg in keep:
            return arg
        if arg.lower() in asked:
            return "[argument]"
        return cleaner.text(arg, note.hidden, note.complete)

    template = note.template
    if not note.args:
        body = cleaner.text(template, note.hidden, note.complete) if note.hidden else cleaner.mask(template)
    else:
        try:
            body = template % tuple(value(i, a) for i, a in enumerate(note.args))
        except (TypeError, ValueError):
            body = template         # a line that does not fit its values: the wording alone
    # once more as a whole: "password %s" makes a credential of any word
    body = cleaner.mask(body)
    attributes: dict[str, Any] = {}
    if note.caller:
        attributes["zabbix_mcp.caller"] = note.caller
        attributes["zabbix_mcp.caller_kind"] = note.kind
    if note.server:
        attributes["zabbix.server"] = note.server
    if note.error is not None:
        kind, text, frames = note.error
        attributes["exception.type"] = kind
        if text:
            attributes["exception.message"] = cleaner.text(text, note.hidden, note.complete)
        attributes["exception.stacktrace"] = frames
    return body, attributes


#: loggers of the export itself: a record about a failed export would be exported in turn
_OWN_LOGGERS = (__name__, "zabbix_mcp.metrics", "zabbix_mcp.observability")


class _LogSender(logging.Handler):
    """Takes the records of this server's loggers to the collector.

    A handler of the ``zabbix_mcp`` logger: what other libraries log
    (opentelemetry, grpc, urllib3, the MCP library) does not come by here.
    """

    #: zabbix_mcp.cli.configure_logging leaves it in place when the log file changes
    stays_on_reload = True

    def __init__(self, exporter: Any, resource: Any, version: str, cleaner: _Cleaner, delivery: _Delivery) -> None:
        super().__init__(logging.INFO)
        from opentelemetry.sdk.logs import ReadableLogRecord
        from opentelemetry.sdk.logs.export import BatchLogRecordProcessor, LogRecordExporter, LogRecordExportResult
        from opentelemetry.sdk.util.instrumentation import InstrumentationScope
        scopes: dict[str, Any] = {}

        class Clean(LogRecordExporter):
            def export(self, batch: Any, **kwargs: Any) -> Any:
                result = LogRecordExportResult.FAILURE
                try:
                    out = []
                    for item in batch:
                        record, note = item.log_record, item.log_record.body
                        try:
                            record.body, record.attributes = _clean_record(note, cleaner)
                        except Exception:  # noqa: BLE001 - what cannot be cleaned is not sent
                            logger.debug("Telemetry: a log record was left out", exc_info=True)
                            continue
                        scope = scopes.setdefault(note.name, InstrumentationScope(note.name, version))
                        out.append(ReadableLogRecord(record, resource, scope))
                    result = exporter.export(out) if out else LogRecordExportResult.SUCCESS
                finally:
                    delivery.result(result is LogRecordExportResult.SUCCESS)
                return result

            def force_flush(self, timeout_millis: int = 10_000) -> bool:
                return True         # nothing is held here

            def shutdown(self) -> None:
                exporter.shutdown()

        self._exporter = exporter
        self._resource = resource
        self._queue = BatchLogRecordProcessor(Clean())      # bounded; OTEL_BLRP_* applies
        logging.getLogger("zabbix_mcp").addHandler(self)

    def emit(self, record: logging.LogRecord) -> None:
        if (record.name in _OWN_LOGGERS or not telemetry_includes("logs")
                or getattr(record, LOG_OWNER_OFF, False) is True):
            return
        try:
            from opentelemetry.logs import LogRecord, SeverityNumber
            from opentelemetry.sdk.logs import ReadWriteLogRecord
            severity = (SeverityNumber.FATAL if record.levelno >= logging.CRITICAL
                        else SeverityNumber.ERROR if record.levelno >= logging.ERROR
                        else SeverityNumber.WARN if record.levelno >= logging.WARNING else SeverityNumber.INFO)
            # trace_id and span_id are those of the current span
            out = LogRecord(timestamp=int(record.created * 1e9), severity_text=record.levelname,
                            severity_number=severity, body=_Note(record, current_call.get()))
            if not (out.trace_flags or 0) & 1:          # the bit that says sampled
                out.trace_id = out.span_id = 0          # not a trace that is sent (0: none)
            self._queue.on_emit(ReadWriteLogRecord(out, self._resource))
        except Exception:  # noqa: BLE001 - a log line must not fail what wrote it
            pass

    def detach(self) -> None:
        logging.getLogger("zabbix_mcp").removeHandler(self)

    def finish(self) -> None:
        """Send what is queued and end. May take as long as an export."""
        self._queue.shutdown()

    def abort(self) -> None:
        self._exporter.shutdown()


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


def _worded_here(error: BaseException) -> bool:
    """Whether the text of *error* may be sent with a log record.

    An error of this server, of the Zabbix library or of the operating system
    says what went wrong in words chosen for an operator. Any other one
    (ValueError, KeyError, a JSON error) quotes the value it stumbled over,
    and inside a tool call that value is a piece of an answer of Zabbix. Of
    those only the type and the stack go out."""
    module = type(error).__module__ or ""
    return isinstance(error, OSError) or module.partition(".")[0] in ("zabbix_mcp", "zabbix_utils")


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
        asked = (config.protocol or _env(
            f"OTEL_EXPORTER_OTLP_{upper}_PROTOCOL", "OTEL_EXPORTER_OTLP_PROTOCOL") or HTTP).lower()
        #: whether the configured protocol is an encrypted one; None when the address decides
        tls_asked = TELEMETRY_PROTOCOLS.get(config.protocol)
        self.protocol = asked
        if tls_asked is not None:
            self.protocol = GRPC if asked.startswith(GRPC) else HTTP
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
        #: "http", "https", "grpc" or "grpc+tls"
        tls = not self.where.startswith("http://")
        #: gRPC only: whether the channel is a plain text one. Always decided
        #: here and handed to the exporter, so that what is reported as the
        #: transport is what is used: left open, OTEL_EXPORTER_OTLP_INSECURE
        #: would switch TLS off behind protocol = "grpc+tls".
        self.insecure = False
        if self.protocol == GRPC:
            if tls_asked is not None:
                self.insecure = not tls_asked
            elif "://" in self.where:
                self.insecure = not tls
            else:
                # an address without a scheme from the variables: theirs to say
                self.insecure = _env(f"OTEL_EXPORTER_OTLP_{upper}_INSECURE",
                                     "OTEL_EXPORTER_OTLP_INSECURE").lower() == "true"
                tls = not self.insecure
        if tls_asked is not None and tls_asked is not tls:
            # only when the address is not from the configuration, which checks it
            raise TelemetryError(f"protocol = \"{config.protocol}\" does not fit the address {self.where}: set "
                                 "[telemetry].otlp_endpoint or OTEL_EXPORTER_OTLP_ENDPOINT to one that does")
        self.transport = ("grpc+tls" if tls else "grpc") if self.protocol == GRPC else ("https" if tls else "http")
        # gRPC takes lower-case names only; HTTP does not care
        self.headers = {name.lower(): value for name, value in config.headers.items()} or None
        # A plain text connection needs none of them: ignored then, not an error.
        plain = self.where.startswith("http://")
        self.certificate = None if plain else config.certificate_file or None
        self.client_certificate = None if plain else config.client_certificate_file or None
        self.client_key = None if plain else config.client_key_file or None
        self._upper = upper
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
        for key, path in (("certificate_file", self.certificate), ("client_certificate_file", self.client_certificate),
                          ("client_key_file", self.client_key)):
            if path and not (os.path.isfile(path) and os.access(path, os.R_OK)):
                raise TelemetryError(f"[telemetry].{key} {path} does not exist or cannot be read")
        if self.protocol == GRPC:
            # the gRPC core writes to stderr by itself, a line per failed handshake
            os.environ.setdefault("GRPC_VERBOSITY", "NONE")
            if self.signal == "traces":
                from opentelemetry.exporter.otlp.proto.grpc.trace_exporter import OTLPSpanExporter as Exporter
            elif self.signal == "logs":
                from opentelemetry.exporter.otlp.proto.grpc.log_exporter import OTLPLogExporter as Exporter
            else:
                from opentelemetry.exporter.otlp.proto.grpc.metric_exporter import OTLPMetricExporter as Exporter
            credentials = None
            if self.certificate or self.client_certificate:
                # the exporter takes all three from the variables or none: what
                # the configuration leaves open is looked up here
                import grpc
                credentials = grpc.ssl_channel_credentials(
                    root_certificates=self._pem(self.certificate, "CERTIFICATE"),
                    private_key=self._pem(self.client_key, "CLIENT_KEY"),
                    certificate_chain=self._pem(self.client_certificate, "CLIENT_CERTIFICATE"))
            return Exporter(endpoint=self.endpoint, insecure=self.insecure, credentials=credentials,
                            headers=self.headers, timeout=self.timeout)
        if self.signal == "traces":
            from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter as Exporter
        elif self.signal == "logs":
            from opentelemetry.exporter.otlp.proto.http.log_exporter import OTLPLogExporter as Exporter
        else:
            from opentelemetry.exporter.otlp.proto.http.metric_exporter import OTLPMetricExporter as Exporter
        return Exporter(endpoint=self.endpoint, certificate_file=self.certificate,
                        client_certificate_file=self.client_certificate, client_key_file=self.client_key,
                        headers=self.headers, timeout=self.timeout)

    def _pem(self, path: str | None, name: str) -> bytes | None:
        path = path or _env(f"OTEL_EXPORTER_OTLP_{self._upper}_{name}", f"OTEL_EXPORTER_OTLP_{name}")
        if not path:
            return None
        try:
            with open(path, "rb") as f:
                return f.read()
        except OSError as exc:
            raise TelemetryError(f"{path} (OTEL_EXPORTER_OTLP_{name}) cannot be read: {exc.strerror}") from exc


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
        for family in self._metrics.families(only_sent=True):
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

    def finish(self) -> None:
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
            # A caller that is left out: before the sampler, which follows what
            # the client's own trace says. The spans below follow this one.
            sampler = self.sampler if telemetry_includes("traces") else ALWAYS_OFF
            return sampler.should_sample(*args, **kwargs)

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

    def finish(self) -> None:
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
                 known_tool: Callable[[str], bool], server_names: Callable[[], list[str]],
                 secrets: Callable[[], list[str]] = list) -> None:
        self._cleaner = _Cleaner(server_names, secrets)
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
            lines = _Target(config, "logs") if config.logs else None
            exporters = {t.signal: t.exporter() for t in (traces, numbers, lines) if t is not None}
            _library_log.install()
            if traces is not None:
                provider, _ = _tracer_provider()
                delivery = _Delivery(traces)
                self._senders.append(_SpanSender(
                    exporters["traces"], resource, config.sample_ratio, known_tool, delivery))
                self._deliveries.append(delivery)
                self._tracer = provider.get_tracer(SCOPE, version)
            if numbers is not None:
                delivery = _Delivery(numbers)
                self._senders.append(_MetricSender(metrics, exporters["metrics"], resource, version, delivery))
                self._deliveries.append(delivery)
            if lines is not None:
                delivery = _Delivery(lines)
                self._senders.append(_LogSender(exporters["logs"], resource, version, self._cleaner, delivery))
                self._deliveries.append(delivery)
        except Exception as exc:
            self.close(0)           # whatever of it runs already
            if not isinstance(exc, ImportError):
                raise
            import sys
            raise TelemetryError(
                f"the OpenTelemetry packages are not installed ({exc}). Install them with: "
                f"{sys.executable} -m pip install \"zabbix-mcp-server[otel]\" and restart the server") from exc
        self.logs = lines is not None
        for target in (traces, numbers, lines):
            if target is not None:
                logger.info("Telemetry: %s are sent to %s over %s", target.signal, target.where,
                            TRANSPORT_LABELS[target.transport])
        if config.headers and config.otlp_endpoint.startswith("http://"):
            logger.warning("Telemetry: [telemetry].headers are sent in clear text: otlp_endpoint is an http:// address")

    @property
    def traces(self) -> bool:
        return self._tracer is not None

    @property
    def delivery(self) -> list[tuple[str, str, bool]]:
        """(signal, transport, whether the last export of it got through)"""
        return [(d.signal, d.transport, not d.failing) for d in self._deliveries]

    def close(self, wait: float = STOP_WAIT) -> None:
        """End within *wait* seconds. What a collector that answers has not
        received yet is sent; one that does not answer is not waited for."""
        for sender in self._senders:
            if not isinstance(sender, _MetricSender):
                sender.detach()
        if any(d.failing for d in self._deliveries):
            wait = min(wait, 0.05)
        until = time.monotonic() + wait
        # daemon threads: one that hangs in a connect does not keep the process
        closing = [threading.Thread(target=sender.finish, name="zabbix-mcp-otlp-close", daemon=True)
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

    def end_tool(self, state: tuple[Any, Any], call: Call, ok: bool, failure: BaseException | None) -> None:
        span, token = state
        if span.is_recording():
            span.set_attributes({"zabbix_mcp.caller": call.caller, "zabbix_mcp.caller_kind": call.kind})
            if call.server:
                span.set_attribute("zabbix.server", call.server)
            if not ok:
                text = None if failure is None else self._cleaner.text(str(failure), call.hidden, call.complete)
                self._failed(span, text, "tool_error")
        if token is not None:
            from opentelemetry import context
            context.detach(token)
            span.end()

    def begin_request(self, server: str, url: str, method: str, began: int | None = None) -> Any:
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
        return self._tracer.start_span(method, kind=trace.SpanKind.CLIENT, attributes=attributes, start_time=began)

    def end_request(self, span: Any, failure: BaseException | None, hide: Any) -> None:
        if span is None:
            return
        try:
            if failure is not None and span.is_recording():
                code = getattr(failure, "code", None)       # of a Zabbix API error (-32602), or an HTTP status
                if isinstance(code, (int, str)) and not isinstance(code, bool) and code != "":
                    span.set_attribute("rpc.response.status_code", str(code))
                self._failed(span, self._cleaner.error(failure, hide), type(failure).__name__)
        finally:
            span.end()

    @staticmethod
    def _failed(span: Any, text: str | None, error_type: str) -> None:
        from opentelemetry.trace import StatusCode
        span.set_status(StatusCode.ERROR)
        span.set_attribute("error.type", error_type)
        if text is not None:
            span.set_attribute("error.message", text)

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
