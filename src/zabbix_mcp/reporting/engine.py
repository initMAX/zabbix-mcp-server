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

"""PDF report generation engine using Jinja2 templates and weasyprint."""

from __future__ import annotations

import asyncio
import base64
import concurrent.futures
import contextvars
import functools
import json
import logging
import math
import os
import pickle
import subprocess
import sys
import threading
import time
from contextlib import contextmanager
from datetime import datetime, timezone, tzinfo
from pathlib import Path
from typing import Any, Callable, Iterator

from zabbix_mcp import paths as _paths
from zabbix_mcp import reporting as _reporting
from zabbix_mcp.reporting import ReportLimitError, report_given_up
from zabbix_mcp.timezones import zone_name

logger = logging.getLogger("zabbix_mcp.reporting")

try:
    import jinja2
    import jinja2.sandbox
    import weasyprint

    REPORTING_AVAILABLE = True
except ImportError:
    REPORTING_AVAILABLE = False
except OSError as _exc:
    # weasyprint is installed but a native library it dlopen()s at import
    # time (Pango, GDK-PixBuf, ...) is missing. That raises OSError, not
    # ImportError - without this branch it propagates out of server startup
    # and takes the whole MCP server down instead of just disabling reports.
    REPORTING_AVAILABLE = False
    logger.warning(
        "PDF reporting disabled: weasyprint is installed but a system library "
        "it needs could not be loaded (%s). Install weasyprint's OS "
        "dependencies (Pango / GDK-PixBuf) to enable report_generate.",
        _exc,
    )

TEMPLATE_DIR = Path(__file__).parent / "templates"
# Custom templates added via the admin portal live here. `load_custom_templates`
# validates that every configured `template_file` path resolves inside this
# directory to prevent directory-traversal attacks.
# The directory is decided at start (zabbix_mcp.paths.configure): the name is
# read at call time, never captured.
CUSTOM_TEMPLATE_DIR = _paths.templates_dir()

_ALLOWED_LOGO_EXTENSIONS = {".png", ".jpg", ".jpeg", ".svg"}

_MIME_TYPES = {
    ".png": "image/png",
    ".jpg": "image/jpeg",
    ".jpeg": "image/jpeg",
    ".svg": "image/svg+xml",
}

_REPORT_TEMPLATES = {
    "availability": "availability.html",
    "capacity_host": "capacity_host.html",
    "capacity_network": "capacity_network.html",
    "backup": "backup.html",
    "showcase": "showcase.html",
}


def _compute_gauge_arc_path(percentage: float) -> str:
    """Compute an SVG arc path for a semicircular gauge.

    The gauge spans from 180 degrees (left) to 0 degrees (right) in a
    semicircle centered at (100, 100) with radius 80.  The *percentage*
    value (0-100) maps linearly onto this arc, so the swept angle is
    always between 0 and 180 degrees.

    Because the swept angle never exceeds 180, the SVG large-arc-flag
    must stay at 0: setting it to 1 when percentage > 50 (the pre-v1.21
    behavior) told the renderer to "take the long way round", which
    produced the lower semicircle and made a 99.5% gauge look like a
    near-full circle. sweep-flag = 1 matches the background arc so the
    fill progresses from left (0%) to right (100%) along the top edge.
    """
    percentage = max(0.0, min(100.0, percentage))
    angle_deg = 180.0 - (percentage / 100.0) * 180.0
    angle_rad = math.radians(angle_deg)
    end_x = 100.0 + 80.0 * math.cos(angle_rad)
    end_y = 100.0 - 80.0 * math.sin(angle_rad)
    return f"M 20 100 A 80 80 0 0 1 {end_x:.1f} {end_y:.1f}"


class PdfBytes(bytes):
    """PDF bytes that also know how many pages they are (``pages``, 0 = unknown)."""

    pages: int = 0


# What one render may take. A report of this server is a few hundred kB of
# HTML and a few seconds of work; the bounds are for a template or an amount
# of data that would otherwise hold a worker thread and the memory of the
# process that serves every MCP client.
#: bytes of one template file (a template with pictures embedded as data: URIs is a few MB)
MAX_TEMPLATE_BYTES = 16 * 1024 * 1024
#: characters of HTML a template may come to before it is turned into a PDF
MAX_HTML_CHARS = 128 * 1024 * 1024
#: seconds one render has: the HTML and the PDF together, of any template
#: (the PDF of a large report takes minutes)
RENDER_DEADLINE_S = 1800
#: reports generated at the same time, from the first read of their data to
#: the PDF; one more waits for a place ...
RENDER_SLOTS = 16
#: ... of which one caller has this many, so that one caller cannot hold all of them ...
RENDER_SLOTS_PER_CALLER = 8
#: ... for this many seconds, on the event loop: no thread is held by a wait
RENDER_SLOT_WAIT_S = 300
#: bytes of address space of the process a report is rendered in (Linux)
RENDER_PROCESS_MEMORY_BYTES = 8 * 1024 * 1024 * 1024
#: template names with these prefixes are files an operator wrote in the portal
_CUSTOM_PREFIXES = ("custom/", "legacy/")
#: calls that may wait for a place, all callers and one caller; one more is
#: told to try again at once. A wait costs a few hundred bytes, the bound
#: is for a caller that does not stop asking.
_MAX_WAITING = 1024
_MAX_WAITING_PER_CALLER = 64

_places_lock = threading.Lock()
_rendering = 0
_rendering_of: dict[str, int] = {}
#: (caller, wake) of the calls that wait for a place
_waiting: list[tuple[str, Callable[[], None]]] = []
#: this call holds a place: the render inside it takes no second one
_place_held: contextvars.ContextVar[bool] = contextvars.ContextVar("report_place_held", default=False)
_workers: concurrent.futures.ThreadPoolExecutor | None = None


def _busy_text() -> str:
    return (f"{RENDER_SLOTS} reports are being generated at the moment. "
            "Try again in a few minutes.")


def _take_place(caller: str | None) -> str | None:
    """Take a place for *caller* (None: no share is looked at). Returns None
    when it was taken, else why not. Never waits."""
    global _rendering
    with _places_lock:
        if _rendering >= RENDER_SLOTS:
            return _busy_text()
        if caller is not None:
            share = max(1, min(RENDER_SLOTS_PER_CALLER, RENDER_SLOTS))
            if _rendering_of.get(caller, 0) >= share:
                return (f"{share} reports of this caller are being generated at the moment, which is "
                        "what one caller may have at once. Try again when one of them is finished.")
            _rendering_of[caller] = _rendering_of.get(caller, 0) + 1
        _rendering += 1
        return None


def _give_place(caller: str | None) -> None:
    global _rendering
    with _places_lock:
        _rendering -= 1
        if caller is not None:
            left = _rendering_of.get(caller, 0) - 1
            if left > 0:
                _rendering_of[caller] = left
            else:
                _rendering_of.pop(caller, None)
        wakes = [wake for _caller, wake in _waiting]
    for wake in wakes:
        wake()


@contextmanager
def _render_slot() -> Iterator[None]:
    """A place for a render that was not given one by ``report_place``: taken
    when one is free, refused at once when none is. It never waits, a wait
    here would hold the thread the render runs in."""
    if _place_held.get():
        yield
        return
    refused = _take_place(None)
    if refused:
        raise ReportLimitError(refused)
    try:
        yield
    finally:
        _give_place(None)


def report_caller() -> str:
    """Whose share of the places the report of this call counts to: the MCP
    token, for OAuth the portal user behind the client (a user can register
    any number of clients), and without a token the address the call came
    from."""
    from zabbix_mcp.charts import store_owner
    from zabbix_mcp.token_store import current_client_ip, current_token_info
    from zabbix_mcp.usage import caller_of
    token = current_token_info.get()
    if token is not None:
        return store_owner(token, caller_of(token)[0])
    return f"address:{current_client_ip.get() or ''}"


def _report_workers() -> concurrent.futures.ThreadPoolExecutor:
    """The threads reports are generated in. They are not the threads the
    other tools run in, so reports that take long hold none of those. Threads
    are started as they are needed and there is one per place at most."""
    global _workers
    with _places_lock:
        if _workers is None:
            _workers = concurrent.futures.ThreadPoolExecutor(max_workers=256, thread_name_prefix="report")
        return _workers


class ReportPlace:
    """One of the places a report is generated in, see ``report_place``."""

    def __init__(self, caller: str) -> None:
        self._caller = caller
        self._given_up = threading.Event()
        self._work: list[concurrent.futures.Future] = []
        self._tokens: tuple[Any, Any] | None = None

    async def __aenter__(self) -> "ReportPlace":
        await self._wait_for_place()
        self._tokens = (_place_held.set(True), report_given_up.set(self._given_up))
        return self

    async def _wait_for_place(self) -> None:
        loop = asyncio.get_running_loop()
        deadline = time.monotonic() + RENDER_SLOT_WAIT_S
        first = True
        while True:
            refused = _take_place(self._caller)
            if refused is None:
                return
            left = deadline - time.monotonic()
            if left <= 0:
                raise ReportLimitError(
                    f"{refused} (None came free within {int(RENDER_SLOT_WAIT_S)} s.)")
            freed = loop.create_future()

            def wake(freed: asyncio.Future = freed) -> None:
                def done() -> None:
                    if not freed.done():
                        freed.set_result(None)
                try:
                    loop.call_soon_threadsafe(done)
                except RuntimeError:
                    pass        # the loop of the waiter is gone, and the waiter with it

            entry = (self._caller, wake)
            with _places_lock:
                if first and (len(_waiting) >= _MAX_WAITING or
                              sum(1 for caller, _wake in _waiting if caller == self._caller)
                              >= _MAX_WAITING_PER_CALLER):
                    raise ReportLimitError(f"{refused} (Too many calls are waiting for a place already.)")
                _waiting.append(entry)
            first = False
            try:
                # a place may have come free between the try and the entry
                # in the list: the wait is short and is tried again
                await asyncio.wait_for(freed, timeout=min(left, 1.0))
            except asyncio.TimeoutError:
                pass
            finally:
                with _places_lock:
                    try:
                        _waiting.remove(entry)
                    except ValueError:
                        pass

    async def run(self, work: Callable[..., Any], /, *args: Any, **kwargs: Any) -> Any:
        """``work(*args, **kwargs)`` in a thread for reports, with the context
        of the caller (as ``asyncio.to_thread`` hands it over)."""
        context = contextvars.copy_context()
        started = _report_workers().submit(functools.partial(context.run, work, *args, **kwargs))
        self._work.append(started)
        return await asyncio.wrap_future(started)

    async def __aexit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        if self._tokens is not None:
            _place_held.reset(self._tokens[0])
            report_given_up.reset(self._tokens[1])
        if exc_type is not None:
            # nobody waits for the result any more: the thread that reads
            # the data ends at its next call to Zabbix
            self._given_up.set()
        running = [work for work in self._work if not work.done()]
        if not running:
            _give_place(self._caller)
            return
        # A thread cannot be stopped. The place stays taken until the work
        # in it has ended, or a caller that cancels its calls would have any
        # number of threads at work with all places free.
        left = [len(running)]
        guard = threading.Lock()

        def ended(_work: concurrent.futures.Future) -> None:
            with guard:
                left[0] -= 1
                last = left[0] == 0
            if last:
                _give_place(self._caller)

        for work in running:
            work.add_done_callback(ended)


def report_place(caller: str | None = None) -> ReportPlace:
    """``async with report_place() as place``: one of the places a report is
    generated in, for the reading of its data and the render together
    (``await place.run(...)`` for each).

    The place is taken on the event loop, before any work goes to a thread:
    a call that finds none free waits there (``RENDER_SLOT_WAIT_S``) and
    holds no thread while it does. There are ``RENDER_SLOTS`` places, and
    ``RENDER_SLOTS_PER_CALLER`` of them for one caller."""
    return ReportPlace(report_caller() if caller is None else caller)


def _environment(custom_dir: Any, legacy_root: Any) -> Any:
    """The Jinja environment reports are rendered in; see ``ReportEngine``."""

    class _BoundedLoader(jinja2.FileSystemLoader):
        """A FileSystemLoader that does not read a template file above the size limit."""

        def get_source(self, environment: Any, template: str) -> Any:
            for folder in self.searchpath:
                candidate = os.path.join(folder, *jinja2.loaders.split_template_path(template))
                if os.path.isfile(candidate):
                    if os.path.getsize(candidate) > MAX_TEMPLATE_BYTES:
                        raise ReportLimitError(
                            f"The report template {os.path.basename(candidate)} is larger than "
                            f"{MAX_TEMPLATE_BYTES // (1024 * 1024)} MiB and was not rendered.")
                    break
            return super().get_source(environment, template)

    prefixed = {"custom": _BoundedLoader(str(custom_dir))}
    if legacy_root is not None:
        prefixed["legacy"] = _BoundedLoader(str(legacy_root))
    loader = jinja2.ChoiceLoader([
        jinja2.PrefixLoader(prefixed),
        _BoundedLoader([
            str(TEMPLATE_DIR),
            str(custom_dir),
        ]),
    ])
    return jinja2.sandbox.SandboxedEnvironment(
        loader=loader,
        autoescape=True,
    )


def _render_text(template: Any, context: dict, deadline: float) -> str:
    """What ``template.render(**context)`` returns, taken piece by piece so
    that a template without end is given up at a size and at *deadline*
    (``time.monotonic()`` seconds) instead of when the memory is gone."""
    pieces: list[str] = []
    size = 0
    for piece in template.generate(**context):
        size += len(piece)
        if size > MAX_HTML_CHARS:
            raise ReportLimitError(
                f"The report was given up: its HTML is larger than {MAX_HTML_CHARS // (1024 * 1024)} MiB. "
                "Ask for a shorter period or a smaller host group.")
        if time.monotonic() > deadline:
            raise ReportLimitError(
                f"The report was given up: rendering it took more than {RENDER_DEADLINE_S} s.")
        pieces.append(piece)
    return "".join(pieces)


def _pdf_from_html(html_string: str) -> "PdfBytes":
    document = weasyprint.HTML(string=html_string, url_fetcher=_report_url_fetcher()).render()
    data = document.write_pdf()
    if len(data) > _reporting.MAX_PDF_BYTES:
        raise ReportLimitError(
            f"The report was given up: the PDF is larger than {_reporting.MAX_PDF_BYTES // (1024 * 1024)} MiB. "
            "Ask for a shorter period or a smaller host group.")
    # the bytes, with the number of pages on them: the tool reported an
    # estimate from the file size (7 to 10 "pages" for a two-page report)
    pdf = PdfBytes(data)
    pdf.pages = len(document.pages)
    return pdf


def render_spec(spec: dict) -> "PdfBytes":
    """One PDF from *spec* (``template``, ``context``, ``custom_dir``,
    ``legacy_root``): what the process of ``zabbix_mcp.reporting.render_child``
    runs for a custom template."""
    # the bounds of the server, as they are set there now
    global MAX_TEMPLATE_BYTES, MAX_HTML_CHARS, RENDER_DEADLINE_S, RENDER_PROCESS_MEMORY_BYTES
    limits = spec.get("limits") or {}
    MAX_TEMPLATE_BYTES = limits.get("MAX_TEMPLATE_BYTES", MAX_TEMPLATE_BYTES)
    MAX_HTML_CHARS = limits.get("MAX_HTML_CHARS", MAX_HTML_CHARS)
    RENDER_DEADLINE_S = limits.get("RENDER_DEADLINE_S", RENDER_DEADLINE_S)
    _reporting.MAX_PDF_BYTES = limits.get("MAX_PDF_BYTES", _reporting.MAX_PDF_BYTES)
    env = _environment(spec["custom_dir"], spec.get("legacy_root"))
    template = env.get_template(spec["template"])
    html_string = _render_text(template, spec["context"], time.monotonic() + RENDER_DEADLINE_S)
    return _pdf_from_html(html_string)


def _render_apart(spec: dict) -> "PdfBytes | None":
    """``render_spec`` in a process of its own that is ended at the deadline
    and has a ceiling on its memory.

    A custom template is text an operator typed into the portal. The sandbox
    keeps it away from the server's objects, but not from a loop that never
    ends or an output without end. A template this server ships has an end,
    but the PDF of a report with many thousands of rows takes minutes and
    gigabytes. Either way a thread that renders it cannot be stopped, and it
    would take the memory of the process that serves every caller. A process
    can be stopped. Returns None when no such process can be had here (it
    cannot be started, or it cannot load what it needs): ``render_pdf``
    decides what that means."""
    if not sys.executable:
        return None
    spec = dict(spec, limits={
        "MAX_TEMPLATE_BYTES": MAX_TEMPLATE_BYTES, "MAX_HTML_CHARS": MAX_HTML_CHARS,
        "RENDER_DEADLINE_S": RENDER_DEADLINE_S, "MAX_PDF_BYTES": _reporting.MAX_PDF_BYTES,
        "RENDER_PROCESS_MEMORY_BYTES": RENDER_PROCESS_MEMORY_BYTES})
    try:
        payload = pickle.dumps(spec)
    except Exception:  # noqa: BLE001 - a value of the context that cannot be handed over
        logger.warning("Report data cannot be handed to a render process; rendering in the server process",
                       exc_info=True)
        return None
    env = dict(os.environ)
    # the process finds the same packages this one runs from, and never one
    # that lies in the working directory
    env["PYTHONPATH"] = os.pathsep.join(p for p in sys.path if p)
    env["PYTHONSAFEPATH"] = "1"
    try:
        process = subprocess.Popen(
            [sys.executable, "-c", "from zabbix_mcp.reporting.render_child import main; main()"],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=env)
    except OSError as exc:
        logger.warning("A render process cannot be started (%s); rendering in the server process", exc)
        return None
    try:
        output, _ = process.communicate(payload, timeout=RENDER_DEADLINE_S)
    except subprocess.TimeoutExpired:
        process.kill()
        process.communicate()
        raise ReportLimitError(
            f"The report was given up: rendering its template took more than {RENDER_DEADLINE_S} s. "
            + ("The template has to be corrected in the admin portal."
               if str(spec.get("template", "")).startswith(_CUSTOM_PREFIXES)
               else "Ask for a shorter period or a smaller host group.")) from None
    head, _, body = output.partition(b"\n")
    try:
        answer = json.loads(head.decode("utf-8"))
        status = answer["status"]
    except (ValueError, KeyError, TypeError):
        raise RuntimeError(
            f"the render process ended without a result (exit code {process.returncode})") from None
    if status == "unavailable":
        logger.warning("The render process cannot load the reporting code (%s); rendering in the server process",
                       answer.get("message", ""))
        return None
    if status == "limit":
        raise ReportLimitError(str(answer.get("message", "")))
    if status != "ok":
        raise RuntimeError(f"{answer.get('type', 'Error')}: {answer.get('message', '')}")
    pdf = PdfBytes(body)
    pdf.pages = int(answer.get("pages") or 0)
    return pdf


def _generated_at(tz: tzinfo | None = None) -> str:
    """The "generated at" stamp: now in *tz* (UTC by default) plus the zone's name."""
    zone = tz if tz is not None else timezone.utc
    return datetime.now(zone).strftime("%Y-%m-%d %H:%M ") + zone_name(zone)


def _data_uri_fetcher(url: str, *args, **kwargs):
    """What a report may load while it is turned into a PDF: data: URIs only. Every
    image of a report is embedded that way; WeasyPrint's own fetcher would read any
    file:// path and fetch any http(s):// URL a template names."""
    if not str(url).startswith("data:"):
        raise ValueError(f"reports load data: URIs only, not {str(url)[:80]}")
    return weasyprint.default_url_fetcher(url, *args, **kwargs)


def _report_url_fetcher():
    """The fetcher for ``weasyprint.HTML``: data: URIs only. WeasyPrint 68 and later
    take a ``URLFetcher`` object (a plain function is refused there), earlier releases
    a function."""
    fetcher_class = getattr(weasyprint, "URLFetcher", None)
    if fetcher_class is not None:
        return fetcher_class(allowed_protocols={"data"})
    return _data_uri_fetcher


def _read_logo_as_base64(logo_path: str) -> str | None:
    """Safely read a logo file and return a base64 data URI.

    Returns ``None`` when the path is invalid, not a regular file,
    a symbolic link, or has a disallowed extension.
    """
    raw_path = Path(logo_path)

    # Security: reject symlinks BEFORE resolving (prevents TOCTOU)
    if raw_path.is_symlink():
        logger.warning("Logo path is a symbolic link, rejecting: %s", logo_path)
        return None

    path = raw_path.resolve()

    if not path.is_file():
        logger.warning("Logo path is not a regular file: %s", logo_path)
        return None

    ext = path.suffix.lower()
    if ext not in _ALLOWED_LOGO_EXTENSIONS:
        logger.warning(
            "Logo extension '%s' not allowed (allowed: %s)",
            ext,
            ", ".join(sorted(_ALLOWED_LOGO_EXTENSIONS)),
        )
        return None

    mime = _MIME_TYPES[ext]
    data = path.read_bytes()
    encoded = base64.b64encode(data).decode("ascii")
    return f"data:{mime};base64,{encoded}"


class ReportEngine:
    """Generate professional PDF reports from Zabbix data."""

    def __init__(
        self,
        logo_path: str | None = None,
        company_name: str = "",
        subtitle: str = "IT Monitoring Service",
    ) -> None:
        if not REPORTING_AVAILABLE:
            raise RuntimeError(
                "Reporting dependencies not installed. "
                "Install with: pip install jinja2 weasyprint"
            )
        self.logo_path = logo_path
        self.company_name = company_name
        self.subtitle = subtitle
        self._templates = dict(_REPORT_TEMPLATES)

        # Custom templates (uploaded via the admin portal) are rendered
        # in a SandboxedEnvironment to block Python-introspection RCE
        # (e.g. `{{ ''.__class__.__mro__[1].__subclasses__() }}`). The
        # loader still covers both the built-in templates dir and the
        # operator's CUSTOM_TEMPLATE_DIR so custom entries resolve.
        # A custom template is loaded as "custom/<file>": by its bare name a
        # custom availability.html (or base.html) was found in TEMPLATE_DIR
        # first, so the built-in one rendered instead.
        # /etc/zabbix-mcp/templates when the data directory is elsewhere and
        # that one exists: a template_file stored before the move is still
        # read from there (load_custom_templates), under its own prefix
        legacy_root = _paths.legacy_templates_dir(CUSTOM_TEMPLATE_DIR)
        self.custom_templates: list[str] = []
        # where the templates are read from, for the process a custom one is rendered in
        self._custom_dir = str(CUSTOM_TEMPLATE_DIR)
        self._legacy_root = None if legacy_root is None else str(legacy_root)
        self._env = _environment(self._custom_dir, self._legacy_root)

    def build_context(self, context: dict) -> dict:
        """Merge *context* over the common template values.

        ``context["tz"]`` (a ``tzinfo``, as resolved per call by
        :func:`zabbix_mcp.timezones.resolve_zone`) selects the zone the
        ``generated_at`` stamp is rendered in; it is popped from the
        result because templates get the zone's name as ``timezone``
        instead. Without it the stamp is in UTC, as before v1.41.
        """
        logo_base64: str | None = None
        if self.logo_path:
            logo_base64 = _read_logo_as_base64(self.logo_path)

        context = dict(context)
        tz = context.pop("tz", None)
        if not isinstance(tz, tzinfo):
            tz = timezone.utc

        common: dict = {
            "logo_base64": logo_base64,
            "company": self.company_name,
            "subtitle": self.subtitle,
            "generated_at": _generated_at(tz),
            "timezone": zone_name(tz),
            "page_label": "Page",
        }
        common.update(context)
        return common

    def render_html(self, template_name: str, context: dict) -> str:
        """Render an HTML template to a string (the PDF's source)."""
        template = self._env.get_template(template_name)
        return _render_text(template, self.build_context(context), time.monotonic() + RENDER_DEADLINE_S)

    def render_pdf(self, template_name: str, context: dict) -> bytes:
        """Render an HTML template to PDF bytes.

        Every template is rendered in a process of its own with a deadline
        and a memory ceiling (``_render_apart``), within the bounds at the
        top of the module. Where no such process can be had, a template this
        server ships is rendered here, as it was before, and a custom one is
        not rendered: its text is an operator's, and here nothing could stop
        it."""
        with _render_slot():
            pdf = _render_apart({
                "template": template_name,
                "context": self.build_context(context),
                "custom_dir": self._custom_dir,
                "legacy_root": self._legacy_root,
            })
            if pdf is not None:
                return pdf
            if template_name.startswith(_CUSTOM_PREFIXES):
                logger.error("The custom report template %s was not rendered: the process it is rendered in "
                             "cannot be had (see the warning before this line)", template_name)
                raise ReportLimitError(
                    "The report was not generated: the process a custom template is rendered in cannot be "
                    "started on this server at the moment. Try again, or generate the report without "
                    "'template'. The reason is in the log of the server.")
            return _pdf_from_html(self.render_html(template_name, context))

    def reload_custom_templates(self, custom_templates: dict) -> None:
        """Replace the custom templates with *custom_templates* (a configuration
        reload): one that was removed from config.toml is no longer offered."""
        for key in list(self.custom_templates):
            self._templates.pop(key, None)
        self.custom_templates = []
        self._templates.update({k: v for k, v in _REPORT_TEMPLATES.items() if k not in self._templates})
        self.load_custom_templates(custom_templates)

    @staticmethod
    def _legacy_template(raw: Path) -> Path | None:
        """The file of an absolute ``template_file`` that points into
        /etc/zabbix-mcp/templates while the data directory is elsewhere: the
        path means the file it names (the one the portal shows and previews),
        also when the directory in force holds a file of the same name.
        Only a regular file directly inside that directory, no symlink."""
        legacy_root = _paths.legacy_templates_dir(CUSTOM_TEMPLATE_DIR)
        if legacy_root is None:
            return None
        try:
            if raw.parent.resolve() != legacy_root:
                return None
            target = legacy_root / raw.name
            if target.is_symlink() or not target.is_file() or target.resolve().parent != legacy_root:
                return None
        except (OSError, RuntimeError):
            return None
        return target

    def load_custom_templates(self, custom_templates: dict) -> None:
        """Register custom templates from config [report_templates.*].

        Security: every `template_file` must resolve inside
        CUSTOM_TEMPLATE_DIR. Absolute paths, symlinks, or `..` segments
        that escape the directory are rejected. Only the basename is
        stored so the FileSystemLoader resolves it via its configured
        search path (no absolute-path lookups).
        """
        try:
            allowed_root = CUSTOM_TEMPLATE_DIR.resolve()
        except (OSError, RuntimeError):
            logger.warning(
                "Custom template dir %s cannot be resolved; skipping all custom templates.",
                CUSTOM_TEMPLATE_DIR,
            )
            return

        for key, tmpl in custom_templates.items():
            template_file = (tmpl or {}).get("template_file", "")
            if not template_file:
                continue

            # Reject any path component that looks like a traversal.
            raw = Path(template_file)
            if raw.is_absolute():
                # Operators put the absolute path in config after the
                # admin portal uploaded the file; rewrite to just the
                # basename and verify it lives under allowed_root.
                candidate = allowed_root / raw.name
                legacy = self._legacy_template(raw)
                if legacy is not None:
                    self._templates[key] = f"legacy/{legacy.name}"
                    if key not in self.custom_templates:
                        self.custom_templates.append(key)
                    continue
            else:
                candidate = (allowed_root / raw).resolve()

            try:
                resolved = candidate.resolve()
            except (OSError, RuntimeError):
                logger.warning(
                    "Custom template '%s' path %s cannot be resolved; skipped.",
                    key,
                    template_file,
                )
                continue

            try:
                resolved.relative_to(allowed_root)
            except ValueError:
                logger.warning(
                    "Custom template '%s' path %s escapes %s; skipped.",
                    key,
                    template_file,
                    allowed_root,
                )
                continue

            if resolved.is_symlink() or (resolved.exists() and not resolved.is_file()):
                logger.warning(
                    "Custom template '%s' path %s is not a regular file; skipped.",
                    key,
                    template_file,
                )
                continue

            # Store only the basename; the "custom/" loader resolves it
            # against CUSTOM_TEMPLATE_DIR, never via absolute path.
            self._templates[key] = f"custom/{resolved.name}"
            if key not in self.custom_templates:
                self.custom_templates.append(key)

    def generate_report(self, report_type: str, data: dict, template: str | None = None,
                        **options: object) -> bytes:
        """Generate a specific report type.

        Parameters
        ----------
        report_type:
            One of ``"availability"``, ``"capacity_host"``,
            ``"capacity_network"``, ``"backup"``.
        data:
            Context dictionary produced by the corresponding
            ``fetch_*`` function in :mod:`zabbix_mcp.reporting.data_fetcher`.
        template:
            A custom template (``[report_templates.<name>]``) that renders
            *data* instead of the report type's own template.
        **options:
            Extra key/value pairs merged into the template context
            (e.g. ``company_name``). ``tz`` (a ``tzinfo``) selects the
            zone of the ``generated_at`` stamp; see :meth:`build_context`.
        """
        if template:
            if template not in self.custom_templates:
                raise ValueError(
                    f"Unknown custom template '{template}'. Available: "
                    f"{', '.join(sorted(self.custom_templates)) or '(none)'}"
                )
            template_file = self._templates[template]
        else:
            template_file = self._templates.get(report_type)
        if template_file is None:
            available = ", ".join(sorted(self._templates))
            raise ValueError(
                f"Unknown report type '{report_type}'. Available: {available}"
            )

        context = dict(data)
        context.update(options)

        # Pre-compute derived values needed by specific templates
        # for every type that has the number: a custom copy of a template with
        # the gauge may be used for any report type that supplies it
        if "availability_pct" in context:
            context["gauge_arc_path"] = _compute_gauge_arc_path(context.get("availability_pct") or 0.0)

        return self.render_pdf(template_file, context)
