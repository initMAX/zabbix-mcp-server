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

import base64
import logging
import math
from datetime import datetime, timezone, tzinfo
from pathlib import Path

from zabbix_mcp import paths as _paths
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
        prefixed = {"custom": jinja2.FileSystemLoader(str(CUSTOM_TEMPLATE_DIR))}
        # /etc/zabbix-mcp/templates when the data directory is elsewhere and
        # that one exists: a template_file stored before the move is still
        # read from there (load_custom_templates), under its own prefix
        legacy_root = _paths.legacy_templates_dir(CUSTOM_TEMPLATE_DIR)
        if legacy_root is not None:
            prefixed["legacy"] = jinja2.FileSystemLoader(str(legacy_root))
        loader = jinja2.ChoiceLoader([
            jinja2.PrefixLoader(prefixed),
            jinja2.FileSystemLoader([
                str(TEMPLATE_DIR),
                str(CUSTOM_TEMPLATE_DIR),
            ]),
        ])
        self.custom_templates: list[str] = []
        self._env = jinja2.sandbox.SandboxedEnvironment(
            loader=loader,
            autoescape=True,
        )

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
        return template.render(**self.build_context(context))

    def render_pdf(self, template_name: str, context: dict) -> bytes:
        """Render an HTML template to PDF bytes."""
        html_string = self.render_html(template_name, context)
        document = weasyprint.HTML(string=html_string, url_fetcher=_report_url_fetcher()).render()
        # the bytes, with the number of pages on them: the tool reported an
        # estimate from the file size (7 to 10 "pages" for a two-page report)
        pdf = PdfBytes(document.write_pdf())
        pdf.pages = len(document.pages)
        return pdf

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
