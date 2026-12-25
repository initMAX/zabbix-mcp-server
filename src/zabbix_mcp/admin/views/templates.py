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

"""Report template CRUD views with interactive editor."""

from __future__ import annotations

import asyncio
import base64
import logging
import threading
from pathlib import Path

from starlette.requests import Request
from starlette.responses import HTMLResponse, JSONResponse, RedirectResponse, Response

from zabbix_mcp.admin.config_writer import (
    add_config_table,
    load_config_document,
    remove_config_table,
    save_config_document,
    TOMLKIT_AVAILABLE,
)
from zabbix_mcp import paths as _paths
from zabbix_mcp.reporting.engine import TEMPLATE_DIR, _REPORT_TEMPLATES, REPORTING_AVAILABLE

logger = logging.getLogger("zabbix_mcp.admin")

# Cap on a single bulk-delete batch. See views.tokens for rationale.
BULK_DELETE_MAX = 500

# Decided at start (zabbix_mcp.paths.configure); read at call time.
CUSTOM_TEMPLATE_DIR = _paths.templates_dir()


def _inside_readable_root(resolved: Path) -> bool:
    """True when *resolved* (an already resolved path) lies in a directory a
    template may be read from: the custom template directory in force, the
    built-in one, and /etc/zabbix-mcp/templates when the data directory is
    elsewhere and that one exists (entries stored before the move)."""
    roots = [CUSTOM_TEMPLATE_DIR.resolve(), TEMPLATE_DIR.resolve()]
    legacy = _paths.legacy_templates_dir(CUSTOM_TEMPLATE_DIR)
    if legacy is not None:
        roots.append(legacy)
    return any(resolved.is_relative_to(root) for root in roots)

def _unsafe(html_content: str) -> list[str]:
    from zabbix_mcp.admin.template_markup import unsafe_markup
    return unsafe_markup(html_content)


def _render_for(user: str) -> None:
    """Say whose render the next one of this request is: one user gets a share
    of the render places, not all of them (template_render.RENDER_OWNER)."""
    from zabbix_mcp.admin import template_render
    template_render.RENDER_OWNER.set(str(user))


def _template_refusal(html_content: str) -> str | None:
    """Why *html_content* may not be saved: markup that runs script, or Jinja that does not render."""
    from zabbix_mcp.admin.template_markup import refusal
    unsafe = refusal(html_content)
    if unsafe:
        return unsafe
    error = _validate_template_syntax(html_content)
    return f"Template will not render: {error}" if error else None


def _validate_template_syntax(html_content: str) -> str | None:
    """Return a user-facing error string if the template won't render.

    Uses the same SandboxedEnvironment + sample context as the AI
    validator so operators who hand-edit or paste templates get the
    same guardrail the AI path already has. Returns None when the
    template renders cleanly against sample data.
    """
    if not html_content.strip():
        return None
    try:
        from zabbix_mcp.admin.ai_template import (
            AITemplateValidationError,
            validate_template,
        )
    except Exception:
        # Reporting extras not installed - skip validation rather
        # than block saves on a system that cannot render reports.
        return None
    try:
        validate_template(html_content)
        return None
    except AITemplateValidationError as exc:
        return str(exc)


_BUILTIN_DESCRIPTIONS = {
    "availability": "Host availability with SLA gauge chart and events per host",
    "capacity_host": "CPU, memory, and disk usage per host",
    "capacity_network": "Network bandwidth and traffic per interface",
    "backup": "Daily backup success/fail matrix (hosts \u00d7 days)",
    "showcase": "Showcase report - demonstrates every v1.23 visual editor widget (gauge, metric cards, bars, two/three columns, page breaks, note, hosts loop, backup matrix)",
}


def ai_default_models() -> dict[str, str]:
    """Provider -> the model used when none is entered; "" for Azure (the deployment decides)."""
    from zabbix_mcp.admin.ai_template import PROVIDER_DEFAULTS
    return {name: model for name, (_base, model) in PROVIDER_DEFAULTS.items()}


def _ai_template_ctx(config) -> dict:
    """Return the {ai_enabled, ai_provider, ai_model} template context.

    "Enabled" in v1.23+ means "the UI button is available", which is
    always True because the wizard supports bring-your-own-key - the
    operator can paste their own Anthropic/OpenAI key right in the
    dialog without touching config.toml. We surface the server-side
    defaults so the dropdown can label the "Server default" option
    with the configured provider/model, or "none" when the section
    is missing.
    """
    try:
        from zabbix_mcp.admin.ai_template import is_ai_enabled
    except Exception:
        is_ai_enabled = lambda c: False  # noqa: E731
    ai = getattr(config, "admin_ai", None)
    server_configured = bool(is_ai_enabled(config))
    return {
        "ai_enabled": True,
        # the editor puts this in front of a preview it shows (see edit.html)
        "preview_csp": _PREVIEW_CSP.replace("sandbox; ", ""),
        "ai_default_models": ai_default_models(),
        "ai_server_configured": server_configured,
        "ai_provider": (getattr(ai, "provider", "") or "") if server_configured else "",
        "ai_model": (getattr(ai, "model", "") or "") if server_configured else "",
    }


def _get_builtin_templates() -> list[dict]:
    """List built-in report templates."""
    templates = []
    for key, filename in _REPORT_TEMPLATES.items():
        path = TEMPLATE_DIR / filename
        templates.append({
            "id": key,
            "name": key.replace("_", " ").title(),
            "description": _BUILTIN_DESCRIPTIONS.get(key, ""),
            "filename": filename,
            "builtin": True,
            "exists": path.exists(),
        })
    return templates


def _get_custom_templates(config_path: str) -> list[dict]:
    """List custom report templates from config."""
    if not TOMLKIT_AVAILABLE:
        return []
    try:
        doc = load_config_document(config_path)
        templates = doc.get("report_templates", {})
        result = []
        for key, val in templates.items():
            v = dict(val)
            result.append({
                "id": key,
                "name": v.get("display_name", key),
                "description": v.get("description", ""),
                "template_file": v.get("template_file", ""),
                "builtin": False,
            })
        return result
    except Exception:
        return []


#: Text of a template that goes into config.toml. A display name is a line
#: and a description a paragraph; without a bound one form wrote megabytes
#: into the file every sign-in reads. And the number of custom templates.
MAX_DISPLAY_NAME_CHARS = 500
MAX_DESCRIPTION_CHARS = 10_000
MAX_CUSTOM_TEMPLATES = 1000


def _text_refusal(display_name: str, description: str, *, stored_name: str = "",
                  stored_description: str = "") -> str | None:
    """Why the name or the description may not be saved: longer than config.toml
    takes. A text that is stored already (written by hand) may stay as it is."""
    if len(display_name) > MAX_DISPLAY_NAME_CHARS and display_name != stored_name:
        return (f"The display name is {len(display_name)} characters long; "
                f"at most {MAX_DISPLAY_NAME_CHARS} are stored. Shorten it.")
    if len(description) > MAX_DESCRIPTION_CHARS and description != stored_description:
        return (f"The description is {len(description)} characters long; "
                f"at most {MAX_DESCRIPTION_CHARS} are stored. Shorten it.")
    return None


def _save_refusal(config_path: str, html_content: str, display_name: str, own_id: str | None = None) -> str | None:
    """Why a template may not be saved as it is: no content, or a display name that is taken."""
    if not html_content.strip():
        return "The template is empty. Add some content before saving."
    wanted = display_name.strip().casefold()
    if wanted:
        for other in _get_builtin_templates() + _get_custom_templates(config_path):
            if other["id"] == own_id and not other["builtin"]:
                continue
            if str(other["name"]).strip().casefold() == wanted:
                kind = "the built-in template" if other["builtin"] else "another template"
                return (f"The name '{display_name.strip()}' is already used by {kind} "
                        f"'{other['id']}'. Pick a different display name.")
    return None


async def template_list(request: Request) -> Response:
    admin_app = request.app.state.admin_app
    session = admin_app.require_auth(request)
    if not session:
        return RedirectResponse("/login", status_code=303)

    builtin = _get_builtin_templates()
    custom = _get_custom_templates(admin_app.config_path)

    return admin_app.render("report_templates/list.html", request, {
        "active": "templates",
        "builtin_templates": builtin,
        "custom_templates": custom,
        "reporting_available": REPORTING_AVAILABLE,
        # the list page shows a preview in a frame it fills itself (see list.html)
        "preview_csp": _PREVIEW_CSP.replace("sandbox; ", ""),
    })


async def template_create(request: Request) -> Response:
    admin_app = request.app.state.admin_app
    session = admin_app.require_auth(request)
    if not session or session.role not in ("admin", "operator"):
        return admin_app.refuse(session, "/templates", "operator")

    if request.method == "GET":
        # Check if duplicating a built-in
        duplicate_from = request.query_params.get("duplicate")
        initial_content = ""
        initial_name = ""
        initial_description = ""
        if duplicate_from and duplicate_from in _REPORT_TEMPLATES:
            src_path = TEMPLATE_DIR / _REPORT_TEMPLATES[duplicate_from]
            if src_path.exists():
                initial_content = src_path.read_text(encoding="utf-8")
            initial_name = f"{duplicate_from}_custom"
            initial_description = _BUILTIN_DESCRIPTIONS.get(duplicate_from, "")

        return admin_app.render("report_templates/edit.html", request, {
            "active": "templates",
            "create_mode": True,
            "initial_content": initial_content,
            "initial_name": initial_name,
            "initial_description": initial_description,
            "duplicate_from": duplicate_from,
            **_ai_template_ctx(admin_app.config),
        })

    # POST — save new template
    form = await request.form()
    name = str(form.get("name", "")).strip()
    display_name = str(form.get("display_name", "")).strip() or name
    description = str(form.get("description", "")).strip()
    html_content = str(form.get("html_content", ""))

    if not name:
        return admin_app.render("report_templates/edit.html", request, {
            "active": "templates",
            "create_mode": True,
            "error": "Template name is required.",
            "initial_content": html_content,
            "initial_description": description,
            **_ai_template_ctx(admin_app.config),
        })

    # Sanitize name for filesystem
    import re
    safe_name = re.sub(r"[^a-z0-9_]", "_", name.lower())[:50]
    filename = f"{safe_name}.html"

    # The id of a built-in report: an entry [report_templates.availability]
    # takes the place of the built-in one for every report of that type, while
    # the preview of that id went on showing the built-in file.
    if safe_name in _REPORT_TEMPLATES:
        return admin_app.render("report_templates/edit.html", request, {
            "active": "templates",
            "create_mode": True,
            "error": (f"The name '{safe_name}' is the id of a built-in report template. "
                      f"Pick another name, for example '{safe_name}_custom'."),
            "initial_content": html_content,
            "initial_name": name,
            "initial_description": description,
            **_ai_template_ctx(admin_app.config),
        })

    # Check for name collision
    existing_custom = _get_custom_templates(admin_app.config_path)
    too_many = (f"This server already has {len(existing_custom)} custom templates, which is the most it "
                "keeps. Delete one you no longer need first."
                if len(existing_custom) >= MAX_CUSTOM_TEMPLATES else None)
    text_error = _text_refusal(display_name, description) or too_many
    if text_error:
        return admin_app.render("report_templates/edit.html", request, {
            "active": "templates",
            "create_mode": True,
            "error": text_error,
            "initial_content": html_content,
            "initial_name": name,
            "initial_description": description[:MAX_DESCRIPTION_CHARS],
            **_ai_template_ctx(admin_app.config),
        })
    if any(t["id"] == safe_name for t in existing_custom):
        return admin_app.render("report_templates/edit.html", request, {
            "active": "templates",
            "create_mode": True,
            "error": f"A template with name '{safe_name}' already exists.",
            "initial_content": html_content,
            "initial_name": name,
            "initial_description": description,
            **_ai_template_ctx(admin_app.config),
        })

    # Validate Jinja syntax before write so we never ship a broken
    # template into the templates directory (and then hit the same
    # error on every preview/PDF attempt).
    # The check renders the template. In a worker thread: a template that
    # takes long to render would otherwise hold up every page of the portal.
    _render_for(session.user)
    validation_error = (_save_refusal(admin_app.config_path, html_content, display_name)
                        or await asyncio.to_thread(lambda: _template_refusal(html_content)))
    if validation_error:
        return admin_app.render("report_templates/edit.html", request, {
            "active": "templates",
            "create_mode": True,
            "unsafe_markup": bool(_unsafe(html_content)),
            "error": validation_error,
            "initial_content": html_content,
            "initial_name": name,
            "initial_description": description,
            **_ai_template_ctx(admin_app.config),
        })

    # Write HTML to file in writable location
    try:
        _paths.ensure_dir(CUSTOM_TEMPLATE_DIR, _paths.SUBDIR_MODES["templates"])
        file_path = CUSTOM_TEMPLATE_DIR / filename
        # exclusive: no entry of config.toml has this name (checked above), so
        # a file that is already there is somebody else's and is not replaced
        with open(file_path, "x", encoding="utf-8") as f:
            f.write(html_content)
    except FileExistsError:
        logger.warning("Template create refused: %s already exists", file_path)
        return admin_app.render("report_templates/edit.html", request, {
            "active": "templates",
            "create_mode": True,
            "error": (f"Not created: a file {filename} already exists in {CUSTOM_TEMPLATE_DIR} and belongs to "
                      "no template of this server. Choose another name, or remove that file first."),
            "initial_content": html_content,
            "initial_name": name,
            "initial_description": description,
            **_ai_template_ctx(admin_app.config),
        })
    except Exception as e:
        logger.error("Failed to write template file: %s", e)
        return admin_app.render("report_templates/edit.html", request, {
            "active": "templates",
            "create_mode": True,
            "error": f"Failed to write template file: {e}",
            "initial_content": html_content,
            "initial_name": name,
            "initial_description": description,
            **_ai_template_ctx(admin_app.config),
        })

    # Write to config
    try:
        add_config_table(admin_app.config_path, "report_templates", safe_name, {
            "display_name": display_name,
            "description": description,
            "template_file": str(CUSTOM_TEMPLATE_DIR / filename),
        })
        logger.info("Report template '%s' created by %s", safe_name, session.user)
        from zabbix_mcp.admin.audit_writer import write_audit
        write_audit("template_create", user=session.user, target_type="template", target_id=safe_name, ip=request.client.host if request.client else "")
    except Exception as e:
        logger.error("Failed to save template config: %s", e)
        # the file made above belongs to no entry: left behind it would
        # refuse the next attempt under this name
        try:
            file_path.unlink()
        except OSError:
            pass  # already gone or not removable: the error above is the one reported
        return admin_app.render("report_templates/edit.html", request, {
            "active": "templates",
            "create_mode": True,
            "error": f"Not created: config.toml could not be updated ({e.__class__.__name__}: {e}).",
            "initial_content": html_content,
            "initial_name": name,
            "initial_description": description,
            **_ai_template_ctx(admin_app.config),
        })

    return admin_app.flash_redirect("/templates", f"Template '{display_name}' created.", "success")


async def template_edit(request: Request) -> Response:
    admin_app = request.app.state.admin_app
    session = admin_app.require_auth(request)
    if not session or session.role not in ("admin", "operator"):
        return admin_app.refuse(session, "/templates", "operator")

    template_id = request.path_params["template_id"]

    # Find template (custom only for editing)
    custom = _get_custom_templates(admin_app.config_path)
    tmpl = next((t for t in custom if t["id"] == template_id), None)
    if not tmpl:
        return admin_app.flash_redirect(
            "/templates", "That report template does not exist (any more). These are the templates there are.", "warning")

    tmpl_file = tmpl["template_file"]
    file_path = Path(tmpl_file) if tmpl_file.startswith("/") else TEMPLATE_DIR / tmpl_file

    # SECURITY: validate path is within allowed directories (prevents path traversal via config)
    resolved = file_path.resolve()
    if not _inside_readable_root(resolved):
        logger.warning("Template path outside allowed directory: %s", resolved)
        return RedirectResponse("/templates", status_code=303)

    content = file_path.read_text(encoding="utf-8") if file_path.exists() else ""

    if request.method == "POST":
        form = await request.form()
        display_name = str(form.get("display_name", "")).strip()
        description = str(form.get("description", "")).strip()
        html_content = str(form.get("html_content", ""))

        def _again(error: str) -> Response:
            """The editor again, with what was typed and why it was not saved.
            The template is passed as ``template``: the page reads that name
            (it used to get ``t``, which the page overwrites, and came back
            as an empty "New Template" that would have created a second one)."""
            return admin_app.render("report_templates/edit.html", request, {
                "active": "templates",
                "template": {**tmpl, "name": display_name or tmpl["name"], "description": description},
                "template_id": template_id,
                "unsafe_markup": bool(_unsafe(html_content)),
                "error": error,
                "initial_content": html_content,
                **_ai_template_ctx(admin_app.config),
            })

        # Validate Jinja syntax before overwriting the saved file so a
        # typo never replaces a working template with a broken one.
        # the name is checked when it changes: a template that already shares
        # its name with another one can still be edited
        text_error = _text_refusal(display_name, description, stored_name=str(tmpl["name"]).strip(),
                                   stored_description=str(tmpl["description"]).strip())
        if text_error:
            display_name = display_name[:MAX_DISPLAY_NAME_CHARS]
            description = description[:MAX_DESCRIPTION_CHARS]
            return _again(text_error)
        renamed = display_name if display_name.casefold() != str(tmpl["name"]).strip().casefold() else ""
        # rendered in a worker thread, see template_create
        _render_for(session.user)
        validation_error = (_save_refusal(admin_app.config_path, html_content, renamed, template_id)
                            or await asyncio.to_thread(lambda: _template_refusal(html_content)))
        if validation_error:
            return _again(validation_error)

        # A template kept in /etc/zabbix-mcp/templates while the data
        # directory is elsewhere is read from there and never written: the
        # edit is saved as a new file in the directory in force and the
        # config entry is pointed at it.
        # The same holds for an entry that resolves into the directory of the
        # built-in templates (a relative template_file): the check above is
        # the one for reading, and a save went through it into the files the
        # server ships and renders for every report of that type.
        moved_to: Path | None = None
        legacy_root = resolved.parent
        if not resolved.is_relative_to(CUSTOM_TEMPLATE_DIR.resolve()):
            moved_to = CUSTOM_TEMPLATE_DIR / resolved.name
            if moved_to.exists() or moved_to.is_symlink():
                return _again(
                    f"Not saved: this template is kept in {legacy_root}, which the portal does not write to, "
                    f"and its copy cannot be made because {moved_to} already exists. "
                    "Remove or rename that file, then save again.")

        # Update file
        try:
            if moved_to is not None:
                _paths.ensure_dir(CUSTOM_TEMPLATE_DIR, _paths.SUBDIR_MODES["templates"])
                with open(moved_to, "x", encoding="utf-8") as f:
                    f.write(html_content)
            else:
                file_path.parent.mkdir(parents=True, exist_ok=True)
                file_path.write_text(html_content, encoding="utf-8")
        except Exception as e:
            logger.error("Failed to write template file: %s", e)
            # it was logged and the page came back as if saved
            return _again(f"Not saved: the template file could not be written ({e.__class__.__name__}: {e}).")

        # Update config
        try:
            doc = load_config_document(admin_app.config_path)
            templates = doc.get("report_templates", {})
            if template_id in templates:
                if display_name:
                    templates[template_id]["display_name"] = display_name
                if description is not None:
                    templates[template_id]["description"] = description
                if moved_to is not None:
                    templates[template_id]["template_file"] = str(moved_to)
                save_config_document(admin_app.config_path, doc)
            elif moved_to is not None:
                raise KeyError(f"[report_templates.{template_id}] is no longer in config.toml")
            logger.info("Report template '%s' updated by %s", template_id, session.user)
            from zabbix_mcp.admin.audit_writer import write_audit
            write_audit("template_edit", user=session.user, target_type="template", target_id=template_id, ip=request.client.host if request.client else "")
        except Exception as e:
            logger.error("Failed to update template config: %s", e)
            if moved_to is not None:
                # the entry still names the old file: the copy would be an
                # orphan that refuses the next save
                try:
                    moved_to.unlink()
                except OSError:
                    pass  # already gone or not removable: the error above is the one reported
                return _again(f"Not saved: config.toml could not be updated ({e.__class__.__name__}: {e}).")
            return admin_app.flash_redirect(
                f"/templates/{template_id}",
                f"The template text was saved, but its name and description were not: config.toml could not be updated ({e.__class__.__name__}: {e}).",
                "warning")

        if moved_to is not None:
            return admin_app.flash_redirect(
                f"/templates/{template_id}",
                f"Template saved as {moved_to}: it was kept in {legacy_root}, which the portal does not write to. "
                "config.toml now points at the new file; the old one is left as it was.", "success")
        return admin_app.flash_redirect(f"/templates/{template_id}", "Template saved.", "success")

    return admin_app.render("report_templates/edit.html", request, {
        "active": "templates",
        "template": tmpl,
        "template_id": template_id,
        "initial_content": content,
        # a template saved before 1.42.2 with markup that runs script: shown as source only
        "unsafe_markup": bool(_unsafe(content)),
        **_ai_template_ctx(admin_app.config),
    })


# A rendered template is somebody's HTML. It is shown sandboxed: no script runs and
# the page has no origin of its own, so it cannot act with the session of whoever
# opens it (a template with <script> written by an operator, opened by an admin).
_PREVIEW_CSP = "sandbox; default-src 'none'; img-src data:; style-src 'unsafe-inline'; font-src data:"


def _preview_response(content: str, status_code: int = 200) -> HTMLResponse:
    return HTMLResponse(content, status_code=status_code,
                        headers={"Content-Security-Policy": _PREVIEW_CSP, "X-Frame-Options": "SAMEORIGIN"})


async def template_preview(request: Request) -> Response:
    """Render template preview with sample data."""
    admin_app = request.app.state.admin_app
    session = admin_app.require_auth(request)
    if not session or session.role not in ("admin", "operator"):
        return _preview_response(
            "<!DOCTYPE html><html lang='en'><head><meta charset='utf-8'><title>Preview not available</title></head>"
            "<body style='font-family:system-ui,sans-serif;padding:24px;'><p>"
            + ("A preview needs an operator or admin account." if session else
               "Your session ended. Sign in again in the portal and reopen the preview.")
            + "</p></body></html>", status_code=401)

    html_content = ""
    if request.method == "POST":
        form = await request.form()
        html_content = str(form.get("html_content", ""))
    elif "template_id" in request.path_params:
        # GET — load template content from file (custom or built-in)
        template_id = request.path_params["template_id"]

        # Check built-in templates first
        if template_id in _REPORT_TEMPLATES:
            builtin_path = TEMPLATE_DIR / _REPORT_TEMPLATES[template_id]
            if builtin_path.exists():
                html_content = builtin_path.read_text(encoding="utf-8")

        # Then check custom templates
        if not html_content:
            custom = _get_custom_templates(admin_app.config_path)
            tmpl = next((t for t in custom if t["id"] == template_id), None)
            if tmpl and tmpl.get("template_file"):
                tmpl_file = tmpl["template_file"]
                file_path = Path(tmpl_file) if tmpl_file.startswith("/") else TEMPLATE_DIR / tmpl_file
                # SECURITY: validate path is within allowed directories
                resolved = file_path.resolve()
                if not _inside_readable_root(resolved):
                    logger.warning("Template preview path outside allowed directory: %s", resolved)
                elif file_path.exists():
                    html_content = file_path.read_text(encoding="utf-8")

    if not html_content:
        return _preview_response("<p>No content to preview.</p>")

    # Render with sample context
    try:
        from zabbix_mcp.admin.template_render import TemplateRenderError, render_bounded
        # Reuse the canonical arc helper from the reporting engine so the
        # preview matches what `report_generate` produces. The inline
        # copy that used to live here had large-arc-flag=1 hard-coded,
        # which drew the lower semicircle for percentage values anyway
        # near 100%. Fixed in v1.21; keep a single source of truth.
        from zabbix_mcp.reporting.engine import _compute_gauge_arc_path
        pct = 99.5
        gauge_arc = _compute_gauge_arc_path(pct)

        # Prefer the operator's uploaded logo (config.server.report_logo)
        # so the preview matches what report_generate produces. Fall back
        # to the bundled initMAX admin logo if nothing is configured or
        # the configured file cannot be read.
        logo_fallback = None
        configured_logo = getattr(admin_app.config.server, "report_logo", None)
        if configured_logo:
            # the same reader as the reports: an image file only (PNG, JPG, SVG), no
            # symbolic link. The path once came from a form field, and any file the
            # service could read ended up in the page.
            from zabbix_mcp.reporting.engine import _read_logo_as_base64
            try:
                logo_fallback = _read_logo_as_base64(configured_logo)
            except OSError as exc:
                logger.warning("Preview logo read failed for %s: %s", configured_logo, exc)
        if logo_fallback is None:
            logo_path = Path(__file__).parent.parent / "static" / "logo-horizontal-dark.svg"
            if logo_path.exists():
                logo_data = logo_path.read_bytes()
                logo_b64 = base64.b64encode(logo_data).decode("ascii")
                logo_fallback = f"data:image/svg+xml;base64,{logo_b64}"

        # Sample context for preview. The key names and nesting here
        # must mirror what `reporting.data_fetcher` produces at runtime,
        # otherwise the preview renders empty sections (capacity + backup
        # reports iterate over `metrics` / `backup_matrix` with specific
        # shapes). Kept in sync with `fetch_capacity_host_data` /
        # `fetch_capacity_network_data` / `fetch_backup_data`.
        sample_days = list(range(1, 32))
        sample_statuses = {d: True for d in sample_days}
        # Mark a few days as failed so the preview shows the red cells.
        for d in (7, 14, 22):
            sample_statuses[d] = False
        # In a process of its own, with a deadline and limits on memory and
        # output (admin/template_render.py): the template is the operator's.
        # Compiled there as well: Jinja works out constant expressions while
        # it compiles, so `9**9**9` used to run here, on the event loop. The
        # wait for that process is in a worker thread.
        context = dict(
            company="Sample Company",
            subtitle="IT Monitoring Service",
            generated_at="2026-01-01 00:00 UTC",
            page_label="Page",
            logo_base64=logo_fallback,
            availability_pct=pct,
            gauge_arc_path=gauge_arc,
            total_events=3,
            period_from="2026-01-01",
            period_to="2026-01-31",
            period_label="01/2026",
            # `hosts` covers availability AND capacity_network (the latter
            # iterates host.interfaces). We attach interfaces to every
            # host; availability.html ignores them, capacity_network.html
            # uses them.
            hosts=[
                {
                    "name": "host-01", "host": "host-01",
                    "availability_pct": 100.0, "event_count": 0,
                    "interfaces": [
                        {"name": "eth0", "bandwidth_mbps": 1000.0, "cpu_avg": 12.5, "cpu_min": 2.0, "cpu_max": 34.1},
                        {"name": "eth1", "bandwidth_mbps": 100.0, "cpu_avg": 68.2, "cpu_min": 30.0, "cpu_max": 92.0},
                    ],
                },
                {
                    "name": "host-02", "host": "host-02",
                    "availability_pct": 98.5, "event_count": 3,
                    "interfaces": [
                        {"name": "eth0", "bandwidth_mbps": 10000.0, "cpu_avg": 91.4, "cpu_min": 80.0, "cpu_max": 97.0},
                    ],
                },
            ],
            # capacity_network.html renders `cpu_rows` as a standalone
            # block above the per-host interface breakdown.
            cpu_rows=[
                {"endpoint": "host-01", "avg": 15.2, "min": 2.1, "max": 78.5},
                {"endpoint": "host-02", "avg": 63.4, "min": 40.0, "max": 95.1},
            ],
            landline_count=2,
            # capacity_host.html iterates `metrics[*].label` and each row
            # has `endpoint/avg/min/max`. Three metrics cover the bar-color
            # ranges (< 60 green, < 85 yellow, else red) so every color
            # path is exercised in the preview.
            metrics=[
                {
                    "label": "CPU Usage (%)",
                    "rows": [
                        {"endpoint": "host-01", "avg": 15.2, "min": 2.1, "max": 78.5},
                        {"endpoint": "host-02", "avg": 63.4, "min": 40.0, "max": 95.1},
                    ],
                },
                {
                    "label": "Memory Usage (%)",
                    "rows": [
                        {"endpoint": "host-01", "avg": 45.0, "min": 30.0, "max": 82.0},
                        {"endpoint": "host-02", "avg": 88.5, "min": 70.0, "max": 97.0},
                    ],
                },
                {
                    "label": "Disk Usage (%)",
                    "rows": [
                        {"endpoint": "host-01", "avg": 55.0, "min": 40.0, "max": 70.0},
                        {"endpoint": "host-02", "avg": 91.0, "min": 80.0, "max": 98.0},
                    ],
                },
            ],
            # backup.html iterates days (list of ints) × backup_matrix rows.
            # Each row is {host, statuses: {day_int: True|False|None}}.
            days=sample_days,
            backup_matrix=[
                {"host": "host-01", "statuses": sample_statuses},
                {"host": "host-02", "statuses": {d: (d % 3 != 0) for d in sample_days}},
                {"host": "host-03", "statuses": {d: True for d in sample_days}},
            ],
        )
        _render_for(session.user)
        rendered = await asyncio.to_thread(render_bounded, html_content, context, TEMPLATE_DIR)
        return _preview_response(rendered)
    except Exception as e:
        import html as _html
        # Full HTML document so the preview iframe renders the error
        # in a readable card instead of a bare paragraph on white.
        err_msg = _html.escape(str(e))
        # the template's own error keeps the name it had when it was raised here
        err_type = _html.escape(getattr(e, "error_type", "") or e.__class__.__name__)
        return _preview_response(
            "<!DOCTYPE html><html lang='en'><head><meta charset='utf-8'><title>Preview failed</title>"
            "<style>body{font-family:system-ui,Segoe UI,sans-serif;background:#fafafa;overflow-wrap:anywhere;"
            "color:#222;padding:24px;margin:0;}"
            ".card{max-width:720px;margin:40px auto;padding:20px 24px;"
            "background:#fff;border:1px solid #e0e0e0;border-radius:8px;"
            "box-shadow:0 2px 6px rgba(0,0,0,0.05);}"
            ".card h2{margin:0 0 8px;color:#d32f2f;font-size:18px;}"
            ".card code{background:#fff3e0;padding:2px 6px;border-radius:3px;"
            "font-size:13px;}"
            ".card p{line-height:1.45;margin:8px 0;}"
            ".hint{color:#666;font-size:13px;margin-top:14px;}"
            "</style></head><body>"
            f"<div class='card'><h2>&#x26A0; Template rendering failed</h2>"
            f"<p><strong>{err_type}:</strong></p>"
            f"<p><code>{err_msg}</code></p>"
            "<p class='hint'>Fix the Jinja syntax in the HTML Code tab and preview again. "
            "Common causes: mismatched <code>{% if %}</code>/<code>{% endif %}</code>, "
            "ternary written as <code>(x y z)</code> instead of <code>x if cond else z</code>, "
            "or a loop variable used outside its <code>{% for %}</code> block.</p>"
            "</div></body></html>"
        )


#: AI generations at the same time, for all users and for one. One generation
#: waits for the provider for up to three times the configured timeout, in a
#: thread of its own. A person asks for one template at a time (the page has
#: one button), a second tab makes two; sixteen at once is a whole team.
MAX_GENERATIONS = 16
MAX_GENERATIONS_PER_USER = 4

_generations: dict[str, int] = {}
_generations_lock = threading.Lock()
_generation_pool = None


def _generation_executor():
    """The threads the AI generations wait in (made at the first use)."""
    global _generation_pool
    with _generations_lock:
        wanted = max(1, int(MAX_GENERATIONS))
        if _generation_pool is None or _generation_pool._max_workers != wanted:
            from concurrent.futures import ThreadPoolExecutor
            if _generation_pool is not None:
                # the number was changed: what runs in the old threads ends there
                _generation_pool.shutdown(wait=False)
            _generation_pool = ThreadPoolExecutor(max_workers=wanted, thread_name_prefix="ai-template")
        return _generation_pool


def _generation_slot(user: str) -> bool:
    """Take a place for one generation of *user*; False when all are taken."""
    with _generations_lock:
        if sum(_generations.values()) >= MAX_GENERATIONS or _generations.get(user, 0) >= MAX_GENERATIONS_PER_USER:
            return False
        _generations[user] = _generations.get(user, 0) + 1
        return True


def _generation_done(user: str) -> None:
    with _generations_lock:
        left = _generations.get(user, 0) - 1
        if left > 0:
            _generations[user] = left
        else:
            _generations.pop(user, None)


async def template_generate(request: Request) -> Response:
    """POST /templates/generate - AI-assisted Jinja2 template generation.

    Body: JSON or form with a single `request` field carrying the
    operator's plain-English description of the report they want.
    Returns JSON with the generated HTML (+ provider/model/elapsed
    metadata) on success, or a structured error with HTTP 4xx/5xx.

    Admin or operator role required. Feature is silently disabled
    (412) if `[admin.ai]` is not configured.
    """
    admin_app = request.app.state.admin_app
    session = admin_app.require_auth(request)
    if not session:
        return JSONResponse({"error": "unauthorized"}, status_code=401)
    if session.role not in ("admin", "operator"):
        return JSONResponse({"error": "forbidden"}, status_code=403)

    # Accept either application/json or application/x-www-form-urlencoded.
    # Payload may also carry per-call provider overrides (provider, api_key,
    # model) so operators can bring their own key without touching
    # config.toml. The override is never logged or persisted.
    content_type = request.headers.get("content-type", "")
    user_request = ""
    override_provider: str | None = None
    override_api_key: str | None = None
    override_model: str | None = None
    override_api_base: str | None = None
    if content_type.startswith("application/json"):
        try:
            body = await request.json()
        except Exception:
            return JSONResponse({"error": "invalid_json"}, status_code=400)
        user_request = str(body.get("request", "") or "")
        override_provider = body.get("provider") or None
        override_api_key = body.get("api_key") or None
        override_model = body.get("model") or None
        override_api_base = body.get("api_base") or None
    else:
        form = await request.form()
        user_request = str(form.get("request", "") or "")
        override_provider = str(form.get("provider", "") or "") or None
        override_api_key = str(form.get("api_key", "") or "") or None
        override_model = str(form.get("model", "") or "") or None
        override_api_base = str(form.get("api_base", "") or "") or None

    from zabbix_mcp.admin.ai_template import (
        AIDisabledError,
        AIProviderError,
        AITemplateValidationError,
        generate_template,
    )
    from zabbix_mcp.admin.audit_writer import write_audit

    client_ip = request.client.host if request.client else ""
    if not _generation_slot(session.user):
        return JSONResponse(
            {"error": "busy",
             "message": "A template is already being generated. Wait until it is done, then try again."},
            status_code=429,
        )
    try:
        # In a worker thread: the call waits for the provider (minutes, with
        # the configured timeout) and nothing else of the portal would be
        # answered in that time. In threads of its own: the wait is for an
        # endpoint the caller may name, and it must not use up the threads
        # the previews, the saves and every other page work with.
        import functools
        result = await asyncio.get_running_loop().run_in_executor(
            _generation_executor(),
            functools.partial(
                generate_template,
                admin_app.config,
                user_request,
                override_provider=override_provider,
                override_api_key=override_api_key,
                override_model=override_model,
                override_api_base=override_api_base,
            ),
        )
    except AIDisabledError as exc:
        return JSONResponse(
            {"error": "ai_disabled", "message": str(exc)},
            status_code=412,
        )
    except AITemplateValidationError as exc:
        return JSONResponse(
            {"error": "validation_failed", "message": str(exc)},
            status_code=400,
        )
    except AIProviderError as exc:
        logger.warning("AI template generation failed: %s", exc)
        return JSONResponse(
            {"error": "provider_error", "message": str(exc)},
            status_code=502,
        )
    except Exception as exc:
        logger.exception("AI template generation crashed")
        # not str(exc): the text of an unexpected error is not written for
        # whoever sent the request, and can quote what the request carried
        return JSONResponse(
            {"error": "internal_error",
             "message": f"The template could not be generated ({exc.__class__.__name__}); "
                        "details are in the server log."},
            status_code=500,
        )
    finally:
        _generation_done(session.user)

    unsafe = _unsafe(result.html)
    if unsafe:
        logger.warning("AI template generation returned markup that runs script (%s); not handed to the editor",
                       ", ".join(unsafe))
        return JSONResponse(
            {"error": "unsafe_markup",
             "message": "The generated template contains markup that runs script (" + ", ".join(unsafe)
                        + "). Nothing was put into the editor; generate it again."},
            status_code=502,
        )

    # Audit the fact of generation + request length + token cost, but
    # NOT the request text (may contain NDA'd data) or the response
    # (potentially dozens of KB of HTML).
    try:
        write_audit(
            "template_generate_ai",
            user=session.user,
            details={
                "provider": result.provider,
                "model": result.model,
                # Flag that the operator used their own key for this
                # generation rather than the server-side config. The
                # key itself is NEVER logged (it already never leaves
                # this Python process, but double-check).
                "byo_key": bool(override_api_key),
                "request_chars": len(user_request),
                "html_chars": len(result.html),
                "elapsed_ms": result.elapsed_ms,
            },
            ip=client_ip,
        )
    except Exception:
        # Audit failure must not crash the generation.
        pass

    return JSONResponse({
        "html": result.html,
        "provider": result.provider,
        "model": result.model,
        "elapsed_ms": result.elapsed_ms,
    })


async def template_delete(request: Request) -> Response:
    admin_app = request.app.state.admin_app
    session = admin_app.require_auth(request)
    if not session or session.role != "admin":
        return admin_app.refuse(session, "/templates", "admin")

    template_id = request.path_params["template_id"]

    # Get template info to find the file
    custom = _get_custom_templates(admin_app.config_path)
    tmpl = next((t for t in custom if t["id"] == template_id), None)

    if tmpl:
        # Delete file
        tmpl_file = tmpl.get("template_file", "")
        file_path = Path(tmpl_file) if tmpl_file.startswith("/") else TEMPLATE_DIR / tmpl_file
        # SECURITY: only delete files within allowed directories (proper ancestry check)
        resolved_del = file_path.resolve()
        _del_dir = CUSTOM_TEMPLATE_DIR.resolve()
        if not resolved_del.is_relative_to(_del_dir):
            logger.warning("Blocked deletion outside custom template dir: %s", resolved_del)
        elif file_path.exists():
            try:
                file_path.unlink()
            except Exception as e:
                logger.error("Failed to delete template file: %s", e)

        # Remove from config
        try:
            remove_config_table(admin_app.config_path, "report_templates", template_id)
            logger.info("Report template '%s' deleted by %s", template_id, session.user)
            from zabbix_mcp.admin.audit_writer import write_audit
            write_audit("template_delete", user=session.user, target_type="template", target_id=template_id, ip=request.client.host if request.client else "")
            return admin_app.flash_redirect("/templates", *admin_app.saved_message(f"Template '{template_id}' deleted.", session.user))
        except Exception as e:
            logger.error("Failed to delete template: %s", e)
            return admin_app.flash_redirect("/templates", f"Failed to delete template: {e}", "danger")

    return RedirectResponse("/templates", status_code=303)


async def template_bulk_delete(request: Request) -> Response:
    """Delete multiple custom templates at once (Bug 27).

    Same selection / type-to-confirm flow as token / user bulk delete.
    Each template's HTML file is unlinked too (only when inside the
    sanctioned custom-templates directory - same path-traversal guard
    as the per-template delete handler).
    """
    admin_app = request.app.state.admin_app
    session = admin_app.require_auth(request)
    if not session or session.role != "admin":
        return admin_app.refuse(session, "/templates", "admin")

    form = await request.form()
    ids = [str(s).strip() for s in form.getlist("ids") if str(s).strip()]
    if not ids:
        return admin_app.flash_redirect("/templates", "No templates selected.", "danger")
    if len(ids) > BULK_DELETE_MAX:
        return admin_app.flash_redirect(
            "/templates",
            f"Bulk delete is capped at {BULK_DELETE_MAX} templates per request (got {len(ids)}).",
            "danger",
        )

    custom = _get_custom_templates(admin_app.config_path)
    by_id = {t["id"]: t for t in custom}
    deleted: list[str] = []
    missing: list[str] = []
    custom_dir = CUSTOM_TEMPLATE_DIR.resolve()

    # Single TOML load + N section deletes + single save (instead of
    # N load+save cycles via remove_config_table) - prevents disk DoS
    # when a large batch is submitted, matches the token / user
    # bulk-delete pattern.
    from zabbix_mcp.admin.config_writer import (
        load_config_document,
        save_config_document,
    )
    from zabbix_mcp.admin.audit_writer import write_audit
    client_ip = request.client.host if request.client else ""
    try:
        doc = load_config_document(admin_app.config_path)
        rt_section = doc.get("report_templates") if hasattr(doc, "get") else None
        for tid in ids:
            tmpl = by_id.get(tid)
            if not tmpl:
                missing.append(tid)
                continue
            tmpl_file = tmpl.get("template_file", "")
            file_path = Path(tmpl_file) if tmpl_file.startswith("/") else TEMPLATE_DIR / tmpl_file
            try:
                resolved = file_path.resolve()
                if resolved.is_relative_to(custom_dir) and resolved.exists():
                    resolved.unlink()
            except Exception as exc:
                logger.warning("template_bulk_delete: could not unlink %s: %s", file_path, exc)
            if rt_section is not None and tid in rt_section:
                del rt_section[tid]
                deleted.append(tid)
                write_audit("template_delete", user=session.user, target_type="template", target_id=tid, ip=client_ip)
            else:
                missing.append(tid)
        save_config_document(admin_app.config_path, doc)
        msg = f"Deleted {len(deleted)} template(s)."
        if missing:
            msg += f" Skipped (not found / failed): {', '.join(missing)}."
        logger.info("Bulk-deleted %d template(s) by %s: %s", len(deleted), session.user, deleted)
        return admin_app.flash_redirect("/templates", *admin_app.saved_message(msg, session.user))
    except Exception as e:
        logger.error("Bulk-delete templates failed: %s", e)
        return admin_app.flash_redirect("/templates", f"Bulk-delete failed: {e}", "danger")
