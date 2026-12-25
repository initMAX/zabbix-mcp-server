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

"""File upload handlers for logo and TLS certificate/key files."""

from __future__ import annotations

import logging
import os
import re
from pathlib import Path

from starlette.requests import Request
from starlette.responses import Response

from zabbix_mcp import paths as _paths
from zabbix_mcp.admin.audit_writer import write_audit
from zabbix_mcp.admin.config_writer import (
    load_config_document,
    save_config_document,
    TOMLKIT_AVAILABLE,
)

logger = logging.getLogger("zabbix_mcp.admin")

# Decided at start (zabbix_mcp.paths.configure); read at call time.
ASSETS_DIR = _paths.assets_dir()
TLS_DIR = _paths.tls_dir()

# Extension allow-lists
LOGO_EXTENSIONS = {".png", ".jpg", ".jpeg", ".svg"}  # SVG: sanitized on upload (script tags stripped)
TLS_CERT_EXTENSIONS = {".pem", ".crt", ".cert"}
TLS_KEY_EXTENSIONS = {".pem", ".key"}

# Size limits (bytes)
MAX_LOGO_SIZE = 5 * 1024 * 1024  # 5 MB
MAX_TLS_SIZE = 100 * 1024  # 100 KB


# The logo is drawn into every report. A file of a few kilobytes can still
# ask for a picture of gigabytes (a PNG that says it is 60000 x 60000 pixels,
# an SVG whose <use> elements copy each other), and each report then pays for
# it in the process that also serves MCP. A logo is a few hundred pixels wide;
# a print-quality one a few thousand.
#: pixels of a PNG or JPEG logo (width x height), and of one side
MAX_LOGO_PIXELS = 40_000_000
MAX_LOGO_SIDE = 20_000
#: elements of an SVG logo as written, and after every reference in it
#: (<use href="#id">, fill="url(#id)") is followed; a detailed logo has a few thousand
MAX_SVG_ELEMENTS = 100_000
MAX_SVG_EXPANDED_ELEMENTS = 1_000_000


def _png_size(content: bytes) -> tuple[int, int] | None:
    """(width, height) from the header chunk of a PNG, or None when it has none."""
    if len(content) < 24 or content[12:16] != b"IHDR":
        return None
    return int.from_bytes(content[16:20], "big"), int.from_bytes(content[20:24], "big")


def _jpeg_size(content: bytes) -> tuple[int, int] | None:
    """(width, height) from the frame header of a JPEG, or None when none is found."""
    position, end = 2, len(content)
    while position + 4 <= end:
        if content[position] != 0xFF:
            # bytes that belong to no segment: a decoder skips them, so does this
            position = content.find(b"\xff", position)
            if position < 0:
                return None
            continue
        marker = content[position + 1]
        if marker == 0xFF:                      # fill bytes before a marker
            position += 1
            continue
        if marker in (0x01, *range(0xD0, 0xDA)):  # markers without a segment
            position += 2
            continue
        if marker == 0xDA:                      # the picture data starts: no frame header came before it
            return None
        length = int.from_bytes(content[position + 2:position + 4], "big")
        if length < 2:
            return None
        if 0xC0 <= marker <= 0xCF and marker not in (0xC4, 0xC8, 0xCC):
            if position + 9 > end:
                return None
            height = int.from_bytes(content[position + 5:position + 7], "big")
            width = int.from_bytes(content[position + 7:position + 9], "big")
            return width, height
        position += 2 + length
    return None


def _raster_size_problem(size: tuple[int, int] | None) -> str | None:
    if size is None:
        # no header a decoder could take a size from: nothing is drawn from such a file
        return None
    width, height = size
    if width > MAX_LOGO_SIDE or height > MAX_LOGO_SIDE or width * height > MAX_LOGO_PIXELS:
        return (f"The picture is {width} x {height} pixels, which is more than a logo may have "
                f"({MAX_LOGO_PIXELS // 1_000_000} million pixels, {MAX_LOGO_SIDE} a side). Upload a smaller one.")
    return None


_SVG_URL_REFERENCE = re.compile(r"url\(\s*[\"']?#([^\"')\s]+)")


def _svg_size_problem(root) -> str | None:
    """Why the SVG under *root* is more than a logo: too many elements, as
    written or once every reference is followed, or None."""
    elements = list(root.iter())
    if len(elements) > MAX_SVG_ELEMENTS:
        return (f"The SVG file has {len(elements)} elements; a logo may have {MAX_SVG_ELEMENTS}. "
                "Simplify the picture and upload again.")
    by_id: dict = {}
    for element in elements:
        ident = element.get("id")
        if ident and ident not in by_id:
            by_id[ident] = element
    # what each element draws besides itself: its children, and what it refers to
    links: dict = {}
    for element in elements:
        targets = list(element)
        for name, value in element.attrib.items():
            if name.rsplit("}", 1)[-1] == "href" and value.startswith("#"):
                target = by_id.get(value[1:])
                if target is not None:
                    targets.append(target)
            elif "url(" in value:
                for ident in _SVG_URL_REFERENCE.findall(value):
                    target = by_id.get(ident)
                    if target is not None:
                        targets.append(target)
        links[element] = targets
    # the size of each element with everything it draws, children first; an
    # element met again while it is still being counted refers to itself
    sizes: dict = {}
    open_elements: set = set()
    stack = [(root, False)]
    while stack:
        element, counted = stack.pop()
        if counted:
            open_elements.discard(element)
            sizes[element] = min(1 + sum(sizes[target] for target in links[element]), MAX_SVG_EXPANDED_ELEMENTS + 1)
            continue
        if element in sizes:
            continue
        if element in open_elements:
            return "The SVG file has an element that refers to itself. Only a plain picture is accepted."
        open_elements.add(element)
        stack.append((element, True))
        for target in links[element]:
            if target in open_elements:
                return "The SVG file has an element that refers to itself. Only a plain picture is accepted."
            if target not in sizes:
                stack.append((target, False))
    if sizes[root] > MAX_SVG_EXPANDED_ELEMENTS:
        return ("The SVG file repeats its elements (<use>, patterns) more than a million times when it is drawn. "
                "Simplify the picture and upload again.")
    return None


def _image_problem(ext: str, content: bytes) -> str | None:
    """Why *content* is not the image its extension says, or None.

    The extension alone was checked: text renamed to .png was stored as the
    report logo, and so was an SVG with a script in it.
    """
    if ext == ".png":
        if not content.startswith(b"\x89PNG\r\n\x1a\n"):
            return "The file is not a PNG image."
        return _raster_size_problem(_png_size(content))
    if ext in (".jpg", ".jpeg"):
        if not content.startswith(b"\xff\xd8\xff"):
            return "The file is not a JPEG image."
        return _raster_size_problem(_jpeg_size(content))
    if ext == ".gif":
        return None if content[:6] in (b"GIF87a", b"GIF89a") else "The file is not a GIF image."
    if ext == ".webp":
        return None if content[:4] == b"RIFF" and content[8:12] == b"WEBP" else "The file is not a WEBP image."
    if ext == ".svg":
        return _svg_problem(content)
    return "The file is not an image."


_SVG_ACTIVE = (
    (re.compile(r"<\s*script", re.IGNORECASE), "a <script> element"),
    (re.compile(r"<\s*foreignObject", re.IGNORECASE), "a <foreignObject> element"),
    # inside a tag only: text such as "once = twice" is not an attribute.
    # "[^<>]*" and not "[^>]*": it finds the same files (a tag that holds a
    # second "<" is found from that one), but a file of "<" without ">" is no
    # longer read to its end once for every "<" in it.
    (re.compile(r"<[^<>]*[\s\"'/]on[a-z]+\s*=", re.IGNORECASE), "an event handler attribute (on...=)"),
    (re.compile(r"j\s*a\s*v\s*a\s*s\s*c\s*r\s*i\s*p\s*t\s*:", re.IGNORECASE), "a javascript: URL"),
)


def _svg_problem(content: bytes) -> str | None:
    """Why *content* is not an SVG picture without active content, or None."""
    try:
        text = content.decode("utf-8-sig")
    except UnicodeDecodeError:
        return "The SVG file is not UTF-8 text."
    upper = text.upper()
    # no DTD: entities are how an XML file reads other files or grows without end
    # no entities: they are how an XML file reads other files or grows without
    # end. A plain DOCTYPE (older Illustrator and Inkscape exports carry
    # '<!DOCTYPE svg PUBLIC ...>') declares none and is fine; one with an
    # internal subset ("[ ... ]") can, and is refused.
    doctype = re.search(r"<!DOCTYPE[^>\[]*(\[)?", text, re.IGNORECASE)
    if "<!ENTITY" in upper or (doctype and doctype.group(1)):
        return "The SVG file declares XML entities. Remove the DOCTYPE's internal subset and upload again."
    import html as _html
    # also in the form with character references (&#x6f;nload, java&#115;cript:)
    for probe in (text, _html.unescape(text)):
        for pattern, what in _SVG_ACTIVE:
            if pattern.search(probe):
                return f"The SVG file contains {what}. Only a plain picture is accepted."
    import xml.etree.ElementTree as _ET
    try:
        root = _ET.fromstring(text.encode("utf-8"))
    except _ET.ParseError as exc:
        return f"The file is not a valid SVG (XML error: {exc})."
    if root.tag.rsplit("}", 1)[-1].lower() != "svg":
        return "The file is not an SVG image (its root element is not <svg>)."
    return _svg_size_problem(root)


_STYLE_OPEN = re.compile(r"<style", re.IGNORECASE)
_STYLE_CLOSE = re.compile(r"</style>", re.IGNORECASE)


def _without_active_style_blocks(svg_text: str) -> str:
    """*svg_text* without the <style> blocks that hold "javascript:" or "expression(".

    One pass over the text. As one pattern ("<style[^>]*>[\\s\\S]*?</style>")
    every <style> that is never closed was followed to the end of the file,
    which took hours for a file of 5 MB made of them.
    """
    kept: list[str] = []
    position = 0
    while True:
        opening = _STYLE_OPEN.search(svg_text, position)
        if opening is None:
            break
        tag_end = svg_text.find(">", opening.end())
        closing = _STYLE_CLOSE.search(svg_text, tag_end + 1) if tag_end != -1 else None
        if closing is None:
            break  # nothing is closed from here on: there is no block left
        block = svg_text[opening.start():closing.end()].lower()
        kept.append(svg_text[position:opening.start()])
        if "javascript:" not in block and "expression(" not in block:
            kept.append(svg_text[opening.start():closing.end()])
        position = closing.end()
    kept.append(svg_text[position:])
    return "".join(kept)


_PEM_BLOCK = re.compile(r"-----BEGIN ([A-Z0-9 ]+)-----")


def _pem_labels(content: bytes) -> list[str]:
    return _PEM_BLOCK.findall(content.decode("latin-1"))


def _tls_cert_problem(content: bytes) -> str | None:
    labels = _pem_labels(content)
    if any(label.endswith("PRIVATE KEY") for label in labels):
        return ("This file contains a private key. Upload only the certificate here; "
                "the key belongs in the private key field.")
    if "CERTIFICATE" not in labels and "TRUSTED CERTIFICATE" not in labels:
        return "The file is not a PEM certificate (no '-----BEGIN CERTIFICATE-----' block)."
    return None


def _tls_key_problem(content: bytes) -> str | None:
    labels = _pem_labels(content)
    if not any(label.endswith("PRIVATE KEY") for label in labels):
        return "The file is not a PEM private key (no '-----BEGIN ... PRIVATE KEY-----' block)."
    # the server loads the key without a passphrase (ssl load_cert_chain(cert, key))
    if "ENCRYPTED PRIVATE KEY" in labels or b"Proc-Type: 4,ENCRYPTED" in content:
        return ("The private key is encrypted with a passphrase, which the server cannot enter. "
                "Upload the key without a passphrase (openssl pkey -in key.pem -out key-plain.pem).")
    return None


def _sanitize_filename(filename: str) -> str:
    """Sanitize filename: strip path components, allow only safe characters."""
    # Take only the basename (no directory traversal)
    name = Path(filename).name
    # Replace anything that is not alphanumeric, dash, underscore, or dot
    name = re.sub(r"[^\w.\-]", "_", name)
    # Collapse multiple dots/underscores
    name = re.sub(r"\.{2,}", ".", name)
    name = re.sub(r"_{2,}", "_", name)
    return name


def _logged_name(filename: str) -> str:
    """The file name as the audit log and a message show it: the safe form, and
    short. The name is the client's text; as it was sent, one refused upload
    wrote a row of tens of kilobytes."""
    return _sanitize_filename(filename[:1024])[:100]


def _validate_extension(filename: str, allowed: set[str]) -> str | None:
    """Return the lowered extension if allowed, else None."""
    ext = Path(filename).suffix.lower()
    if ext in allowed:
        return ext
    return None


async def _read_upload(request: Request, field: str = "file") -> tuple[str, bytes] | tuple[None, None]:
    """Read the uploaded file from multipart form. Returns (filename, content)."""
    form = await request.form()
    upload = form.get(field)
    if upload is None or not hasattr(upload, "read"):
        return None, None
    filename = getattr(upload, "filename", "") or ""
    content = await upload.read()
    return filename, content


async def upload_logo(request: Request) -> Response:
    """Handle logo file upload — save to assets dir, update config.toml."""
    admin_app = request.app.state.admin_app
    session = admin_app.require_auth(request)
    if not session or session.role not in ("admin", "operator"):
        return admin_app.refuse(session, "/settings", "operator")

    client_ip = request.client.host if request.client else "unknown"

    filename, content = await _read_upload(request)
    if filename is None or content is None or not filename:
        logger.warning("Logo upload: no file provided by %s", session.user)
        return admin_app.flash_redirect("/settings", "No file selected.", "danger")

    # Validate extension
    if _validate_extension(filename, LOGO_EXTENSIONS) is None:
        logger.warning("Logo upload: invalid extension '%s' by %s", _logged_name(filename), session.user)
        write_audit("upload_rejected", user=session.user, target_type="logo",
                     details={"filename": _logged_name(filename), "reason": "invalid_extension"}, ip=client_ip)
        return admin_app.flash_redirect("/settings", f"Invalid file type: {_logged_name(filename)}. Allowed: PNG, JPG, SVG.", "danger")

    # Validate size
    if len(content) > MAX_LOGO_SIZE:
        logger.warning("Logo upload: file too large (%d bytes) by %s", len(content), session.user)
        write_audit("upload_rejected", user=session.user, target_type="logo",
                     details={"filename": _logged_name(filename), "reason": "file_too_large", "size": len(content)}, ip=client_ip)
        return admin_app.flash_redirect("/settings", "File too large (max 5 MB).", "danger")

    if len(content) == 0:
        logger.warning("Logo upload: empty file by %s", session.user)
        return admin_app.flash_redirect("/settings", "Uploaded file is empty.", "danger")

    ext = Path(filename).suffix.lower()
    # The content has to be what the extension says
    problem = _image_problem(ext, content)
    if problem:
        logger.warning("Logo upload: content refused for '%s' by %s: %s", _logged_name(filename), session.user, problem)
        write_audit("upload_rejected", user=session.user, target_type="logo",
                     details={"filename": _logged_name(filename), "reason": "invalid_content"}, ip=client_ip)
        return admin_app.flash_redirect("/settings", f"Logo not uploaded. {problem}", "danger")

    # SVG security: strip dangerous content using layered sanitization
    if ext == ".svg":
        svg_text = content.decode("utf-8", errors="replace")
        # The file is stored as it was uploaded. It used to be run through
        # html.unescape first, which turned every "&amp;" and "&lt;" of a valid
        # SVG into a bare "&" and "<" and so saved broken XML. Active content
        # written with character references is refused before this point
        # (_svg_problem checks the decoded form as well).
        import re as _re
        # Remove ALL script tags (including unclosed/comment-hidden)
        svg_text = _re.sub(r"<script[\s>][\s\S]*?(?:</script>|$)", "", svg_text, flags=_re.IGNORECASE)
        # Remove ALL event handlers (on*)
        svg_text = _re.sub(r"\bon\w+\s*=\s*(?:\"[^\"]*\"|'[^']*'|[^\s>]*)", "", svg_text, flags=_re.IGNORECASE)
        # Remove javascript: URLs
        svg_text = _re.sub(r"(?:href|xlink:href|src)\s*=\s*(?:\"javascript:[^\"]*\"|'javascript:[^']*')", "", svg_text, flags=_re.IGNORECASE)
        # Remove <style> blocks containing javascript/expression
        svg_text = _without_active_style_blocks(svg_text)
        # Remove data: URIs except safe image types
        svg_text = _re.sub(r"(?:href|xlink:href|src)\s*=\s*\"data:(?!image/(?:png|jpeg|gif|svg\+xml))[^\"]*\"", "", svg_text, flags=_re.IGNORECASE)
        content = svg_text.encode("utf-8")
        logger.info("SVG sanitized: stripped dangerous content")

    safe_name = _sanitize_filename(filename)
    dest = ASSETS_DIR / safe_name

    # In /etc/zabbix-mcp/assets a logo replaces a file of its name, as always:
    # the directory holds nothing else. Next to a config.toml kept elsewhere
    # the directory may be somebody's: only the file config.toml names as the
    # current logo is replaced.
    if _logo_would_replace_a_foreign_file(dest, admin_app.config_path):
        logger.warning("Logo upload: %s exists and is not the current logo; refused (%s)", dest, session.user)
        write_audit("upload_rejected", user=session.user, target_type="logo",
                     details={"filename": _logged_name(filename), "reason": "file_exists"}, ip=client_ip)
        return admin_app.flash_redirect(
            "/settings",
            f"Logo not uploaded: a file {safe_name} already exists in {ASSETS_DIR} and is not the current logo. "
            "Upload the logo under another file name.", "danger")

    previous = _current_logo_in_assets(admin_app.config_path)
    existed = dest.exists() or dest.is_symlink()

    try:
        _paths.ensure_dir(ASSETS_DIR, _paths.SUBDIR_MODES["assets"])
        dest.write_bytes(content)
        logger.info("Logo saved: %s (%d bytes) by %s", dest, len(content), session.user)
    except OSError as e:
        logger.error("Failed to save logo %s: %s", dest, e)
        if not existed:
            _remove_logo_file(dest)        # a file cut short by a full disk is not left behind
        return admin_app.flash_redirect("/settings", f"Failed to save file: {e}", "danger")

    # Update config.toml
    if TOMLKIT_AVAILABLE:
        try:
            doc = load_config_document(admin_app.config_path)
            if "server" not in doc:
                import tomlkit
                doc.add("server", tomlkit.table())
            doc["server"]["report_logo"] = str(dest)
            save_config_document(admin_app.config_path, doc)
        except Exception as e:
            logger.error("Failed to update config with logo path: %s", e)
            if not existed:
                # no entry of config.toml names this file: left behind, every
                # failed attempt under a new name kept another 5 MB
                _remove_logo_file(dest)
                return admin_app.flash_redirect(
                    "/settings", f"Logo not uploaded: config.toml could not be updated ({e}).", "danger")
            return admin_app.flash_redirect("/settings", f"File saved but config update failed: {e}", "warning")
        # The logo this one takes the place of. Nothing names it any more, and
        # kept, every upload under a new file name added up to 5 MB to the
        # file system config.toml is on.
        try:
            replaced = previous is not None and not os.path.samefile(previous, dest)
        except OSError:
            replaced = False
        if replaced:
            _remove_logo_file(previous)

    write_audit("upload_logo", user=session.user, target_type="logo",
                 details={"filename": safe_name, "path": str(dest), "size": len(content)}, ip=client_ip)

    return admin_app.flash_redirect("/settings", f"Logo uploaded: {safe_name}")


def _current_logo_in_assets(config_path: str) -> Path | None:
    """The logo config.toml names, when it is a file of the assets directory
    itself (an upload put it there). A logo kept anywhere else was put there
    by hand and is never removed by an upload."""
    try:
        doc = load_config_document(config_path) if TOMLKIT_AVAILABLE else {}
        current = str((doc.get("server") or {}).get("report_logo") or "")
        if not current:
            return None
        path = Path(current)
        if path.is_symlink() or not path.is_file():
            return None
        if path.parent.resolve() != ASSETS_DIR.resolve():
            return None
        return ASSETS_DIR / path.name
    except Exception:  # noqa: BLE001 - when in doubt nothing is removed
        return None


def _remove_logo_file(path: Path) -> None:
    try:
        path.unlink()
        logger.info("Logo file removed: %s", path)
    except OSError as e:
        logger.warning("Logo file %s could not be removed: %s", path, e)


def _logo_would_replace_a_foreign_file(dest: Path, config_path: str) -> bool:
    try:
        if not (dest.exists() or dest.is_symlink()):
            return False
        if ASSETS_DIR.resolve() == (_paths.DEFAULT_BASE_DIR / "assets").resolve():
            return False
        doc = load_config_document(config_path) if TOMLKIT_AVAILABLE else {}
        current = str((doc.get("server") or {}).get("report_logo") or "")
        return not current or Path(current).resolve() != dest.resolve()
    except Exception:  # noqa: BLE001 - when in doubt the file is not replaced
        return True


async def upload_tls_cert(request: Request) -> Response:
    """Handle TLS certificate upload — save to tls dir, update config.toml."""
    admin_app = request.app.state.admin_app
    session = admin_app.require_auth(request)
    if not session or session.role != "admin":
        return admin_app.refuse(session, "/settings", "admin")

    client_ip = request.client.host if request.client else "unknown"

    filename, content = await _read_upload(request)
    if filename is None or content is None or not filename:
        logger.warning("TLS cert upload: no file provided by %s", session.user)
        return admin_app.flash_redirect("/settings", "No file selected.", "danger")

    # Validate extension
    if _validate_extension(filename, TLS_CERT_EXTENSIONS) is None:
        logger.warning("TLS cert upload: invalid extension '%s' by %s", _logged_name(filename), session.user)
        write_audit("upload_rejected", user=session.user, target_type="tls_cert",
                     details={"filename": _logged_name(filename), "reason": "invalid_extension"}, ip=client_ip)
        return admin_app.flash_redirect("/settings", f"Invalid file type: {_logged_name(filename)}. Allowed: PEM, CRT.", "danger")

    # Validate size
    if len(content) > MAX_TLS_SIZE:
        logger.warning("TLS cert upload: file too large (%d bytes) by %s", len(content), session.user)
        write_audit("upload_rejected", user=session.user, target_type="tls_cert",
                     details={"filename": _logged_name(filename), "reason": "file_too_large", "size": len(content)}, ip=client_ip)
        return admin_app.flash_redirect("/settings", "File too large (max 100 KB).", "danger")

    if len(content) == 0:
        logger.warning("TLS cert upload: empty file by %s", session.user)
        return admin_app.flash_redirect("/settings", "Uploaded file is empty.", "danger")

    problem = _tls_cert_problem(content)
    if problem:
        logger.warning("TLS cert upload: content refused for '%s' by %s", _logged_name(filename), session.user)
        write_audit("upload_rejected", user=session.user, target_type="tls_cert",
                     details={"filename": _logged_name(filename), "reason": "invalid_content"}, ip=client_ip)
        return admin_app.flash_redirect("/settings", f"Certificate not uploaded. {problem}", "danger")

    dest = TLS_DIR / "cert.pem"

    try:
        _paths.ensure_dir(TLS_DIR, _paths.SUBDIR_MODES["tls"])
        dest.write_bytes(content)
        logger.info("TLS cert saved: %s (%d bytes) by %s", dest, len(content), session.user)
    except OSError as e:
        logger.error("Failed to save TLS cert %s: %s", dest, e)
        return admin_app.flash_redirect("/settings", f"Failed to save certificate: {e}", "danger")

    # Update config.toml
    if TOMLKIT_AVAILABLE:
        try:
            doc = load_config_document(admin_app.config_path)
            if "server" not in doc:
                import tomlkit
                doc.add("server", tomlkit.table())
            # A certificate and its key are written to config.toml together:
            # either of them alone is a file the server does not load. A key
            # uploaded first waits in its place (upload_tls_key); a
            # certificate uploaded first waits the same way.
            _waiting_key = TLS_DIR / "key.pem"
            if not doc["server"].get("tls_key_file") and not _waiting_key.is_file():
                write_audit("upload_tls_cert", user=session.user, target_type="tls_cert",
                            details={"path": str(dest), "size": len(content), "original_name": filename,
                                     "pending": "private key"}, ip=client_ip)
                return admin_app.flash_redirect(
                    "/settings",
                    "The certificate is stored. Upload the private key now: TLS is configured when both are there.",
                    "warning")
            doc["server"]["tls_cert_file"] = str(dest)
            if not doc["server"].get("tls_key_file"):
                doc["server"]["tls_key_file"] = str(_waiting_key)
            save_config_document(admin_app.config_path, doc)
        except Exception as e:
            logger.error("Failed to update config with TLS cert path: %s", e)
            return admin_app.flash_redirect("/settings", f"File saved but config update failed: {e}", "warning")

    write_audit("upload_tls_cert", user=session.user, target_type="tls_cert",
                 details={"path": str(dest), "size": len(content), "original_name": filename}, ip=client_ip)

    return admin_app.flash_redirect(
        "/settings", *admin_app.saved_message("TLS certificate uploaded.", session.user))


async def upload_tls_key(request: Request) -> Response:
    """Handle TLS private key upload — save to tls dir with 0600, update config.toml."""
    admin_app = request.app.state.admin_app
    session = admin_app.require_auth(request)
    if not session or session.role != "admin":
        return admin_app.refuse(session, "/settings", "admin")

    client_ip = request.client.host if request.client else "unknown"

    filename, content = await _read_upload(request)
    if filename is None or content is None or not filename:
        logger.warning("TLS key upload: no file provided by %s", session.user)
        return admin_app.flash_redirect("/settings", "No file selected.", "danger")

    # Validate extension
    if _validate_extension(filename, TLS_KEY_EXTENSIONS) is None:
        logger.warning("TLS key upload: invalid extension '%s' by %s", _logged_name(filename), session.user)
        write_audit("upload_rejected", user=session.user, target_type="tls_key",
                     details={"filename": _logged_name(filename), "reason": "invalid_extension"}, ip=client_ip)
        return admin_app.flash_redirect("/settings", f"Invalid file type: {_logged_name(filename)}. Allowed: PEM, KEY.", "danger")

    # Validate size
    if len(content) > MAX_TLS_SIZE:
        logger.warning("TLS key upload: file too large (%d bytes) by %s", len(content), session.user)
        write_audit("upload_rejected", user=session.user, target_type="tls_key",
                     details={"filename": _logged_name(filename), "reason": "file_too_large", "size": len(content)}, ip=client_ip)
        return admin_app.flash_redirect("/settings", "File too large (max 100 KB).", "danger")

    if len(content) == 0:
        logger.warning("TLS key upload: empty file by %s", session.user)
        return admin_app.flash_redirect("/settings", "Uploaded file is empty.", "danger")

    problem = _tls_key_problem(content)
    if problem:
        logger.warning("TLS key upload: content refused for '%s' by %s", _logged_name(filename), session.user)
        write_audit("upload_rejected", user=session.user, target_type="tls_key",
                     details={"filename": _logged_name(filename), "reason": "invalid_content"}, ip=client_ip)
        return admin_app.flash_redirect("/settings", f"Private key not uploaded. {problem}", "danger")

    dest = TLS_DIR / "key.pem"

    try:
        _paths.ensure_dir(TLS_DIR, _paths.SUBDIR_MODES["tls"])
        # Write with restricted permissions — open with 0600 from the start
        fd = os.open(str(dest), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            os.write(fd, content)
        finally:
            os.close(fd)
        logger.info("TLS key saved: %s (%d bytes, mode 0600) by %s", dest, len(content), session.user)
    except OSError as e:
        logger.error("Failed to save TLS key %s: %s", dest, e)
        return admin_app.flash_redirect("/settings", f"Failed to save key: {e}", "danger")

    # Update config.toml
    if TOMLKIT_AVAILABLE:
        try:
            doc = load_config_document(admin_app.config_path)
            if "server" not in doc:
                import tomlkit
                doc.add("server", tomlkit.table())
            _waiting_cert = TLS_DIR / "cert.pem"
            if not doc["server"].get("tls_cert_file") and _waiting_cert.is_file():
                # the certificate came first and is waiting: both go in now
                doc["server"]["tls_cert_file"] = str(_waiting_cert)
            if not doc["server"].get("tls_cert_file"):
                # A key without a certificate is a configuration the server
                # refuses ("tls_cert_file is required when tls_key_file is
                # set"): written alone, config.toml no longer loaded. The key
                # is stored and the certificate upload takes it in.
                write_audit("upload_tls_key", user=session.user, target_type="tls_key",
                            details={"path": str(dest), "size": len(content), "original_name": filename,
                                     "pending": "certificate"}, ip=client_ip)
                return admin_app.flash_redirect(
                    "/settings",
                    "The private key is stored. Upload the certificate now: TLS is configured when both are there.",
                    "warning")
            doc["server"]["tls_key_file"] = str(dest)
            save_config_document(admin_app.config_path, doc)
        except Exception as e:
            logger.error("Failed to update config with TLS key path: %s", e)
            return admin_app.flash_redirect("/settings", f"File saved but config update failed: {e}", "warning")

    write_audit("upload_tls_key", user=session.user, target_type="tls_key",
                 details={"path": str(dest), "size": len(content), "original_name": filename}, ip=client_ip)

    return admin_app.flash_redirect(
        "/settings", *admin_app.saved_message("TLS private key uploaded.", session.user))
