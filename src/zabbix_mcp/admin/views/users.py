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

"""Admin user CRUD views."""

from __future__ import annotations

import logging

from starlette.requests import Request
from starlette.responses import RedirectResponse, Response

from zabbix_mcp.admin.audit_writer import write_audit
from zabbix_mcp.admin.auth import hash_password, verify_password
from zabbix_mcp.config import user_disabled
from zabbix_mcp.admin.config_writer import (
    load_config_document,
    save_config_document,
    TOMLKIT_AVAILABLE,
)

logger = logging.getLogger("zabbix_mcp.admin")

# Cap on a single bulk-delete batch. See views.tokens for rationale.
BULK_DELETE_MAX = 500


def _parse_timezone(raw) -> tuple[str, str | None]:
    """Coerce the optional ``timezone`` form field (issue #75).

    Returns ``(normalised_name, None)`` for a valid zone, ``("", None)``
    for an empty field (= no key written) and ``("", error_message)``
    for an unknown zone. Same shape as the server / token forms.
    """
    text = str(raw or "").strip()
    if not text:
        return "", None
    from zabbix_mcp.timezones import validate_timezone
    try:
        return validate_timezone(text), None
    except ValueError as exc:
        return "", f"Time zone is invalid: {exc}"


def _drop_oauth_grants(admin_app, username: str) -> None:
    """End what OAuth clients were given in the name of *username* (see
    ``ZmcpOAuthProvider.drop_subject``). Without OAuth there is nothing to end."""
    provider = getattr(admin_app, "oauth_provider", None)
    drop = getattr(provider, "drop_subject", None)
    if drop is None:
        return
    try:
        drop(username)
    except Exception:  # noqa: BLE001 - the change of the user is saved; the tokens are still refused while it holds
        logger.exception("Could not remove the OAuth tokens of '%s'", username)


def _get_admin_users(config_path: str) -> dict:
    """Read [admin.users.*] from config."""
    if not TOMLKIT_AVAILABLE:
        return {}
    try:
        doc = load_config_document(config_path)
        admin = doc.get("admin", {})
        users = admin.get("users", {})
        return {k: dict(v) for k, v in users.items()}
    except Exception:
        return {}


def _enabled_admins(users: dict) -> set[str]:
    """The admins that can sign in. A disabled one does not count as "an
    admin remains": nobody could use the portal through it."""
    return {name for name, data in users.items()
            if data.get("role") == "admin" and not user_disabled(data)}


async def user_list(request: Request) -> Response:
    admin_app = request.app.state.admin_app
    session = admin_app.require_auth(request)
    if not session:
        return RedirectResponse("/login", status_code=303)

    users = _get_admin_users(admin_app.config_path)
    return admin_app.render("users/list.html", request, {
        "active": "users",
        "users": users,
        # as the sign-in reads it: the badge went by the raw value, so
        # disabled = "false" showed it and disabled = "" did not
        "disabled_users": {name for name, data in users.items() if user_disabled(data)},
    })


async def user_create(request: Request) -> Response:
    admin_app = request.app.state.admin_app
    session = admin_app.require_auth(request)
    if not session or session.role != "admin":
        return admin_app.refuse(session, "/users", "admin")

    # Existing usernames for the on-blur duplicate-check on the
    # Username input (base.html _zmcpDupCheck). Reused across every
    # render path on this handler.
    existing_usernames = list(_get_admin_users(admin_app.config_path).keys())

    if request.method == "GET":
        return admin_app.render("users/create.html", request, {
            "active": "users",
            "existing_usernames": existing_usernames,
        })

    form = await request.form()
    username = str(form.get("username", "")).strip().lower()
    password = str(form.get("password", ""))
    role = str(form.get("role", "viewer"))
    timezone_raw = str(form.get("timezone", "") or "").strip()

    form_ctx = {
        "active": "users",
        "form_username": username,
        "form_role": role,
        "form_timezone": timezone_raw,
        "existing_usernames": existing_usernames,
    }

    # Validation: ASCII-only, length 2-50, [a-z0-9_-]+. Without this, a
    # Unicode username like "šáš" passes through to tomlkit and breaks
    # config.toml writing with a 500 (reported 2026-04-17). Also caps
    # length so a 200-character username does not blow up table layouts.
    import re as _re
    if not username or len(username) < 2:
        return admin_app.render("users/create.html", request, {
            **form_ctx,
            "error": "Username must be at least 2 characters.",
        })
    if len(username) > 50:
        return admin_app.render("users/create.html", request, {
            **form_ctx,
            "error": "Username must be 50 characters or fewer.",
        })
    if not _re.match(r"^[a-z0-9_-]+$", username):
        return admin_app.render("users/create.html", request, {
            **form_ctx,
            "error": "Username can only contain lowercase letters, digits, dashes, and underscores (no spaces, accents, or other special characters).",
        })

    if len(password) < 10:
        return admin_app.render("users/create.html", request, {
            **form_ctx,
            "error": "Password must be at least 10 characters.",
        })

    if not any(c.isupper() for c in password):
        return admin_app.render("users/create.html", request, {
            **form_ctx,
            "error": "Password must contain at least one uppercase letter.",
        })

    if not any(c.isdigit() for c in password):
        return admin_app.render("users/create.html", request, {
            **form_ctx,
            "error": "Password must contain at least one digit.",
        })

    if role not in ("admin", "operator", "viewer"):
        role = "viewer"

    # Optional zone for the OAuth clients this user authorizes (issue
    # #75). Empty = no key, so the consent step falls back to the
    # browser's zone and then the server's.
    timezone_name, timezone_err = _parse_timezone(timezone_raw)
    if timezone_err:
        return admin_app.render("users/create.html", request, {
            **form_ctx,
            "error": timezone_err,
        })

    # Check if user exists
    existing = _get_admin_users(admin_app.config_path)
    if username in existing:
        return admin_app.render("users/create.html", request, {
            **form_ctx,
            "error": f"User '{username}' already exists.",
        })

    try:
        import tomlkit
        password_hash = hash_password(password)
        # Write to [admin.users.<username>]
        doc = load_config_document(admin_app.config_path)
        admin = doc.get("admin", {})
        if "users" not in admin:
            admin["users"] = tomlkit.table(is_super_table=True)
        user_table = tomlkit.table()
        user_table["password_hash"] = password_hash
        user_table["role"] = role
        if timezone_name:
            user_table["timezone"] = timezone_name
        admin["users"][username] = user_table
        save_config_document(admin_app.config_path, doc)
        logger.info("User '%s' created (role: %s) by %s", username, role, session.user)
        client_ip = request.client.host if request.client else ""
        write_audit("user_create", user=session.user, target_type="user", target_id=username, details={"role": role}, ip=client_ip)
    except Exception as e:
        logger.exception("Failed to create user: %s", e)
        return admin_app.render("users/create.html", request, {
            **form_ctx,
            "error": f"Failed to save: {e}",
        })

    return admin_app.flash_redirect("/users", *admin_app.saved_message(f"User '{username}' created.", session.user))


async def user_detail(request: Request) -> Response:
    admin_app = request.app.state.admin_app
    session = admin_app.require_auth(request)
    if not session or session.role != "admin":
        return admin_app.refuse(session, "/users", "admin")

    username = request.path_params["username"]
    users = _get_admin_users(admin_app.config_path)
    user = users.get(username)
    if not user:
        return admin_app.flash_redirect("/users", "That user does not exist (any more). These are the users there are.", "warning")

    is_self = (username == session.user)

    if request.method == "POST":
        form = await request.form()

        # Concurrent-edit guard: refuse if config.toml mtime changed
        # since this form was rendered (another admin saved between).
        from zabbix_mcp.admin.config_writer import config_mtime
        submitted_mtime = str(form.get("_cfg_mtime", "") or "")
        if submitted_mtime and submitted_mtime != config_mtime(admin_app.config_path):
            return admin_app.flash_redirect(
                f"/users/{username}",
                "Another admin saved this config while you were editing. Reload to see the latest values, then re-apply your change.",
                "danger",
            )

        # As typed, like on create and at login: a password may begin or end
        # with a space.
        new_password = str(form.get("password", ""))
        confirm_password = str(form.get("confirm_password", ""))
        current_password = str(form.get("current_password", ""))
        new_role = str(form.get("role", "")).strip()
        current_role = user.get("role", "viewer")
        disable = str(form.get("disabled", "") or "") == "on"
        timezone_raw = str(form.get("timezone", "") or "").strip()
        timezone_name, timezone_err = _parse_timezone(timezone_raw)

        error = None

        # Self role-change is a foot-gun: an admin who downgrades
        # themselves to viewer locks themselves out of the portal.
        # Reported 2026-04-27 - tester accidentally did exactly that
        # on a fresh install with one admin account. Other admins can
        # still demote them through their own session.
        if is_self and new_role and new_role != current_role:
            error = "You cannot change your own role. Ask another admin to do it."

        # The last remaining admin must stay an admin so the operator
        # can always recover. Pair check with the self-delete guard
        # below.
        others = _enabled_admins(_get_admin_users(admin_app.config_path)) - {username}
        was_usable_admin = current_role == "admin" and not user_disabled(user)
        if not error and current_role == "admin" and new_role and new_role != "admin":
            if was_usable_admin and not others:
                error = "At least one admin account must remain. Promote another user to admin before demoting this one."

        # Disabling: the account stays, with its role and password, and
        # cannot sign in. Not oneself, and not the last admin that can.
        if not error and disable and not user_disabled(user):
            if is_self:
                error = "You cannot disable your own account. Ask another admin to do it."
            elif was_usable_admin and not others:
                error = "At least one admin account that can sign in must remain. Promote another user to admin before disabling this one."

        # If changing own password, require current password
        if is_self and new_password and not error:
            if not current_password:
                error = "Current password is required to change your own password."
            elif not verify_password(current_password, user.get("password_hash", "")):
                error = "Current password is incorrect."

        # Confirm password must match
        if new_password and new_password != confirm_password:
            error = "New password and confirmation do not match."

        if new_password and len(new_password) < 10:
            error = "Password must be at least 10 characters."
        elif new_password and not any(c.isupper() for c in new_password):
            error = "Password must contain at least one uppercase letter."
        elif new_password and not any(c.isdigit() for c in new_password):
            error = "Password must contain at least one digit."

        if not error and timezone_err:
            error = timezone_err

        if error:
            if new_password or confirm_password or current_password:
                # never written back into the page
                error += " The password you typed was not kept: type it again."
            return admin_app.render("users/create.html", request, {
                "active": "users",
                "edit_mode": True,
                "edit_username": username,
                # the role that was picked, like every other field; and the
                # baseline the form was opened with, so the next submit is
                # still checked against it (the field came back empty)
                "edit_role": new_role if new_role in ("admin", "operator", "viewer") else user.get("role", "viewer"),
                "edit_timezone": timezone_raw,
                "edit_disabled": disable,
                "is_self": is_self,
                "error": error,
                "config_mtime": submitted_mtime or config_mtime(admin_app.config_path),
            })

        try:
            doc = load_config_document(admin_app.config_path)
            user_section = doc["admin"]["users"][username]

            if new_password:
                user_section["password_hash"] = hash_password(new_password)

            if new_role in ("admin", "operator", "viewer"):
                user_section["role"] = new_role

            # written only when set, so the file never carries `disabled = false`
            was_disabled = user_disabled(user)
            if disable and not is_self:
                user_section["disabled"] = True
            elif "disabled" in user_section:
                del user_section["disabled"]

            # every other session of this user ends (a password changed after a compromise,
            # a demotion); one's own edit keeps one's own session, with what it changed
            from zabbix_mcp.admin.auth import password_fingerprint as _fingerprint
            if is_self:
                session.password_fingerprint = _fingerprint(str(user_section.get("password_hash", "")))
                from zabbix_mcp.admin.auth import portal_role
                session.role = portal_role(user_section.get("role", session.role))
            admin_app.sessions.destroy_user_sessions(
                username, keep=request.cookies.get("admin_session") if is_self else None)

            # timezone (issue #75): a value is written, an empty field
            # removes the key so the file never carries `timezone = ""`.
            if timezone_name:
                user_section["timezone"] = timezone_name
            elif "timezone" in user_section:
                del user_section["timezone"]

            save_config_document(admin_app.config_path, doc)
            logger.info("User '%s' updated by %s", username, session.user)
            client_ip = request.client.host if request.client else ""
            _now_disabled = bool(disable and not is_self)
            details: dict = {"disabled": _now_disabled} if _now_disabled != was_disabled else {}
            # The bearer tokens this user was shown keep working whatever happens
            # to the account. When the account loses something (disabled, a lower
            # role, a password set by somebody else) the admin is told which
            # tokens there are, here and in the audit log.
            _ranks = {"viewer": 0, "operator": 1, "admin": 2}
            demoted = (new_role in _ranks
                       and _ranks[new_role] < _ranks.get(str(current_role), 0))
            reviewed: list[str] = []
            if (_now_disabled and not was_disabled) or demoted or (new_password and not is_self):
                from zabbix_mcp.admin.views.tokens import tokens_created_by
                reviewed = tokens_created_by(admin_app, username)
                if reviewed:
                    details["tokens_created_by_user"] = reviewed
            # A lower role, or a disabled account, ends what the user's OAuth
            # clients were given before. They were only refused while the change
            # held: put back, every token nobody had presented in between
            # worked again.
            if demoted or (_now_disabled and not was_disabled):
                _drop_oauth_grants(admin_app, username)
            write_audit("user_edit", user=session.user, target_type="user", target_id=username,
                        details=details or None,
                        ip=client_ip)
            message, kind = admin_app.saved_message("User updated.", session.user)
            if reviewed:
                from zabbix_mcp.admin.views.tokens import created_tokens_note
                message, kind = message + created_tokens_note(reviewed), "warning"
            return admin_app.flash_redirect(f"/users/{username}", message, kind)
        except Exception as e:
            logger.error("Failed to update user: %s", e)
            return admin_app.flash_redirect(f"/users/{username}", f"Failed to update: {e}", "danger")

    from zabbix_mcp.admin.config_writer import config_mtime
    return admin_app.render("users/create.html", request, {
        "active": "users",
        "edit_mode": True,
        "edit_username": username,
        "edit_role": user.get("role", "viewer"),
        "edit_timezone": user.get("timezone", "") or "",
        "edit_disabled": user_disabled(user),
        "is_self": is_self,
        "config_mtime": config_mtime(admin_app.config_path),
    })


async def user_bulk_delete(request: Request) -> Response:
    """Delete multiple admin users at once (Bug 27).

    Mirrors token_bulk_delete: pick rows, type DELETE N, submit.
    Self-row checkbox is omitted in the list template, so the
    operator can't even queue themselves; defensive check here too.
    """
    admin_app = request.app.state.admin_app
    session = admin_app.require_auth(request)
    if not session or session.role != "admin":
        return admin_app.refuse(session, "/users", "admin")

    form = await request.form()
    ids = [str(s).strip() for s in form.getlist("ids") if str(s).strip()]
    if not ids:
        return admin_app.flash_redirect("/users", "No users selected.", "danger")
    if len(ids) > BULK_DELETE_MAX:
        return admin_app.flash_redirect(
            "/users",
            f"Bulk delete is capped at {BULK_DELETE_MAX} users per request (got {len(ids)}).",
            "danger",
        )
    if session.user in ids:
        return admin_app.flash_redirect(
            "/users",
            f"You cannot include your own account ({session.user}) in a bulk delete.",
            "danger",
        )

    try:
        doc = load_config_document(admin_app.config_path)
        admin = doc.get("admin", {})
        users = admin.get("users", {})
        # Last-admin protection - reject the whole batch if it would
        # remove every remaining admin. Counting from `users` (config
        # snapshot) before we touch it.
        all_admins = _enabled_admins({u: dict(d) for u, d in users.items()})
        targeted_admins = all_admins.intersection(ids)
        remaining_admins = all_admins - targeted_admins
        if all_admins and not remaining_admins:
            return admin_app.flash_redirect(
                "/users",
                f"This batch would remove the last admin ({', '.join(sorted(targeted_admins))}). Keep at least one admin or promote another user first.",
                "danger",
            )
        deleted: list[str] = []
        missing: list[str] = []
        for uid in ids:
            if uid in users:
                del users[uid]
                deleted.append(uid)
            else:
                missing.append(uid)
        save_config_document(admin_app.config_path, doc)
        client_ip = request.client.host if request.client else ""
        from zabbix_mcp.admin.views.tokens import created_tokens_note, tokens_created_by
        reviewed: list[str] = []
        for uid in deleted:
            # the tokens a deleted user was shown keep working: named for the admin (see user_detail)
            theirs = tokens_created_by(admin_app, uid)
            reviewed.extend(theirs)
            _drop_oauth_grants(admin_app, uid)
            write_audit("user_delete", user=session.user, target_type="user", target_id=uid,
                        details={"tokens_created_by_user": theirs} if theirs else None, ip=client_ip)
        logger.info("Bulk-deleted %d user(s) by %s: %s", len(deleted), session.user, deleted)
        msg = f"Deleted {len(deleted)} user(s)."
        if missing:
            msg += f" Skipped (not found): {', '.join(missing)}."
        message, kind = admin_app.saved_message(msg, session.user)
        if reviewed:
            note = created_tokens_note(sorted(set(reviewed))).replace("This user", "These users")
            message, kind = message + note, "warning"
        return admin_app.flash_redirect("/users", message, kind)
    except Exception as e:
        logger.error("Bulk-delete users failed: %s", e)
        return admin_app.flash_redirect("/users", f"Bulk-delete failed: {e}", "danger")


async def user_delete(request: Request) -> Response:
    admin_app = request.app.state.admin_app
    session = admin_app.require_auth(request)
    if not session or session.role != "admin":
        return admin_app.refuse(session, "/users", "admin")

    username = request.path_params["username"]

    # Prevent deleting yourself - the previous bare 303 looked like a
    # successful delete, leaving the operator confused why the row was
    # still there. Surface a clear message.
    if username == session.user:
        return admin_app.flash_redirect(
            "/users",
            "You cannot delete your own account. Sign in as another admin to remove this user.",
            "danger",
        )

    try:
        doc = load_config_document(admin_app.config_path)
        admin = doc.get("admin", {})
        users = admin.get("users", {})
        if username not in users:
            return admin_app.flash_redirect("/users", f"User '{username}' not found.", "danger")
        # Refuse to remove the last admin - if this user is the only
        # account with role=admin, deleting them would lock everyone
        # out of the portal with no recovery short of editing
        # config.toml on disk.
        target_role = users[username].get("role", "viewer")
        if target_role == "admin" and not user_disabled(users[username]):
            if not (_enabled_admins({u: dict(d) for u, d in users.items()}) - {username}):
                return admin_app.flash_redirect(
                    "/users",
                    "Cannot delete the last admin account. Promote another user to admin first.",
                    "danger",
                )
        del users[username]
        save_config_document(admin_app.config_path, doc)
        logger.info("User '%s' deleted by %s", username, session.user)
        client_ip = request.client.host if request.client else ""
        # the tokens a deleted user was shown keep working: named for the admin (see user_detail)
        from zabbix_mcp.admin.views.tokens import created_tokens_note, tokens_created_by
        reviewed = tokens_created_by(admin_app, username)
        _drop_oauth_grants(admin_app, username)
        write_audit("user_delete", user=session.user, target_type="user", target_id=username,
                    details={"tokens_created_by_user": reviewed} if reviewed else None, ip=client_ip)
        message, kind = admin_app.saved_message(f"User '{username}' deleted.", session.user)
        if reviewed:
            message, kind = message + created_tokens_note(reviewed), "warning"
        return admin_app.flash_redirect("/users", message, kind)
    except Exception as e:
        logger.error("Failed to delete user: %s", e)
        return admin_app.flash_redirect("/users", f"Failed to delete user: {e}", "danger")
