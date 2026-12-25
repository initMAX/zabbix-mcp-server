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

"""Take a changed config.toml over into the running server (issue #115).

One place decides, setting by setting, whether a change is applied to the
running process or has to wait for a restart, and one object does it:

* ``ConfigReloader.apply()`` reads config.toml through the server's own
  loader. A file that does not load changes nothing: the server keeps the
  configuration it runs with, and the reason is kept for the portal.
* A setting marked ``LIVE`` is written into the running configuration and
  the hooks registered by the server make the parts that hold a copy of it
  (the access checks, the rate limit, the connections to Zabbix, ...) take
  the new value. Sessions and connections of MCP clients are not touched.
* A setting marked ``RESTART`` is left as it runs and listed as waiting for
  a restart, with the value it runs with and the value in the file. The
  list is compared against what the server started with, so putting the
  old value back empties it.

Every field of every configuration section has to be classified here; a
test fails when a new field is added without saying which kind it is.
"""

from __future__ import annotations

import dataclasses
import hashlib
import logging
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

logger = logging.getLogger(__name__)

LIVE = "live"
RESTART = "restart"
#: Applied at once where the server can and waiting otherwise; the server's
#: hook decides (ConfigReloader.took_over). Without one it waits like RESTART.
MIXED = "mixed"

_CATALOG = ("it is part of the tool catalog (names, schemas, descriptions) that is built at start "
            "and that clients keep")
_SOCKET = "the listening socket is opened at start"
_AUTH_ROUTES = "the OAuth endpoints are built at start"

#: key -> (mode, label for people, why a restart is needed)
SETTINGS: dict[str, tuple[str, str, str]] = {
    # [server]
    "server.transport": (RESTART, "Transport", "the endpoint is built at start"),
    "server.host": (RESTART, "Listen address", _SOCKET),
    "server.port": (RESTART, "Port", _SOCKET),
    "server.log_level": (LIVE, "Log level", ""),
    "server.log_file": (LIVE, "Log file", ""),
    "server.auth_token": (RESTART, "Legacy auth_token",
                          "it is read at start: a new value then replaces the one in [tokens.legacy], and a "
                          "removed line does not end that token (delete it on the Tokens page); "
                          "use [tokens.*], which apply at once"),
    "server.rate_limit": (LIVE, "Rate limit", ""),
    "server.tools": (RESTART, "Enabled tools", _CATALOG),
    "server.disabled_tools": (RESTART, "Disabled tools", _CATALOG),
    "server.register_write_tools": (RESTART, "Register write tools", _CATALOG),
    "server.tls_cert_file": (MIXED, "TLS certificate",
                             "a new certificate is loaded at once; switching TLS on or off opens the listener anew"),
    "server.tls_key_file": (MIXED, "TLS key",
                            "a new key is loaded at once; switching TLS on or off opens the listener anew"),
    "server.public_url": (MIXED, "Public URL",
                          "the address checks use it at once; with authentication on, the discovery "
                          "documents keep the address they were built with"),
    "server.cors_origins": (LIVE, "CORS origins", ""),
    "server.allowed_import_dirs": (LIVE, "Import directories", ""),
    "server.allowed_hosts": (LIVE, "IP allowlist", ""),
    "server.allowed_origins": (LIVE, "Allowed origins", ""),
    "server.additional_hosts": (LIVE, "Additional addresses", ""),
    "server.trusted_proxies": (LIVE, "Trusted proxies", ""),
    "server.compact_output": (RESTART, "Compact output", _CATALOG),
    "server.validate_get_params": (RESTART, "Validate get parameters", _CATALOG),
    "server.schema_constraints": (RESTART, "Schema constraints", _CATALOG),
    "server.reject_unknown_arguments": (RESTART, "Reject unknown arguments", _CATALOG),
    "server.require_auth": (RESTART, "Require authentication", "it is a check made when the server starts"),
    "server.strip_write_params": (RESTART, "Strip read-only properties on write", _CATALOG),
    "server.response_max_chars": (LIVE, "Response size limit", ""),
    "server.tools_list_cache_ttl": (LIVE, "Tool list cache TTL", ""),
    "server.report_logo": (LIVE, "Report logo", ""),
    "server.report_company": (LIVE, "Report company", ""),
    "server.report_subtitle": (LIVE, "Report subtitle", ""),
    "server.stdio_allow_raw_json": (RESTART, "Raw JSON over stdio", "stdio has no reload; the client starts the server"),
    "server.timezone": (LIVE, "Time zone", ""),
    "server.health_check_interval": (LIVE, "Health check interval", ""),
    "server.health_check_timeout": (LIVE, "Health check timeout", ""),
    "server.usage_stats": (LIVE, "Usage statistics", ""),
    "server.tasks_over_restart": (RESTART, "Tasks kept over a restart",
                                  "the directory of task files is opened when the server starts"),
    "server.allow_user_token": (LIVE, "Caller's Zabbix token", ""),
    "server.mask_secrets": (LIVE, "Mask secrets in answers", ""),
    "server.audit_tool_calls": (LIVE, "Tool calls in the audit log", ""),
    "server.problem_min_severity": (LIVE, "Default problem severity", ""),
    "server.usage_retention_days": (LIVE, "Usage statistics retention", ""),
    # [reporting]
    "reporting.output_dir": (LIVE, "Report output directory", ""),
    "reporting.link_ttl": (LIVE, "Report link lifetime", ""),
    "reporting.link_max_reports": (LIVE, "Reports kept for download", ""),
    "reporting.download_urls": (LIVE, "Report download links", ""),
    "reporting.links_over_restart": (LIVE, "Report links kept over a restart", ""),
    # [charts]
    "charts.links": (LIVE, "Chart links", ""),
    "charts.link_ttl": (LIVE, "Chart link lifetime", ""),
    "charts.max_charts": (LIVE, "Charts kept", ""),
    "charts.default_output": (LIVE, "Default chart output", ""),
    # [reporting.email]
    "reporting.email.enabled": (LIVE, "Report e-mail", ""),
    "reporting.email.smtp_host": (LIVE, "SMTP host", ""),
    "reporting.email.smtp_port": (LIVE, "SMTP port", ""),
    "reporting.email.smtp_user": (LIVE, "SMTP user", ""),
    "reporting.email.smtp_password": (LIVE, "SMTP password", ""),
    "reporting.email.from_address": (LIVE, "Sender address", ""),
    "reporting.email.use_starttls": (LIVE, "SMTP STARTTLS", ""),
    "reporting.email.use_ssl": (LIVE, "SMTP over TLS", ""),
    "reporting.email.verify_tls": (LIVE, "SMTP certificate check", ""),
    "reporting.email.timeout": (LIVE, "SMTP timeout", ""),
    "reporting.email.allowed_recipients": (LIVE, "Allowed recipients", ""),
    # [telemetry]
    "telemetry.enabled": (LIVE, "OpenTelemetry export", ""),
    "telemetry.protocol": (LIVE, "OTLP protocol", ""),
    "telemetry.otlp_endpoint": (LIVE, "OTLP endpoint", ""),
    "telemetry.certificate_file": (LIVE, "OTLP CA certificate", ""),
    "telemetry.client_certificate_file": (LIVE, "OTLP client certificate", ""),
    "telemetry.client_key_file": (LIVE, "OTLP client key", ""),
    "telemetry.headers": (LIVE, "OTLP headers", ""),
    "telemetry.traces": (LIVE, "OTLP traces", ""),
    "telemetry.metrics": (LIVE, "OTLP metrics", ""),
    "telemetry.logs": (LIVE, "OTLP logs", ""),
    "telemetry.sample_ratio": (LIVE, "Trace sample ratio", ""),
    "telemetry.service_name": (LIVE, "Telemetry service name", ""),
    # [admin.ai]
    "admin.ai.enabled": (LIVE, "AI template generator", ""),
    "admin.ai.provider": (LIVE, "AI provider", ""),
    "admin.ai.api_key": (LIVE, "AI API key", ""),
    "admin.ai.model": (LIVE, "AI model", ""),
    "admin.ai.api_base": (LIVE, "AI API address", ""),
    "admin.ai.max_tokens": (LIVE, "AI answer size", ""),
    "admin.ai.timeout": (LIVE, "AI timeout", ""),
    # [oauth]
    "oauth.enabled": (RESTART, "OAuth", _AUTH_ROUTES),
    "oauth.login_path": (RESTART, "OAuth login path", _AUTH_ROUTES),
    "oauth.dynamic_registration_enabled": (RESTART, "OAuth dynamic client registration", _AUTH_ROUTES),
    "oauth.default_scopes": (RESTART, "OAuth default scopes", _AUTH_ROUTES),
    "oauth.auth_code_ttl_seconds": (LIVE, "OAuth authorization code lifetime", ""),
    "oauth.access_token_ttl_seconds": (LIVE, "OAuth access token lifetime", ""),
    "oauth.refresh_token_ttl_seconds": (LIVE, "OAuth refresh token lifetime", ""),
    "oauth.persist_refresh_tokens": (RESTART, "OAuth sign-ins kept over a restart",
                                     "the file of refresh tokens is opened when the server starts"),
    # [admin] - not part of AppConfig, read from the file
    "admin.enabled": (RESTART, "Admin portal", "the portal is started with the server"),
    "admin.port": (RESTART, "Admin portal port", _SOCKET),
    "admin.update_check_enabled": (LIVE, "Update check", ""),
    "admin.sessions_over_restart": (RESTART, "Portal sign-ins kept over a restart",
                                    "the file of portal sign-ins is opened when the server starts"),
}

# [limits]: one entry per option of zabbix_mcp.limits.LIMITS. A limit is a
# constant that is read when it is used, so it applies at once unless its
# entry says that something built at start holds the value.
from zabbix_mcp import limits as _limits

SETTINGS.update({
    f"limits.{entry.name}": (RESTART if entry.restart else LIVE, f"Limit: {entry.label}", entry.restart_why)
    for entry in _limits.LIMITS
})

#: Whole sections that are taken over as they are.
LIVE_SECTIONS: dict[str, str] = {
    "zabbix": "Zabbix servers",
    "tokens": "MCP tokens",
    "admin.users": "Portal users",
    "oauth_clients": "OAuth clients",
    "report_templates": "Report templates",
}

_SECRET_WORDS = ("password", "token", "api_key", "secret", "headers")


def mode_of(key: str) -> str:
    return SETTINGS[key][0]


def restart_keys(section: str) -> set[str]:
    """Names of the settings of *section* ("server", "admin", ...) that wait for a restart."""
    prefix = section + "."
    return {key[len(prefix):] for key, (mode, _l, _w) in SETTINGS.items()
            if key.startswith(prefix) and mode == RESTART and "." not in key[len(prefix):]}


def _show(key: str, value: Any) -> str:
    """*value* as the portal and the log may print it."""
    # (a limit is a number, also when its name says what it counts: tokens, passwords)
    if not key.startswith("limits.") and any(word in key.rsplit(".", 1)[-1] for word in _SECRET_WORDS):
        return "(set)" if value else "(not set)"
    if value is None or value == "" or value == []:
        return "(not set)"
    if isinstance(value, bool):
        return "on" if value else "off"
    if isinstance(value, (list, tuple)):
        text = ", ".join(str(v) for v in value)
    else:
        text = str(value)
    return text if len(text) <= 80 else text[:77] + "..."


@dataclass
class Change:
    key: str
    label: str
    old: str = ""
    new: str = ""
    why: str = ""        # for a change that waits: why it needs a restart
    #: waits only in part: the server already works with the new value where it can
    partial: bool = False

    def text(self) -> str:
        if self.old or self.new:
            return f"{self.label} ({self.old} -> {self.new})"
        return self.label


@dataclass
class ReloadResult:
    ok: bool
    source: str = ""
    user: str = ""
    at: float = field(default_factory=time.time)
    applied: list[Change] = field(default_factory=list)
    pending: list[Change] = field(default_factory=list)
    #: settings in the file that the command line overrides (--host, --port, --transport)
    ignored: list[Change] = field(default_factory=list)
    #: [zabbix.X] sections that no longer validate and run on as they were (name, reason)
    kept: list[tuple[str, str]] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    error: str = ""

    def summary(self) -> str:
        """One line for the log and for the message after a save."""
        if not self.ok:
            return ("config.toml does not load, the server keeps the configuration it runs with: "
                    + self.error)
        parts = []
        if self.applied:
            parts.append("Applied: " + ", ".join(c.text() for c in self.applied) + ".")
        if self.pending:
            parts.append("Waiting for a restart: " + ", ".join(c.text() for c in self.pending) + ".")
        if self.kept:
            parts.append("Kept as running, the section in the file is not valid: "
                         + "; ".join(f"[zabbix.{n}] ({r})" for n, r in self.kept) + ".")
        if self.ignored:
            parts.append("No effect, set on the command line: "
                         + ", ".join(c.label for c in self.ignored) + ".")
        parts.extend(self.warnings)
        return " ".join(parts) if parts else "Nothing to apply."


def _digest(path: str) -> str:
    try:
        return hashlib.sha256(Path(path).read_bytes()).hexdigest()
    except OSError:
        return ""


def _raw(path: str) -> dict:
    from zabbix_mcp.config import tomllib      # tomli before Python 3.11
    try:
        with open(path, "rb") as f:
            return tomllib.load(f)
    except Exception:  # noqa: BLE001 - the loader reports a file that does not parse
        return {}


def _admin_values(raw: dict) -> dict[str, Any]:
    section = raw.get("admin") or {}
    try:
        from zabbix_mcp.admin_bootstrap import admin_enabled
        enabled = bool(admin_enabled(section))
    except Exception:  # noqa: BLE001
        enabled = bool(section.get("enabled", False))
    from zabbix_mcp.config import parse_bool as _parse_bool
    return {
        "admin.enabled": enabled,
        "admin.port": section.get("port", 9090),
        "admin.update_check_enabled": _parse_bool(section.get("update_check_enabled", True), True) is not False,
        "admin.sessions_over_restart": _parse_bool(section.get("sessions_over_restart", True), True) is not False,
    }


def _dig(raw: dict, dotted: str) -> Any:
    node: Any = raw
    for part in dotted.split("."):
        if not isinstance(node, dict):
            return None
        node = node.get(part)
    return node


class ConfigReloader:
    """The running configuration and the way a changed file gets into it."""

    def __init__(self, config: Any, config_path: str | None, *, overridden: dict[str, str] | None = None) -> None:
        import copy
        self.config = config
        self.path = config_path
        #: "server.port" -> "--port": the command line decides, the file does not
        self.overridden = dict(overridden or {})
        self._lock = threading.RLock()
        self._hooks: list[tuple[str, Callable[[ReloadResult, dict], None]]] = []
        self._pending_checks: list[Callable[[], list[Change]]] = []
        self._failure_hooks: list[Callable[[], None]] = []
        #: what a hook could not take over at the last apply: handed to the hooks again
        self._retry: set[str] = set()
        self._retry_servers: dict[str, list[str]] = {}
        #: the file as this process last wrote it (see before_write)
        self._written_digest = ""
        #: a save by this process found changes in the file it had not applied
        #: (edited by hand); they wait for an explicit reload
        self.outside_pending = False
        self._boot = {
            "server": copy.deepcopy(config.server),
            "reporting": copy.deepcopy(config.reporting),
            "reporting.email": copy.deepcopy(config.reporting.email),
            "charts": copy.deepcopy(config.charts),
            "telemetry": copy.deepcopy(config.telemetry),
            "admin.ai": copy.deepcopy(config.admin_ai),
            "oauth": copy.deepcopy(config.oauth),
            "limits": copy.deepcopy(config.limits),
        }
        raw = _raw(config_path) if config_path else {}
        self._boot_admin = _admin_values(raw)
        self._live_admin = dict(self._boot_admin)
        self._sections = {name: copy.deepcopy(_dig(raw, name)) for name in LIVE_SECTIONS if name != "zabbix"}
        self._applied_digest = _digest(config_path) if config_path else ""
        self._failed_digest = ""
        self.pending: list[Change] = []
        self.last: ReloadResult | None = None
        self.last_error = ""

    # -- wiring --------------------------------------------------------

    def on_apply(self, name: str, hook: Callable[[ReloadResult, dict], None]) -> None:
        """Run *hook(result, info)* after every successful apply. ``info`` has
        ``changed`` (the keys applied) and ``servers`` (Zabbix servers added,
        removed or changed). A hook that raises is logged and reported as a
        warning; the others still run."""
        self._hooks.append((name, hook))

    def on_failure(self, hook: Callable[[], None]) -> None:
        """Run *hook* when a reload fails because the file does not load (for
        what can be done without the file: a renewed certificate)."""
        self._failure_hooks.append(hook)

    def before_write(self) -> bool:
        """Called before this process saves config.toml: does the file hold
        changes that were made outside and are not applied yet? What this
        process wrote itself is not "outside": a save the loader refused and
        the save that corrects it are both the portal's own."""
        if not self.path:
            return False
        if self.outside_pending:
            return True         # they wait until somebody applies them, however many saves follow
        current = _digest(self.path)
        return current != self._applied_digest and current != self._written_digest

    def after_write(self, had_outside_changes: object = None) -> ReloadResult | None:
        """Called after this process saved config.toml. What it saved is
        applied at once - unless the file already held changes made by hand:
        those were not asked to be applied, so everything waits for "Apply
        now" / a reload and the portal keeps saying so."""
        if self.path:
            self._written_digest = _digest(self.path)
        if had_outside_changes:
            self.outside_pending = True
            return None
        return self.apply(source="save")

    def add_pending_check(self, check: Callable[[], list[Change]]) -> None:
        """What waits for a restart for a reason no single setting shows
        (the first token on a server that started without authentication)."""
        self._pending_checks.append(check)

    # -- state the portal reads -----------------------------------------

    def running(self, key: str) -> Any:
        """The value the server started with for a setting that needs a restart."""
        section, _, name = key.rpartition(".")
        if key in self._boot_admin:
            return self._boot_admin[key]
        return getattr(self._boot[section], name)

    def file_changed(self) -> bool:
        """config.toml differs from what was last applied (edited outside the portal)."""
        return bool(self.path) and _digest(self.path) != self._applied_digest

    def file_broken(self) -> str:
        """Why the file on disk does not load, when the last apply of this very file failed."""
        if self._failed_digest and self.path and _digest(self.path) == self._failed_digest:
            return self.last_error
        return ""

    def took_over(self, result: ReloadResult, key: str, *, complete: bool, value: Any = None,
                  note: str = "") -> None:
        """A hook reports what it did with a MIXED setting that differs from
        what the server started with. *complete*: nothing is left for a
        restart, the change moves to ``applied`` and *value* becomes the
        baseline. Otherwise it stays waiting, with *note* as the reason."""
        waiting = [c for c in result.pending if c.key == key]
        if not complete:
            for change in waiting:
                change.partial = True
                if note:
                    change.why = note
            return
        section, _, name = key.rpartition(".")
        object.__setattr__(self._boot[section], name, value)
        for change in waiting:
            result.pending.remove(change)
            result.applied.append(Change(change.key, change.label, change.old, change.new))

    def mark_applied(self) -> None:
        """The process has already taken what was just written to the file."""
        if self.path:
            self._applied_digest = _digest(self.path)

    # -- the reload -------------------------------------------------------

    def apply(self, source: str = "", user: str = "") -> ReloadResult:
        if not self.path:
            return ReloadResult(ok=False, source=source, user=user, error="no config file")
        with self._lock:
            result = self._apply(source, user)
            for _attempt in range(2):
                if result.ok:
                    break
                # An editor, or a bind mount, that was still writing when the
                # signal came: a file that changed since it was read is read
                # once more before the failure is reported.
                seen = self._failed_digest
                time.sleep(0.3)
                if _digest(self.path) == seen:
                    break
                result = self._apply(source, user)
            self.last = result
            if not result.ok:
                for hook in self._failure_hooks:
                    try:
                        hook()
                    except Exception:  # noqa: BLE001
                        logger.exception("Configuration reload: a failure hook failed")
            if result.ok:
                self.outside_pending = False
                self.pending = result.pending
                self.last_error = ""
                self._failed_digest = ""
                if result.applied or result.pending or result.kept or result.warnings or result.ignored:
                    logger.info("Configuration reload (%s%s): %s", source or "request",
                                f", {user}" if user else "", result.summary())
                else:
                    logger.info("Configuration reload (%s): nothing changed", source or "request")
            else:
                self.last_error = result.error
                logger.error("Configuration reload (%s) failed: %s. The running configuration "
                             "is unchanged.", source or "request", result.error)
            return result

    def _apply(self, source: str, user: str) -> ReloadResult:
        from zabbix_mcp.config import ConfigError, load_config
        digest = _digest(self.path)
        # What a start would refuse, a reload refuses too: the loader's own
        # checks and the ones around it (TLS files that are not a certificate
        # and its key, a portal port equal to the MCP port, ...).
        try:
            from zabbix_mcp.admin.config_writer import config_problem
            problem = config_problem(Path(self.path).read_text(encoding="utf-8"))
        except OSError as e:
            problem = f"config.toml cannot be read: {e}"
        except Exception:  # noqa: BLE001 - the check itself failing must not block; the loader decides
            logger.debug("Configuration check before the reload failed", exc_info=True)
            problem = None
        if problem:
            self._failed_digest = digest
            return ReloadResult(ok=False, source=source, user=user, error=problem)
        try:
            new = load_config(self.path)
        except ConfigError as e:
            self._failed_digest = digest
            return ReloadResult(ok=False, source=source, user=user, error=str(e))
        except Exception as e:  # noqa: BLE001 - whatever the loader trips over, nothing is applied
            self._failed_digest = digest
            return ReloadResult(ok=False, source=source, user=user, error=f"{type(e).__name__}: {e}")
        raw = _raw(self.path)
        result = ReloadResult(ok=True, source=source, user=user)
        changed: set[str] = set()

        pairs = [
            ("server", self.config.server, new.server),
            ("reporting", self.config.reporting, new.reporting),
            ("reporting.email", self.config.reporting.email, new.reporting.email),
            ("charts", self.config.charts, new.charts),
            ("telemetry", self.config.telemetry, new.telemetry),
            ("admin.ai", self.config.admin_ai, new.admin_ai),
            ("oauth", self.config.oauth, new.oauth),
            ("limits", self.config.limits, new.limits),
        ]
        for section, running, fresh in pairs:
            boot = self._boot[section]
            for f in dataclasses.fields(running):
                if dataclasses.is_dataclass(getattr(running, f.name)):
                    continue        # reporting.email is a pair of its own
                key = f"{section}.{f.name}"
                mode, label, why = SETTINGS[key]
                value = getattr(fresh, f.name)
                if key in self.overridden:
                    if value != getattr(boot, f.name):
                        result.ignored.append(Change(key, f"{label} ({self.overridden[key]})"))
                    continue
                if mode == LIVE:
                    old = getattr(running, f.name)
                    if old != value:
                        object.__setattr__(running, f.name, value)   # the dataclasses are frozen
                        changed.add(key)
                        result.applied.append(Change(key, label, _show(key, old), _show(key, value)))
                elif getattr(boot, f.name) != value:
                    result.pending.append(Change(
                        key, label, _show(key, getattr(boot, f.name)), _show(key, value), why))

        # [limits]: the constants take the new values here, not in a hook, so
        # that a portal that runs without the server's hooks applies them too.
        # Only what changed is set: every other constant keeps what it has.
        changed_limits = {key.split(".", 1)[1] for key in changed if key.startswith("limits.")}
        if changed_limits:
            _limits.apply({name: getattr(self.config.limits, name) for name in changed_limits})

        # [admin]: the port and the switch wait, the rest is read from the file
        admin_now = _admin_values(raw)
        for key, value in admin_now.items():
            mode, label, why = SETTINGS[key]
            if mode == LIVE:
                if self._live_admin.get(key) != value:
                    changed.add(key)
                    result.applied.append(Change(key, label, _show(key, self._live_admin.get(key)), _show(key, value)))
            elif self._boot_admin[key] != value:
                result.pending.append(Change(key, label, _show(key, self._boot_admin[key]), _show(key, value), why))
        self._live_admin = admin_now

        servers = self._apply_zabbix_servers(new, raw, result)

        # sections the process reads from the file or reloads as a whole
        import copy
        for name, label in LIVE_SECTIONS.items():
            if name == "zabbix":
                continue
            now = _dig(raw, name)
            if now != self._sections.get(name):
                self._sections[name] = copy.deepcopy(now)
                changed.add(name)
                result.applied.append(Change(name, label))

        # what a hook could not take over last time is offered again: the value is
        # already in the running configuration, so it would never show as changed
        changed |= self._retry
        for kind, names in self._retry_servers.items():
            servers[kind] = list(dict.fromkeys(servers.get(kind, []) + [
                n for n in names if (n in self.config.zabbix_servers) == (kind != "removed")]))
        failed = False
        info = {"changed": changed, "servers": servers, "raw": raw, "new": new}
        for name, hook in self._hooks:
            try:
                hook(result, info)
            except Exception as e:  # noqa: BLE001 - one part failing must not stop the others
                logger.exception("Configuration reload: %s could not take the change over", name)
                failed = True
                result.warnings.append(f"{name} could not take the change over ({type(e).__name__}: {e}); "
                                       "the next reload tries again, a restart applies it.")
        self._retry = set(changed) if failed else set()
        self._retry_servers = {k: list(v) for k, v in servers.items()} if failed else {}
        for check in self._pending_checks:
            try:
                result.pending.extend(check())
            except Exception:  # noqa: BLE001
                logger.exception("Configuration reload: a restart check failed")
        self._applied_digest = digest
        return result

    def _apply_zabbix_servers(self, new: Any, raw: dict, result: ReloadResult) -> dict[str, list[str]]:
        """Replace the server table in one step; a section that stopped
        validating keeps the definition it runs with."""
        running = self.config.zabbix_servers
        skipped = dict(new.skipped_zabbix_servers or {})
        table: dict[str, Any] = {}
        order = list((raw.get("zabbix") or {}).keys()) if isinstance(raw.get("zabbix"), dict) else []
        for name in order + [n for n in new.zabbix_servers if n not in order]:
            if name in new.zabbix_servers:
                table[name] = new.zabbix_servers[name]
            elif name in skipped and name in running:
                table[name] = running[name]
                result.kept.append((name, skipped[name]))
        added = [n for n in table if n not in running]
        removed = [n for n in running if n not in table]
        altered = [n for n in table if n in running and table[n] != running[n]]
        if added or removed or altered or list(table) != list(running):
            object.__setattr__(self.config, "zabbix_servers", table)
        object.__setattr__(self.config, "skipped_zabbix_servers", skipped)
        for name in added:
            result.applied.append(Change(f"zabbix.{name}", f"Zabbix server '{name}' added"))
        for name in removed:
            result.applied.append(Change(f"zabbix.{name}", f"Zabbix server '{name}' removed"))
        for name in altered:
            result.applied.append(Change(f"zabbix.{name}", f"Zabbix server '{name}' changed"))
        return {"added": added, "removed": removed, "changed": altered}
