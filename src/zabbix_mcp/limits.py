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

"""The limits an operator can change: ``[limits]`` in config.toml.

The server bounds what one request, one caller or one report may take
(memory, time, places in a queue). Each bound is a module-level constant
next to the code it protects, read when it is used. This module is the one
list of those that are options: the name in ``[limits]``, the constant it
sets, the default, the unit a person types and the range that is accepted.
The loader (``config.py``), the reload (``reload.py``), the Settings page of
the admin portal, ``config.example.toml`` and the documentation all go by
this list, so an option added here is known everywhere.

The defaults are the values of the constants themselves. A test checks
that for every entry, so the list cannot drift from the code.

The modules are imported when a value is set, not when this one is loaded:
``config.py`` imports this module, and most of the modules named here
import ``config.py``.
"""

from __future__ import annotations

import dataclasses
import difflib
import importlib
import logging
from dataclasses import dataclass
from typing import Any, Mapping

logger = logging.getLogger(__name__)

MIB = 1024 * 1024
DAY = 86400


@dataclass(frozen=True)
class Limit:
    """One option of ``[limits]``."""

    name: str           # the key in [limits]
    module: str         # the module that holds the constant
    attribute: str      # the constant
    default: int        # in ``unit``
    unit: str           # what a person types: "MiB", "seconds", "days" or what is counted
    factor: int         # option value * factor = value of the constant
    minimum: int
    maximum: int
    group: str          # heading in the portal and in the documentation
    label: str          # name of the field in the portal
    help: str           # one sentence: what it bounds and what happens at the bound
    #: the constant is only read when something is built at start: a change waits for a restart
    restart: bool = False
    restart_why: str = ""

    def constant(self, value: int) -> int:
        """*value* of the option as the constant holds it."""
        return value * self.factor

    def range_text(self) -> str:
        return f"{self.minimum} to {self.maximum}"


ZABBIX = "Zabbix Answers"
REPORTS = "Reports"
EDITOR = "Template Editor"
OAUTH = "OAuth"
SIGN_IN = "Sign-In"
ENDPOINT = "MCP Endpoint"

#: The order is the order of the Settings page, the example file and the documentation.
LIMITS: tuple[Limit, ...] = (
    # -- answers of Zabbix ---------------------------------------------------
    Limit("zabbix_reply_max_mib", "zabbix_mcp.client", "ZABBIX_REPLY_MAX_BYTES",
          1024, "MiB", MIB, 1, 65536, ZABBIX, "Zabbix API Answer Size",
          "Largest answer of the Zabbix API that is read; a larger one is given up and the caller is "
          "asked to narrow the call."),
    Limit("graph_image_max_mib", "zabbix_mcp.api.extensions", "GRAPH_REPLY_MAX_BYTES",
          32, "MiB", MIB, 1, 4096, ZABBIX, "Graph Image Size",
          "Largest graph image read from the Zabbix frontend by graph_render."),
    # -- reports ---------------------------------------------------------------
    Limit("report_max_hosts", "zabbix_mcp.reporting.data_fetcher", "MAX_REPORT_HOSTS",
          20000, "hosts", 1, 1, 1_000_000, REPORTS, "Hosts in One Report",
          "Most hosts one report covers; a larger host group is refused before any data is read."),
    Limit("report_max_period_days", "zabbix_mcp.reporting.data_fetcher", "MAX_REPORT_PERIOD_S",
          3660, "days", DAY, 1, 36600, REPORTS, "Period of One Report",
          "Longest period one report may cover."),
    Limit("report_fetch_deadline_seconds", "zabbix_mcp.reporting.data_fetcher", "REPORT_FETCH_DEADLINE_S",
          3600, "seconds", 1, 60, 86400, REPORTS, "Report Data Deadline",
          "Time reading the data of one report from Zabbix may take before the report is given up."),
    Limit("report_render_deadline_seconds", "zabbix_mcp.reporting.engine", "RENDER_DEADLINE_S",
          1800, "seconds", 1, 30, 86400, REPORTS, "Report Render Deadline",
          "Time rendering one report (HTML and PDF) may take before it is stopped."),
    Limit("report_html_max_mib", "zabbix_mcp.reporting.engine", "MAX_HTML_CHARS",
          128, "MiB", MIB, 1, 4096, REPORTS, "Report HTML Size",
          "Largest HTML of one report that is handed to the PDF step."),
    Limit("report_pdf_max_mib", "zabbix_mcp.reporting", "MAX_PDF_BYTES",
          128, "MiB", MIB, 1, 4096, REPORTS, "Report PDF Size",
          "Largest PDF one report may be, when it is rendered and when it is stored for download."),
    Limit("report_render_memory_mib", "zabbix_mcp.reporting.engine", "RENDER_PROCESS_MEMORY_BYTES",
          8192, "MiB", MIB, 1024, 1_048_576, REPORTS, "Report Render Memory",
          "Address space of the process that renders a report (enforced on Linux)."),
    Limit("report_concurrent_renders", "zabbix_mcp.reporting.engine", "RENDER_SLOTS",
          16, "reports", 1, 1, 256, REPORTS, "Reports Generated at Once",
          "Reports generated at the same time, from the reading of their data to the PDF; further "
          "ones wait for a place."),
    Limit("report_render_wait_seconds", "zabbix_mcp.reporting.engine", "RENDER_SLOT_WAIT_S",
          300, "seconds", 1, 1, 86400, REPORTS, "Wait for a Report Place",
          "Time a report waits for a place before the caller is told to try again."),
    Limit("report_concurrent_per_caller", "zabbix_mcp.reporting.engine", "RENDER_SLOTS_PER_CALLER",
          8, "reports", 1, 1, 256, REPORTS, "Reports Generated at Once, One Caller",
          "Reports of one caller generated at the same time; further ones of that caller wait for "
          "a place."),
    Limit("report_max_rows", "zabbix_mcp.reporting.data_fetcher", "MAX_REPORT_ROWS",
          200000, "rows", 1, 1, 100_000_000, REPORTS, "Rows in One Report",
          "Most table rows one report holds (a network report has one for every interface of every "
          "host); a larger one is given up while its data is read."),
    # -- template editor of the portal ------------------------------------------
    Limit("template_render_deadline_seconds", "zabbix_mcp.admin.template_render", "RENDER_DEADLINE_SECONDS",
          30, "seconds", 1, 5, 3600, EDITOR, "Template Render Deadline",
          "Time one render of a report template in the portal (preview, check before save) may take."),
    Limit("template_render_memory_mib", "zabbix_mcp.admin.template_render", "RENDER_MEMORY_BYTES",
          1024, "MiB", MIB, 512, 1_048_576, EDITOR, "Template Render Memory",
          "Address space of the process that renders a template in the portal (enforced on Linux)."),
    Limit("template_concurrent_renders", "zabbix_mcp.admin.template_render", "MAX_CONCURRENT_RENDERS",
          4, "renders", 1, 1, 256, EDITOR, "Templates Rendered at Once",
          "Template renders of the portal at the same time, all users together; further ones wait."),
    Limit("ai_reply_max_mib", "zabbix_mcp.admin.ai_template", "MAX_REPLY_BYTES",
          32, "MiB", MIB, 1, 1024, EDITOR, "AI Reply Size",
          "Largest reply of the AI provider that is read when a template is generated."),
    Limit("ai_concurrent_generations", "zabbix_mcp.admin.views.templates", "MAX_GENERATIONS",
          16, "generations", 1, 1, 256, EDITOR, "AI Generations at Once",
          "Templates generated with AI at the same time, all users together."),
    Limit("ai_concurrent_generations_per_user", "zabbix_mcp.admin.views.templates", "MAX_GENERATIONS_PER_USER",
          4, "generations", 1, 1, 256, EDITOR, "AI Generations at Once, One User",
          "Templates one portal user generates with AI at the same time."),
    # -- OAuth -------------------------------------------------------------------
    Limit("oauth_pending_signins_per_client", "zabbix_mcp.oauth_provider", "_MAX_PENDING_PER_CLIENT",
          5000, "sign-ins", 1, 10, 1_000_000, OAUTH, "Sign-Ins in Progress, One Client",
          "Sign-ins of one OAuth client that are in progress at the same time; past it the oldest "
          "one expires (it is also bounded by the number for all clients)."),
    Limit("oauth_pending_signins_total", "zabbix_mcp.oauth_provider", "_MAX_LIVE_CODES",
          10000, "sign-ins", 1, 10, 1_000_000, OAUTH, "Sign-Ins in Progress, All Clients",
          "Sign-ins in progress and authorization codes not yet exchanged, all clients together."),
    Limit("oauth_max_clients", "zabbix_mcp.oauth_provider", "_MAX_DYNAMIC_CLIENTS",
          200, "clients", 1, 1, 100_000, OAUTH, "Registered Clients",
          "Most OAuth clients that can be registered; past it a new registration is refused until "
          "unused clients are removed."),
    Limit("oauth_registrations_per_address_per_hour", "zabbix_mcp.oauth_provider", "_MAX_REGISTRATIONS_PER_SOURCE",
          200, "registrations", 1, 1, 100_000, OAUTH, "Registrations per Address and Hour",
          "Client registrations accepted from one address within an hour."),
    Limit("oauth_token_pairs_per_user", "zabbix_mcp.oauth_provider", "_MAX_PAIRS_PER_SUBJECT",
          20000, "token pairs", 1, 10, 10_000_000, OAUTH, "Token Pairs of One Portal User",
          "Access and refresh token pairs one portal user holds; past it that user's oldest client "
          "signs in again."),
    Limit("oauth_access_tokens_total", "zabbix_mcp.oauth_provider", "_MAX_LIVE_ACCESS_TOKENS",
          50000, "tokens", 1, 100, 10_000_000, OAUTH, "Access Tokens, All Users",
          "OAuth access tokens kept for all users together."),
    Limit("oauth_refresh_tokens_total", "zabbix_mcp.oauth_provider", "_MAX_LIVE_REFRESH_TOKENS",
          50000, "tokens", 1, 100, 10_000_000, OAUTH, "Refresh Tokens, All Users",
          "OAuth refresh tokens kept for all users together."),
    Limit("oauth_password_check_threads", "zabbix_mcp.oauth_login", "_VERIFY_THREADS",
          2, "threads", 1, 1, 64, OAUTH, "Password Checks at Once",
          "Passwords checked at the same time at an OAuth sign-in; each check takes about 128 MB "
          "of memory while it runs."),
    Limit("oauth_password_checks_waiting", "zabbix_mcp.oauth_login", "_MAX_VERIFY_WAITING",
          500, "sign-ins", 1, 1, 100_000, OAUTH, "Password Checks Waiting",
          "OAuth sign-ins that may wait for a password check; past it a sign-in is answered 503 "
          "and asked to try again."),
    # -- sign-in -------------------------------------------------------------------
    Limit("login_failures_per_account", "zabbix_mcp.admin.auth", "MAX_ACCOUNT_ATTEMPTS",
          500, "failed sign-ins", 1, 5, 1_000_000, SIGN_IN, "Failed Sign-Ins of One Account",
          "Failed sign-ins against one account from all addresses within 5 minutes before further "
          "attempts on it are refused."),
    Limit("audit_rows_before_login_per_address_per_hour", "zabbix_mcp.admin.audit_writer",
          "BEFORE_LOGIN_ROWS_PER_SOURCE",
          300, "rows", 1, 1, 1_000_000, SIGN_IN, "Audit Rows Before a Login, One Address",
          "Audit rows written within an hour for failed sign-ins and client registrations from one "
          "address; further ones are counted, not written."),
    Limit("audit_rows_before_login_per_hour", "zabbix_mcp.admin.audit_writer", "BEFORE_LOGIN_ROWS_TOTAL",
          3000, "rows", 1, 1, 10_000_000, SIGN_IN, "Audit Rows Before a Login, All Addresses",
          "Audit rows written within an hour for failed sign-ins and client registrations from all "
          "addresses together, so that they cannot push the rows of signed-in actions out of the log."),
    # -- MCP endpoint ----------------------------------------------------------------
    Limit("bearer_failures_per_address_per_minute", "zabbix_mcp.server", "_BEARER_FAILURES_MAX",
          600, "requests", 1, 10, 1_000_000, ENDPOINT, "Refused Tokens per Address and Minute",
          "Requests with a bearer token that is not accepted, from one address within a minute, "
          "before that address is answered 429."),
    Limit("prepared_writes_per_caller", "zabbix_mcp.server", "_PENDING_ACTIONS_PER_CALLER",
          100, "prepared writes", 1, 1, 100_000, ENDPOINT, "Prepared Writes of One Caller",
          "Writes one caller has prepared with action_prepare and not yet confirmed."),
    Limit("prepared_writes_total", "zabbix_mcp.server", "_PENDING_ACTIONS_TOTAL",
          1000, "prepared writes", 1, 1, 1_000_000, ENDPOINT, "Prepared Writes, All Callers",
          "Prepared writes waiting for action_confirm, all callers together."),
    Limit("tasks_per_caller", "zabbix_mcp.task_store", "MAX_TASKS_PER_CALLER",
          50, "tasks", 1, 1, 100_000, ENDPOINT, "Running Tasks of One Caller",
          "Background tasks (for example report_generate run as a task) one caller holds; it is "
          "also bounded by the number for all callers."),
    Limit("tasks_total", "zabbix_mcp.task_store", "MAX_LIVE_TASKS",
          100, "tasks", 1, 1, 100_000, ENDPOINT, "Tasks, All Callers",
          "Background tasks the server holds for all callers together."),
    Limit("source_file_max_mib", "zabbix_mcp.server", "_SOURCE_FILE_MAX_BYTES",
          64, "MiB", MIB, 1, 4096, ENDPOINT, "Import File Size",
          "Largest file read for source_file of a configuration import."),
    Limit("refused_call_audit_rows_per_minute", "zabbix_mcp.server", "_AUDIT_REFUSED_PER_MINUTE",
          60, "rows", 1, 1, 100_000, ENDPOINT, "Audit Rows for Refused Calls",
          "Audit rows written per minute for calls of one caller that were refused before they "
          "reached Zabbix; further ones are counted, not written."),
    Limit("sessions_per_caller", "zabbix_mcp.server", "_SESSIONS_PER_CALLER",
          5000, "sessions", 1, 1, 1_000_000, ENDPOINT, "Open MCP Sessions of One Caller",
          "MCP sessions one caller (a token, a portal user signed in with OAuth, or an address on an "
          "endpoint without authentication) holds open at the same time; a further one is answered 429 "
          "until one is closed or expires. All callers together are bounded at 10000."),
)

BY_NAME: dict[str, Limit] = {entry.name: entry for entry in LIMITS}
GROUPS: tuple[str, ...] = tuple(dict.fromkeys(entry.group for entry in LIMITS))

#: The values of ``[limits]`` as the running configuration holds them: one
#: field per option, with its default. Built from the list above, so the
#: reload treats a limit like every other setting.
LimitsConfig = dataclasses.make_dataclass(
    "LimitsConfig",
    [(entry.name, int, dataclasses.field(default=entry.default)) for entry in LIMITS],
    frozen=True,
)
LimitsConfig.__doc__ = "The [limits] section: every option of zabbix_mcp.limits.LIMITS, in the option's unit."
LimitsConfig.__module__ = __name__


def defaults() -> dict[str, int]:
    return {entry.name: entry.default for entry in LIMITS}


def validate(raw: Mapping[str, Any]) -> tuple[dict[str, int], list[str]]:
    """Check what ``[limits]`` holds.

    Returns the values that are valid (only the keys that were given) and one
    sentence for each that is not: a key this server does not know, a value
    that is not a whole number, a value outside the range of its option.
    """
    clean: dict[str, int] = {}
    problems: list[str] = []
    for key, value in raw.items():
        entry = BY_NAME.get(str(key))
        if entry is None:
            near = difflib.get_close_matches(str(key), BY_NAME, n=1)
            hint = f" Did you mean {near[0]}?" if near else ""
            problems.append(f"'[limits].{str(key)[:80]}' is not a limit of this server.{hint} "
                            "The options are listed in config.example.toml.")
            continue
        where = f"'[limits].{entry.name}'"
        allowed = f"a whole number from {entry.range_text()} ({entry.unit})"
        # true and false are numbers to Python; 2.0 and "2" are not what the file should say
        if isinstance(value, bool) or not isinstance(value, int):
            problems.append(f"{where} must be {allowed}, got {str(value)[:40]!r}")
        elif not entry.minimum <= value <= entry.maximum:
            problems.append(f"{where} must be {allowed}, got {value}")
        else:
            clean[entry.name] = value
    return clean, problems


def apply(values: Mapping[str, int]) -> None:
    """Set the constants of the options in *values* (option name -> value in
    the option's unit). Options that are not named keep what they have."""
    for name, value in values.items():
        entry = BY_NAME[name]
        setattr(importlib.import_module(entry.module), entry.attribute, entry.constant(int(value)))


def apply_config(section: Any, *, only_changed_from_default: bool = True) -> None:
    """Set the constants from a :class:`LimitsConfig`.

    At start only what differs from the default is set: a default is the
    value the constant already has, and leaving it alone keeps a module that
    is never used (the report engine on a server without reports) unloaded.
    """
    values = {entry.name: getattr(section, entry.name) for entry in LIMITS}
    if only_changed_from_default:
        values = {name: value for name, value in values.items() if value != BY_NAME[name].default}
    if values:
        apply(values)
        logger.info("Limits set from [limits]: %s",
                    ", ".join(f"{name} = {value}" for name, value in values.items()))


def current() -> dict[str, int]:
    """What the constants hold now, in the unit of each option."""
    return {entry.name: getattr(importlib.import_module(entry.module), entry.attribute) // entry.factor
            for entry in LIMITS}
