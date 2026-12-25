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

"""PDF reporting engine for Zabbix MCP Server."""

import contextvars
import threading


class ReportLimitError(ValueError):
    """A report was given up at one of the bounds of the reporting code (the
    hosts or the period it covers, the time it takes, the size of what it
    renders). The text is for the caller of the tool: it names the bound and
    what to ask for instead, and nothing of the data."""


#: The largest PDF a report may come to, in bytes. A report is tables of
#: text: the ones this server makes are a few hundred kB to a few MB.
MAX_PDF_BYTES = 128 * 1024 * 1024

#: Set by the place a report is generated in (``engine.report_place``) when
#: the call that asked for the report is over before the report is: the
#: thread that reads the data looks at it before every call to Zabbix.
report_given_up: contextvars.ContextVar["threading.Event | None"] = contextvars.ContextVar(
    "report_given_up", default=None)
