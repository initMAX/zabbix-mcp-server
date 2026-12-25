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

"""Render a report template of the portal within bounds.

The preview and the check before a save render text an operator typed or an AI
endpoint returned. Jinja's sandbox keeps such a template away from the
interpreter, but not from the CPU and the memory: nested loops, ``'a' * 10**10``
or ``9**9**9`` ran in the server's own process, in a thread nothing can stop,
and the last two while the template was still being compiled.

Here the template is rendered in a process of its own (``_render_child.py``)
that is killed at a deadline and carries limits on its memory, its CPU time
and its output. The limits are far above what a report template needs; they
are there for megabytes and endless loops.
"""

from __future__ import annotations

import json
import logging
import pickle
import subprocess
import sys
import tempfile
import contextvars
import threading
from pathlib import Path

logger = logging.getLogger("zabbix_mcp.admin")

#: Characters of one template. The portal takes a request body of 8 MiB on the
#: template pages, so nothing that could be saved before is refused; the built-in
#: templates are a few kilobytes.
MAX_TEMPLATE_CHARS = 8 * 1024 * 1024
#: Seconds one render may take, the start of its process included. A template
#: renders in well under a second.
RENDER_DEADLINE_SECONDS = 30
#: Address space of the rendering process. A render of a built-in template
#: stays below 100 MiB.
RENDER_MEMORY_BYTES = 1024 * 1024 * 1024
#: Characters of the rendered page; a preview is tens of kilobytes.
MAX_OUTPUT_CHARS = 32 * 1024 * 1024
#: Renders at the same time, for all users together; one more waits its turn.
MAX_CONCURRENT_RENDERS = 4
#: Seconds a render waits for its turn before it is refused.
RENDER_QUEUE_SECONDS = 10

_CHILD = Path(__file__).resolve().parent / "_render_child.py"
# The renders that are running. A counter and not a semaphore: the two numbers
# above are read each time, so a changed value holds for the next render.
_running = 0
_turn = threading.Condition()

#: Who a render is for (the portal user), set by the page that asks for it;
#: asyncio.to_thread hands it on to the thread the render runs in. One user
#: gets half of the places at most, running and waiting together: with all of
#: them, one account that previewed a template that never finishes, again and
#: again, kept every other user's preview and save waiting.
RENDER_OWNER: contextvars.ContextVar[str | None] = contextvars.ContextVar("zmcp_template_render_owner", default=None)
_of_owner: dict[str, int] = {}


def _owner_share() -> int:
    return max(1, int(MAX_CONCURRENT_RENDERS) // 2)


class TemplateRenderError(Exception):
    """The template did not render. ``kind`` says why: ``syntax``, ``undefined``,
    ``security`` and ``other`` are the template's own errors (``error_type`` is
    the name of the exception it raised); ``size``, ``timeout``, ``memory``,
    ``output``, ``busy`` and ``unavailable`` are the bounds of this module."""

    def __init__(self, kind: str, message: str, error_type: str = "", lineno: int | None = None) -> None:
        super().__init__(message)
        self.kind = kind
        self.message = message
        self.error_type = error_type or "TemplateRenderError"
        self.lineno = lineno


def too_large(html: str) -> str | None:
    """The sentence for a template that is longer than any the portal renders, else None."""
    if len(html) > MAX_TEMPLATE_CHARS:
        return (f"The template is too large ({len(html)} characters; the limit is {MAX_TEMPLATE_CHARS}). "
                "Shorten it, for example by embedding smaller images.")
    return None


def render_bounded(html: str, context: dict, templates_dir: str | Path, want_output: bool = True) -> str:
    """*html* rendered with *context* in the sandbox, in a process of its own.

    Returns the rendered page ("" without *want_output*: the check before a
    save only asks whether it renders). Raises :class:`TemplateRenderError`.
    """
    problem = too_large(html)
    if problem:
        raise TemplateRenderError("size", problem)
    global _running
    owner = RENDER_OWNER.get()
    with _turn:
        if owner is not None:
            if _of_owner.get(owner, 0) >= _owner_share():
                raise TemplateRenderError(
                    "busy", "Your earlier previews are still rendering. Wait until they are done, then try again.")
            _of_owner[owner] = _of_owner.get(owner, 0) + 1
    try:
        with _turn:
            if not _turn.wait_for(lambda: _running < MAX_CONCURRENT_RENDERS, timeout=RENDER_QUEUE_SECONDS):
                raise TemplateRenderError(
                    "busy", "The server is rendering other templates right now. Try again in a moment.")
            _running += 1
        try:
            return _run_child(html, context, str(templates_dir), want_output)
        finally:
            with _turn:
                _running -= 1
                _turn.notify()
    finally:
        if owner is not None:
            with _turn:
                left = _of_owner.get(owner, 0) - 1
                if left > 0:
                    _of_owner[owner] = left
                else:
                    _of_owner.pop(owner, None)


def _run_child(html: str, context: dict, templates_dir: str, want_output: bool) -> str:
    # four bytes a character at most, the JSON escapes of a page of nothing but
    # control characters, and room for the envelope
    file_bytes = MAX_OUTPUT_CHARS * 6 + 1024 * 1024
    job = pickle.dumps({
        "html": html,
        "context": context,
        "templates_dir": templates_dir,
        "want_output": want_output,
        "max_output_chars": MAX_OUTPUT_CHARS,
        "memory_bytes": RENDER_MEMORY_BYTES,
        "cpu_seconds": RENDER_DEADLINE_SECONDS + 5,
        "file_bytes": file_bytes,
        "sys_path": [entry for entry in sys.path if entry],
    })
    if not sys.executable:
        raise TemplateRenderError("unavailable", "The template was not rendered: this server cannot start "
                                                 "the process that renders it (no Python executable is known).")
    # The answer goes to a file, not a pipe: its size is then limited by the
    # system (RLIMIT_FSIZE in the child), whatever the child does.
    with tempfile.TemporaryFile() as answer:
        try:
            # -I: neither the environment nor the working directory decides what is imported
            process = subprocess.Popen(
                [sys.executable, "-I", str(_CHILD)],
                stdin=subprocess.PIPE, stdout=answer, stderr=subprocess.DEVNULL, close_fds=True)
        except OSError as exc:
            logger.error("The process that renders templates could not be started: %s", exc)
            raise TemplateRenderError(
                "unavailable",
                f"The template was not rendered: the process that renders it could not be started ({exc}).") from exc
        try:
            process.communicate(job, timeout=RENDER_DEADLINE_SECONDS)
        except subprocess.TimeoutExpired:
            process.kill()
            process.communicate()
            raise TemplateRenderError(
                "timeout",
                f"The template did not finish rendering within {RENDER_DEADLINE_SECONDS} seconds and was stopped. "
                "Look for a loop that runs very long.") from None
        except BaseException:
            process.kill()
            process.communicate()
            raise
        answer.seek(0)
        raw = answer.read(file_bytes + 1)
    try:
        result = json.loads(raw)
        if not isinstance(result, dict):
            raise ValueError("not an object")
    except ValueError:
        # no answer: the process was ended by one of its limits (memory, CPU time, output)
        logger.warning("Template render ended without an answer (exit status %s)", process.returncode)
        raise TemplateRenderError(
            "memory",
            "The template was stopped while rendering: it needs more memory, CPU time or output than a report "
            "may use. Look for a very large repetition or a loop that runs very long.") from None
    if result.get("ok"):
        return str(result.get("html", ""))
    kind = str(result.get("kind", "other"))
    message = str(result.get("message", ""))
    if kind == "memory":
        message = ("The template needs more memory than a report may use "
                   f"({RENDER_MEMORY_BYTES // (1024 * 1024)} MiB). Look for a very large repetition.")
    elif kind == "output":
        message = (f"The rendered page is larger than {MAX_OUTPUT_CHARS} characters. "
                   "Look for a loop that repeats its content very often.")
    lineno = result.get("lineno")
    raise TemplateRenderError(kind, message, str(result.get("type", "")),
                              lineno if isinstance(lineno, int) else None)
