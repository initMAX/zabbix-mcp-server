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

"""The process that renders one report template for the portal.

Started by :mod:`zabbix_mcp.admin.template_render` as a script, never imported
by the server. It reads one job from standard input, renders the template in
Jinja's sandbox and writes one JSON object to standard output. The template is
somebody's text: a loop without end or a string of gigabytes ends this
process (by its own limits, or killed by the parent at the deadline) and not
the server.
"""

import json
import pickle
import sys


class _OutputTooLarge(Exception):
    pass


def _apply_limits(job: dict) -> None:
    """Memory, CPU time and output size of this process, where the platform has them."""
    try:
        import resource
    except ImportError:          # no such limits on this platform: the parent's deadline still holds
        return
    for name, value in (("RLIMIT_AS", job.get("memory_bytes")),
                        ("RLIMIT_CPU", job.get("cpu_seconds")),
                        ("RLIMIT_FSIZE", job.get("file_bytes")),
                        ("RLIMIT_CORE", 0)):
        limit = getattr(resource, name, None)
        if limit is None or value is None:
            continue
        try:
            _soft, hard = resource.getrlimit(limit)
            if hard != resource.RLIM_INFINITY:
                value = min(value, hard)
            resource.setrlimit(limit, (value, hard))
        except (ValueError, OSError):
            pass  # a limit this platform does not take (address space on macOS): the others still hold


def _render(job: dict) -> dict:
    import jinja2
    import jinja2.sandbox

    env = jinja2.sandbox.SandboxedEnvironment(
        loader=jinja2.FileSystemLoader(job["templates_dir"]),
        autoescape=True,
    )
    max_output = int(job["max_output_chars"])
    try:
        template = env.from_string(job["html"])
        pieces: list = []
        size = 0
        for piece in template.generate(**job["context"]):
            size += len(piece)
            if size > max_output:
                raise _OutputTooLarge()
            pieces.append(piece)
    except jinja2.TemplateSyntaxError as exc:
        return {"ok": False, "kind": "syntax", "type": exc.__class__.__name__,
                "lineno": exc.lineno, "message": str(exc.message or "")[:2000], "text": str(exc)[:2000]}
    except jinja2.UndefinedError as exc:
        return {"ok": False, "kind": "undefined", "type": exc.__class__.__name__, "message": str(exc)[:2000]}
    except jinja2.exceptions.SecurityError as exc:
        return {"ok": False, "kind": "security", "type": exc.__class__.__name__, "message": str(exc)[:2000]}
    except _OutputTooLarge:
        return {"ok": False, "kind": "output", "type": "OutputTooLarge", "message": ""}
    except MemoryError:
        return {"ok": False, "kind": "memory", "type": "MemoryError", "message": ""}
    except RecursionError as exc:
        return {"ok": False, "kind": "other", "type": "RecursionError", "message": str(exc)[:2000]}
    except Exception as exc:  # noqa: BLE001 - whatever the template raised is the answer
        return {"ok": False, "kind": "other", "type": exc.__class__.__name__, "message": str(exc)[:2000]}
    return {"ok": True, "html": "".join(pieces) if job.get("want_output") else ""}


def main() -> int:
    job = pickle.load(sys.stdin.buffer)
    # the modules the server itself runs with (Jinja above all), and nothing else
    sys.path[:] = [str(entry) for entry in job.get("sys_path", [])] or sys.path
    _apply_limits(job)
    try:
        result = _render(job)
    except MemoryError:
        result = {"ok": False, "kind": "memory", "type": "MemoryError", "message": ""}
    json.dump(result, sys.stdout)
    sys.stdout.flush()
    return 0


if __name__ == "__main__":
    sys.exit(main())
