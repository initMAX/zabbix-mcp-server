#
# Zabbix MCP Server
# Copyright (C) 2026 initMAX s.r.o.
#
# This program is free software: you can redistribute it and/or modify it under
# the terms of the GNU Affero General Public License as published by the Free
# Software Foundation, version 3.
#

"""config.example.toml: every option sits under the section that reads it.

The file is the config the installer puts in place, and most options are
commented out. In TOML a key belongs to the nearest table header above it, so
a commented ``# [section]`` example in the middle of the ``[server]`` options
swallows every server option an operator uncomments below it - silently.
"""

import dataclasses
import re
import tempfile
from zabbix_mcp.config import tomllib  # tomli before Python 3.11
import unittest
from pathlib import Path

from zabbix_mcp.config import ServerConfig, load_config

EXAMPLE = Path(__file__).resolve().parent.parent / "config.example.toml"
_HEADER = re.compile(r"^(?:# )?\[([A-Za-z0-9_.]+)\]\s*$")
_KEY = re.compile(r"^(?:# )?([a-z_][a-z0-9_]*)\s*=\s*\S")
_TEMPLATE_KEYS = {"display_name", "description", "template_file"}


def _keys_by_section() -> dict[str, list[tuple[int, str]]]:
    """Option lines (live or commented) grouped by the header they follow."""
    section, out = "", {}
    for number, line in enumerate(EXAMPLE.read_text().splitlines(), 1):
        header = _HEADER.match(line)
        if header:
            section = header.group(1)
            continue
        key = _KEY.match(line)
        if key:
            out.setdefault(section, []).append((number, key.group(1)))
    return out


def _uncommented(wanted: set[str]) -> dict:
    """The example parsed with the report template block and *wanted* keys switched on."""
    lines = []
    for line in EXAMPLE.read_text().splitlines():
        header, key = _HEADER.match(line), _KEY.match(line)
        if line.startswith("# ") and (
            (header and header.group(1).startswith("report_templates."))
            or (key and key.group(1) in wanted | _TEMPLATE_KEYS)
        ):
            line = line[2:]
        lines.append(line)
    return tomllib.loads("\n".join(lines))


class TestExampleSections(unittest.TestCase):

    def test_server_options_are_all_under_the_server_header(self):
        fields = {f.name for f in dataclasses.fields(ServerConfig)}
        sections = _keys_by_section()
        self.assertEqual(
            [(n, k) for n, k in sections["server"] if k not in fields], [],
            "an option under [server] that ServerConfig does not have",
        )
        documented = {k for _, k in sections["server"]}
        for name in ("tls_cert_file", "tls_key_file", "cors_origins", "allowed_hosts",
                     "trusted_proxies", "allowed_origins", "allowed_import_dirs",
                     "register_write_tools", "tools"):
            self.assertIn(name, documented, f"{name} is not under [server] in the example")

    def test_report_template_example_holds_only_its_own_keys(self):
        for section, keys in _keys_by_section().items():
            if section.startswith("report_templates."):
                self.assertEqual(
                    [(n, k) for n, k in keys if k not in _TEMPLATE_KEYS], [],
                    f"[{section}] swallows options that belong elsewhere",
                )

    def test_uncommenting_template_and_server_options_keeps_them_apart(self):
        wanted = {"allowed_hosts", "register_write_tools", "tls_cert_file", "tls_key_file"}
        raw = _uncommented(wanted)
        self.assertEqual(wanted - set(raw["server"]), set())
        self.assertEqual(set(raw["report_templates"]["my_custom_report"]), _TEMPLATE_KEYS)


class TestStrayServerOptionIsReported(unittest.TestCase):
    """Installed configs keep the old layout: the loader has to say so."""

    def _load(self, body: str):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "config.toml"
            path.write_text(body)
            with self.assertLogs("zabbix_mcp.config", level="WARNING") as logs:
                cfg = load_config(path)
        return cfg, "\n".join(logs.output)

    _HEAD = '[server]\ntransport = "http"\n\n[report_templates.mine]\ndisplay_name = "Mine"\n'
    _TAIL = '\n[zabbix.dev]\nurl = "http://127.0.0.1:1"\napi_token = "x"\n'

    def test_server_option_below_a_template_header_is_named_in_a_warning(self):
        cfg, text = self._load(self._HEAD + 'allowed_hosts = ["10.0.0.0/24"]\nregister_write_tools = false\n' + self._TAIL)
        self.assertIsNone(cfg.server.allowed_hosts)  # TOML: it is not a [server] key
        self.assertIn("allowed_hosts, register_write_tools under [report_templates.mine] is ignored", text)

    def test_a_clean_template_table_is_not_reported(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "config.toml"
            path.write_text(self._HEAD + 'description = "d"\ntemplate_file = "/x.html"\n' + self._TAIL)
            with self.assertNoLogs("zabbix_mcp.config", level="WARNING"):
                load_config(path)


if __name__ == "__main__":
    unittest.main()
