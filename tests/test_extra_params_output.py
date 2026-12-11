"""``output`` inside ``extra_params`` is not replaced by the default fields.

``host_get(extra_params={"output": ["hostid", "description"]})`` sent the
compact default (hostid, host, name, status) to Zabbix: the default was set
before extra_params were merged, and the merge never overrides a key. The
fields asked for were left out without a word, although the refusal of a
misspelt key in extra_params ("Did you mean 'output'?") points there.
"""

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from zabbix_mcp.api import ALL_METHODS  # noqa: E402
from zabbix_mcp.server import _build_zabbix_params  # noqa: E402

TOOLS = {m.tool_name: m for m in ALL_METHODS}


class TestExtraParamsOutput(unittest.TestCase):
    def test_list_in_extra_params_is_sent(self):
        p = _build_zabbix_params(TOOLS["host_get"], {"extra_params": {"output": ["hostid", "description"]}}, "7.0.0")
        self.assertEqual(p["output"], ["hostid", "description"])

    def test_extend_in_extra_params_is_sent(self):
        p = _build_zabbix_params(TOOLS["item_get"], {"extra_params": {"output": "extend"}}, "7.0.0")
        self.assertEqual(p["output"], "extend")

    def test_count_in_extra_params_counts(self):
        # handled like the typed parameter: output="count" becomes countOutput
        p = _build_zabbix_params(TOOLS["host_get"], {"extra_params": {"output": "count"}}, "7.0.0")
        self.assertIs(p.get("countOutput"), True)
        self.assertNotEqual(p.get("output"), "count")

    def test_comma_string_in_extra_params_is_split(self):
        p = _build_zabbix_params(TOOLS["host_get"], {"extra_params": {"output": "hostid,description"}}, "7.0.0")
        self.assertEqual(p["output"], ["hostid", "description"])

    def test_typed_output_still_wins(self):
        p = _build_zabbix_params(TOOLS["host_get"], {"output": ["name"], "extra_params": {"output": ["hostid"]}}, "7.0.0")
        self.assertEqual(p["output"], ["name"])

    def test_other_extra_params_kept(self):
        p = _build_zabbix_params(
            TOOLS["host_get"], {"extra_params": {"output": ["hostid"], "selectTags": "extend"}}, "7.0.0")
        self.assertEqual(p["output"], ["hostid"])
        self.assertEqual(p["selectTags"], "extend")

    def test_without_extra_output_default_unchanged(self):
        p = _build_zabbix_params(TOOLS["host_get"], {"extra_params": {"selectTags": "extend"}}, "7.0.0")
        self.assertEqual(p["output"], ["hostid", "host", "name", "status"])

    def test_caller_kwargs_not_mutated(self):
        kwargs = {"extra_params": {"output": ["hostid"], "selectTags": "extend"}}
        _build_zabbix_params(TOOLS["host_get"], kwargs, "7.0.0")
        self.assertEqual(kwargs, {"extra_params": {"output": ["hostid"], "selectTags": "extend"}})


if __name__ == "__main__":
    unittest.main()
