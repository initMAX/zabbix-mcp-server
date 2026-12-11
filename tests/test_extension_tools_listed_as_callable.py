"""tools/list shows an extension tool exactly when the token may call it (review 2026-12-11, finding 5).

The call check of an extension tool asks for the scopes of the data it
reads (problem_history_get: problem + event, graph_render: graph). The
list showed it for the "extensions" scope or the tool's own name instead:
a token with scopes ["problem", "event"] could call problem_history_get and
never saw it, a token with ["extensions"] saw it and every call was refused.

1. The filter itself, on a list of names.
2. A real server: for every token and every extension tool, listed is the
   same as "the call is not refused for the scope". This is also what
   keeps the table the list uses in step with the call checks.
"""

from __future__ import annotations

import hashlib
import json
import os
import sys
import unittest
from types import SimpleNamespace as NS

sys.path.insert(0, os.path.dirname(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from fake_zabbix import FakeZabbix  # noqa: E402
from test_reload_e2e import _Server, _zabbix_section  # noqa: E402
from test_user_token_e2e import _post, _session, _tool  # noqa: E402

from zabbix_mcp.config import TOOL_GROUPS  # noqa: E402
from zabbix_mcp.server import _filter_tools_by_token  # noqa: E402
from zabbix_mcp.token_store import current_token_info  # noqa: E402

#: what the call check of each tool asks for (server.py, check_token_authorization)
NEEDS = {
    "graph_render": ["graph"],
    "anomaly_detect": ["host", "item", "trend"],
    "capacity_forecast": ["host", "item", "trend"],
    "item_threshold_search": ["item"],
    "problem_active_get": ["problem"],
    "problem_history_get": ["problem", "event"],
    "host_status_get": ["host", "hostinterface", "problem", "trigger", "item"],
    "hostgroup_overview_get": ["hostgroup", "host", "problem", "trigger"],
    "infrastructure_summary_get": ["host", "hostgroup", "item", "trigger", "template", "problem"],
    "item_history_summary_get": ["item", "history", "host"],
    "report_generate": ["host", "item", "history", "trend", "event", "trigger"],
    "health_check": [],
}
#: the scope comes from the method the call names: listed as before
BY_ARGUMENT = ("action_prepare", "action_confirm", "zabbix_raw_api_call")
#: arguments the schema of a tool wants before the call reaches the check
ARGUMENTS = {
    "graph_render": {"graphid": "42"},
    "anomaly_detect": {"item_key": "system.cpu.util", "hostid": "10"},
    "capacity_forecast": {"item_key": "system.cpu.util", "hostid": "10"},
    "item_threshold_search": {"search": {"key_": "cpu"}, "lastvalue_ge": 1},
    "host_status_get": {"host": "web01"},
    "hostgroup_overview_get": {"group": "Linux"},
    "item_history_summary_get": {"itemid": "1"},
    # registered only where the PDF libraries are installed
    "report_generate": {"report_type": "availability", "hostgroupid": "1"},
}


class TestTheFilter(unittest.TestCase):

    def listed(self, scopes, read_only=False) -> set[str]:
        tools = [NS(name=name) for name in (*NEEDS, *BY_ARGUMENT, "host_get", "problem_get", "event_get")]
        marker = current_token_info.set(NS(scopes=scopes, read_only=read_only))
        try:
            return {t.name for t in _filter_tools_by_token(tools)}
        finally:
            current_token_info.reset(marker)

    def test_every_extension_tool_is_accounted_for(self):
        self.assertEqual(set(NEEDS) | set(BY_ARGUMENT), set(TOOL_GROUPS["extensions"]))

    def test_the_scopes_the_call_needs_show_the_tool(self):
        for tool, needs in NEEDS.items():
            with self.subTest(tool=tool):
                self.assertIn(tool, self.listed(needs or ["sla"]))

    def test_one_scope_short_hides_it_whatever_else_the_token_names(self):
        for tool, needs in NEEDS.items():
            for missing in needs:
                with self.subTest(tool=tool, missing=missing):
                    scopes = [n for n in needs if n != missing] + ["extensions", tool]
                    self.assertNotIn(tool, self.listed(scopes))

    def test_what_the_changelog_says_problem_history_get_needs(self):
        listed = self.listed(["problem", "event"])
        self.assertIn("problem_history_get", listed)
        self.assertIn("problem_active_get", listed)
        self.assertNotIn("graph_render", listed)
        self.assertNotIn("problem_history_get", self.listed(["problem"]))

    def test_the_extensions_scope_alone_shows_nothing_it_cannot_call(self):
        listed = self.listed(["extensions"])
        self.assertEqual(listed, {"health_check", *BY_ARGUMENT})

    def test_the_tools_that_take_the_method_as_an_argument_are_listed_as_before(self):
        self.assertFalse(set(BY_ARGUMENT) & self.listed(["monitoring"]))
        self.assertEqual(set(BY_ARGUMENT) & self.listed(["host", "action_prepare"]), {"action_prepare"})
        self.assertEqual(set(BY_ARGUMENT) & self.listed(["extensions"]), set(BY_ARGUMENT))

    def test_a_wildcard_and_no_token_see_everything_as_before(self):
        self.assertEqual(len(self.listed(["*"])), len(NEEDS) + len(BY_ARGUMENT) + 3)
        tools = [NS(name=name) for name in NEEDS]
        self.assertEqual(_filter_tools_by_token(tools), tools)


def _token(index: int, value: str, scopes: list[str]) -> str:
    digest = hashlib.sha256(value.encode()).hexdigest()
    return (f'\n[tokens.t{index}]\nname = "t{index}"\ntoken_hash = "sha256:{digest}"\n'
            f'scopes = {json.dumps(scopes)}\nread_only = true\nallowed_servers = ["*"]\n')


def _scope_sets() -> list[list[str]]:
    sets = [["extensions"], ["monitoring"], ["monitoring", "extensions"], ["problem", "event"], ["sla"],
            ["problem_history_get"], ["graph_render"], ["problem", "event", "problem_history_get"]]
    for tool, needs in NEEDS.items():
        if needs:
            sets.append(list(needs))
            sets.append(needs[1:] + ["extensions", tool])
    unique: list[list[str]] = []
    for scopes in sets:
        if scopes not in unique:
            unique.append(scopes)
    return unique


class TestListedIsCallableEndToEnd(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.zabbix = FakeZabbix()
        cls.zabbix.answers = {"event.get": [], "problem.get": [],
                              "graph.get": [{"graphid": "42", "name": "CPU", "hosts": []}]}
        cls.scopes = _scope_sets()
        cls.tokens = [f"e2e-listed-token-{i}-0123456789abcdef0123" for i in range(len(cls.scopes))]
        cls.server = _Server(_zabbix_section("main", cls.zabbix.url)
                             + "".join(_token(i, cls.tokens[i], s) for i, s in enumerate(cls.scopes)))

    @classmethod
    def tearDownClass(cls):
        cls.server.stop()
        cls.zabbix.stop()

    def catalog(self, session: str, token: str) -> set[str]:
        _status, _headers, body = _post(self.server, {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
                                        session=session, token=token)
        for line in body.splitlines():
            if line.startswith("data: "):
                body = line[6:]
        return {t["name"] for t in json.loads(body)["result"]["tools"]}

    def test_listed_exactly_when_the_call_is_not_refused_for_the_scope(self):
        wrong: list[str] = []
        checked = 0
        registered: set[str] = set()
        for scopes, token in zip(self.scopes, self.tokens):
            session = _session(self.server, token=token)
            listed = self.catalog(session, token)
            for tool in NEEDS:
                _is_error, text = _tool(self.server, session, tool, ARGUMENTS.get(tool, {}), token=token)
                if "Unknown tool" in text:
                    continue        # report_generate without the PDF libraries
                registered.add(tool)
                self.assertNotIn("validation error", text, (tool, text))
                self.assertNotIn("Unexpected keyword", text, (tool, text))
                refused = "scope does not include" in text
                checked += 1
                if (tool in listed) == refused:
                    wrong.append(f"{json.dumps(scopes)} {tool}: listed={tool in listed}, "
                                 f"call {'refused' if refused else 'allowed'}")
        self.assertEqual(wrong, [], "\n" + "\n".join(wrong))
        self.assertGreaterEqual(len(registered), len(NEEDS) - 1, registered)
        self.assertGreater(checked, 300)

    def test_a_viewer_of_the_consent_screen_does_not_see_what_it_cannot_call(self):
        # monitoring + extensions, the most a viewer may grant: infrastructure_summary_get
        # counts templates too, which is data_collection
        index = self.scopes.index(["monitoring", "extensions"])
        session = _session(self.server, token=self.tokens[index])
        listed = self.catalog(session, self.tokens[index])
        self.assertNotIn("infrastructure_summary_get", listed)
        self.assertLessEqual({"problem_history_get", "problem_active_get", "graph_render", "host_status_get",
                              "anomaly_detect", "health_check"}, listed)


if __name__ == "__main__":
    unittest.main()
