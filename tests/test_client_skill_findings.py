"""What a live run of the client-side skills against the server found.

Each class is one finding: the tool answered, and the answer could not be
used the way its description said.
"""
from __future__ import annotations

import asyncio
import json
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from mcp.server.mcpserver import MCPServer  # noqa: E402

from zabbix_mcp.client import ClientManager  # noqa: E402
from zabbix_mcp.config import AppConfig, ServerConfig, ZabbixServerConfig  # noqa: E402
from zabbix_mcp.server import _register_tools  # noqa: E402


def _text(result) -> str:
    return "\n".join(c.text for c in result.content if hasattr(c, "text"))


def _body(result) -> dict:
    """The JSON of an answer, without the first line that names the time zone."""
    text = _text(result)
    return json.loads(text[text.index("{"):])


class TestHealthCheckNamesItsServers(unittest.TestCase):
    """The entries were server_1, server_2: nothing said which configured
    server each one is, so the answer could not be used for `server`."""

    def setUp(self):
        cfg = AppConfig(server=ServerConfig(timezone="UTC"), zabbix_servers={
            "production": ZabbixServerConfig(name="production", url="http://localhost", api_token="x"),
            "lab": ZabbixServerConfig(name="lab", url="http://localhost", api_token="x"),
        })
        self.mgr = ClientManager(cfg)
        self.mcp = MCPServer(name="test")
        _register_tools(self.mcp, self.mgr)

    def test_an_entry_carries_the_configured_name(self):
        with patch.object(self.mgr, "check_connection", return_value={}), \
                patch.object(self.mgr, "get_version", return_value="7.0.5"), \
                patch.object(self.mgr, "get_zabbix_timezone", return_value="UTC"):
            servers = _body(asyncio.run(self.mcp.call_tool("health_check", {})))["zabbix_servers"]
        self.assertEqual(list(servers), ["server_1", "server_2"], "the keys stay as they were")
        self.assertEqual([entry["name"] for entry in servers.values()], ["production", "lab"])

    def test_a_server_that_does_not_answer_is_named_too(self):
        with patch.object(self.mgr, "check_connection", side_effect=ConnectionError("down")):
            servers = _body(asyncio.run(self.mcp.call_tool("health_check", {})))["zabbix_servers"]
        self.assertEqual(servers["server_2"], {"name": "lab", "status": "error"})



class _Lab:
    """host.get, item.get and trend.get of a small Zabbix: hosts in groups, one
    CPU item per host with one hour of trend."""

    def __init__(self, groups, cpu, version="7.0.5", disabled=()):
        self.groups = groups            # groupid -> (name, [hostid, ...])
        self.cpu = cpu                  # hostid -> average
        self.version = version
        self.disabled = set(disabled)
        self.asked: list[tuple[str, dict]] = []

    def get_version(self, server_name):
        return self.version

    def _host(self, hostid):
        return {"hostid": hostid, "host": f"h{hostid}", "name": f"Host {hostid}",
                "status": "1" if hostid in self.disabled else "0"}

    def call(self, server_name, method, params):
        self.asked.append((method, params))
        if method == "host.get":
            ids = set(params.get("hostids") or [h for _n, hs in self.groups.values() for h in hs])
            for gid in params.get("groupids") or []:
                ids &= set(self.groups[gid][1])
            if "groupids" in params and not params["groupids"]:
                ids = set()
            if (params.get("filter") or {}).get("status") == 0:
                ids -= self.disabled
            if params.get("countOutput"):
                return str(len(ids))
            rows = []
            for hostid in sorted(ids):
                row = self._host(hostid)
                for select, key in (("selectHostGroups", "hostgroups"), ("selectGroups", "groups")):
                    if select in params:
                        row[key] = [{"groupid": g, "name": n} for g, (n, hs) in self.groups.items() if hostid in hs]
                rows.append(row)
            return rows
        if method == "item.get":
            return [{"itemid": f"9{h}", "hostid": h, "key_": "system.cpu.util", "name": "CPU"}
                    for h in params["hostids"] if h in self.cpu]
        if method == "trend.get":
            hostid = params["itemids"][0][1:]
            return [{"clock": "1", "value_avg": str(self.cpu[hostid]), "num": "60"}]
        raise AssertionError(method)


class TestAnomalyDetectForOneHost(unittest.TestCase):
    """hostid narrowed the group to that one host, and one host has no
    baseline: every call with hostid ended in "Need at least 2 hosts"."""

    GROUPS = {
        "2": ("Linux servers", ["10", "11", "12", "13", "14", "15"]),
        "7": ("Web", ["10", "11", "12"]),
        "9": ("Pair", ["10", "15"]),
    }
    CPU = {"10": 90.0, "11": 10.0, "12": 11.0, "13": 12.0, "14": 9.0, "15": 10.0}

    def run_tool(self, lab=None, **kwargs):
        from zabbix_mcp.api import extensions
        self.lab = lab or _Lab(self.GROUPS, self.CPU)
        return json.loads(extensions.anomaly_detect(self.lab, "main", item_key="system.cpu.util", **kwargs))

    def test_hostid_alone_uses_the_smallest_group_with_three_hosts_and_says_so(self):
        answer = self.run_tool(hostid="10", threshold=1.0)
        self.assertNotIn("error", answer)
        self.assertEqual(answer["group"], {"groupid": "7", "name": "Web", "enabled_hosts": 3})
        self.assertIn("'Web'", answer["group_chosen"])
        self.assertIn("Linux servers (2, 6 enabled hosts)", answer["group_chosen"])
        self.assertIn("hostgroupid", answer["group_chosen"])
        self.assertEqual(answer["hosts_analyzed"], 3)
        self.assertEqual(answer["host"]["hostid"], "10")
        self.assertTrue(answer["host"]["anomalous"])
        self.assertGreater(answer["host"]["z_score"], 1.0)

    def test_hostid_with_a_group_compares_the_host_with_that_group(self):
        answer = self.run_tool(hostid="10", hostgroupid="2")
        self.assertEqual(answer["hosts_analyzed"], 6)
        self.assertEqual(answer["group"], {"groupid": "2"})
        self.assertNotIn("group_chosen", answer)
        self.assertTrue(answer["host"]["anomalous"])
        self.assertEqual([a["hostid"] for a in answer["anomalies"]], ["10"])

    def test_a_host_outside_the_group_is_refused_with_the_reason(self):
        answer = self.run_tool(hostid="13", hostgroupid="7")
        self.assertIn("not an enabled host of host group 7", answer["error"])

    def test_a_host_alone_in_its_groups_is_told_to_name_a_group(self):
        answer = self.run_tool(_Lab({"3": ("Solo", ["10"])}, self.CPU), hostid="10")
        self.assertIn("only enabled host", answer["error"])
        self.assertIn("hostgroupid", answer["error"])

    def test_before_6_2_the_groups_are_asked_for_under_their_old_name(self):
        answer = self.run_tool(_Lab(self.GROUPS, self.CPU, version="6.0.30"), hostid="10")
        self.assertEqual(answer["group"]["groupid"], "7")
        first = self.lab.asked[0][1]
        self.assertIn("selectGroups", first)
        self.assertNotIn("selectHostGroups", first)

    def test_a_group_alone_answers_as_before_plus_nothing_about_a_host(self):
        answer = self.run_tool(hostgroupid="2")
        self.assertEqual(set(answer), {"anomalies", "hosts_analyzed", "period", "global_mean",
                                       "global_stddev", "threshold"})

    def test_a_threshold_no_host_can_reach_is_said(self):
        # 3 hosts: the largest possible z-score is sqrt(2) = 1.41
        answer = self.run_tool(hostgroupid="7")
        self.assertEqual(answer["anomalies"], [])
        self.assertIn("largest possible z-score is 1.41", answer["note"])

    def test_the_descriptions_say_both(self):
        cfg = AppConfig(server=ServerConfig(), zabbix_servers={"t": ZabbixServerConfig(
            name="t", url="http://localhost", api_token="x")})
        mcp = MCPServer(name="test")
        _register_tools(mcp, ClientManager(cfg))
        properties = mcp._tool_manager.get_tool("anomaly_detect").parameters["properties"]
        self.assertIn("sqrt(N-1)", properties["threshold"]["description"])
        self.assertIn("one of the host's own groups", properties["hostid"]["description"])


class TestReportGenerateSaysWhatMMeans(unittest.TestCase):
    """`m` in `period` is months of 30 days in every other tool and minutes in
    report_generate (docs/REPORTING.md): the behaviour stays, the parameter
    says it. Read from the source: the tool is registered only where the PDF
    libraries are installed."""

    def test_the_period_parameter_names_minutes(self):
        root = Path(__file__).resolve().parent.parent
        source = (root / "src" / "zabbix_mcp" / "server.py").read_text()
        line = next(l for l in source.splitlines() if "Report period:" in l)
        self.assertIn("m = minutes here", line)
        self.assertIn("use d for days", line)
        # and the documented reading is still the one the code has
        self.assertIn('{"d": 86400, "h": 3600, "m": 60}[_unit]', source)
        self.assertIn("days, hours, or minutes", (root / "docs" / "REPORTING.md").read_text())


def _write_server():
    from zabbix_mcp.server import ZabbixMCPServer
    cfg = AppConfig(server=ServerConfig(timezone="UTC"), zabbix_servers={"t": ZabbixServerConfig(
        name="t", url="http://localhost", api_token="x", read_only=False)})
    mgr = ClientManager(cfg)
    mcp = ZabbixMCPServer(name="test")
    _register_tools(mcp, mgr)
    return mgr, mcp


def _call_write(tool, arguments, release, answer=None):
    """(the refusal or None, what reached Zabbix) of a write through the registered tool."""
    from mcp.server.mcpserver.exceptions import ToolError
    mgr, mcp = _write_server()
    sent = []
    with patch.object(mgr, "call", side_effect=lambda s, m, p, *a, **k: sent.append((m, p)) or (answer or {})), \
            patch.object(mgr, "get_version", return_value=release):
        try:
            asyncio.run(mcp.call_tool(tool, arguments))
        except ToolError as exc:
            return str(exc), sent
    return None, sent


class TestProxyHostidOnZabbix7(unittest.TestCase):
    """host_create / host_update with proxy_hostid on 7.0: Zabbix answers with
    success and the host has no proxy. The field is monitored_by + proxyid there."""

    def test_refused_before_the_call_with_the_fields_of_7_0(self):
        for tool, params in (
            ("host_create", {"host": "h1", "groups": [{"groupid": "2"}], "proxy_hostid": "10500"}),
            ("host_update", {"hostid": "10084", "proxy_hostid": "10500"}),
            ("host_massupdate", {"hosts": [{"hostid": "10084"}], "proxy_hostid": "10500"}),
        ):
            for release in ("7.0.5", "7.4.14"):
                with self.subTest(tool=tool, release=release):
                    refusal, sent = _call_write(tool, {"params": params}, release, {"hostids": ["1"]})
                    self.assertIsNotNone(refusal, "the call went out")
                    self.assertEqual(sent, [])
                    for word in ("proxy_hostid", "monitored_by", "proxyid", "proxy_groupid", release):
                        self.assertIn(word, refusal)

    def test_before_7_0_it_is_the_field_and_goes_out(self):
        refusal, sent = _call_write(
            "host_update", {"params": {"hostid": "10084", "proxy_hostid": "10500"}}, "6.4.21", {"hostids": ["1"]})
        self.assertIsNone(refusal)
        self.assertEqual(sent, [("host.update", {"hostid": "10084", "proxy_hostid": "10500"})])

    def test_the_fields_of_7_0_go_out(self):
        params = {"hostid": "10084", "monitored_by": 1, "proxyid": "10500"}
        refusal, sent = _call_write("host_update", {"params": dict(params)}, "7.0.5", {"hostids": ["1"]})
        self.assertIsNone(refusal)
        self.assertEqual(sent, [("host.update", params)])


class _OneHost:
    """host.get for one host the way the release answers it: availability on the
    host until 5.2, on the interface from 5.4 on."""

    def __init__(self, version):
        self.version = version
        self.asked: list[tuple[str, dict]] = []

    def get_version(self, server_name):
        return self.version

    def get_zabbix_timezone(self, server_name):
        return "UTC"

    config = None

    def call(self, server_name, method, params):
        self.asked.append((method, params))
        if method != "host.get":
            return []
        old = self.version.startswith("5.0")
        interface = {"interfaceid": "3", "ip": "192.0.2.10", "dns": "", "port": "10050", "type": "1",
                     "main": "1", "useip": "1"}
        host = {"hostid": "10084", "host": "web01", "name": "web01", "status": "0", "description": ""}
        if old:
            host["available"] = "2"
        else:
            interface.update(available="2", error="Get value from agent failed: cannot connect")
        # only what was asked for comes back
        host = {k: v for k, v in host.items() if k in params["output"]}
        host["interfaces"] = [{k: v for k, v in interface.items() if k in params["selectInterfaces"]}]
        return [host]


class TestHostStatusAvailability(unittest.TestCase):
    """host.available was "" on every call to Zabbix 5.4 and later: the
    property moved to the interfaces there."""

    def run_tool(self, version):
        from zabbix_mcp.api import extensions
        self.zabbix = _OneHost(version)
        return json.loads(extensions.host_status_get(self.zabbix, "main", host="web01"))

    def test_from_5_4_on_it_is_on_each_interface(self):
        for version in ("5.4.12", "6.0.30", "7.0.5", "8.0.0"):
            with self.subTest(version=version):
                answer = self.run_tool(version)
                self.assertNotIn("available", answer["host"], "an always empty value")
                self.assertEqual(answer["interfaces"], [{
                    "ip": "192.0.2.10", "dns": "", "port": "10050", "type": "1", "main": 1, "useip": 1,
                    "type_label": "agent", "available": "2", "available_label": "unavailable",
                    "error": "Get value from agent failed: cannot connect"}])
                asked = self.zabbix.asked[0][1]
                self.assertNotIn("available", asked["output"])
                self.assertIn("available", asked["selectInterfaces"])

    def test_on_5_0_it_stays_on_the_host(self):
        answer = self.run_tool("5.0.40")
        self.assertEqual(answer["host"]["available"], "2")
        self.assertEqual(answer["interfaces"], [{
            "ip": "192.0.2.10", "dns": "", "port": "10050", "type": "1", "main": 1, "useip": 1}])
        self.assertNotIn("available", self.zabbix.asked[0][1]["selectInterfaces"])


class TestTheRawCallAndAReadOnlyToken(unittest.TestCase):
    """tools/list leaves zabbix_raw_api_call out for a read-only token, and a
    call by name went through for a read method: listed and callable were two
    different rules. A call is refused the way the list implies."""

    def setUp(self):
        self.server(read_only=False)

    def server(self, read_only):
        cfg = AppConfig(server=ServerConfig(timezone="UTC"), zabbix_servers={"t": ZabbixServerConfig(
            name="t", url="http://localhost", api_token="x", read_only=read_only)})
        self.mgr = ClientManager(cfg)
        self.mcp = MCPServer(name="test")
        _register_tools(self.mcp, self.mgr)

    def call(self, token, method="host.get"):
        from mcp.server.mcpserver.exceptions import ToolError
        from zabbix_mcp.token_store import current_token_info
        sent = []
        marker = current_token_info.set(token)
        try:
            with patch.object(self.mgr, "call", side_effect=lambda s, m, p, *a, **k: sent.append(m) or []), \
                    patch.object(self.mgr, "get_version", return_value="7.0.5"), \
                    patch.object(self.mgr, "get_zabbix_timezone", return_value="UTC"):
                try:
                    asyncio.run(self.mcp.call_tool("zabbix_raw_api_call", {"method": method, "params": {}}))
                except ToolError as exc:
                    return str(exc), sent
            return None, sent
        finally:
            current_token_info.reset(marker)

    def token(self, read_only):
        from zabbix_mcp.token_store import TokenInfo
        return TokenInfo(id="t", name="reader", token_hash="sha256:x", scopes=["*"], read_only=read_only)

    def test_listed_and_callable_are_the_same_for_a_read_only_token(self):
        from types import SimpleNamespace
        from zabbix_mcp import server
        from zabbix_mcp.token_store import current_token_info
        server._ensure_write_tools_set()
        marker = current_token_info.set(self.token(True))
        try:
            listed = {t.name for t in server._filter_tools_by_token(
                [SimpleNamespace(name="zabbix_raw_api_call"), SimpleNamespace(name="host_get")])}
        finally:
            current_token_info.reset(marker)
        self.assertEqual(listed, {"host_get"})
        for method in ("host.get", "apiinfo.version", "host.create"):
            with self.subTest(method=method):
                refusal, sent = self.call(self.token(True), method)
                self.assertIsNotNone(refusal, "hidden from the list and still callable")
                self.assertIn("read-only", refusal)
                self.assertEqual(sent, [])
        self.assertIn("Use host_get for host.get", self.call(self.token(True))[0])

    def test_a_token_that_may_write_and_a_caller_without_a_token_call_it_as_before(self):
        self.assertEqual(self.call(self.token(False)), (None, ["host.get"]))
        self.assertEqual(self.call(None), (None, ["host.get"]))

    def test_a_read_only_server_still_takes_reads_through_it(self):
        self.server(read_only=True)
        self.assertEqual(self.call(None), (None, ["host.get"]))
        refusal, sent = self.call(None, "host.create")
        self.assertIsNotNone(refusal)
        self.assertEqual(sent, [])


class _Scripted:
    """A client manager that answers each method from a table (rows, or a
    callable taking the params) and keeps what was asked."""

    config = None

    def __init__(self, answers, version="7.0.5"):
        self.answers = answers
        self.version = version
        self.asked: list[tuple[str, dict]] = []

    def get_version(self, server_name):
        return self.version

    def get_zabbix_timezone(self, server_name):
        return "UTC"

    def caller_token(self, server_name):
        return None

    def call(self, server_name, method, params):
        self.asked.append((method, params))
        answer = self.answers.get(method, [])
        return answer(params) if callable(answer) else answer

    def params_of(self, method):
        return [params for seen, params in self.asked if seen == method]


class TestActiveProblemsSayWhichAreSuppressed(unittest.TestCase):
    """problem.get returns the problems of a host in maintenance next to the
    others, and the answer did not tell them apart."""

    def test_each_problem_says_whether_it_is_suppressed(self):
        from zabbix_mcp.api import extensions
        zabbix = _Scripted({
            "problem.get": [
                {"eventid": "1", "objectid": "500", "name": "High CPU", "severity": "4", "clock": "1800000000",
                 "acknowledged": "0", "suppressed": "0"},
                {"eventid": "2", "objectid": "501", "name": "Disk full", "severity": "3", "clock": "1800000000",
                 "acknowledged": "0", "suppressed": "1"},
            ],
            "trigger.get": [{"triggerid": t, "status": "0",
                             "hosts": [{"hostid": "10", "host": "web01", "name": "web01", "status": "0"}]}
                            for t in ("500", "501")],
        })
        answer = json.loads(extensions.problem_active_get(zabbix, "main"))
        self.assertEqual({p["eventid"]: p["suppressed"] for p in answer["problems"]}, {"1": False, "2": True})
        self.assertEqual((answer["count"], answer["suppressed_count"]), (2, 1))
        self.assertEqual([m for m, _p in zabbix.asked], ["problem.get", "trigger.get"], "no call per problem")


def _past_event(eventid, clock, r_eventid=0):
    return {"eventid": str(eventid), "objectid": "500", "clock": str(clock), "name": "High CPU",
            "severity": "4", "acknowledged": "0", "r_eventid": str(r_eventid),
            "hosts": [{"hostid": "10", "name": "web01"}]}


class TestProblemHistoryCountsAndPaging(unittest.TestCase):
    """count / resolved / unresolved read like totals of the range and are
    counted on the rows returned; the paging advice named time_till alone,
    which with `period` moves the start of the range too; and a range of one
    second was refused."""

    NOW = 1_800_000_000

    def run_tool(self, events, **kwargs):
        from unittest import mock
        from zabbix_mcp.api import extensions

        def event_get(params):
            if "eventids" in params:
                return [{"eventid": i, "clock": str(self.NOW), "userid": "0"} for i in params["eventids"]]
            found = [e for e in events if params["time_from"] <= int(e["clock"]) <= params["time_till"]]
            found.sort(key=lambda e: (int(e["clock"]), int(e["eventid"])), reverse=params["sortorder"] == "DESC")
            return found[:params["limit"]]

        self.zabbix = _Scripted({"event.get": event_get})
        with mock.patch.object(extensions.time, "time", return_value=self.NOW):
            return json.loads(extensions.problem_history_get(self.zabbix, "main", **kwargs))

    def test_a_truncated_answer_says_that_its_counts_are_of_the_rows_returned(self):
        events = [_past_event(i, self.NOW - i, r_eventid=1000 + i if i % 2 else 0) for i in range(1, 41)]
        answer = self.run_tool(events, limit=10)
        self.assertEqual((answer["truncated"], answer["count"], answer["returned"]), (True, 10, 10))
        self.assertIn("the 10 problems returned, not the whole range", answer["counts_note"])

    def test_a_whole_answer_has_real_totals_and_no_note(self):
        events = [_past_event(i, self.NOW - i, r_eventid=1000 + i if i % 2 else 0) for i in range(1, 6)]
        answer = self.run_tool(events, limit=10)
        self.assertEqual((answer["truncated"], answer["returned"], answer["resolved"], answer["unresolved"]),
                         (False, 5, 3, 2))
        self.assertNotIn("counts_note", answer)

    def test_following_the_advice_with_period_and_time_till_stays_in_the_range(self):
        # a range of one hour ending an hour ago, asked for as period + time_till;
        # problems older than the range exist and must never be reached
        end = self.NOW - 3600
        inside = [_past_event(i, end - 10 * i) for i in range(1, 300)]
        outside = [_past_event(1000 + i, end - 3600 - 10 * i) for i in range(1, 300)]
        answer = self.run_tool(inside + outside, period="1h", time_till=end, limit=300, max_chars=20000)
        self.assertTrue(answer["truncated"])
        reason = answer["truncated_reason"]
        self.assertIn(f"keeping time_from = {end - 3600}", reason)
        self.assertIn("give both ends, not period", reason)
        seen = {p["eventid"] for p in answer["problems"]}
        for _page in range(50):
            if not answer["truncated"]:
                break
            answer = self.run_tool(inside + outside, limit=300, max_chars=20000,
                                   time_from=end - 3600, time_till=int(answer["problems"][-1]["clock"]))
            seen |= {p["eventid"] for p in answer["problems"]}
        self.assertFalse(answer["truncated"])
        self.assertEqual(seen, {e["eventid"] for e in inside})

    def test_a_range_of_one_second_is_answered(self):
        events = [_past_event(1, self.NOW - 100), _past_event(2, self.NOW - 101)]
        answer = self.run_tool(events, time_from=self.NOW - 100, time_till=self.NOW - 100)
        self.assertNotIn("error", answer)
        self.assertEqual([p["eventid"] for p in answer["problems"]], ["1"])
        self.assertIn("must be before", self.run_tool(events, time_from=self.NOW, time_till=self.NOW - 5)["error"])


class TestItemHistoryStatsSayWhatTheyCover(unittest.TestCase):
    """min / max / avg were computed on the newest `limit` points and read
    as statistics of the period."""

    NOW = 1_800_000_000

    def run_tool(self, points, **kwargs):
        from zabbix_mcp.api import extensions
        # one value a minute, the newest first; the old values are the high ones
        rows = [{"itemid": "7", "clock": str(self.NOW - 60 * i), "value": "90" if i >= 100 else "10", "ns": "0"}
                for i in range(points)]
        self.zabbix = _Scripted({
            "item.get": [{"itemid": "7", "hostid": "10", "name": "CPU", "key_": "system.cpu.util",
                          "lastvalue": "10", "units": "%", "value_type": "0"}],
            "history.get": lambda params: rows[:params["limit"]],
        })
        return json.loads(extensions.item_history_summary_get(self.zabbix, "main", itemid="7", **kwargs))

    def test_a_period_with_more_points_than_the_limit_says_so(self):
        answer = self.run_tool(1440, period="1d")
        stats = answer["stats"]
        self.assertEqual((stats["samples"], stats["max"], stats["covers_period"]), (100, 10.0, False))
        self.assertEqual((stats["to_clock"], stats["from_clock"]), (str(self.NOW), str(self.NOW - 60 * 99)))
        self.assertEqual(len(answer["history"]), 100)
        self.assertIn("newest 100", answer["stats_note"])
        self.assertIn("trend_get", answer["stats_note"])

    def test_a_period_that_fits_is_covered_and_has_no_note(self):
        answer = self.run_tool(60, period="1h")
        self.assertEqual((answer["stats"]["samples"], answer["stats"]["covers_period"]), (60, True))
        self.assertNotIn("stats_note", answer)
        # exactly the limit is still the whole period
        answer = self.run_tool(100, period="2h")
        self.assertTrue(answer["stats"]["covers_period"])
        self.assertEqual(len(answer["history"]), 100)

    def test_the_description_says_it(self):
        cfg = AppConfig(server=ServerConfig(), zabbix_servers={"t": ZabbixServerConfig(
            name="t", url="http://localhost", api_token="x")})
        mcp = MCPServer(name="test")
        _register_tools(mcp, ClientManager(cfg))
        tool = mcp._tool_manager.get_tool("item_history_summary_get")
        self.assertIn("not necessarily the whole period", tool.description)
        self.assertIn("computed on these points only", tool.parameters["properties"]["limit"]["description"])


class _GraphFrontend(_Scripted):
    """A Zabbix whose frontend draws a picture for any graph ID, as chart2.php does."""

    def get_server_config(self, server_name):
        from types import SimpleNamespace
        return SimpleNamespace(url="https://zabbix.example.com", api_token="t", verify_ssl=True,
                               frontend_username="", frontend_password="")

    def _get_client(self, server_name):
        return object()


class TestGraphRenderOfAGraphThatDoesNotExist(unittest.TestCase):
    """chart2.php answers a graph ID it does not know with a small empty PNG,
    and that picture was the answer."""

    def render(self, zabbix, graphid="999999"):
        from types import SimpleNamespace
        from unittest import mock
        from zabbix_mcp.api import extensions
        self.fetched = []

        def frontend(request, timeout=None, context=None):
            self.fetched.append(request.full_url)
            return SimpleNamespace(read=lambda: b"\x89PNG\r\n\x1a\n" + b"\x00" * 733,
                                   headers={"Content-Type": "image/png"})
        with mock.patch.object(extensions.urllib.request, "urlopen", frontend):
            return json.loads(extensions.graph_render(zabbix, "main", graphid=graphid))

    def test_it_is_an_error_and_the_frontend_is_not_asked(self):
        answer = self.render(_GraphFrontend({"graph.get": []}))
        self.assertIn("Graph 999999 does not exist on server 'main'", answer["error"])
        self.assertIn("graph_get", answer["error"])
        self.assertNotIn("image", answer)
        self.assertEqual(self.fetched, [])

    def test_a_graph_that_exists_is_rendered(self):
        zabbix = _GraphFrontend({"graph.get": [{"graphid": "42"}]})
        answer = self.render(zabbix, graphid="42")
        self.assertTrue(answer["image"].startswith("data:image/png;base64,"))
        self.assertEqual(zabbix.params_of("graph.get"), [{"graphids": ["42"], "output": ["graphid"]}])

    def test_a_lookup_that_cannot_be_made_does_not_stand_in_the_way(self):
        def down(params):
            raise ConnectionError("no answer")
        answer = self.render(_GraphFrontend({"graph.get": down}), graphid="42")
        self.assertIn("image", answer)


class TestEventAcknowledgeNeedsTheValueOfItsAction(unittest.TestCase):
    """action 8 without severity set the severity to 0; action 32 without
    suppress_until was answered with success and suppressed nothing."""

    def call(self, **arguments):
        return _call_write("event_acknowledge", {"eventids": ["15"], **arguments}, "7.0.5", {"eventids": ["15"]})

    def test_change_severity_without_a_severity_is_refused(self):
        for action in (8, 12, 14):
            with self.subTest(action=action):
                refusal, sent = self.call(action=action, message="x")
                self.assertIn("'severity' is missing", refusal)
                self.assertEqual(sent, [])

    def test_suppress_without_suppress_until_is_refused(self):
        refusal, sent = self.call(action=34)
        self.assertIn("'suppress_until' is missing", refusal)
        self.assertIn("0 to suppress indefinitely", refusal)
        self.assertEqual(sent, [])

    def test_both_are_named_when_both_are_missing(self):
        refusal, _sent = self.call(action=40)
        self.assertIn("'severity' is missing", refusal)
        self.assertIn("'suppress_until' is missing", refusal)

    def test_with_the_values_the_call_goes_out(self):
        refusal, sent = self.call(action=8, severity=0)
        self.assertIsNone(refusal)
        self.assertEqual(sent[-1], ("event.acknowledge", {"eventids": ["15"], "action": 8, "severity": 0}))
        # 0 = indefinitely is a value
        refusal, sent = self.call(action=32, suppress_until=0)
        self.assertIsNone(refusal)
        self.assertEqual(sent[-1][1]["suppress_until"], 0)
        refusal, sent = self.call(action=6, message="seen")
        self.assertIsNone(refusal)
        self.assertEqual(sent[-1][1], {"eventids": ["15"], "action": 6, "message": "seen"})


class TestInfrastructureSummaryCountsWhatRuns(unittest.TestCase):
    """item_count and trigger_count include the items and triggers of
    templates (9085 items against 196 on hosts in the lab) and were the
    only figures."""

    @staticmethod
    def count(table):
        def answer(params):
            if not params.get("countOutput"):
                return []
            if params.get("monitored") or (params.get("filter") or {}).get("status") == 0:
                return table["monitored"]
            if params.get("templated") is False:
                return table["hosts"]
            return table["all"]
        return answer

    def test_the_trigger_count_asks_for_nothing_that_joins(self):
        """trigger.get with "monitored" or "active" took over a minute on a freshly
        created Zabbix 7.0 database: the trigger count must not send either."""
        from zabbix_mcp.api import extensions
        sent = []

        def triggers(params):
            sent.append(dict(params))
            return "5" if params.get("countOutput") else []
        zabbix = _Scripted({"item.get": "1", "trigger.get": triggers, "template.get": "1",
                            "host.get": lambda params: "1" if params.get("countOutput") else []})
        extensions.infrastructure_summary_get(zabbix, "main")
        self.assertTrue(sent)
        for params in sent:
            self.assertNotIn("monitored", params)
            self.assertNotIn("active", params)

    def test_the_three_counts(self):
        from zabbix_mcp.api import extensions
        zabbix = _Scripted({
            "item.get": self.count({"monitored": "180", "hosts": "196", "all": "9085"}),
            "trigger.get": self.count({"monitored": "70", "hosts": "81", "all": "4012"}),
            "host.get": lambda params: "12" if params.get("countOutput") else [],
            "template.get": "310",
        })
        answer = json.loads(extensions.infrastructure_summary_get(zabbix, "main"))
        self.assertEqual((answer["monitored_item_count"], answer["host_item_count"], answer["item_count"]),
                         (180, 196, 9085))
        self.assertEqual((answer["enabled_trigger_count"], answer["host_trigger_count"], answer["trigger_count"]),
                         (70, 81, 4012))
        self.assertEqual(answer["template_count"], 310)
        self.assertIn("templates included", answer["counts_note"])
        keys = list(answer)
        self.assertLess(keys.index("monitored_item_count"), keys.index("item_count"), "what runs comes first")

    def test_the_description_names_all_three(self):
        cfg = AppConfig(server=ServerConfig(), zabbix_servers={"t": ZabbixServerConfig(
            name="t", url="http://localhost", api_token="x")})
        mcp = MCPServer(name="test")
        _register_tools(mcp, ClientManager(cfg))
        description = mcp._tool_manager.get_tool("infrastructure_summary_get").description
        for key in ("monitored_item_count", "host_item_count", "item_count", "templates included"):
            self.assertIn(key, description)


class TestFilterSaysWhatAnEmptyStringDoes(unittest.TestCase):
    """template_get filter {"vendor_name": ""} returned every template: Zabbix
    ignores an empty-string filter value. The semantics stay, the shared
    `filter` description says it."""

    def test_every_get_tool_with_a_filter_says_it(self):
        cfg = AppConfig(server=ServerConfig(), zabbix_servers={"t": ZabbixServerConfig(
            name="t", url="http://localhost", api_token="x")})
        mcp = MCPServer(name="test")
        _register_tools(mcp, ClientManager(cfg))
        checked = 0
        for tool in mcp._tool_manager.list_tools():
            properties = tool.parameters.get("properties", {})
            if not tool.name.endswith("_get") or "filter" not in properties:
                continue
            checked += 1
            description = properties["filter"]["description"]
            self.assertIn("An empty string as a value does not match empty fields", description, tool.name)
            self.assertIn("excludeSearch", description, tool.name)
        self.assertGreater(checked, 50)


def _registered():
    cfg = AppConfig(server=ServerConfig(), zabbix_servers={"t": ZabbixServerConfig(
        name="t", url="http://localhost", api_token="x")})
    mcp = MCPServer(name="test")
    _register_tools(mcp, ClientManager(cfg))
    return {tool.name: tool for tool in mcp._tool_manager.list_tools()}


class TestMapGetNamesTheParameterZabbixHas(unittest.TestCase):
    """The description said selectElements; the parameter is selectSelements,
    and the other spelling is refused as unknown."""

    def test_the_description_and_the_contract_agree(self):
        from zabbix_mcp.api.contracts import contract_for
        tool = _registered()["map_get"]
        self.assertIn("'selectSelements'", tool.description)
        self.assertNotIn("Use 'selectElements'", tool.description)
        selects = contract_for("map.get").selects
        self.assertIn("selectSelements", selects)
        self.assertNotIn("selectElements", selects)


class TestTrendGetDoesNotPromiseAnOrder(unittest.TestCase):
    """The description said the hours come oldest first; a live server
    answered newest first. trend.get has no sort, so no order is promised."""

    def test_the_description_and_the_request_agree(self):
        from zabbix_mcp.api import ALL_METHODS
        from zabbix_mcp.server import _build_zabbix_params
        description = _registered()["trend_get"].description
        self.assertIn("cannot sort", description)
        self.assertNotIn("come oldest first", description)
        self.assertIn("newest first on some installations, oldest first on others", description)
        # the server adds no sort of its own to trend.get, with a limit or without
        trend_get = next(m for m in ALL_METHODS if m.api_method == "trend.get")
        for arguments in ({"itemids": ["7"]}, {"itemids": ["7"], "limit": 5}):
            params = _build_zabbix_params(trend_get, dict(arguments), "7.0.5")
            self.assertNotIn("sortfield", params)
            self.assertNotIn("sortorder", params)


class TestImportcompareSaysWhatItCovers(unittest.TestCase):
    """Called a dry run, it answers [] for host, map and media type files and
    for new uuids under an existing name: [] read as "nothing would change"."""

    def test_the_description_names_what_an_empty_answer_does_not_mean(self):
        description = _registered()["configuration_importcompare"].description
        for words in ("hosts, maps or media types", "new uuids under a name that already exists",
                      "no proof that an import will change nothing"):
            self.assertIn(words, description)


class TestAnExportIsNeverReturnedCut(unittest.TestCase):
    """Above response_max_chars an export was cut in the middle with a
    "[TRUNCATED ...]" note, as raw text where a smaller one is a JSON string:
    half a document, useless for an import."""

    SMALL = "zabbix_export:\n  version: '7.0'\n  templates:\n    - template: T\n"

    def export(self, document, tool="configuration_export", max_chars=5000):
        from mcp.server.mcpserver.exceptions import ToolError
        cfg = AppConfig(server=ServerConfig(timezone="UTC"), zabbix_servers={"t": ZabbixServerConfig(
            name="t", url="http://localhost", api_token="x")})
        mgr = ClientManager(cfg)
        mcp = MCPServer(name="test")
        _register_tools(mcp, mgr, response_max_chars=max_chars)
        params = {"format": "yaml", "options": {"templates": ["10001"]}}
        arguments = ({"params": params} if tool == "configuration_export"
                     else {"method": "configuration.export", "params": params})
        with patch.object(mgr, "call", return_value=document), \
                patch.object(mgr, "get_version", return_value="7.0.5"), \
                patch.object(mgr, "get_zabbix_timezone", return_value="UTC"):
            try:
                return None, _text(asyncio.run(mcp.call_tool(tool, arguments)))
            except ToolError as exc:
                return str(exc), None

    def test_above_the_limit_it_is_an_error_with_the_size_the_limit_and_what_to_do(self):
        large = self.SMALL + "".join(f"    - item: i{n}\n" for n in range(2000))
        for tool in ("configuration_export", "zabbix_raw_api_call"):
            with self.subTest(tool=tool):
                refusal, text = self.export(large, tool)
                self.assertIsNone(text, "a cut export was returned")
                self.assertNotIn("TRUNCATED", refusal)
                self.assertNotIn("item: i5", refusal, "no part of the export")
                size = len(json.dumps(large, indent=2, ensure_ascii=False))
                for words in (f"The export is {size} characters", "at most 5000", "response_max_chars",
                              "Export fewer objects", "json"):
                    self.assertIn(words, refusal)

    def test_under_the_limit_the_answer_is_what_it_was(self):
        refusal, text = self.export(self.SMALL)
        self.assertIsNone(refusal)
        self.assertEqual(json.loads(text[text.index('"'):]), self.SMALL, "a JSON string, whole")

    def test_another_long_string_is_still_cut_as_before(self):
        from zabbix_mcp.server import _refuse_cut_export, _truncate_result
        _refuse_cut_export("script.execute", "x" * 9000, 5000)      # does not raise
        self.assertIn("[TRUNCATED", _truncate_result("x" * 9000, max_chars=5000))
