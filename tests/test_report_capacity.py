#
# Zabbix MCP Server
# Copyright (C) 2026 initMAX s.r.o.
# Licensed under the GNU Affero General Public License v3.
# See LICENSE for details.
#

"""Which items the capacity reports read on a host of the stock agent templates.

The item keys, their order and their units are the ones "Linux by Zabbix
agent" gives a host on Zabbix 7.4: memory utilization is ``vm.memory.util``,
the traffic items are ``net.if.in["eth0"]`` in bps next to
``net.if.in["eth0",errors]`` and ``[...,dropped]``.
"""

from __future__ import annotations

import unittest

from zabbix_mcp.reporting.data_fetcher import (
    fetch_capacity_host_data,
    fetch_capacity_network_data,
)

HOST = [{"hostid": "10", "host": "web01", "name": "web01"}]

# (key, units, trend value), in the order item.get returns them
LINUX = [
    ("system.cpu.util[,guest]", "%", 0.0),
    ("system.cpu.util[,idle]", "%", 80.0),
    ("system.cpu.util[,iowait]", "%", 2.0),
    ("system.cpu.util", "%", 20.0),
    ("vm.memory.size[available]", "B", 6e9),
    ("vm.memory.util", "%", 40.0),
    ("vfs.fs.dependent.size[/,pused]", "%", 55.0),
    ('net.if.in["eth0"]', "bps", 8e6),
    ('net.if.in["eth0",dropped]', "", 2.0),
    ('net.if.in["eth0",errors]', "", 1.0),
    ('net.if.out["eth0"]', "bps", 4e6),
    ('net.if.out["eth0",dropped]', "", 3.0),
    ('net.if.out["eth0",errors]', "", 1.0),
]


class _Zabbix:
    """client_manager double: item.get with ``filter`` (exact, one value or a
    list) and ``search`` (substring) on the key, trend.get one row per item."""

    def __init__(self, items):
        self.items = [
            {"itemid": str(100 + n), "key_": key, "name": key, "units": units, "_value": value}
            for n, (key, units, value) in enumerate(items)
        ]

    def call(self, server, method, params):
        if method == "host.get":
            return HOST
        if method == "item.get":
            rows = self.items
            if "filter" in params:
                wanted = params["filter"]["key_"]
                wanted = wanted if isinstance(wanted, list) else [wanted]
                rows = [i for i in rows if i["key_"] in wanted]
            if "search" in params:
                rows = [i for i in rows if params["search"]["key_"] in i["key_"]]
            rows = rows[: params["limit"]] if "limit" in params else rows
            return [{k: v for k, v in i.items() if k in params["output"]} for i in rows]
        if method == "trend.get":
            value = next(i["_value"] for i in self.items if i["itemid"] == params["itemids"][0])
            return [{"value_avg": str(value), "value_min": str(value), "value_max": str(value)}]
        raise AssertionError(method)


PARAMS = {"hostids": ["10"], "period_from": 0, "period_to": 3600}


def _host_report(items):
    ctx = fetch_capacity_host_data(_Zabbix(items), "prod", dict(PARAMS))
    return {m["label"]: [round(r["avg"], 1) for r in m["rows"]] for m in ctx["metrics"]}


def _network_report(items):
    ctx = fetch_capacity_network_data(_Zabbix(items), "prod", dict(PARAMS))
    return ctx


class TestCapacityHost(unittest.TestCase):
    def test_memory_of_the_current_stock_templates(self):
        self.assertEqual(_host_report(LINUX)["Memory Usage"], [40.0])

    def test_memory_of_the_older_stock_templates(self):
        items = [("vm.memory.utilization", "%", 33.0)]
        self.assertEqual(_host_report(items)["Memory Usage"], [33.0])

    def test_cpu_is_the_utilization_item_not_the_first_substring_match(self):
        self.assertEqual(_host_report(LINUX)["CPU Usage"], [20.0])

    def test_cpu_from_idle_when_there_is_no_utilization_item(self):
        items = [("system.cpu.util[,idle]", "%", 70.0)]
        self.assertEqual(_host_report(items)["CPU Usage"], [30.0])

    def test_cpu_substring_match_still_serves_other_spellings(self):
        items = [("system.cpu.util[all,user,avg1]", "%", 12.0)]
        self.assertEqual(_host_report(items)["CPU Usage"], [12.0])

    def test_disk_unchanged(self):
        self.assertEqual(_host_report(LINUX)["Disk Usage"], [55.0])


class TestCapacityNetwork(unittest.TestCase):
    def test_interface_name_has_no_quotes(self):
        hosts = _network_report(LINUX)["hosts"]
        self.assertEqual([i["name"] for i in hosts[0]["interfaces"]], ["eth0"])

    def test_bps_items_are_not_multiplied_by_eight(self):
        iface = _network_report(LINUX)["hosts"][0]["interfaces"][0]
        self.assertAlmostEqual(iface["bandwidth_mbps"], 8.0)

    def test_errors_and_dropped_are_not_the_traffic(self):
        # traffic first, the error counters after it: the last one used to win
        iface = _network_report(LINUX)["hosts"][0]["interfaces"][0]
        self.assertGreater(iface["bandwidth_mbps"], 1.0)

    def test_bytes_per_second_items_still_become_bits(self):
        items = [("net.if.in[eth0]", "Bps", 1e6), ("net.if.out[eth0,bytes]", "", 2e6)]
        iface = _network_report(items)["hosts"][0]["interfaces"][0]
        self.assertEqual(iface["name"], "eth0")
        self.assertAlmostEqual(iface["bandwidth_mbps"], 16.0)

    def test_snmp_style_keys_keep_their_name(self):
        items = [("net.if.in[ifHCInOctets.3]", "bps", 5e6), ("net.if.out[ifHCOutOctets.3]", "bps", 1e6)]
        names = [i["name"] for i in _network_report(items)["hosts"][0]["interfaces"]]
        self.assertEqual(names, ["ifHCInOctets.3", "ifHCOutOctets.3"])

    def test_linux_template_of_zabbix_8(self):
        # dependent items of net.if.get, the counters keyed net.if.get.in.errors[...]
        items = [
            ('net.if.get.in.dropped["eth0"]', "", 2.0),
            ('net.if.get.in.errors["eth0"]', "", 1.0),
            ('net.if.get.in["eth0"]', "bps", 8e6),
            ('net.if.get.out.errors["eth0"]', "", 1.0),
            ('net.if.get.out["eth0"]', "bps", 4e6),
            ('net.if.get.speed["eth0"]', "bps", 1e9),
        ]
        interfaces = _network_report(items)["hosts"][0]["interfaces"]
        self.assertEqual([i["name"] for i in interfaces], ["eth0"])
        self.assertAlmostEqual(interfaces[0]["bandwidth_mbps"], 8.0)

    def test_cpu_of_the_network_report(self):
        self.assertEqual([round(r["avg"], 1) for r in _network_report(LINUX)["cpu_rows"]], [20.0])

    def test_cpu_idle_is_inverted_in_the_network_report(self):
        rows = _network_report([("system.cpu.util[,idle]", "%", 70.0)])["cpu_rows"]
        self.assertEqual([round(r["avg"], 1) for r in rows], [30.0])


class TestKeyParams(unittest.TestCase):
    def test_shapes(self):
        from zabbix_mcp.reporting.data_fetcher import _key_params

        for key, expected in (
            ("net.if.in[eth0]", ["eth0"]),
            ('net.if.in["eth0"]', ["eth0"]),
            ('net.if.in["eth0",errors]', ["eth0", "errors"]),
            ("net.if.in[eth0,bytes]", ["eth0", "bytes"]),
            ('net.if.in["Intel, #2",dropped]', ["Intel, #2", "dropped"]),
            ('net.if.in["a\\"b"]', ['a"b']),
            ("net.if.in[]", [""]),
            ("system.cpu.util", []),
            ("system.cpu.util[,idle]", ["", "idle"]),
        ):
            self.assertEqual(_key_params(key), expected, key)


if __name__ == "__main__":
    unittest.main()
