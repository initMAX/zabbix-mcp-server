"""``user_get`` can look a user up by login on Zabbix 5.0 and 5.2.

The login is ``alias`` before 5.4 and ``username`` from 5.4 on. The contract
flagged ``alias`` "filter and search are silently ignored" from servers
measured at 6.0 and later, and the flag was applied to every release, so on
5.0 / 5.2 - where ``alias`` is the only login property - ``user_get`` refused
``filter: {"alias": ...}`` with "Zabbix would silently ignore it". Measured:
5.0.47 and 5.2.7 select by it (filter and search), 5.4.12 ignores it.
"""

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from zabbix_mcp.api.contracts import (  # noqa: E402
    GetParamError, contract_for, describe_filter, describe_search, filter_props,
    search_props, validate_get_params,
)
from zabbix_mcp.api.schema_constraints import filter_schema, search_schema  # noqa: E402


class TestAliasOn5x(unittest.TestCase):
    def test_filter_and_search_by_alias_pass_on_5_0_and_5_2(self):
        for version in ("5.0.47", "5.2.7"):
            validate_get_params("user.get", {"filter": {"alias": "Admin"}}, version)
            validate_get_params("user.get", {"search": {"alias": "Adm"}}, version)
            self.assertIn("alias", {s.name for s in filter_props(contract_for("user.get"), version)})
            self.assertIn("alias", {s.name for s in search_props(contract_for("user.get"), version)})

    def test_still_refused_where_zabbix_ignores_it(self):
        for version in ("5.4.12", "6.0.48", "6.2.9"):
            for key in ("filter", "search"):
                with self.assertRaises(GetParamError, msg=f"{key} on {version}") as ctx:
                    validate_get_params("user.get", {key: {"alias": "Admin"}}, version)
                self.assertIn("silently ignore", str(ctx.exception))
        # gone altogether from 6.4
        with self.assertRaises(GetParamError):
            validate_get_params("user.get", {"filter": {"alias": "Admin"}}, "7.0.30")

    def test_schema_and_descriptions_are_unchanged(self):
        # built without a server version: the key stays out, as for every release
        # from 5.4 on; only the per-call check of a known 5.0 / 5.2 server takes it
        contract = contract_for("user.get")
        self.assertNotIn("alias", filter_schema(contract)["propertyNames"]["enum"])
        self.assertNotIn("alias", search_schema(contract)["propertyNames"]["enum"])
        self.assertNotIn("alias", describe_filter(contract))
        self.assertNotIn("alias", describe_search(contract))
        with self.assertRaises(GetParamError):
            validate_get_params("user.get", {"filter": {"alias": "Admin"}}, None)

    def test_flags_without_a_release_hold_everywhere(self):
        # every other measured flag keeps refusing on every release, known or not
        from zabbix_mcp.api.contracts import Spec
        spec = Spec(name="x", type="string", no_filter=True, no_search=True)
        for version in (None, "5.0.47", "8.0.0"):
            self.assertTrue(spec.filter_ignored(version))
            self.assertTrue(spec.search_ignored(version))


if __name__ == "__main__":
    unittest.main()
