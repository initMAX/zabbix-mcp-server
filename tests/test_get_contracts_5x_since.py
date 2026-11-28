"""Properties Zabbix 5.2 / 5.4 already return must not be refused there as "6.0 or later".

The reference pages behind get_contracts.json skip 5.2 and 5.4, so a property
added in either release was dated to 6.0. Measured in the lab with
``output=extend`` on Zabbix 5.2.7 and 5.4.12 (lab/probes/since_gap.py).
"""

import unittest

from zabbix_mcp.api.contracts import GetParamError, validate_get_params


class TestSince5x(unittest.TestCase):
    def test_user_username_on_54(self):
        # login name of a user: 5.4 renamed alias to username
        for params in ({"output": ["userid", "username"]},
                       {"filter": {"username": "Admin"}},
                       {"search": {"username": "adm"}}):
            validate_get_params("user.get", params, "5.4.12")

    def test_user_username_still_refused_on_52(self):
        with self.assertRaises(GetParamError):
            validate_get_params("user.get", {"output": ["username"]}, "5.2.7")

    def test_user_roleid_timezone_on_52(self):
        validate_get_params("user.get", {"output": ["roleid", "timezone"]}, "5.2.7")

    def test_uuid_and_event_name_on_54(self):
        validate_get_params("template.get", {"output": ["uuid"]}, "5.4.12")
        validate_get_params("trigger.get", {"output": ["event_name"]}, "5.2.7")
        validate_get_params("hostinterface.get", {"filter": {"available": "1"}}, "5.4.12")

    def test_still_refused_on_50(self):
        with self.assertRaises(GetParamError):
            validate_get_params("user.get", {"output": ["roleid"]}, "5.0.40")


if __name__ == "__main__":
    unittest.main()
