"""``module.*`` is not refused on Zabbix 5.0 - 5.4.

The version table dated the four module methods 6.0 (the releases probed
when the table was written). Frontend modules arrived in 5.0 and the API
answers there: ``module.get`` returns a list on 5.0.47, 5.2.7 and 5.4.12,
while the MCP tool said "module.get requires Zabbix 6.0 or later".
"""

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from zabbix_mcp.api.contracts import contract_for, validate_get_params  # noqa: E402
from zabbix_mcp.api.versions import unavailable_reason  # noqa: E402

METHODS = ("module.get", "module.create", "module.update", "module.delete")


class TestModuleOn5x(unittest.TestCase):
    def test_methods_are_available_on_every_release(self):
        for version in ("5.0.47", "5.2.7", "5.4.12", "6.0.48", "6.2.9", "6.4.21", "7.0.30", "8.0.0"):
            for method in METHODS:
                self.assertIsNone(unavailable_reason(method, version), f"{method} on {version}")

    def test_get_contract_takes_the_module_properties_on_5x(self):
        contract = contract_for("module.get")
        self.assertIsNone(contract.params["moduleids"].since)
        for version in ("5.0.47", "5.4.12"):
            # raises GetParamError when a property is "not available on this release"
            validate_get_params(
                "module.get",
                {"output": ["moduleid", "id", "relative_path", "status", "config"],
                 "moduleids": ["1"], "filter": {"status": 1}, "search": {"relative_path": "x"}},
                version,
            )


if __name__ == "__main__":
    unittest.main()
