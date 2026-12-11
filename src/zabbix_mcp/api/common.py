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

"""Shared parameter sets reused across API method definitions."""

from zabbix_mcp.api.types import ParamDef

# Said on every `filter`: {"vendor_name": ""} reads as "where the vendor is empty",
# and Zabbix drops an empty-string filter value and answers with every object.
FILTER_EMPTY_STRING = (
    "An empty string as a value does not match empty fields (Zabbix ignores it and returns everything): "
    "to find objects with an empty property use search with excludeSearch, or a count instead."
)

# Standard parameters for all *.get methods
COMMON_GET_PARAMS: list[ParamDef] = [
    ParamDef(
        "output", "str",
        "Fields to return. By default, returns a compact set of key fields for overview. "
        "Pass 'extend' to get all available fields, 'count' for count only, "
        "or comma-separated field names (e.g. 'hostid,name,status') for a custom selection.",
    ),
    ParamDef(
        "filter", "dict",
        "Return only results that exactly match the given filter. "
        "Object with field names as keys and single value or array of values to match. "
        "Example: {\"status\": 0} or {\"status\": [0, 1]}. " + FILTER_EMPTY_STRING,
    ),
    ParamDef(
        "search", "dict",
        "Return results that match the given pattern (case-insensitive by default). "
        "Example: {\"name\": \"web\"} finds 'Web Server', 'my-web-app', etc.",
    ),
    ParamDef(
        "searchByAny", "bool",
        "If true, return results matching ANY search field (OR). Default is ALL fields (AND).",
    ),
    ParamDef(
        "searchWildcardsEnabled", "bool",
        "If true, enable * and ? wildcards in search patterns.",
    ),
    ParamDef(
        "limit", "int",
        "Maximum number of results to return.",
    ),
    ParamDef(
        "sortfield", "str",
        "Field name(s) to sort by. Can be comma-separated for multiple fields.",
    ),
    ParamDef(
        "sortorder", "str",
        "Sort order: 'ASC' (ascending) or 'DESC' (descending).",
    ),
    ParamDef(
        "countOutput", "bool",
        "Return the count of matching results instead of the actual data.",
    ),
    ParamDef(
        "extra_params", "dict",
        "Additional API parameters not covered by the typed fields above. "
        "Merged into the request as-is. Use this for selectXxx parameters "
        "(e.g. {\"selectPreprocessing\": \"extend\", \"selectTags\": \"extend\", "
        "\"selectInterfaces\": \"extend\", \"selectHosts\": [\"hostid\", \"name\"]}) "
        "or any other Zabbix API parameter.",
    ),
]

# Reduced parameter set for singleton ``*.get`` methods that return one
# global object (authentication.get, settings.get, housekeeping.get,
# autoregistration.get, ...). These reject ``limit`` / ``filter`` /
# ``search`` / sortfield etc. with ``Invalid parameter "/": unexpected
# parameter "limit"`` because there is nothing to paginate or filter.
SINGLETON_GET_PARAMS: list[ParamDef] = [
    ParamDef(
        "output", "str",
        "Fields to return. Pass 'extend' (default) to get all available "
        "fields or comma-separated field names for a custom selection.",
    ),
    ParamDef(
        "extra_params", "dict",
        "Additional API parameters not covered by the typed fields above. "
        "Merged into the request as-is. Use this for selectXxx parameters "
        "or any other Zabbix API parameter.",
    ),
]

# Standard parameters for *.create methods (accepts full object as dict)
CREATE_PARAMS: list[ParamDef] = [
    ParamDef(
        "params", "dict",
        "All object properties in one dictionary. References to other "
        "objects are objects with their ID, not bare IDs: "
        "``\"groups\": [{\"groupid\": \"4\"}]``, ``\"templates\": [{\"templateid\": \"7\"}]``. "
        "Example: ``{\"params\": {\"name\": \"My host group\"}}`` for "
        "hostgroup_create, or ``{\"params\": {\"host\": \"web-01\", "
        "\"groups\": [{\"groupid\": \"4\"}], \"interfaces\": [{...}]}}`` for "
        "host_create. A copy of an object read with a get tool: give it a new name and leave "
        "out its uuid. See Zabbix API docs for the required/optional fields "
        "of each entity type.",
        required=True,
    ),
]

# Standard parameters for *.update methods
UPDATE_PARAMS: list[ParamDef] = [
    ParamDef(
        "params", "dict",
        "All update properties wrapped in a single dictionary - including "
        "the object ID field that identifies which entity to update. "
        "Example: ``{\"params\": {\"groupid\": \"42\", \"name\": \"renamed\"}}`` "
        "for hostgroup_update.",
        required=True,
    ),
]

# Standard parameters for *.delete methods
DELETE_PARAMS: list[ParamDef] = [
    ParamDef(
        "ids", "list[str]",
        "Array of object IDs to delete. Example: "
        "``{\"ids\": [\"42\", \"43\"]}`` to delete two entities. The ID "
        "field name in Zabbix's API differs by entity type (groupid, "
        "hostid, ...) but this wrapper always accepts the generic ``ids`` "
        "list and forwards it correctly.",
        required=True,
    ),
]

# Standard parameters for mass operations
MASS_PARAMS: list[ParamDef] = [
    ParamDef(
        "params", "dict",
        "Mass operation parameters as a JSON dictionary. "
        "Must include the object IDs and the properties to add/remove/update.",
        required=True,
    ),
]
