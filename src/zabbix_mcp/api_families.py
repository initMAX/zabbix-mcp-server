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

"""Which API family a call reaches besides the one in its name.

A tool is switched on or off, and a token is scoped, by the family in the
tool's name: ``host_get`` is "host". The call itself can reach further:
``host_get`` with ``selectMacros`` returns user macros, ``host_update`` with
``macros`` writes them, and ``configuration_export`` hands out whole hosts,
templates and media types. This module holds the one map from such a
parameter to the family it belongs to, and the two rules that are applied
to it:

* ``[server].disabled_tools`` and ``[server].tools`` are the operator's
  switch. A select, a nested object or an export / import of a family that
  is switched off is refused, whatever tool it comes through.
  ``disabled_tools`` is held strictly, also for what an export or an import
  carries without naming it: an export of hosts or templates holds their
  items, triggers, graphs, discovery rules, web scenarios, value maps and
  user macros, and an import whose part rules are on (items, triggers,
  templateLinkage ...) writes those parts to existing hosts and templates.
  Each of them is refused when its family is named in ``disabled_tools``.
* A token scope is finer and is used for every-day reads, so only the
  families of the scope groups ``users`` and ``administration`` are held
  back from a token that lacks them (user macros, users, user groups, roles,
  proxies, maps, images ...). A select of a monitoring or template family
  (the host of an item, the items of a host) stays allowed across scopes:
  the common read calls rely on it.
* ``configuration`` is a scope of its own. A token that holds it may export
  and import what the tool covers: whole hosts and templates with their
  parts, their groups and media types. An export contains the text values
  of the user macros of those hosts and templates and an import writes
  them, so the scope is for a token that may see and write them. Maps and
  images, families of ``administration`` themselves, still need their own
  scope.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Iterable

#: selectXxx (lower case) -> the family whose objects it returns. A select
#: that returns a part of the object itself (tags, inventory, preprocessing,
#: operations ...) has no family of its own and is not listed.
SELECT_FAMILY: dict[str, str] = {
    "selecthosts": "host",
    "selectparenthost": "host",
    "selectassignedhosts": "host",
    "selectitems": "item",
    "selecttriggers": "trigger",
    "selecttrigger": "trigger",
    "selectrelatedobject": "trigger",
    "selectgraphs": "graph",
    "selectgraphitems": "graphitem",
    "selectgroups": "hostgroup",
    "selecthostgroups": "hostgroup",
    "selecttemplategroups": "templategroup",
    "selectparenttemplates": "template",
    "selecttemplates": "template",
    "selectmacros": "usermacro",
    "selectinterfaces": "hostinterface",
    "selectinterface": "hostinterface",
    "selectdiscoveries": "discoveryrule",
    "selectdiscoveryrule": "discoveryrule",
    "selectdiscoveryrules": "discoveryrule",
    "selectdiscoveryruleprototype": "discoveryruleprototype",
    "selectdiscoveryruleprototypes": "discoveryruleprototype",
    "selecthttptests": "httptest",
    "selectdashboards": "templatedashboard",
    "selectvaluemaps": "valuemap",
    "selectvaluemap": "valuemap",
    "selecthostprototypes": "hostprototype",
    "selecthostprototype": "hostprototype",
    "selectusers": "user",
    "selectmedias": "user",
    "selectusrgrps": "usergroup",
    "selectusergroups": "usergroup",
    "selectmediatypes": "mediatype",
    "selectrole": "role",
    "selectactions": "action",
    "selectalerts": "alert",
    "selectlastevent": "event",
    "selectproblemevents": "event",
    "selectproxies": "proxy",
    "selectproxygroup": "proxygroup",
    "selectproxygroups": "proxygroup",
    "selectdrules": "drule",
    "selectdchecks": "dcheck",
    "selectdhosts": "dhost",
    "selectdservices": "dservice",
    "selecticonmap": "iconmap",
}

#: where the same select means another family on one object
_SELECT_FAMILY_OF: dict[tuple[str, str], str | None] = {
    # the groups of a template are template groups (6.2 and later)
    ("template", "selectgroups"): "templategroup",
    # the interfaces of a host prototype are part of the prototype
    ("hostprototype", "selectinterfaces"): None,
    # a trigger prototype depends on prototypes and on triggers
    ("triggerprototype", "selectdependencies"): "trigger",
    # what a discovery rule holds are prototypes
    ("discoveryrule", "selectitems"): "itemprototype",
    ("discoveryrule", "selecttriggers"): "triggerprototype",
    ("discoveryrule", "selectgraphs"): "graphprototype",
    ("discoveryruleprototype", "selectitems"): "itemprototype",
    ("discoveryruleprototype", "selecttriggers"): "triggerprototype",
    ("discoveryruleprototype", "selectgraphs"): "graphprototype",
}

#: object -> nested list of a write -> the family whose objects it creates,
#: changes or deletes. A list that only refers to other objects by id (the
#: groups or templates of a host) is not one.
NESTED_WRITE_FAMILY: dict[str, dict[str, str]] = {
    "host": {"macros": "usermacro", "interfaces": "hostinterface"},
    "template": {"macros": "usermacro"},
    "hostprototype": {"macros": "usermacro"},
}

#: configuration.export "options" and configuration.import "rules": the kind
#: of object -> its family. The parts of a host or a template (items,
#: triggers, graphs, value maps ...) come and go with it; they are listed in
#: CONFIGURATION_PART_FAMILY and held to ``disabled_tools``.
CONFIGURATION_FAMILY: dict[str, str] = {
    "hosts": "host",
    "templates": "template",
    "mediatypes": "mediatype",
    "maps": "map",
    "images": "image",
    "host_groups": "hostgroup",
    "hostgroups": "hostgroup",
    "groups": "hostgroup",
    "template_groups": "templategroup",
    "templategroups": "templategroup",
    # Zabbix 8.0
    "dashboards": "dashboard",
    "global_regexes": "regexp",
    "globalregexes": "regexp",
}

#: The parts of a host or a template: the rule of configuration.import that
#: writes them (lower case, without "_") -> their families. An export of a
#: host or a template holds all of them.
CONFIGURATION_PART_FAMILY: dict[str, tuple[str, ...]] = {
    "items": ("item",),
    "triggers": ("trigger",),
    "graphs": ("graph",),
    "discoveryrules": ("discoveryrule", "itemprototype", "triggerprototype", "graphprototype", "hostprototype"),
    "httptests": ("httptest",),
    "valuemaps": ("valuemap",),
    "templatedashboards": ("templatedashboard",),
    # links and unlinks templates: no family of its own, a write to the host or template
    "templatelinkage": (),
}

#: the kinds whose objects carry parts and user macros
_HOLDS_PARTS = frozenset({"host", "template"})

#: families a host or a template cannot be written without. They are refused
#: only where the operator names them in ``disabled_tools``; a ``tools``
#: allowlist that simply does not list them keeps host_create with its
#: interfaces and a template import with its group working, and a token
#: needs no scope for them.
_PART_OF_THE_WRITE = frozenset({"hostinterface", "hostgroup", "templategroup"})

_IMPORT_SWITCHES = ("createMissing", "updateExisting", "deleteMissing")


@dataclass(frozen=True)
class Reach:
    """One parameter of a call that reaches another family."""
    parameter: str      # as the caller wrote it: "selectMacros", "macros", "options.hosts"
    family: str
    kind: str           # "select", "write" or "configuration"
    #: what an export or an import carries without naming it (the items and
    #: the user macros of a host, the host a part rule writes to): held to
    #: ``disabled_tools`` only. A ``tools`` list and a token scope are not
    #: asked, a token with ``configuration`` exports and imports whole hosts.
    switch_only: bool = False
    #: for the refusal, in place of "covers '<family>' objects"
    what: str = ""

    @property
    def part_of_the_write(self) -> bool:
        return self.kind != "select" and self.family in _PART_OF_THE_WRITE


def _object_of(method: str) -> str:
    text = str(method or "")
    return text.split(".", 1)[0].strip().lower() if "." in text else ""


def _rule_on(value: Any) -> bool:
    """Whether a rule of configuration.import does anything. A rule that is
    not the object Zabbix takes is counted as on."""
    if not isinstance(value, dict):
        return bool(value)
    return any(bool(value.get(switch)) for switch in _IMPORT_SWITCHES)


def reaches(method: str, params: Any) -> list[Reach]:
    """What *params* of *method* reach outside the method's own family."""
    own = _object_of(method)
    verb = str(method or "").split(".", 1)[-1].strip().lower() if own else ""
    found: list[Reach] = []
    seen: set[tuple[str, str]] = set()

    def add(parameter: str, family: str | None, kind: str, what: str = "") -> None:
        if not family or family == own or (kind, family) in seen:
            return
        seen.add((kind, family))
        found.append(Reach(parameter, family, kind, switch_only=bool(what), what=what))

    objects: Iterable[Any] = params if isinstance(params, (list, tuple)) else [params]
    for one in objects:
        if not isinstance(one, dict):
            continue
        if own == "configuration":
            section = "options" if verb == "export" else "rules"
            listed = one.get(section)
            if isinstance(listed, dict):
                carried: list[tuple[str, str, str]] = []
                for key, value in listed.items():
                    if section == "options" and not value:
                        continue        # an empty list exports nothing
                    if section == "rules" and not _rule_on(value):
                        continue
                    parameter = f"{section}.{key}"
                    lowered = str(key).lower()
                    family = CONFIGURATION_FAMILY.get(lowered, CONFIGURATION_FAMILY.get(lowered.replace("_", "")))
                    if family is not None:
                        add(parameter, family, "configuration")
                        if family in _HOLDS_PARTS:
                            # what a host or a template holds comes and goes with it
                            carried.append((parameter, "usermacro", f"covers the user macros of the {family}s"))
                            if section == "options":
                                for part, families in CONFIGURATION_PART_FAMILY.items():
                                    if part == "templatedashboards" and family != "template":
                                        continue
                                    carried.extend((parameter, one_family,
                                                    f"covers the '{one_family}' objects of the {family}s")
                                                   for one_family in families)
                        continue
                    if section != "rules":
                        continue
                    # a rule for a part: it writes that part, on hosts and
                    # templates that exist. A rule this map does not know is
                    # taken as one.
                    for one_family in CONFIGURATION_PART_FAMILY.get(lowered.replace("_", ""), ()):
                        carried.append((parameter, one_family, f"writes '{one_family}' objects"))
                    carried.extend((parameter, holder, f"writes to existing {holder}s")
                                   for holder in sorted(_HOLDS_PARTS))
                # after the kinds that are named, so that those are what a
                # ``tools`` list and a token scope are asked about
                for parameter, family, what in carried:
                    add(parameter, family, "configuration", what)
            continue
        nested = NESTED_WRITE_FAMILY.get(own, {})
        for key, value in one.items():
            if not isinstance(key, str) or value is None:
                continue
            lowered = key.lower()
            if lowered.startswith("select"):
                # select_alerts is selectAlerts to Zabbix up to 7.0
                lowered = lowered.replace("_", "")
                family = _SELECT_FAMILY_OF.get((own, lowered), SELECT_FAMILY.get(lowered))
                add(key, family, "select")
            elif lowered in nested and verb not in ("get",):
                add(key, nested[lowered], "write")
    return found


class FamilyPolicy:
    """``[server].tools`` and ``[server].disabled_tools`` as one question:
    is this family switched off on this server?"""

    def __init__(self, tools: Iterable[str] | None = None, disabled: Iterable[str] | None = None,
                 known: Iterable[str] | None = None) -> None:
        self._tools = None if tools is None else {str(t).strip().lower() for t in tools}
        self._disabled = {str(t).strip().lower() for t in (disabled or [])}
        # the families that have tools: only those can be listed in "tools",
        # so only those are held to it
        self._known = None if known is None else {str(k).lower() for k in known}

    def disabled(self, family: str) -> bool:
        """Named in ``disabled_tools``."""
        return bool(family) and family.lower() in self._disabled

    def off(self, family: str) -> str | None:
        """The setting that switches *family* off, or None."""
        name = (family or "").lower()
        if not name:
            return None
        if name in self._disabled:
            return "disabled_tools"
        if self._tools is not None and name not in self._tools and (self._known is None or name in self._known):
            return "tools"
        return None

    def refusal(self, method: str, params: Any, through: str) -> str | None:
        """Why this server does not send *method* with *params*, or None."""
        own = _object_of(method)
        setting = self.off(own)
        if setting:
            return _server_refusal(str(method).strip(), None, own, setting, through)
        for reach in reaches(method, params):
            setting = "disabled_tools" if self.disabled(reach.family) else (
                None if reach.part_of_the_write or reach.switch_only else self.off(reach.family))
            # A "tools" list names what is offered, not what a call may touch:
            # host_get with selectItems on a server that lists only "host" is
            # ordinary use. Left out of the list, only the families that hold
            # users, credentials and server administration are kept back.
            if setting == "tools" and reach.family.lower() not in _restricted_families():
                setting = None
            if setting:
                return _server_refusal(str(method).strip(), reach, reach.family, setting, through)
        return None


def _server_refusal(method: str, reach: Reach | None, family: str, setting: str, through: str) -> str:
    how = ("are switched off on this server ([server].disabled_tools)" if setting == "disabled_tools"
           else "are not among the tools of this server ([server].tools)")
    if reach is None:
        return f"{method} was not sent: the '{family}' tools {how}, and {through} does not go around that."
    if reach.what:
        # carried by an export or an import without being named: there is
        # nothing to leave out but the kind (or the rule) itself
        return (f"{method} was not sent: '{reach.parameter}' {reach.what}, and the '{family}' tools {how}. "
                f"An export or import cannot leave them out: leave '{reach.parameter}' out, or the operator "
                f"takes '{family}' out of [server].disabled_tools.")
    what = {"select": "returns", "write": "writes", "configuration": "covers"}[reach.kind]
    return (f"{method} was not sent: '{reach.parameter}' {what} '{family}' objects, and the '{family}' tools "
            f"{how}. Leave '{reach.parameter}' out.")


def _restricted_families() -> frozenset[str]:
    from zabbix_mcp.config import TOOL_GROUPS
    return frozenset(TOOL_GROUPS.get("users", [])) | frozenset(TOOL_GROUPS.get("administration", []))


def token_scope_error(method: str, params: Any) -> str | None:
    """Why the calling token may not send *params* of *method*, or None.

    The token's scope for the method itself is checked by the caller
    (``check_token_authorization``); this is about what the parameters reach.
    """
    from zabbix_mcp.token_store import current_token_info
    token = current_token_info.get()
    if token is None:
        return None
    scopes = list(getattr(token, "scopes", None) or [])
    if not scopes or "*" in scopes:
        return None
    from zabbix_mcp.config import _expand_tool_groups
    allowed = set(_expand_tool_groups(scopes))
    restricted = _restricted_families()
    for reach in reaches(method, params):
        if reach.family in allowed or reach.part_of_the_write or reach.switch_only:
            continue
        if reach.family in restricted:
            what = {"select": "returns", "write": "writes", "configuration": "covers"}[reach.kind]
            return (f"Token '{getattr(token, 'name', '')}' scope does not include '{reach.family}': "
                    f"'{reach.parameter}' of {str(method).strip()} {what} '{reach.family}' objects. "
                    f"Leave '{reach.parameter}' out, or use a token with that scope. "
                    f"Allowed scopes: {', '.join(scopes)}")
    return None
