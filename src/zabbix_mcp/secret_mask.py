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

"""Credentials stored in Zabbix stay out of tool answers (``[server].mask_secrets``).

Zabbix returns the credentials it stores to any API caller that may read the
object: the password of a media type, the token in a webhook's parameters, a
chat webhook URL saved as a media address, the SNMP community of an
interface. Through this server such a value ends up in the transcript of the
session that asked. With ``[server].mask_secrets = true``:

* the values of the fields listed in ``MASKED_FIELDS`` are replaced by
  ``MASK`` in what ``ClientManager.call`` and ``call_with_session`` return
  (``mask_answer``), which is where every tool gets its data: the generated
  tools, ``zabbix_raw_api_call``, the extension tools and the resources;
* a write that carries ``MASK`` in one of those fields is refused before it
  is sent, so the marker is never stored in place of the credential
  (``refuse_marker``);
* a configuration export that holds such a value is refused instead of
  returned with markers in it: a masked export cannot be imported.

The option is off by default, and while it is off none of this code runs:
``ClientManager.call`` hands the answer of Zabbix on as it is.

What the server needs for itself is not masked. The login, the version and
time zone lookups and the health check do not go through ``call``; the data
of a report is read inside ``internal_calls()``.

Three kinds of value are never replaced, on any field: an empty one (a
marker there would claim that a secret exists), one made of macros only
(``{$SNMP_COMMUNITY}``, ``{ALERT.SENDTO}``: it says where the secret is kept
and is not one itself), and anything in a field that is not in the table.
See docs/SECRET-MASKING.md.
"""

from __future__ import annotations

import contextvars
import json
import re
from contextlib import contextmanager
from typing import Any, Callable, Iterator

#: What a masked value is replaced by. One fixed text, so that a write which
#: sends it back can be recognised and refused.
MASK = "********"


class MaskedSecretError(ValueError):
    """The call was refused because of ``[server].mask_secrets`` (a
    ValueError: every tool reports its text to the caller)."""


# True while the server reads from Zabbix for its own work inside a tool call
# (the data of a report), and while one guarded call is under way, so that the
# calls it makes itself are not guarded a second time.
_internal: "contextvars.ContextVar[bool]" = contextvars.ContextVar("secret_mask_internal", default=False)


@contextmanager
def internal_calls() -> Iterator[None]:
    """Zabbix calls made inside this block are the server's own: their
    answers are not masked and nothing is refused."""
    token = _internal.set(True)
    try:
        yield
    finally:
        _internal.reset(token)


def is_internal() -> bool:
    return _internal.get()


# -- what a value is ---------------------------------------------------------

# One macro: a user macro with an optional context ({$TOKEN}, {$PSK:"host"}),
# an LLD macro ({#COMMUNITY}) or a built-in one ({ALERT.SENDTO}, {HOST.HOST1}).
_MACRO = r"(?:\{\$[A-Za-z0-9_.]+(?::[^{}]*)?\}|\{#[A-Za-z0-9_.]+\}|\{[A-Z][A-Z0-9_.]*\})"
# A value made of macros only, optionally behind the scheme of an HTTP
# Authorization header ("Bearer {$API.TOKEN}").
_MACROS_ONLY = re.compile(rf"\s*(?:(?:bearer|basic|token)\s+)?(?:{_MACRO}\s*)+", re.IGNORECASE)
# A placeholder the stock media types ship with ("<PLACE BOT TOKEN>"): it says
# that nothing was filled in yet, which is worth seeing and is no secret.
_PLACEHOLDER = re.compile(r"\s*<[^<>\n]{1,120}>\s*")
_URL = re.compile(r"\s*https?://", re.IGNORECASE)
# The name of a webhook parameter, HTTP header, query field or scenario
# variable whose value is a credential. "Authorization" is one, "author" is not.
_CREDENTIAL_NAME = re.compile(r"passw|token|secret|key|auth(?!or(?![a-z]))|bearer|cookie", re.IGNORECASE)
# ... and one whose value is a credential when it is an http(s) address: the
# address of an incoming webhook is all it takes to post to the channel.
_ADDRESS_NAME = re.compile(r"webhook|endpoint", re.IGNORECASE)


def _is_secret(value: Any) -> bool:
    """A text that is neither empty, nor made of macros only, nor a placeholder."""
    return (isinstance(value, str) and value.strip() != ""
            and not _MACROS_ONLY.fullmatch(value) and not _PLACEHOLDER.fullmatch(value))


def _is_url(value: Any) -> bool:
    return isinstance(value, str) and _URL.match(value) is not None


# A media address that is a key and not an address: one run of 24 or more
# letters, digits, "-" and "_" with both letters and digits in it (the
# integration key of a paging service, the user key of a push service, which
# a webhook media type reads through {ALERT.SENDTO}). An e-mail address, a
# phone number, a chat or channel ID and a name are not of that form.
_KEY_LIKE = re.compile(r"\s*(?=[A-Za-z0-9_-]*[A-Za-z])(?=[A-Za-z0-9_-]*[0-9])[A-Za-z0-9_-]{24,}\s*")


def _is_address_credential(value: Any) -> bool:
    """A media address that is a credential: an http(s) address (an incoming
    webhook), or a key in the place of an address."""
    return isinstance(value, str) and (_URL.match(value) is not None or _KEY_LIKE.fullmatch(value) is not None)


def _proxy_has_password(value: Any) -> bool:
    """``http_proxy`` written as ``[scheme://]user:password@host[:port]`` with
    a password that is neither empty nor a macro."""
    if not isinstance(value, str):
        return False
    authority = value.strip().partition("://")[2] if "://" in value else value.strip()
    authority = authority.split("/", 1)[0]
    userinfo, at, _host = authority.rpartition("@")
    if not at or ":" not in userinfo:
        return False
    return _is_secret(userinfo.partition(":")[2])


def _is_credential_name(name: Any, value: Any) -> bool:
    text = str(name)
    return bool(_CREDENTIAL_NAME.search(text)) or (bool(_ADDRESS_NAME.search(text)) and _is_url(value))


# -- the rules: how the value of one field is masked --------------------------
#
# Each takes the value and the object it belongs to and returns the value to
# put in its place: the same object when nothing was masked.

def _mask_secret(value: Any, row: dict) -> Any:
    return MASK if _is_secret(value) else value


def _mask_address(value: Any, row: dict) -> Any:
    """``sendto``: an http(s) address is a credential, and so is a key kept
    in the place of an address; an e-mail address or a phone number is data.
    An e-mail media holds a list of addresses."""
    if isinstance(value, list):
        if not any(_is_address_credential(v) for v in value):
            return value
        return [MASK if _is_address_credential(v) else v for v in value]
    return MASK if _is_address_credential(value) else value


def _mask_proxy(value: Any, row: dict) -> Any:
    """``http_proxy``: the address of a proxy is data, one with a password in
    it is masked as a whole (a write that sends the marker back is refused)."""
    return MASK if _proxy_has_password(value) else value


# The keys of one name and value record, next to its IDs: a webhook parameter,
# a header or query field from 7.0 on, the parameter of a script media type.
_RECORD_KEYS = frozenset({"name", "value", "sortorder", "type"})


def _is_record(value: dict) -> bool:
    """One ``{"name": ..., "value": ...}`` record, as opposed to an object
    keyed by names in which one of the names happens to be "value"."""
    return "value" in value and all(
        isinstance(key, str) and (key in _RECORD_KEYS or key.endswith("id")) for key in value)


def _mask_pairs(value: Any, unnamed: bool) -> Any:
    """Name and value pairs in the three forms Zabbix has for them: a list of
    ``{"name": ..., "value": ...}``, one object ``{name: value}`` (HTTP
    headers before 7.0) and a list of such objects (query fields before 7.0).
    A value is masked when its name says it is a credential. *unnamed*: a
    record without a name (the parameters of a script media type have a
    position only) is masked whatever it is, as there is nothing to judge
    it by."""
    if isinstance(value, list):
        for index, entry in enumerate(value):
            if isinstance(entry, dict):
                _mask_pairs(entry, unnamed)
            elif unnamed and _is_secret(entry):
                value[index] = MASK
    elif isinstance(value, dict):
        record = _is_record(value)
        if "value" in value and (record or "name" in value):
            named = "name" in value
            if (_is_credential_name(value["name"], value["value"]) if named else unnamed) \
                    and _is_secret(value["value"]):
                value["value"] = MASK
        if not record:
            # an object keyed by names ({"token": ..., "value": ...}): every
            # key is judged by its own name, a key called "value" included
            for name, entry in value.items():
                if _is_credential_name(name, entry) and _is_secret(entry):
                    value[name] = MASK
    return value


def _mask_named(value: Any, row: dict) -> Any:
    return _mask_pairs(value, unnamed=False)


def _mask_parameters(value: Any, row: dict) -> Any:
    return _mask_pairs(value, unnamed=True)


def _mask_lines(value: Any, row: dict) -> Any:
    """``exec_params`` of a script media type before 6.4: one parameter per
    line, without names."""
    if not isinstance(value, str):
        return value
    lines = value.split("\n")
    masked = [MASK if _is_secret(line) else line for line in lines]
    return "\n".join(masked) if masked != lines else value


def _mask_json_pairs(value: Any, row: dict) -> Any:
    """The parameters of a sent webhook: the name and value pairs of the
    media type with the macros filled in, as one JSON text. A text that is
    not JSON cannot be judged by name and is masked as a whole."""
    if not isinstance(value, str) or not value.strip():
        return value
    try:
        parsed = json.loads(value)
    except ValueError:
        return MASK
    if not isinstance(parsed, (dict, list)):
        return value
    before = json.dumps(parsed, ensure_ascii=False)
    after = json.dumps(_mask_pairs(parsed, unnamed=False), ensure_ascii=False)
    return after if after != before else value


def _mask_secret_macro(value: Any, row: dict) -> Any:
    """The value of a user macro of type 1 (secret text). Zabbix does not
    return it; this is for a release or a method that would."""
    return MASK if str(row.get("type")) == "1" and _is_secret(value) else value


def _mask_audit_details(value: Any, row: dict) -> Any:
    """``details`` of an audit record (6.0 and later): one JSON text,
    ``{"user.medias[3].sendto": ["add", "<new>"]}``. A media address that was
    added or changed is recorded there as it was typed."""
    if not isinstance(value, str) or "sendto" not in value:
        return value
    try:
        details = json.loads(value)
    except ValueError:
        return value
    if not isinstance(details, dict):
        return value
    changed = False
    for key, entry in details.items():
        if not str(key).lower().rstrip("]0123456789[").endswith("sendto"):
            continue
        masked = _mask_address(entry, row)
        if masked is not entry:
            details[key] = masked
            changed = True
    return json.dumps(details, ensure_ascii=False) if changed else value


#: A credential as one text: everything but an empty value and macros.
SECRET = "secret"
#: ``sendto``: masked when it is an http(s) address or a key in its place.
ADDRESS = "address"
#: ``http_proxy``: masked when the address carries a password.
PROXY = "proxy"
#: Name and value pairs: a value is masked when its name says it is a
#: credential (password, passwd, token, secret, key, auth, bearer, cookie; or
#: webhook / endpoint with an http(s) address as the value).
NAMED = "named"
#: As NAMED, and a record without a name is masked as well.
PARAMETERS = "parameters"
#: One unnamed parameter per line.
LINES = "lines"
#: Name and value pairs as one JSON text.
JSON_NAMED = "json_named"
#: The value of a user macro, when the macro is of the secret type.
SECRET_MACRO = "secret_macro"
#: The ``details`` text of an audit record.
AUDIT_DETAILS = "audit_details"

_RULES: dict[str, Callable[[Any, dict], Any]] = {
    SECRET: _mask_secret,
    ADDRESS: _mask_address,
    PROXY: _mask_proxy,
    NAMED: _mask_named,
    PARAMETERS: _mask_parameters,
    LINES: _mask_lines,
    JSON_NAMED: _mask_json_pairs,
    SECRET_MACRO: _mask_secret_macro,
    AUDIT_DETAILS: _mask_audit_details,
}


# -- the table ---------------------------------------------------------------

# Item, item prototype, LLD rule and LLD rule prototype share one set of
# properties.
_ITEM_FIELDS = {
    # password of an SSH, Telnet, JMX, database monitor or simple check item,
    # and the HTTP authentication password of an HTTP agent item
    "password": SECRET,
    # password of the SSL key file of an HTTP agent item
    "ssl_key_password": SECRET,
    # SSH agent items with public key authentication
    "privatekey": SECRET,
    # HTTP agent: request headers (Authorization, X-Api-Key, Cookie)
    "headers": NAMED,
    # HTTP agent: query fields (an API key in the query string)
    "query_fields": NAMED,
    # Script and Browser items: the parameters handed to the script
    "parameters": NAMED,
    # HTTP agent: the proxy, which may be written with its user and password
    "http_proxy": PROXY,
}

# Host, template (which answers with the same properties since 6.0) and proxy
# before 7.0 (a row of the same table).
_HOST_FIELDS = {
    # IPMI password
    "ipmi_password": SECRET,
    # pre-shared key of the agent encryption: returned up to 5.2, write-only
    # from 5.4 on
    "tls_psk": SECRET,
    # the identity is half of the pair and is treated as the key is
    "tls_psk_identity": SECRET,
}

#: object -> field -> rule. An object is what a method works on (the part of
#: the method name before the dot, see ``OBJECT_OF_METHOD``) or what a key of
#: another object holds (``NESTED_OBJECTS``). Field names are the ones of the
#: Zabbix API, 5.0 to 8.0, in lower case.
MASKED_FIELDS: dict[str, dict[str, str]] = {
    "mediatype": {
        # SMTP authentication password of an e-mail media type
        "passwd": SECRET,
        # OAuth of an e-mail media type (7.4 and later)
        "client_secret": SECRET,
        "access_token": SECRET,
        "refresh_token": SECRET,
        # webhook: name and value pairs (bot token, API key, endpoint
        # address); script media type from 6.4 on: values without a name
        "parameters": PARAMETERS,
        # script media type up to 6.2: the same parameters, one per line
        "exec_params": LINES,
    },
    "alert": {
        # the address the message went to: a chat webhook URL is a
        # credential. The same address quoted in another text of the row
        # (error, message, subject) is replaced as well.
        "sendto": ADDRESS,
        # the webhook parameters of the sent message with the macros filled
        # in. A column of the alerts table that alert.get returns with
        # output "extend"; the reference pages do not list it.
        "parameters": JSON_NAMED,
    },
    "media": {
        # a user's media address (user.get with selectMedias)
        "sendto": ADDRESS,
    },
    "script": {
        # SSH and Telnet scripts
        "password": SECRET,
        # SSH scripts with public key authentication
        "privatekey": SECRET,
        # webhook scripts
        "parameters": NAMED,
    },
    "item": _ITEM_FIELDS,
    "httptest": {
        # HTTP authentication of a web scenario
        "http_password": SECRET,
        "ssl_key_password": SECRET,
        "headers": NAMED,
        # scenario variables: {password} = ...
        "variables": NAMED,
        # the proxy of the scenario, which may be written with its user and password
        "http_proxy": PROXY,
    },
    "httpstep": {
        "headers": NAMED,
        "variables": NAMED,
        "query_fields": NAMED,
        # form fields of a step (a login form); a raw body is one text and
        # is left as it is
        "posts": NAMED,
    },
    "host": _HOST_FIELDS,
    "proxy": {
        # passive and active proxy encryption
        "tls_psk": SECRET,
        "tls_psk_identity": SECRET,
        # returned by proxy.get of 6.0, where a proxy is a row of hosts
        "ipmi_password": SECRET,
    },
    "autoregistration": {
        # the key new agents register with
        "tls_psk": SECRET,
        "tls_psk_identity": SECRET,
    },
    "snmp": {
        # "details" of an SNMP host interface: SNMPv1/v2c community and the
        # SNMPv3 passphrases
        "community": SECRET,
        "authpassphrase": SECRET,
        "privpassphrase": SECRET,
    },
    "dcheck": {
        # SNMP checks of a network discovery rule
        "snmp_community": SECRET,
        "snmpv3_authpassphrase": SECRET,
        "snmpv3_privpassphrase": SECRET,
    },
    "connector": {
        # HTTP authentication password
        "password": SECRET,
        # bearer token
        "token": SECRET,
        "ssl_key_password": SECRET,
        # the proxy of the connector, which may be written with its user and password
        "http_proxy": PROXY,
    },
    "authentication": {
        # LDAP bind password (5.2 to 6.0; in the user directory from 6.2 on)
        "ldap_bind_password": SECRET,
    },
    "userdirectory": {
        # LDAP bind password
        "bind_password": SECRET,
        # private key of the SAML service provider (8.0). The certificates
        # next to it are public and are not masked.
        "sp_private_key": SECRET,
    },
    "mfa": {
        # Duo Universal Prompt client secret (7.0 and later)
        "client_secret": SECRET,
    },
    "opcommand": {
        # the remote command of an action operation, 5.0 and 5.2 (a script
        # of its own from 5.4 on)
        "password": SECRET,
        "privatekey": SECRET,
    },
    "usermacro": {
        # only for a macro of type 1 (secret text), whose value Zabbix does
        # not return; a text macro is data and a Vault macro is a path
        "value": SECRET_MACRO,
    },
    "auditlog": {
        # media addresses recorded when a user's media was added or changed
        "details": AUDIT_DETAILS,
    },
}

#: API object (the method name before the dot, lower case) -> object of the table.
OBJECT_OF_METHOD: dict[str, str] = {
    "mediatype": "mediatype",
    "alert": "alert",
    "usermedia": "media",
    "script": "script",
    "item": "item",
    "itemprototype": "item",
    "discoveryrule": "item",
    "discoveryruleprototype": "item",
    "httptest": "httptest",
    "host": "host",
    "template": "host",
    "proxy": "proxy",
    "autoregistration": "autoregistration",
    "dcheck": "dcheck",
    "connector": "connector",
    "authentication": "authentication",
    "userdirectory": "userdirectory",
    "mfa": "mfa",
    "usermacro": "usermacro",
    "auditlog": "auditlog",
}

#: Key of any object (lower case) -> object of the table its value holds: the
#: answers of the selectXxx parameters, at any depth, and the same keys in
#: what a write sends.
NESTED_OBJECTS: dict[str, str] = {
    # user.get selectMedias; "user_medias" is what user.create took up to 5.0
    "medias": "media",
    "user_medias": "media",
    # user.get, alert.get selectMediatypes
    "mediatypes": "mediatype",
    # event.get, problem.get selectAlerts
    "alerts": "alert",
    # selectItems, selectItemPrototypes, selectDiscoveries, selectDiscoveryRule(s),
    # selectDiscoveryRulePrototype(s)
    "items": "item",
    "itemprototypes": "item",
    "discoveries": "item",
    "discoveryrule": "item",
    "discoveryrules": "item",
    "discoveryruleprototype": "item",
    "discoveryruleprototypes": "item",
    # host.get, template.get selectHttpTests; httptest.get selectSteps
    "httptests": "httptest",
    "steps": "httpstep",
    # selectHosts, selectTemplates, selectParentTemplates, selectParentHost,
    # proxy.get selectAssignedHosts
    "hosts": "host",
    "templates": "host",
    "parenttemplates": "host",
    "parenthost": "host",
    "assignedhosts": "host",
    # proxygroup.get selectProxies
    "proxies": "proxy",
    # the SNMP settings of an interface (host.get selectInterfaces,
    # hostinterface.get, a host prototype's own interfaces)
    "details": "snmp",
    # drule.get selectDChecks
    "dchecks": "dcheck",
    # selectMacros of a host, template or host prototype
    "macros": "usermacro",
    # action.get selectOperations on 5.0 and 5.2
    "opcommand": "opcommand",
    # event.get selectRelatedObject: the item or LLD rule of an internal
    # event. The other objects an event can belong to (trigger, discovered
    # host or service, service) have none of the item fields.
    "relatedobject": "item",
}

# Methods whose answers hold measured values only, in numbers that make a
# walk over every row worth saving.
_VALUES_ONLY = frozenset({"history", "trend"})


def _is_id_map(node: dict) -> bool:
    """``preservekeys``: the objects keyed by their ID instead of in a list.
    Also the answer of script.getscriptsbyhosts / getscriptsbyevents: a list
    of scripts under each host or event ID."""
    return bool(node) and all(isinstance(v, (dict, list)) for v in node.values()) \
        and all(str(k).isdigit() for k in node)


# -- answers -----------------------------------------------------------------

def _alert_addresses(row: dict) -> list[str]:
    value = row.get("sendto")
    return [v.strip() for v in (value if isinstance(value, list) else [value]) if _is_address_credential(v)]


def _mask_node(node: Any, kind: str | None) -> None:
    if isinstance(node, list):
        for item in node:
            _mask_node(item, kind)
        return
    if not isinstance(node, dict):
        return
    if _is_id_map(node):
        for item in node.values():
            _mask_node(item, kind)
        return
    fields = MASKED_FIELDS.get(kind, {})
    addresses = _alert_addresses(node) if kind == "alert" else []
    for key in list(node):
        value = node[key]
        name = key.lower() if isinstance(key, str) else key
        rule = fields.get(name)
        if rule is not None:
            masked = _RULES[rule](value, node)
            if masked is not value:
                node[key] = masked
        elif isinstance(value, (dict, list)):
            _mask_node(value, NESTED_OBJECTS.get(name))
    for address in addresses:
        # an alert quotes its address in the error of a failed delivery, and
        # a webhook has it among its parameters (JSON may write "/" as "\/")
        for spelled in (address, address.replace("/", "\\/")):
            for key, value in node.items():
                if isinstance(value, str) and spelled in value:
                    node[key] = value.replace(spelled, MASK)


def _mask_export_values(node: Any) -> None:
    """Mask the credentials in objects written the way an export writes them
    (the 'before' and 'after' of configuration.importcompare). What is a
    credential here is what gets an export refused: a single-value field of
    the table, or a name and value pair whose name says so."""
    if isinstance(node, list):
        for item in node:
            _mask_export_values(item)
        return
    if not isinstance(node, dict):
        return
    if isinstance(node.get("value"), str) and "name" in node \
            and _is_credential_name(node["name"], node["value"]) and _is_secret(node["value"]):
        node["value"] = MASK
    for key, value in node.items():
        if isinstance(value, (dict, list)):
            _mask_export_values(value)
        elif isinstance(key, str) and key.lower() in _EXPORT_SECRET_KEYS and _is_secret(value):
            node[key] = MASK
        elif isinstance(key, str) and key.lower() in _EXPORT_PROXY_KEYS and _proxy_has_password(value):
            node[key] = MASK


def mask_answer(method: str, result: Any) -> Any:
    """*result*, the answer of Zabbix to *method*, with the values of the
    fields in ``MASKED_FIELDS`` replaced by ``MASK``. The answer is changed
    in place and returned."""
    obj, _, verb = str(method).lower().partition(".")
    if obj == "configuration" and verb == "export":
        _refuse_export_with_credentials(result)
        return result
    if obj == "configuration" and verb == "importcompare":
        # a comparison is read, not imported, so it is masked and not refused;
        # its objects carry the field names of an export, under keys
        # (updated, removed, before, after) the table walk knows nothing of
        _mask_export_values(result)
        return result
    if obj in _VALUES_ONLY or not isinstance(result, (dict, list)):
        return result
    _mask_node(result, OBJECT_OF_METHOD.get(obj))
    return result


# -- writes ------------------------------------------------------------------

# Methods that store nothing: what they are sent cannot replace a credential.
_READ_VERBS = frozenset({
    "get", "version", "export", "getsli", "getscriptsbyhosts", "getscriptsbyevents",
    "checkauthentication",
})


def _marker_paths(value: Any, path: str, found: list[str]) -> None:
    """Where in the value of one field of the table the marker is."""
    if isinstance(value, str):
        if MASK in value.split("\n"):
            found.append(path)
    elif isinstance(value, list):
        for index, item in enumerate(value):
            _marker_paths(item, f"{path}[{index}]", found)
    elif isinstance(value, dict):
        for key, item in value.items():
            _marker_paths(item, f"{path}.{key}", found)


def _find_marker(node: Any, kind: str | None, path: str, found: list[str]) -> None:
    if isinstance(node, list):
        for index, item in enumerate(node):
            _find_marker(item, kind, f"{path}[{index}]", found)
        return
    if not isinstance(node, dict):
        return
    fields = MASKED_FIELDS.get(kind, {})
    for key, value in node.items():
        name = key.lower() if isinstance(key, str) else key
        here = f"{path}.{key}" if path else str(key)
        if name in fields:
            _marker_paths(value, here, found)
        elif isinstance(value, (dict, list)):
            _find_marker(value, NESTED_OBJECTS.get(name), here, found)


# A value that is the marker and nothing else, in the three formats of a
# configuration import: YAML (key: '********'), JSON ("key": "********") and
# XML (<key>********</key>). The export formats name their fields differently
# from the API, so every key is looked at, not only those of the table.
#
# Looked for by hand, from each marker outwards, and not with one pattern over
# the source: a pattern that begins with a name of any length was tried at
# every character of a long run of letters and read the rest of the run each
# time (seconds for 20 000 letters, hours for a source of megabytes). From a
# marker, each character between it and the one before is read once.
_SPACE_RUN = re.compile(r"\s*")
_NAME_RUN = re.compile(r"[A-Za-z0-9_]*")
#: a longer name is shown by its first characters; more names than this are counted
_MARKER_KEY_CHARS = 64
_MARKER_KEYS_NAMED = 20


def _run_start(source: str, end: int, run: re.Pattern) -> int:
    """Where the run of *run* characters that ends at *end* starts."""
    size = 64
    while True:
        start = max(0, end - size)
        length = run.match(source[start:end][::-1]).end()
        if length < end - start or start == 0:
            return end - length
        size *= 4


def _name_before(source: str, end: int) -> tuple[str, int]:
    """(the name that ends at *end*, where it starts): the letters, digits and
    underscores in front of *end*, without the digits at its start."""
    start = _run_start(source, end, _NAME_RUN)
    while start < end and source[start] in "0123456789":
        start += 1
    return source[start:min(end, start + _MARKER_KEY_CHARS)], start


def _marker_keys(source: str) -> list[str]:
    """The keys of *source* whose value is the marker and nothing else, sorted."""
    keys: set[str] = set()
    at = source.find(MASK)
    while at != -1:
        end = at + len(MASK)
        # what precedes: a quote, white space, then "key:" or "<key>"
        quoted = source[at - 1:at] in ("'", '"') if at else False
        before = _run_start(source, at - 1 if quoted else at, _SPACE_RUN)
        opener = source[before - 1:before] if before else ""
        if opener == ":":
            # what follows: a quote, white space, then the end of the value
            after = _SPACE_RUN.match(source, end + 1 if source[end:end + 1] in ("'", '"') else end)
            if (after.end() == len(source) or source[after.end()] in ",}]"
                    or "\n" in source[after.start():after.end()]):
                before = _run_start(source, before - 1, _SPACE_RUN)
                if source[before - 1:before] in ("'", '"') and before:
                    before -= 1
                name, _ = _name_before(source, before)
                if name:
                    keys.add(name)
        elif opener == ">" and not quoted and source.startswith("</", _SPACE_RUN.match(source, end).end()):
            name, start = _name_before(source, before - 1)
            # the name is all that stands between "<" and ">"
            if name and start and source[start - 1] == "<":
                keys.add(name)
        at = source.find(MASK, at + 1)
    return sorted(keys)


_WHAT_TO_DO = (
    "Leave the field out: on an update Zabbix keeps the value it has stored (a list such as parameters, "
    "medias or interfaces is replaced as a whole, so leave the whole list out). Or send the real value, "
    "or ask an administrator to switch [server].mask_secrets off."
)


def refuse_marker(method: str, params: Any) -> None:
    """Refuse a write that would store ``MASK`` in place of a credential.
    Raises ``MaskedSecretError`` before anything is sent."""
    obj, _, verb = str(method).lower().partition(".")
    if obj == "configuration" and verb in ("import", "importcompare"):
        source = params.get("source") if isinstance(params, dict) else None
        if isinstance(source, str) and MASK in source:
            keys = _marker_keys(source)
            if keys:
                named = ", ".join(keys[:_MARKER_KEYS_NAMED])
                if len(keys) > _MARKER_KEYS_NAMED:
                    named += f" and {len(keys) - _MARKER_KEYS_NAMED} more"
                raise MaskedSecretError(
                    f"{method} was not sent: the value of {named} in the source is '{MASK}', the "
                    "marker this server returns in place of a stored credential ([server].mask_secrets is "
                    "on), not the credential. The import would store the marker. Put the real value into "
                    "the source, or take the field out of it."
                )
        return
    if verb in _READ_VERBS:
        return
    found: list[str] = []
    _find_marker(params, OBJECT_OF_METHOD.get(obj), "", found)
    if found:
        raise MaskedSecretError(
            f"{method} was not sent: {', '.join(found)} is '{MASK}', the marker this server returns in "
            "place of a stored credential ([server].mask_secrets is on), not the credential. Zabbix "
            f"would store the marker over it, so nothing was changed. {_WHAT_TO_DO}"
        )


# -- configuration export ----------------------------------------------------

# The fields of an export that hold a credential as one text: those of the
# table and the names the export formats use for the same values.
_EXPORT_SECRET_KEYS = frozenset(
    {field for fields in MASKED_FIELDS.values() for field, rule in fields.items() if rule == SECRET}
)
# ... and those that hold one only when a password is written into them.
_EXPORT_PROXY_KEYS = frozenset(
    {field for fields in MASKED_FIELDS.values() for field, rule in fields.items() if rule == PROXY}
)


#: the value of a YAML line: from its first character that is no white space to
#: its last that is no space or tab
_YAML_VALUE = r"\S(?:.*[^ \t\n])?"


def _export_patterns(keys: frozenset[str]) -> tuple[re.Pattern, ...]:
    names = "|".join(sorted(map(re.escape, keys), key=len, reverse=True))
    return (
        # YAML: "key: value" on a line of its own. The value ends at its last
        # character that is no space or tab, and is written so that it is found
        # in one pass: as "\S.*?" in front of "[ \t]*$" it was tried at every
        # space of a run inside the value, which read the rest of the run each
        # time (a second for 20 000 spaces in one line of an export).
        re.compile(rf"^[ \t-]*(?P<key>{names})[ \t]*:[ \t]*(?P<value>{_YAML_VALUE})[ \t]*$", re.MULTILINE),
        # JSON
        re.compile(rf'"(?P<key>{names})"\s*:\s*"(?P<value>(?:[^"\\]|\\.)*)"'),
        # XML
        re.compile(rf"<(?P<key>{names})>(?P<value>[^<]*)</"),
    )


_EXPORT_SECRETS = _export_patterns(_EXPORT_SECRET_KEYS)
_EXPORT_PROXIES = _export_patterns(_EXPORT_PROXY_KEYS)
_EXPORT_PAIRS = (
    # YAML: "name: X" followed by "value: Y" (headers, parameters, variables)
    re.compile(rf"^[ \t-]*name[ \t]*:[ \t]*(?P<key>{_YAML_VALUE})[ \t]*\n"
               rf"[ \t]*value[ \t]*:[ \t]*(?P<value>{_YAML_VALUE})[ \t]*$", re.MULTILINE),
    # JSON
    re.compile(r'"name"\s*:\s*"(?P<key>(?:[^"\\]|\\.)*)"\s*,\s*"value"\s*:\s*"(?P<value>(?:[^"\\]|\\.)*)"'),
    # XML
    re.compile(r"<name>(?P<key>[^<]*)</name>\s*<value>(?P<value>[^<]*)</value>"),
)


def _unquoted(text: str) -> str:
    text = text.strip()
    if len(text) >= 2 and text[0] == text[-1] and text[0] in "'\"":
        text = text[1:-1]
    return text.replace("\\/", "/")


def credentials_in_export(result: Any) -> list[str]:
    """The names of the fields of a configuration export that hold a
    credential (never the values), in the order found."""
    text = result if isinstance(result, str) else json.dumps(result, ensure_ascii=False, default=str)
    found: list[str] = []
    for pattern in _EXPORT_SECRETS:
        for match in pattern.finditer(text):
            if _is_secret(_unquoted(match.group("value"))) and match.group("key") not in found:
                found.append(match.group("key"))
    for pattern in _EXPORT_PROXIES:
        for match in pattern.finditer(text):
            if _proxy_has_password(_unquoted(match.group("value"))) and match.group("key") not in found:
                found.append(match.group("key"))
    for pattern in _EXPORT_PAIRS:
        for match in pattern.finditer(text):
            name, value = _unquoted(match.group("key")), _unquoted(match.group("value"))
            if _is_credential_name(name, value) and _is_secret(value) and name not in found:
                found.append(name)
    return found


_EXPORT_WHAT_TO_DO = (
    "Export it in the Zabbix frontend (Data collection or Alerts, Export), or ask an administrator to "
    "switch [server].mask_secrets off for the export."
)


def _exports_media_types(params: Any) -> bool:
    options = params.get("options") if isinstance(params, dict) else None
    if not isinstance(options, dict):
        return False
    return any(str(key).lower().replace("_", "") == "mediatypes" and value for key, value in options.items())


def refuse_export(method: str, params: Any) -> None:
    """Refuse the export of media types before it is asked for: a media type
    is its parameters and its password, so the export always holds them."""
    obj, _, verb = str(method).lower().partition(".")
    if obj == "configuration" and verb == "export" and _exports_media_types(params):
        raise MaskedSecretError(
            f"{method} was not sent: an export of media types holds their passwords and webhook "
            "parameters, which this server does not return ([server].mask_secrets is on), and an export "
            f"with masked values cannot be imported. {_EXPORT_WHAT_TO_DO}"
        )


def _refuse_export_with_credentials(result: Any) -> None:
    found = credentials_in_export(result)
    if found:
        raise MaskedSecretError(
            f"The export was not returned: it holds credentials ({', '.join(found[:10])}"
            f"{', ...' if len(found) > 10 else ''}), which this server does not return "
            "([server].mask_secrets is on), and an export with masked values cannot be imported. "
            "A value made of macros only ({$PASSWORD}) is not a credential and does not stop an export. "
            f"{_EXPORT_WHAT_TO_DO}"
        )


# -- the one place every call passes -----------------------------------------

def guarded(method: str, params: Any, send: Callable[[], Any]) -> Any:
    """One Zabbix call with ``[server].mask_secrets`` on: *send* makes the
    call. Refuses what must not be sent, then masks the answer."""
    refuse_marker(method, params)
    refuse_export(method, params)
    with internal_calls():
        result = send()
    return mask_answer(method, result)
