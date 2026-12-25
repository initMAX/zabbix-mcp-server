"""[server].mask_secrets: credentials stored in Zabbix stay out of tool answers.

Off (the default) the server behaves as it always did: the answer of Zabbix is
handed on as the same object and the masking code does not run. On, the
fields of ``secret_mask.MASKED_FIELDS`` are replaced by one marker in what
every tool returns, a write that carries the marker is refused before it is
sent, and a configuration export that holds a credential is refused.
"""
from __future__ import annotations

import asyncio
import copy
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from mcp.server.mcpserver import MCPServer  # noqa: E402
from mcp.server.mcpserver.exceptions import ToolError  # noqa: E402

from test_admin_timezone import _Base as _PortalBase, _Req, _run  # noqa: E402

from zabbix_mcp import secret_mask  # noqa: E402
from zabbix_mcp.admin.views import settings as settings_views  # noqa: E402
from zabbix_mcp.client import ClientManager  # noqa: E402
from zabbix_mcp.config import AppConfig, ConfigError, ServerConfig, ZabbixServerConfig, load_config  # noqa: E402
from zabbix_mcp.secret_mask import MASK, MaskedSecretError  # noqa: E402
from zabbix_mcp.server import _register_tools  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
SLACK = "https://hooks.slack.com/services/T000/B000/XXXXXXXX"


def _text(result) -> str:
    return "\n".join(c.text for c in result.content if hasattr(c, "text"))


def _json(result):
    """The JSON of an answer, behind the line that introduces it."""
    return json.loads(_text(result).split("\n", 1)[1])


class _zabbix_over_http:
    """What call_with_session reaches Zabbix with (urllib), answering every
    request with *result*. ``requests`` are the JSON-RPC bodies sent."""

    def __init__(self, result):
        self.result = result
        self.requests: list[dict] = []

    def __enter__(self):
        outer = self

        class _Response:
            def __init__(self, url):
                self.url = url

            def __enter__(self):
                return self

            def __exit__(self, *exc):
                return False

            def geturl(self):
                return self.url

            def read(self):
                return json.dumps({"jsonrpc": "2.0", "id": 1, "result": outer.result}).encode()

        def urlopen(request, **kwargs):
            outer.requests.append(json.loads(request.data))
            return _Response(request.full_url)

        self._patcher = patch("urllib.request.urlopen", side_effect=urlopen)
        self._patcher.start()
        return self

    def __exit__(self, *exc):
        self._patcher.stop()
        return False


class _Zabbix:
    """A ClientManager whose Zabbix is a table: method -> answer, or a
    callable(params). Everything above ``_do_call`` is the real code, so a
    call passes the place where masking is applied. ``sent`` is what reached
    Zabbix."""

    def __init__(self, test: unittest.TestCase, answers: dict, *, mask: bool, read_only: bool = False):
        self.cfg = AppConfig(
            server=ServerConfig(timezone="UTC", mask_secrets=mask),
            zabbix_servers={"t": ZabbixServerConfig(name="t", url="http://localhost", api_token="x",
                                                    read_only=read_only)})
        self.mgr = ClientManager(self.cfg)
        self.answers = answers
        self.sent: list[tuple[str, object]] = []
        #: the objects Zabbix answered with, as they were handed to the server
        self.returned: list[object] = []
        for name, value in (("_do_call", self._do_call), ("_get_client", lambda name: object()),
                            ("get_version", lambda name: "7.0.5"),
                            ("get_zabbix_timezone", lambda name: "UTC")):
            patcher = patch.object(self.mgr, name, side_effect=value)
            patcher.start()
            test.addCleanup(patcher.stop)
        self.mcp = MCPServer(name="test")
        _register_tools(self.mcp, self.mgr, config=self.cfg)

    def _do_call(self, client, method, params):
        self.sent.append((method, params))
        answer = self.answers.get(method, [])
        answer = answer(params) if callable(answer) else copy.deepcopy(answer)
        self.returned.append(answer)
        return answer

    def tool(self, name: str, arguments: dict):
        return asyncio.run(self.mcp.call_tool(name, arguments))

    def writes(self) -> list[str]:
        return [m for m, _ in self.sent if not m.endswith(".get")]


MEDIATYPE = {
    "mediatypeid": "7", "name": "Slack", "type": "4", "smtp_server": "mail.example.com",
    "username": "zabbix@example.com", "passwd": "smtp-secret",
    "parameters": [
        {"name": "bot_token", "value": "xoxb-1234"},
        {"name": "channel", "value": "#alerts"},
        {"name": "zabbix_url", "value": "https://zabbix.example.com"},
        {"name": "to", "value": "{ALERT.SENDTO}"},
        {"name": "api_key", "value": "{$SLACK.KEY}"},
        {"name": "password", "value": ""},
    ],
}


class TestOffNothingChanges(unittest.TestCase):
    """The default. Nobody who does not set the option gets other data."""

    def setUp(self):
        self.z = _Zabbix(self, {
            "mediatype.get": [MEDIATYPE],
            "alert.get": [{"alertid": "1", "sendto": SLACK, "error": f"POST {SLACK} failed"}],
            "configuration.export": "zabbix_export:\n  hosts:\n    - host: a\n      ipmi_password: secret\n",
        }, mask=False)

    def test_it_is_off_unless_set(self):
        self.assertIs(ServerConfig().mask_secrets, False)
        self.assertIs(AppConfig().server.mask_secrets, False)

    def test_the_answer_is_the_object_zabbix_returned(self):
        before = copy.deepcopy(MEDIATYPE)
        answer = self.z.mgr.call("t", "mediatype.get", {"output": "extend"})
        self.assertIs(answer, self.z.returned[0], "no copy is made")
        self.assertIs(answer[0]["parameters"], self.z.returned[0][0]["parameters"])
        self.assertEqual(answer, [before], "no field is touched")

    def test_the_session_path_hands_the_answer_on_as_well(self):
        with _zabbix_over_http([MEDIATYPE]):
            self.assertEqual(self.z.mgr.call_with_session("t", "mediatype.get", {}, "sid"), [MEDIATYPE])

    def test_the_masking_code_does_not_run(self):
        boom = AssertionError("secret_mask ran with the option off")
        with patch.object(secret_mask, "guarded", side_effect=boom), \
                patch.object(secret_mask, "mask_answer", side_effect=boom), \
                patch.object(secret_mask, "refuse_marker", side_effect=boom), \
                patch.object(secret_mask, "refuse_export", side_effect=boom), \
                patch.object(secret_mask, "is_internal", side_effect=boom):
            self.z.mgr.call("t", "mediatype.get", {})
            self.z.mgr.call("t", "host.update", {"hostid": "1", "ipmi_password": MASK})
            self.z.mgr.call("t", "configuration.export", {"options": {"mediaTypes": ["7"]}})

    def test_a_tool_returns_the_stored_values(self):
        rows = _json(self.z.tool("mediatype_get", {"output": "extend"}))
        self.assertEqual(rows[0]["passwd"], "smtp-secret")
        self.assertEqual(rows[0]["parameters"][0]["value"], "xoxb-1234")
        text = _text(self.z.tool("alert_get", {"output": "extend"}))
        self.assertIn(SLACK, text)
        self.assertNotIn(MASK, text)

    def test_a_write_with_the_marker_text_is_sent(self):
        # without the option "********" is a text like any other
        self.z.tool("host_update", {"params": {"hostid": "1", "ipmi_password": MASK}})
        self.assertEqual(self.z.sent[-1], ("host.update", {"hostid": "1", "ipmi_password": MASK}))

    def test_an_export_is_returned(self):
        export = _json(self.z.tool("configuration_export", {"params": {"format": "yaml",
                                                                       "options": {"mediaTypes": ["7"]}}}))
        self.assertEqual(export, self.z.answers["configuration.export"])


class TestConfiguration(unittest.TestCase):
    BASE = '[server]\ntransport = "stdio"\n{line}\n[zabbix.a]\nurl = "http://z"\napi_token = "t"\n'

    def _load(self, line: str):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "config.toml"
            path.write_text(self.BASE.format(line=line), encoding="utf-8")
            return load_config(str(path))

    def test_the_loader_reads_it(self):
        self.assertIs(self._load("").server.mask_secrets, False)
        self.assertIs(self._load("mask_secrets = true").server.mask_secrets, True)
        self.assertIs(self._load("mask_secrets = false").server.mask_secrets, False)

    def test_a_value_that_is_not_a_boolean_is_refused(self):
        with self.assertRaises(ConfigError) as ctx:
            self._load('mask_secrets = "maybe"')
        self.assertIn("mask_secrets", str(ctx.exception))

    def test_it_applies_without_a_restart(self):
        from zabbix_mcp.reload import LIVE, SETTINGS
        self.assertEqual(SETTINGS["server.mask_secrets"][0], LIVE)
        z = _Zabbix(self, {"mediatype.get": [MEDIATYPE]}, mask=False)
        self.assertEqual(z.mgr.call("t", "mediatype.get", {})[0]["passwd"], "smtp-secret")
        object.__setattr__(z.cfg.server, "mask_secrets", True)      # what a reload does
        self.assertEqual(z.mgr.call("t", "mediatype.get", {})[0]["passwd"], MASK)
        object.__setattr__(z.cfg.server, "mask_secrets", False)
        self.assertEqual(z.mgr.call("t", "mediatype.get", {})[0]["passwd"], "smtp-secret")

    def test_the_portal_has_the_switch(self):
        from zabbix_mcp.admin.views import settings as view
        html = (ROOT / "src" / "zabbix_mcp" / "admin" / "templates" / "settings.html").read_text(encoding="utf-8")
        self.assertIn('name="mask_secrets"', html)
        self.assertIn("mask_secrets", view.BOOL_KEYS)
        self.assertIn("mask_secrets", view.SECTION_CONFIG["tls_access"]["allowed_keys"])
        self.assertNotIn("mask_secrets", view.RESTART_REQUIRED)

    def test_it_is_documented(self):
        example = (ROOT / "config.example.toml").read_text(encoding="utf-8")
        self.assertIn("# mask_secrets = false", example)
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        self.assertIn("<code>mask_secrets</code>", readme)
        self.assertIn("docs/SECRET-MASKING.md", readme)

    def test_the_document_names_every_field_of_the_table(self):
        doc = (ROOT / "docs" / "SECRET-MASKING.md").read_text(encoding="utf-8")
        for kind, fields in secret_mask.MASKED_FIELDS.items():
            for field in fields:
                with self.subTest(object=kind, field=field):
                    self.assertIn(f"`{field}`", doc)
        self.assertIn(f"`{MASK}`", doc)
        self.assertIn("off by default", doc)


class TestPortalSwitch(_PortalBase):
    """Settings - TLS & Network Security - Mask secrets in answers."""

    def _save(self, **form):
        base = {"rate_limit": "300", "require_auth": "true", "_cfg_mtime": ""}
        base.update(form)
        return _run(settings_views.settings_update(_Req(self.app, base, path_params={"section": "tls_access"})))

    def test_the_box_writes_the_option(self):
        self.assertIs(load_config(self.path).server.mask_secrets, False)
        self.assertEqual(self._save(mask_secrets="true").status_code, 303)
        self.assertIs(load_config(self.path).server.mask_secrets, True)
        _run(settings_views.settings_view(_Req(self.app, {}, method="GET")))
        self.assertTrue(self.app.render.call_args.args[2]["settings"]["mask_secrets"])
        self._save()                                              # the box left out = off
        self.assertIs(load_config(self.path).server.mask_secrets, False)


def _sample(rule: str):
    """A value with a credential in it, in the form the rule is for, and
    the same value masked."""
    if rule == secret_mask.SECRET:
        return "s3cret", MASK
    if rule == secret_mask.ADDRESS:
        return SLACK, MASK
    if rule in (secret_mask.NAMED, secret_mask.PARAMETERS):
        return ([{"name": "token", "value": "abc"}, {"name": "channel", "value": "#ops"}],
                [{"name": "token", "value": MASK}, {"name": "channel", "value": "#ops"}])
    if rule == secret_mask.LINES:
        return "{ALERT.SENDTO}\nabc\n", "{ALERT.SENDTO}\n" + MASK + "\n"
    if rule == secret_mask.JSON_NAMED:
        return json.dumps({"token": "abc", "text": "hello"}), json.dumps({"token": MASK, "text": "hello"})
    if rule == secret_mask.SECRET_MACRO:
        return "s3cret", MASK
    if rule == secret_mask.PROXY:
        return "http://monitor:s3cret@proxy.example.com:3128", MASK
    if rule == secret_mask.AUDIT_DETAILS:
        return (json.dumps({"user.medias[3].sendto": ["add", SLACK], "user.name": ["update", "a", "b"]}),
                json.dumps({"user.medias[3].sendto": ["add", MASK], "user.name": ["update", "a", "b"]}))
    raise AssertionError(rule)


def _methods_of(kind: str) -> list[str]:
    return [f"{obj}.get" for obj, k in secret_mask.OBJECT_OF_METHOD.items() if k == kind]


def _keys_of(kind: str) -> list[str]:
    return [key for key, k in secret_mask.NESTED_OBJECTS.items() if k == kind]


class TestEveryObjectOfTheTable(unittest.TestCase):
    """Each object and each field of MASKED_FIELDS, through every way the
    table says it is reached: the method that returns it and the key of
    another object that holds it."""

    def setUp(self):
        self.z = _Zabbix(self, {}, mask=True)

    def _row(self, kind: str):
        row, expected = {"id": "1", "name": "kept", "type": "1"}, {"id": "1", "name": "kept", "type": "1"}
        for field, rule in secret_mask.MASKED_FIELDS[kind].items():
            row[field], expected[field] = _sample(rule)
        return row, expected

    def test_every_object_can_be_reached(self):
        for kind in secret_mask.MASKED_FIELDS:
            with self.subTest(object=kind):
                self.assertTrue(_methods_of(kind) or _keys_of(kind), "no method and no key leads to it")
        for kind in list(secret_mask.OBJECT_OF_METHOD.values()) + list(secret_mask.NESTED_OBJECTS.values()):
            self.assertIn(kind, secret_mask.MASKED_FIELDS)

    def test_through_its_method(self):
        for kind in secret_mask.MASKED_FIELDS:
            for method in _methods_of(kind):
                with self.subTest(method=method):
                    row, expected = self._row(kind)
                    self.z.answers[method] = [row]
                    self.assertEqual(self.z.mgr.call("t", method, {"output": "extend"}), [expected])

    def test_nested_in_another_object(self):
        for kind in secret_mask.MASKED_FIELDS:
            for key in _keys_of(kind):
                for as_list in (True, False):
                    with self.subTest(key=key, as_list=as_list):
                        row, expected = self._row(kind)
                        self.z.answers["trigger.get"] = [{"triggerid": "5", key: [row] if as_list else row}]
                        self.assertEqual(
                            self.z.mgr.call("t", "trigger.get", {}),
                            [{"triggerid": "5", key: [expected] if as_list else expected}])

    def test_rule_by_rule(self):
        for rule in secret_mask._RULES:
            with self.subTest(rule=rule):
                value, expected = _sample(rule)
                self.assertEqual(secret_mask._RULES[rule](value, {"type": "1"}), expected)


class TestObjects(unittest.TestCase):
    """The objects as Zabbix returns them."""

    def setUp(self):
        self.z = _Zabbix(self, {}, mask=True)

    def _get(self, method: str, answer, params=None):
        self.z.answers[method] = answer
        return self.z.mgr.call("t", method, params or {"output": "extend"})

    def test_media_type(self):
        row = self._get("mediatype.get", [MEDIATYPE])[0]
        self.assertEqual(row["passwd"], MASK)
        self.assertEqual({p["name"]: p["value"] for p in row["parameters"]}, {
            "bot_token": MASK, "channel": "#alerts", "zabbix_url": "https://zabbix.example.com",
            "to": "{ALERT.SENDTO}", "api_key": "{$SLACK.KEY}", "password": ""})
        # what says which media type it is stays
        self.assertEqual((row["mediatypeid"], row["name"], row["smtp_server"], row["username"]),
                         ("7", "Slack", "mail.example.com", "zabbix@example.com"))

    def test_media_type_webhook_address(self):
        row = self._get("mediatype.get", [{"parameters": [
            {"name": "teams_endpoint", "value": "https://example.webhook.office.com/webhookb2/abc"},
            {"name": "discord_endpoint", "value": "{ALERT.SENDTO}"},
            {"name": "endpoint_name", "value": "ops"},
            {"name": "jira_url", "value": "https://jira.example.com"},
            {"name": "event_author", "value": "bob"},
        ]}])[0]
        self.assertEqual([p["value"] for p in row["parameters"]],
                         [MASK, "{ALERT.SENDTO}", "ops", "https://jira.example.com", "bob"])

    def test_script_media_type(self):
        # 6.4 and later: parameters without names; up to 6.2: one per line
        row = self._get("mediatype.get", [{
            "parameters": [{"sortorder": "0", "value": "{ALERT.SENDTO}"}, {"sortorder": "1", "value": "tok-123"}],
            "exec_params": "{ALERT.SENDTO}\n{ALERT.SUBJECT}\ntok-123\n"}])[0]
        self.assertEqual(row["parameters"], [{"sortorder": "0", "value": "{ALERT.SENDTO}"},
                                             {"sortorder": "1", "value": MASK}])
        self.assertEqual(row["exec_params"], "{ALERT.SENDTO}\n{ALERT.SUBJECT}\n" + MASK + "\n")

    def test_media_type_oauth(self):
        row = self._get("mediatype.get", [{"client_id": "id", "client_secret": "cs", "access_token": "at",
                                           "refresh_token": "rt", "token_url": "https://login.example.com/token",
                                           "tokens_status": "3"}])[0]
        self.assertEqual(row, {"client_id": "id", "client_secret": MASK, "access_token": MASK,
                               "refresh_token": MASK, "token_url": "https://login.example.com/token",
                               "tokens_status": "3"})

    def test_alert(self):
        escaped = json.dumps({"URL": SLACK, "token": "t0k", "Message": "disk full"}).replace("/", "\\/")
        rows = self._get("alert.get", [
            {"alertid": "1", "sendto": SLACK, "subject": "Problem", "message": "disk full",
             "error": f"Sending to {SLACK} failed: 404", "parameters": escaped, "status": "2"},
            {"alertid": "2", "sendto": "ops@example.com", "error": "", "parameters": "{}", "status": "1"},
        ])
        self.assertEqual(rows[0]["sendto"], MASK)
        self.assertEqual(rows[0]["error"], f"Sending to {MASK} failed: 404")
        self.assertEqual(json.loads(rows[0]["parameters"]), {"URL": MASK, "token": MASK, "Message": "disk full"})
        self.assertEqual((rows[0]["subject"], rows[0]["message"], rows[0]["status"]), ("Problem", "disk full", "2"))
        self.assertNotIn("hooks.slack.com", json.dumps(rows))
        self.assertEqual(rows[1], {"alertid": "2", "sendto": "ops@example.com", "error": "", "parameters": "{}",
                                   "status": "1"})

    def test_alert_parameters_that_are_not_json(self):
        self.assertEqual(self._get("alert.get", [{"parameters": "token=abc"}])[0]["parameters"], MASK)

    def test_script(self):
        row = self._get("script.get", [{"scriptid": "3", "name": "Restart", "username": "root", "password": "pw",
                                        "publickey": "id_rsa.pub", "privatekey": "id_rsa", "command": "reboot",
                                        "parameters": [{"name": "api_token", "value": "x"},
                                                       {"name": "host", "value": "{HOST.HOST}"}]}])[0]
        self.assertEqual(row, {"scriptid": "3", "name": "Restart", "username": "root", "password": MASK,
                               "publickey": "id_rsa.pub", "privatekey": MASK, "command": "reboot",
                               "parameters": [{"name": "api_token", "value": MASK},
                                              {"name": "host", "value": "{HOST.HOST}"}]})

    def test_item_item_prototype_and_lld_rule(self):
        item = {"itemid": "1", "key_": "web.api", "name": "API", "url": "https://api.example.com/v1",
                "username": "svc", "password": "pw", "ssl_key_password": "kp", "privatekey": "id_rsa",
                "ssl_key_file": "client.key"}
        for method in ("item.get", "itemprototype.get", "discoveryrule.get", "discoveryruleprototype.get"):
            with self.subTest(method=method):
                row = self._get(method, [dict(item)])[0]
                self.assertEqual(row, dict(item, password=MASK, ssl_key_password=MASK, privatekey=MASK))

    def test_item_headers_and_query_fields_in_both_forms(self):
        # an object before 7.0, a list of name and value from 7.0 on
        old = self._get("item.get", [{"headers": {"Authorization": "Bearer abc", "Accept": "application/json"},
                                      "query_fields": [{"api_key": "k1"}, {"page": "2"}]}])[0]
        self.assertEqual(old, {"headers": {"Authorization": MASK, "Accept": "application/json"},
                               "query_fields": [{"api_key": MASK}, {"page": "2"}]})
        new = self._get("item.get", [{"headers": [{"name": "X-Api-Key", "value": "k1"},
                                                  {"name": "Authorization", "value": "Bearer {$API.TOKEN}"},
                                                  {"name": "Cookie", "value": "sid=1"},
                                                  {"name": "Accept", "value": "application/json"}],
                                      "query_fields": [{"name": "token", "value": "t"},
                                                       {"name": "author", "value": "bob"}],
                                      "parameters": [{"name": "secret", "value": "s"}]}])[0]
        self.assertEqual([h["value"] for h in new["headers"]],
                         [MASK, "Bearer {$API.TOKEN}", MASK, "application/json"])
        self.assertEqual([q["value"] for q in new["query_fields"]], [MASK, "bob"])
        self.assertEqual(new["parameters"], [{"name": "secret", "value": MASK}])

    def test_web_scenario(self):
        row = self._get("httptest.get", [{
            "httptestid": "1", "name": "Login", "http_user": "svc", "http_password": "pw", "ssl_key_password": "kp",
            "headers": [{"name": "Authorization", "value": "Basic abc"}],
            "variables": [{"name": "{password}", "value": "pw"}, {"name": "{user}", "value": "svc"}],
            "steps": [{"name": "post", "url": "https://app.example.com/login",
                       "posts": [{"name": "password", "value": "pw"}, {"name": "login", "value": "svc"}],
                       "headers": [], "query_fields": [{"name": "access_token", "value": "t"}], "variables": []},
                      {"name": "raw", "posts": "user=svc"}]}])[0]
        self.assertEqual((row["http_user"], row["http_password"], row["ssl_key_password"]), ("svc", MASK, MASK))
        self.assertEqual(row["headers"], [{"name": "Authorization", "value": MASK}])
        self.assertEqual([v["value"] for v in row["variables"]], [MASK, "svc"])
        step = row["steps"][0]
        self.assertEqual(step["url"], "https://app.example.com/login")
        self.assertEqual([p["value"] for p in step["posts"]], [MASK, "svc"])
        self.assertEqual(step["query_fields"], [{"name": "access_token", "value": MASK}])
        self.assertEqual(row["steps"][1]["posts"], "user=svc", "a raw body is one text and stays")

    def test_host_and_template(self):
        host = {"hostid": "10", "host": "web01", "name": "Web 01", "ipmi_username": "admin", "ipmi_password": "ipw",
                "tls_psk_identity": "PSK 001", "tls_psk": "1f2e3d", "tls_subject": "CN=web01"}
        for method in ("host.get", "template.get"):
            with self.subTest(method=method):
                self.assertEqual(self._get(method, [dict(host)])[0],
                                 dict(host, ipmi_password=MASK, tls_psk_identity=MASK, tls_psk=MASK))

    def test_proxy_and_autoregistration(self):
        self.assertEqual(self._get("proxy.get", [{"proxyid": "1", "name": "p1", "tls_psk": "ab", "tls_psk_identity": "id",
                                                  "ipmi_password": "x", "address": "10.0.0.1"}])[0],
                         {"proxyid": "1", "name": "p1", "tls_psk": MASK, "tls_psk_identity": MASK,
                          "ipmi_password": MASK, "address": "10.0.0.1"})
        self.assertEqual(self._get("autoregistration.get", {"tls_accept": "3", "tls_psk_identity": "id",
                                                            "tls_psk": "ab"}),
                         {"tls_accept": "3", "tls_psk_identity": MASK, "tls_psk": MASK})

    def test_host_interface(self):
        rows = self._get("hostinterface.get", [
            {"interfaceid": "1", "ip": "10.0.0.1", "type": "2",
             "details": {"version": "2", "bulk": "1", "community": "private"}},
            {"interfaceid": "2", "type": "2",
             "details": {"version": "3", "securityname": "monitor", "authpassphrase": "a-pass",
                         "privpassphrase": "p-pass", "contextname": "ctx"}},
            {"interfaceid": "3", "type": "1", "details": []},
        ])
        self.assertEqual(rows[0]["details"], {"version": "2", "bulk": "1", "community": MASK})
        self.assertEqual(rows[1]["details"], {"version": "3", "securityname": "monitor", "authpassphrase": MASK,
                                              "privpassphrase": MASK, "contextname": "ctx"})
        self.assertEqual(rows[2], {"interfaceid": "3", "type": "1", "details": []})
        self.assertEqual(rows[0]["ip"], "10.0.0.1")

    def test_discovery_check(self):
        check = {"dcheckid": "1", "type": "11", "key_": "1.3.6.1", "snmp_community": "public",
                 "snmpv3_securityname": "u", "snmpv3_authpassphrase": "a", "snmpv3_privpassphrase": "p"}
        masked = dict(check, snmp_community=MASK, snmpv3_authpassphrase=MASK, snmpv3_privpassphrase=MASK)
        self.assertEqual(self._get("dcheck.get", [dict(check)]), [masked])
        self.assertEqual(self._get("drule.get", [{"druleid": "2", "name": "LAN", "iprange": "10.0.0.1-254",
                                                  "dchecks": [dict(check)]}]),
                         [{"druleid": "2", "name": "LAN", "iprange": "10.0.0.1-254", "dchecks": [masked]}])

    def test_connector(self):
        row = self._get("connector.get", [{"connectorid": "1", "url": "https://sink.example.com", "username": "u",
                                           "password": "pw", "token": "bearer-1", "ssl_key_password": "kp",
                                           "ssl_key_file": "k.pem"}])[0]
        self.assertEqual(row, {"connectorid": "1", "url": "https://sink.example.com", "username": "u",
                               "password": MASK, "token": MASK, "ssl_key_password": MASK, "ssl_key_file": "k.pem"})

    def test_authentication_user_directory_and_mfa(self):
        self.assertEqual(self._get("authentication.get", {"ldap_host": "ldap.example.com", "ldap_bind_dn": "cn=z",
                                                          "ldap_bind_password": "pw", "passwd_min_length": "8"}),
                         {"ldap_host": "ldap.example.com", "ldap_bind_dn": "cn=z", "ldap_bind_password": MASK,
                          "passwd_min_length": "8"})
        self.assertEqual(self._get("userdirectory.get", [{"userdirectoryid": "1", "bind_dn": "cn=z",
                                                          "bind_password": "pw", "sp_private_key": "-----BEGIN",
                                                          "sp_certificate": "-----BEGIN CERT",
                                                          "idp_certificate": "-----BEGIN CERT"}]),
                         [{"userdirectoryid": "1", "bind_dn": "cn=z", "bind_password": MASK,
                           "sp_private_key": MASK, "sp_certificate": "-----BEGIN CERT",
                           "idp_certificate": "-----BEGIN CERT"}])
        self.assertEqual(self._get("mfa.get", [{"mfaid": "1", "name": "Duo", "clientid": "c", "client_secret": "s",
                                                "api_hostname": "api.duo.example.com"}]),
                         [{"mfaid": "1", "name": "Duo", "clientid": "c", "client_secret": MASK,
                           "api_hostname": "api.duo.example.com"}])

    def test_user_macro_only_of_the_secret_type(self):
        rows = self._get("usermacro.get", [
            {"macro": "{$TEXT}", "value": "plain", "type": "0"},
            {"macro": "{$SECRET}", "value": "hidden", "type": "1"},
            {"macro": "{$SECRET2}", "type": "1"},                       # what Zabbix really returns
            {"macro": "{$VAULT}", "value": "secret/zabbix:password", "type": "2"},
        ])
        self.assertEqual([r.get("value") for r in rows], ["plain", MASK, None, "secret/zabbix:password"])

    def test_action_remote_command_of_5_0(self):
        row = self._get("action.get", [{"actionid": "1", "name": "Restart", "operations": [
            {"operationid": "4", "opcommand": {"command": "reboot", "username": "root", "password": "pw",
                                               "privatekey": "id_rsa", "publickey": "id_rsa.pub"}}]}])[0]
        self.assertEqual(row["operations"][0]["opcommand"],
                         {"command": "reboot", "username": "root", "password": MASK, "privatekey": MASK,
                          "publickey": "id_rsa.pub"})

    def test_audit_record(self):
        details = json.dumps({"user.medias[5].sendto": ["add", SLACK], "user.medias[6].sendto": ["add", "a@b.cz"],
                              "user.medias[5].mediatypeid": ["add", "7"]})
        row = self._get("auditlog.get", [{"auditid": "1", "resourcename": "Admin", "details": details}])[0]
        self.assertEqual(json.loads(row["details"]),
                         {"user.medias[5].sendto": ["add", MASK], "user.medias[6].sendto": ["add", "a@b.cz"],
                          "user.medias[5].mediatypeid": ["add", "7"]})
        plain = json.dumps({"host.name": ["update", "b", "a"]})
        self.assertEqual(self._get("auditlog.get", [{"auditid": "2", "details": plain}])[0]["details"], plain)

    def test_history_and_counts_are_left_alone(self):
        rows = [{"itemid": "1", "clock": "1", "value": "password=abc"}]
        self.assertEqual(self._get("history.get", rows), rows)
        self.assertEqual(self._get("host.get", "42", {"countOutput": True}), "42")
        self.assertEqual(self._get("hostgroup.get", [{"groupid": "1", "name": "token"}]),
                         [{"groupid": "1", "name": "token"}])


class TestNestedSelects(unittest.TestCase):

    def setUp(self):
        self.z = _Zabbix(self, {}, mask=True)

    def test_host_get_with_its_selects(self):
        self.z.answers["host.get"] = [{
            "hostid": "10", "host": "sw01", "ipmi_password": "ipw",
            "interfaces": [{"interfaceid": "1", "ip": "10.0.0.2", "details": {"community": "private"}},
                           {"interfaceid": "2", "ip": "10.0.0.3", "details": {"community": "{$SNMP_COMMUNITY}"}}],
            "items": [{"itemid": "5", "key_": "ssh.run[x]", "password": "pw"}],
            "discoveries": [{"itemid": "6", "password": "pw"}],
            "httpTests": [{"httptestid": "7", "http_password": "pw",
                           "steps": [{"posts": [{"name": "passwd", "value": "pw"}]}]}],
            "macros": [{"macro": "{$A}", "value": "a", "type": "0"}],
            "parentTemplates": [{"templateid": "3", "name": "T", "tls_psk": "ab"}],
            "inventory": {"os": "Linux", "notes": "password is on the box"},
            "tags": [{"tag": "token", "value": "not-a-secret"}],
        }]
        row = _json(self.z.tool("host_get", {"output": "extend", "extra_params": {
            "selectInterfaces": "extend", "selectItems": "extend", "selectDiscoveries": "extend",
            "selectHttpTests": "extend", "selectMacros": "extend", "selectParentTemplates": "extend",
            "selectInventory": "extend", "selectTags": "extend"}}))[0]
        self.assertEqual(row["ipmi_password"], MASK)
        self.assertEqual([i["details"]["community"] for i in row["interfaces"]], [MASK, "{$SNMP_COMMUNITY}"])
        self.assertEqual([i["ip"] for i in row["interfaces"]], ["10.0.0.2", "10.0.0.3"])
        self.assertEqual(row["items"], [{"itemid": "5", "key_": "ssh.run[x]", "password": MASK}])
        self.assertEqual(row["discoveries"], [{"itemid": "6", "password": MASK}])
        self.assertEqual(row["httpTests"][0]["http_password"], MASK)
        self.assertEqual(row["httpTests"][0]["steps"][0]["posts"], [{"name": "passwd", "value": MASK}])
        self.assertEqual(row["macros"], [{"macro": "{$A}", "value": "a", "type": "0"}])
        self.assertEqual(row["parentTemplates"], [{"templateid": "3", "name": "T", "tls_psk": MASK}])
        self.assertEqual(row["inventory"], {"os": "Linux", "notes": "password is on the box"})
        self.assertEqual(row["tags"], [{"tag": "token", "value": "not-a-secret"}])

    def test_user_get_with_medias_and_media_types(self):
        self.z.answers["user.get"] = [{
            "userid": "1", "username": "Admin",
            "medias": [{"mediaid": "1", "mediatypeid": "1", "sendto": ["ops@example.com", "noc@example.com"]},
                       {"mediaid": "2", "mediatypeid": "7", "sendto": SLACK},
                       {"mediaid": "3", "mediatypeid": "3", "sendto": "+420123456789"}],
            "mediatypes": [copy.deepcopy(MEDIATYPE)],
        }]
        row = _json(self.z.tool("user_get", {"output": "extend", "extra_params": {
            "selectMedias": "extend", "selectMediatypes": "extend"}}))[0]
        self.assertEqual([m["sendto"] for m in row["medias"]],
                         [["ops@example.com", "noc@example.com"], MASK, "+420123456789"])
        self.assertEqual(row["mediatypes"][0]["passwd"], MASK)
        self.assertEqual(row["mediatypes"][0]["parameters"][0], {"name": "bot_token", "value": MASK})
        self.assertEqual(row["username"], "Admin")

    def test_event_get_with_alerts(self):
        self.z.answers["event.get"] = [{"eventid": "9", "name": "Disk full", "alerts": [
            {"alertid": "1", "sendto": SLACK, "mediatypes": [{"mediatypeid": "7", "passwd": "x"}]},
            {"alertid": "2", "sendto": "ops@example.com"}]}]
        row = self.z.mgr.call("t", "event.get", {"selectAlerts": "extend"})[0]
        self.assertEqual(row["alerts"], [
            {"alertid": "1", "sendto": MASK, "mediatypes": [{"mediatypeid": "7", "passwd": MASK}]},
            {"alertid": "2", "sendto": "ops@example.com"}])

    def test_hosts_inside_another_object(self):
        self.z.answers["trigger.get"] = [{"triggerid": "1", "description": "x",
                                          "hosts": [{"hostid": "10", "host": "web01", "ipmi_password": "p"}],
                                          "items": [{"itemid": "5", "password": "pw", "key_": "k"}]}]
        row = self.z.mgr.call("t", "trigger.get", {"selectHosts": "extend", "selectItems": "extend"})[0]
        self.assertEqual(row["hosts"], [{"hostid": "10", "host": "web01", "ipmi_password": MASK}])
        self.assertEqual(row["items"], [{"itemid": "5", "password": MASK, "key_": "k"}])

    def test_preservekeys(self):
        self.z.answers["host.get"] = {"10": {"hostid": "10", "ipmi_password": "a"},
                                      "11": {"hostid": "11", "ipmi_password": ""}}
        self.assertEqual(self.z.mgr.call("t", "host.get", {"preservekeys": True}),
                         {"10": {"hostid": "10", "ipmi_password": MASK}, "11": {"hostid": "11", "ipmi_password": ""}})

    def test_host_prototype_interfaces(self):
        self.z.answers["hostprototype.get"] = [{"hostid": "1", "host": "{#H}", "interfaces": [
            {"type": "2", "details": {"community": "{#COMMUNITY}"}}, {"type": "2", "details": {"community": "c"}}]}]
        row = self.z.mgr.call("t", "hostprototype.get", {"selectInterfaces": "extend"})[0]
        self.assertEqual([i["details"]["community"] for i in row["interfaces"]], ["{#COMMUNITY}", MASK])


class TestWhatStays(unittest.TestCase):

    def test_sendto_address_e_mail_and_phone(self):
        for value, expected in (
            (SLACK, MASK), ("http://10.0.0.5/hook", MASK), ("HTTPS://EXAMPLE.COM/x", MASK),
            ("ops@example.com", "ops@example.com"), ("+420 123 456 789", "+420 123 456 789"),
            ("#alerts", "#alerts"), ("U012345", "U012345"), ("", ""),
            (["a@example.com", SLACK], ["a@example.com", MASK]),
            (["a@example.com"], ["a@example.com"]),
        ):
            with self.subTest(sendto=value):
                self.assertEqual(secret_mask.mask_answer("alert.get", [{"sendto": value}]), [{"sendto": expected}])
                self.assertEqual(secret_mask.mask_answer("user.get", [{"medias": [{"sendto": value}]}]),
                                 [{"medias": [{"sendto": expected}]}])

    def test_an_empty_value_stays_empty(self):
        for empty in ("", " ", None):
            with self.subTest(value=empty):
                row = {"passwd": empty, "parameters": [{"name": "token", "value": empty}], "exec_params": empty}
                self.assertEqual(secret_mask.mask_answer("mediatype.get", [dict(row)]), [row])
                host = {"ipmi_password": empty, "tls_psk": empty, "interfaces": [{"details": {"community": empty}}]}
                self.assertEqual(secret_mask.mask_answer("host.get", [copy.deepcopy(host)]), [host])
        self.assertEqual(secret_mask.mask_answer("host.get", []), [])
        self.assertEqual(secret_mask.mask_answer("mediatype.get", [{"parameters": []}]), [{"parameters": []}])

    def test_a_value_made_of_macros_stays(self):
        for value in ("{$SNMP_COMMUNITY}", "{$PASSWORD:\"db\"}", "{#COMMUNITY}", "{ALERT.SENDTO}", "{HOST.HOST1}",
                      " {$A} {$B} ", "Bearer {$API.TOKEN}", "Basic {$AUTH}"):
            with self.subTest(value=value):
                self.assertEqual(secret_mask.mask_answer("item.get", [{"password": value}]), [{"password": value}])
        for value in ("public", "{$A}suffix", "prefix{$A}", "{not a macro}", "Bearer abc", "{$A", MASK):
            with self.subTest(value=value):
                self.assertEqual(secret_mask.mask_answer("item.get", [{"password": value}]), [{"password": MASK}])

    def test_a_placeholder_in_angle_brackets_stays(self):
        for value in ("<PLACE BOT TOKEN>", "<PLACE PASSWORD HERE>", " <PUSHOVER TOKEN HERE> "):
            with self.subTest(value=value):
                self.assertEqual(secret_mask.mask_answer("item.get", [{"password": value}]), [{"password": value}])
        for value in ("<a>b", "a<b>", "<>", "<two\nlines>"):
            with self.subTest(value=value):
                self.assertEqual(secret_mask.mask_answer("item.get", [{"password": value}]), [{"password": MASK}])

    def test_fields_that_are_not_on_the_list(self):
        host = {"hostid": "10084", "host": "token-server", "name": "Key management", "description": "password: x",
                "proxyid": "3", "ipmi_username": "admin", "tls_issuer": "CN=ca", "status": "0"}
        self.assertEqual(secret_mask.mask_answer("host.get", [dict(host)]), [host])
        item = {"itemid": "1", "key_": "vfs.file.contents[/etc/passwd]", "name": "API token age",
                "url": "https://zabbix.example.com/api", "username": "svc", "params": "select password from t"}
        self.assertEqual(secret_mask.mask_answer("item.get", [dict(item)]), [item])
        # a field of one object is not one of another
        self.assertEqual(secret_mask.mask_answer("hostgroup.get", [{"password": "x", "token": "y", "passwd": "z"}]),
                         [{"password": "x", "token": "y", "passwd": "z"}])
        self.assertEqual(secret_mask.mask_answer("token.generate", [{"tokenid": "1", "token": "abc"}]),
                         [{"tokenid": "1", "token": "abc"}])
        self.assertEqual(secret_mask.mask_answer("user.get", [{"userid": "1", "sendto": SLACK}]),
                         [{"userid": "1", "sendto": SLACK}], "sendto is a field of a media and of an alert")

    def test_masking_twice_changes_nothing_more(self):
        once = secret_mask.mask_answer("mediatype.get", [copy.deepcopy(MEDIATYPE)])
        self.assertEqual(secret_mask.mask_answer("mediatype.get", copy.deepcopy(once)), once)


class TestWriteRefusal(unittest.TestCase):
    """A get followed by an update must not store the marker as the password."""

    def setUp(self):
        self.z = _Zabbix(self, {"host.update": {"hostids": ["10"]}, "mediatype.update": {"mediatypeids": ["7"]}},
                         mask=True)

    def _refused(self, tool: str, arguments: dict, field: str) -> str:
        with self.assertRaises(ToolError) as ctx:
            self.z.tool(tool, arguments)
        message = str(ctx.exception)
        self.assertIn("was not sent", message)
        self.assertIn(field, message, "the message names the field")
        self.assertIn("Leave the field out", message)
        self.assertIn("mask_secrets", message)
        self.assertEqual(self.z.writes(), [], "nothing reached Zabbix")
        return message

    def test_generated_update(self):
        self._refused("host_update", {"params": {"hostid": "10", "ipmi_password": MASK}}, "ipmi_password")
        self._refused("mediatype_update", {"params": {"mediatypeid": "7", "passwd": MASK}}, "passwd")
        self._refused("mediatype_update", {"params": {"mediatypeid": "7", "parameters": [
            {"name": "channel", "value": "#ops"}, {"name": "bot_token", "value": MASK}]}}, "parameters[1].value")
        self._refused("user_update", {"params": {"userid": "1", "medias": [
            {"mediatypeid": "7", "sendto": MASK}]}}, "medias[0].sendto")
        self._refused("user_update", {"params": {"userid": "1", "medias": [
            {"mediatypeid": "1", "sendto": ["ops@example.com", MASK]}]}}, "medias[0].sendto[1]")
        self._refused("host_update", {"params": {"hostid": "10", "interfaces": [
            {"type": 2, "main": 1, "useip": 1, "ip": "10.0.0.1", "dns": "", "port": "161",
             "details": {"version": 2, "community": MASK}}]}}, "interfaces[0].details.community")
        self._refused("item_update", {"params": {"itemid": "5", "headers": [
            {"name": "Authorization", "value": MASK}]}}, "headers[0].value")
        self._refused("usermacro_update", {"params": {"hostmacroid": "1", "value": MASK}}, "value")

    def test_generated_create_and_massupdate(self):
        self._refused("mediatype_create", {"params": {"name": "Mail", "type": 0, "smtp_server": "m",
                                                      "smtp_helo": "h", "smtp_email": "z@example.com",
                                                      "passwd": MASK}}, "passwd")
        self._refused("host_massupdate", {"params": {"hosts": [{"hostid": "10"}], "ipmi_password": MASK}},
                      "ipmi_password")
        self._refused("script_create", {"params": {"name": "s", "type": 2, "command": "x", "scope": 2,
                                                   "username": "root", "password": MASK}}, "password")
        self._refused("connector_create", {"params": {"name": "c", "url": "https://sink.example.com",
                                                      "token": MASK}}, "token")

    def test_raw_call(self):
        self._refused("zabbix_raw_api_call", {"method": "host.update",
                                              "params": {"hostid": "10", "tls_psk": MASK}}, "tls_psk")
        self._refused("zabbix_raw_api_call", {"method": "proxy.update",
                                              "params": [{"proxyid": "1", "tls_psk_identity": MASK}]},
                      "[0].tls_psk_identity")
        self._refused("zabbix_raw_api_call", {"method": "drule.create", "params": {
            "name": "LAN", "iprange": "10.0.0.1-254", "dchecks": [{"type": 11, "snmp_community": MASK}]}},
            "dchecks[0].snmp_community")

    def test_two_step_confirmation(self):
        prepared = json.loads(_text(self.z.tool("action_prepare", {
            "action": "host.update", "params": {"hostid": "10", "ipmi_password": MASK}})))
        with self.assertRaises(ToolError) as ctx:
            self.z.tool("action_confirm", {"confirmation_token": prepared["confirmation_token"]})
        self.assertIn("ipmi_password", str(ctx.exception))
        self.assertIn("was not sent", str(ctx.exception))
        self.assertEqual(self.z.writes(), [])

    def test_import_in_the_three_formats(self):
        uuid = "5ce18d6d4c1c4eb9a0ecbf4c6b7a9c11"
        sources = {
            "yaml": f"zabbix_export:\n  version: '7.0'\n  hosts:\n    - uuid: {uuid}\n      host: a\n"
                    f"      ipmi_password: '{MASK}'\n",
            "json": json.dumps({"zabbix_export": {"version": "7.0", "hosts": [{"host": "a", "tls_psk": MASK}]}}),
            "xml": f"<zabbix_export><hosts><host><host>a</host><ipmi_password>{MASK}</ipmi_password>"
                   "</host></hosts></zabbix_export>",
        }
        fields = {"yaml": "ipmi_password", "json": "tls_psk", "xml": "ipmi_password"}
        for fmt, source in sources.items():
            for method in ("configuration.import", "configuration.importcompare"):
                with self.subTest(format=fmt, method=method):
                    with self.assertRaises(ToolError) as ctx:
                        self.z.tool("zabbix_raw_api_call", {"method": method, "params": {
                            "format": fmt, "rules": {"hosts": {"createMissing": True}}, "source": source}})
                    self.assertIn(fields[fmt], str(ctx.exception))
                    self.assertIn("was not sent", str(ctx.exception))
        with self.assertRaises(ToolError) as ctx:
            self.z.tool("configuration_import", {"params": {
                "format": "yaml", "rules": {"hosts": {"createMissing": True}}, "source": sources["yaml"]}})
        self.assertIn("ipmi_password", str(ctx.exception))
        self.assertEqual(self.z.writes(), [])

    def test_an_import_without_the_marker_is_sent(self):
        source = "zabbix_export:\n  version: '7.0'\n  hosts:\n    - host: a\n      description: '" + MASK + " stars'\n"
        self.z.tool("zabbix_raw_api_call", {"method": "configuration.import", "params": {
            "format": "yaml", "rules": {"hosts": {"createMissing": True}}, "source": source}})
        self.assertEqual(self.z.writes(), ["configuration.import"])

    def test_a_write_without_the_marker_is_sent_unchanged(self):
        params = {"hostid": "10", "ipmi_password": "new-password", "description": MASK,
                  "interfaces": [{"details": {"community": "{$SNMP_COMMUNITY}"}}]}
        self.z.tool("zabbix_raw_api_call", {"method": "host.update", "params": copy.deepcopy(params)})
        self.assertEqual(self.z.sent[-1], ("host.update", params))
        # the field left out: what the message says to do
        self.z.tool("mediatype_update", {"params": {"mediatypeid": "7", "name": "Slack (ops)"}})
        self.assertEqual(self.z.sent[-1], ("mediatype.update", {"mediatypeid": "7", "name": "Slack (ops)"}))

    def test_the_marker_in_a_field_that_is_not_on_the_list_is_a_text(self):
        secret_mask.refuse_marker("host.update", {"hostid": "1", "name": MASK, "description": MASK})
        secret_mask.refuse_marker("hostgroup.create", {"name": MASK})
        secret_mask.refuse_marker("user.update", {"userid": "1", "sendto": MASK})

    def test_a_read_is_never_refused(self):
        for method in ("host.get", "mediatype.get", "configuration.export", "apiinfo.version",
                       "script.getscriptsbyhosts", "user.checkAuthentication"):
            with self.subTest(method=method):
                secret_mask.refuse_marker(method, {"filter": {"ipmi_password": MASK, "passwd": MASK},
                                                   "ipmi_password": MASK})
        self.z.tool("host_get", {"filter": {"ipmi_password": MASK}})
        self.assertEqual([m for m, _ in self.z.sent], ["host.get"])

    def test_the_round_trip_the_refusal_is_for(self):
        self.z.answers["mediatype.get"] = [MEDIATYPE]
        row = _json(self.z.tool("mediatype_get", {"output": "extend"}))[0]
        row["name"] = "Slack (renamed)"
        self._refused("zabbix_raw_api_call", {"method": "mediatype.update", "params": row}, "passwd")
        # with the masked fields left out it goes through
        for field in ("passwd", "parameters"):
            row.pop(field)
        self.z.tool("zabbix_raw_api_call", {"method": "mediatype.update", "params": row})
        self.assertEqual(self.z.writes(), ["mediatype.update"])


HOST_EXPORT = """zabbix_export:
  version: '7.0'
  hosts:
    - host: web01
      ipmi_password: {ipmi}
      interfaces:
        - type: SNMP
          details:
            community: '{community}'
      items:
        - name: API
          key: api.get
          password: '{password}'
          headers:
            - name: Authorization
              value: '{header}'
            - name: Accept
              value: application/json
"""
CLEAN = dict(ipmi="''", community="{$SNMP_COMMUNITY}", password="{$API.PASSWORD}", header="Bearer {$API.TOKEN}")


class TestExport(unittest.TestCase):

    def _zabbix(self, export, mask=True):
        return _Zabbix(self, {"configuration.export": export}, mask=mask)

    def _refused(self, z, tool: str, arguments: dict) -> str:
        with self.assertRaises(ToolError) as ctx:
            z.tool(tool, arguments)
        return str(ctx.exception)

    def test_media_types_are_refused_before_the_call(self):
        z = self._zabbix("zabbix_export:\n  media_types: []\n")
        for tool, arguments in (
            ("configuration_export", {"params": {"format": "yaml", "options": {"mediaTypes": ["7"]}}}),
            ("zabbix_raw_api_call", {"method": "configuration.export",
                                     "params": {"format": "json", "options": {"mediaTypes": ["7"], "hosts": ["1"]}}}),
        ):
            with self.subTest(tool=tool):
                message = self._refused(z, tool, arguments)
                self.assertIn("media types", message)
                self.assertIn("cannot be imported", message)
                self.assertIn("mask_secrets", message)
        self.assertEqual(z.sent, [], "the export was not asked for")

    def test_an_export_that_holds_a_credential_is_refused(self):
        for change, named in (({"ipmi": "ipmi-secret"}, "ipmi_password"), ({"community": "private"}, "community"),
                              ({"password": "pw"}, "password"), ({"header": "Bearer abc"}, "Authorization")):
            with self.subTest(field=named):
                z = self._zabbix(HOST_EXPORT.format(**dict(CLEAN, **change)))
                message = self._refused(z, "configuration_export", {"params": {
                    "format": "yaml", "options": {"hosts": ["10"]}}})
                self.assertIn(named, message)
                self.assertIn("was not returned", message)
                self.assertNotIn(list(change.values())[0], message, "the value is not in the message")
                self.assertNotIn(MASK, message)

    def test_json_xml_and_raw_exports(self):
        as_json = json.dumps({"zabbix_export": {"hosts": [{"host": "a", "ipmi_password": "s", "items": [
            {"password": "{$P}", "headers": [{"name": "X-Api-Key", "value": "k"}]}]}]}})
        as_xml = ("<zabbix_export><hosts><host><host>a</host><ipmi_password>s</ipmi_password><items><item>"
                  "<headers><header><name>X-Api-Key</name><value>k</value></header></headers></item></items>"
                  "</host></hosts></zabbix_export>")
        for fmt, export in (("json", as_json), ("xml", as_xml), ("raw", json.loads(as_json))):
            with self.subTest(format=fmt):
                self.assertEqual(secret_mask.credentials_in_export(export), ["ipmi_password", "X-Api-Key"])
                z = self._zabbix(export)
                message = self._refused(z, "zabbix_raw_api_call", {
                    "method": "configuration.export", "params": {"format": fmt, "options": {"hosts": ["10"]}}})
                self.assertIn("ipmi_password", message)

    def test_an_export_without_credentials_is_returned_unchanged(self):
        export = HOST_EXPORT.format(**CLEAN)
        z = self._zabbix(export)
        self.assertIs(z.mgr.call("t", "configuration.export", {"format": "yaml", "options": {"hosts": ["10"]}}),
                      z.returned[0])
        self.assertEqual(z.returned[0], export)
        for tool, arguments in (
            ("configuration_export", {"params": {"format": "yaml", "options": {"hosts": ["10"]}}}),
            ("zabbix_raw_api_call", {"method": "configuration.export",
                                     "params": {"format": "yaml", "options": {"templates": ["3"]}}}),
        ):
            with self.subTest(tool=tool):
                self.assertEqual(_json(z.tool(tool, arguments)), export)

    def test_exports_without_such_objects(self):
        for export in ("zabbix_export:\n  version: '7.0'\n  host_groups:\n    - uuid: abc\n      name: Linux\n",
                       '{"zabbix_export":{"version":"7.0","maps":[{"name":"token map","urls":[]}]}}',
                       "zabbix_export:\n  templates:\n    - template: T\n      items:\n        - name: x\n"
                       "          key: password.age\n          password: ''\n"):
            with self.subTest(export=export[:40]):
                self.assertEqual(secret_mask.credentials_in_export(export), [])
                z = self._zabbix(export)
                self.assertEqual(z.mgr.call("t", "configuration.export", {"options": {"groups": ["2"]}}), export)

    def test_off_every_export_is_returned(self):
        export = HOST_EXPORT.format(**dict(CLEAN, ipmi="ipmi-secret"))
        z = self._zabbix(export, mask=False)
        self.assertEqual(_json(z.tool("configuration_export", {"params": {
            "format": "yaml", "options": {"hosts": ["10"], "mediaTypes": ["7"]}}})), export)


class TestEveryPathToTheClient(unittest.TestCase):

    def setUp(self):
        self.z = _Zabbix(self, {
            "mediatype.get": [MEDIATYPE],
            "alert.get": [{"alertid": "1", "sendto": SLACK, "error": f"{SLACK}: 404"}],
            "host.get": [{"hostid": "10", "host": "web01", "name": "web01", "status": "0", "description": "",
                          "ipmi_password": "ipw",
                          "interfaces": [{"interfaceid": "1", "ip": "10.0.0.1", "dns": "", "port": "161",
                                          "type": "2", "main": "1", "useip": "1", "available": "1", "error": "",
                                          "details": {"community": "private"}}],
                          "inventory": []}],
            "item.get": [{"itemid": "5", "hostid": "10", "name": "API", "key_": "api", "lastvalue": "9",
                          "units": "", "value_type": "3", "password": "pw"}],
        }, mask=True)

    def test_generated_tool(self):
        text = _text(self.z.tool("mediatype_get", {"output": "extend"}))
        self.assertNotIn("smtp-secret", text)
        self.assertNotIn("xoxb-1234", text)
        self.assertIn(MASK, text)
        self.assertIn("https://zabbix.example.com", text, "the address of Zabbix itself stays")
        text = _text(self.z.tool("alert_get", {"output": "extend"}))
        self.assertNotIn("hooks.slack.com", text)

    def test_raw_call(self):
        rows = _json(self.z.tool("zabbix_raw_api_call", {"method": "mediatype.get", "params": {"output": "extend"}}))
        self.assertEqual(rows[0]["passwd"], MASK)
        self.assertEqual(rows[0]["parameters"][0], {"name": "bot_token", "value": MASK})
        text = _text(self.z.tool("zabbix_raw_api_call", {"method": "alert.get", "params": {}}))
        self.assertNotIn("hooks.slack.com", text)

    def test_extension_tools(self):
        text = _text(self.z.tool("item_threshold_search", {"lastvalue_gt": 1, "output": "itemid,name,password"}))
        self.assertNotIn('"pw"', text)
        self.assertIn(MASK, text)
        text = _text(self.z.tool("host_status_get", {"host_id": "10"}))
        self.assertNotIn("private", text)
        self.assertNotIn("ipw", text)

    def test_resources(self):
        from zabbix_mcp.server import _register_resources
        _register_resources(self.z.mcp, self.z.mgr)
        self.z.answers["host.get"] = [{"hostid": "10", "host": "web01", "name": "web01", "status": "0",
                                       "ipmi_password": "ipw"}]
        content = asyncio.run(self.z.mcp.read_resource("zabbix://t/hosts"))
        text = json.dumps([getattr(c, "content", c) for c in content], default=str)
        self.assertIn("web01", text)
        self.assertNotIn("ipw", text)

    def test_the_callers_own_session(self):
        # user_logout and the like go to Zabbix with the caller's session id
        with _zabbix_over_http([MEDIATYPE]) as http:
            rows = self.z.mgr.call_with_session("t", "mediatype.get", {}, "sid")
            self.assertEqual(rows[0]["passwd"], MASK)
            with self.assertRaises(MaskedSecretError):
                self.z.mgr.call_with_session("t", "userdirectory.test", {"bind_password": MASK}, "sid")
        self.assertEqual([r["method"] for r in http.requests], ["mediatype.get"])

    def test_the_callers_own_zabbix_token(self):
        # _call_as_caller reaches Zabbix through call_with_session: masked once, by call
        with patch.object(self.z.mgr, "caller_token", return_value="caller-token"), \
                _zabbix_over_http([MEDIATYPE]) as http, \
                patch.object(secret_mask, "mask_answer", wraps=secret_mask.mask_answer) as mask:
            object.__setattr__(self.z.mgr, "_versions", {"t": "7.0.5"})
            rows = self.z.mgr.call("t", "mediatype.get", {})
        self.assertEqual(rows[0]["passwd"], MASK)
        self.assertEqual([r["method"] for r in http.requests], ["mediatype.get"])
        self.assertEqual(mask.call_count, 1)


class TestTheServersOwnCalls(unittest.TestCase):
    """Masking is for what a tool returns, not for what the server reads
    for its own work."""

    def test_internal_calls_get_the_stored_values(self):
        z = _Zabbix(self, {"mediatype.get": [MEDIATYPE]}, mask=True)
        with secret_mask.internal_calls():
            self.assertTrue(secret_mask.is_internal())
            answer = z.mgr.call("t", "mediatype.get", {})
            self.assertIs(answer, z.returned[-1])
            self.assertEqual(answer, [MEDIATYPE])
            # and nothing is refused there
            z.mgr.call("t", "host.update", {"hostid": "1", "ipmi_password": MASK})
        self.assertFalse(secret_mask.is_internal())
        self.assertEqual(z.mgr.call("t", "mediatype.get", {})[0]["passwd"], MASK)

    def test_the_block_ends_when_it_fails(self):
        with self.assertRaises(RuntimeError):
            with secret_mask.internal_calls():
                raise RuntimeError("x")
        self.assertFalse(secret_mask.is_internal())

    def test_internal_calls_in_a_worker_thread(self):
        # the tools run their Zabbix calls with asyncio.to_thread
        z = _Zabbix(self, {"mediatype.get": [MEDIATYPE]}, mask=True)

        async def run():
            with secret_mask.internal_calls():
                inside = await asyncio.to_thread(z.mgr.call, "t", "mediatype.get", {})
            outside = await asyncio.to_thread(z.mgr.call, "t", "mediatype.get", {})
            return inside, outside
        inside, outside = asyncio.run(run())
        self.assertEqual(inside[0]["passwd"], "smtp-secret")
        self.assertEqual(outside[0]["passwd"], MASK)

    def test_a_report_reads_without_masking(self):
        # report_generate with the data fetcher replaced by one that says what it was given
        from zabbix_mcp.reporting import data_fetcher, engine
        seen = {}

        def fetch(client_manager, server, params, tz=None):
            seen["internal"] = secret_mask.is_internal()
            seen["rows"] = client_manager.call(server, "mediatype.get", {"output": "extend"})
            raise ValueError("enough for this test")

        with patch.object(engine, "REPORTING_AVAILABLE", True), \
                patch.object(data_fetcher, "fetch_availability_data", fetch):
            z = _Zabbix(self, {"mediatype.get": [MEDIATYPE]}, mask=True)
            with self.assertRaises(ToolError):
                z.tool("report_generate", {"report_type": "availability", "hostgroupid": "2"})
            self.assertTrue(seen["internal"])
            self.assertEqual(seen["rows"], [MEDIATYPE], "the report was given what Zabbix returned")
            # and the next tool call is masked again
            self.assertEqual(_json(z.tool("mediatype_get", {"output": "extend"}))[0]["passwd"], MASK)

    def test_login_version_time_zone_and_health_against_a_zabbix(self):
        from fake_zabbix import FakeZabbix
        zabbix = FakeZabbix(tokens={"api-token-value": {"tokenid": "1", "name": "mcp", "userid": "1",
                                                        "expires_at": 0, "status": "0"}})
        self.addCleanup(zabbix.stop)
        zabbix.answers["mediatype.get"] = [MEDIATYPE]
        zabbix.answers["settings.get"] = {"default_timezone": "Europe/Prague"}
        zabbix.hosts["api-token-value"] = [{"hostid": "1"}]
        cfg = AppConfig(server=ServerConfig(mask_secrets=True), zabbix_servers={
            "t": ZabbixServerConfig(name="t", url=zabbix.url, api_token="api-token-value", read_only=False)})
        mgr = ClientManager(cfg)
        self.addCleanup(mgr.close)
        # the login uses the configured token as it is, the version and the zone are read
        self.assertEqual(mgr.get_version("t"), "7.0.5")
        self.assertEqual(mgr.check_connection("t"), {"api_ok": True, "token_ok": True})
        self.assertEqual(mgr.get_zabbix_timezone("t"), "Europe/Prague")
        self.assertEqual(cfg.zabbix_servers["t"].api_token, "api-token-value")
        self.assertTrue(all(token in ("", "api-token-value") for _, token in zabbix.seen + zabbix.health_seen))
        # what a tool is given is masked, over the same connection
        row = mgr.call("t", "mediatype.get", {"output": "extend"})[0]
        self.assertEqual(row["passwd"], MASK)
        self.assertEqual(row["parameters"][0], {"name": "bot_token", "value": MASK})
        with self.assertRaises(MaskedSecretError):
            mgr.call("t", "mediatype.update", {"mediatypeid": "7", "passwd": MASK})
        self.assertNotIn("mediatype.update", zabbix.calls)

    def test_the_health_monitor_does_not_pass_the_mask(self):
        # it speaks to Zabbix on its own, not through ClientManager.call
        source = (ROOT / "src" / "zabbix_mcp" / "health.py").read_text(encoding="utf-8")
        self.assertNotIn("client_manager.call(", source)
        self.assertNotIn("secret_mask", source)


if __name__ == "__main__":
    unittest.main()
