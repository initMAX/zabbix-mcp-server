# Secret masking

Zabbix returns the credentials it stores to any API caller that may read the object: the password of a media type, the token in a webhook's parameters, a chat webhook URL saved as a media address, the SNMP community of an interface. Through an MCP server such a value ends up in the conversation of whoever asked, and from there in a transcript.

`[server].mask_secrets = true` keeps these values out of what the tools return.

**It is off by default, and while it is off nothing changes**: every answer is what Zabbix returned, no write is refused because of it, every export is returned. The code that masks does not run.

```toml
[server]
mask_secrets = true
```

In the admin portal: Settings - TLS & Network Security - "Mask secrets in answers". The option is applied without a restart.

## Contents

- [What happens when it is on](#what-happens-when-it-is-on)
- [What is masked](#what-is-masked)
- [What is not masked](#what-is-not-masked)
- [Writes](#writes)
- [Configuration export and import](#configuration-export-and-import)
- [What the server reads for itself](#what-the-server-reads-for-itself)
- [Limits](#limits)

## What happens when it is on

- The value of every field in the table below is replaced by `********` in the answer of every tool: the generated tools (`mediatype_get`, `host_get`, ...), `zabbix_raw_api_call`, the extension tools and the resources. It is applied in one place, where the server calls Zabbix for a tool (`ClientManager.call`, and `call_with_session` for the calls made with a session of the caller), so no tool can go around it.
- A write that sends `********` back in one of these fields is refused before anything is sent to Zabbix.
- A configuration export that holds such a value is refused instead of returned with markers in it.

There is no parameter of a tool call that switches it off: a session could set it. Only the configuration does.

## What is masked

The fields were chosen object by object from the Zabbix API reference of 5.0 to 8.0. The table is `MASKED_FIELDS` in `src/zabbix_mcp/secret_mask.py`; a field that is not in it is never touched.

| Object | Where it comes from | Fields |
|---|---|---|
| Media type | `mediatype.get`; `selectMediatypes` of `user.get` and `alert.get` | `passwd`; `client_secret`, `access_token`, `refresh_token` (OAuth, 7.4 and later); `parameters` (by name, see below; the unnamed parameters of a script media type as a whole); `exec_params` (script media type up to 6.2, each line) |
| Alert | `alert.get`; `selectAlerts` of `event.get` and `problem.get` | `sendto` when it is an http(s) address or a key (see below); `parameters` (the webhook parameters of the sent message, by name); the same address where `error`, `message` or `subject` of the row quote it |
| User media | `selectMedias` of `user.get` | `sendto` when it is an http(s) address or a key (see below) |
| Script | `script.get`, `script.getscriptsbyhosts`, `script.getscriptsbyevents` | `password`, `privatekey`, `parameters` (by name) |
| Item, item prototype, LLD rule, LLD rule prototype | `item.get`, `itemprototype.get`, `discoveryrule.get`, `discoveryruleprototype.get`; `selectItems`, `selectItemPrototypes`, `selectDiscoveries`, `selectDiscoveryRule` and the like of any method; `selectRelatedObject` of `event.get` | `password`, `ssl_key_password`, `privatekey`; `headers`, `query_fields`, `parameters` (by name); `http_proxy` when it carries a password |
| Web scenario | `httptest.get`; `selectHttpTests` | `http_password`, `ssl_key_password`; `headers`, `variables` (by name); `http_proxy` when it carries a password; in each of its `steps`: `headers`, `variables`, `query_fields`, `posts` (by name) |
| Host, template | `host.get`, `template.get`; `selectHosts`, `selectTemplates`, `selectParentTemplates`, `selectParentHost`, `selectAssignedHosts` of any method | `ipmi_password`, `tls_psk`, `tls_psk_identity` |
| Host interface | `hostinterface.get`; `selectInterfaces`; the interfaces of a host prototype | in `details`: `community`, `authpassphrase`, `privpassphrase` |
| Proxy | `proxy.get`; `selectProxies` | `tls_psk`, `tls_psk_identity`, `ipmi_password` |
| Autoregistration | `autoregistration.get` | `tls_psk`, `tls_psk_identity` |
| Discovery check | `dcheck.get`; `selectDChecks` of `drule.get` | `snmp_community`, `snmpv3_authpassphrase`, `snmpv3_privpassphrase` |
| Connector | `connector.get` | `password`, `token`, `ssl_key_password`; `http_proxy` when it carries a password |
| Authentication | `authentication.get` | `ldap_bind_password` (up to 6.0) |
| User directory | `userdirectory.get` | `bind_password`, `sp_private_key` (8.0) |
| MFA method | `mfa.get` | `client_secret` |
| Action operation | `action.get` on 5.0 and 5.2 | in `opcommand`: `password`, `privatekey` |
| User macro | `usermacro.get`; `selectMacros` | `value`, only for a macro of type 1 (secret text). Zabbix does not return that value; the rule is there for a release that would |
| Audit record | `auditlog.get` | in `details`: a media address (`...sendto`) that is an http(s) address or a key |

Several of these Zabbix itself no longer returns (`tls_psk` from 5.4 on, the value of a secret macro). They are in the table so that an older release, or a method that does return them, is covered.

**By name.** `parameters`, `headers`, `query_fields`, `variables` and `posts` hold pairs of a name and a value, as a list of `{name, value}` records or as one object keyed by the names (every key of such an object is judged by its own name, also when one of them is called `value`). A value is masked when its name says it is a credential: the name contains `passw`, `token`, `secret`, `key`, `auth`, `bearer` or `cookie` (upper or lower case; `author` does not count), or it contains `webhook` or `endpoint` and the value is an http(s) address. The names stay as they are, so it can still be seen which parameters a media type has.

**`sendto`.** An e-mail address or a phone number is data and is returned. An address that starts with `http://` or `https://` is the address of an incoming webhook, which is all it takes to post to the channel, and is masked. So is a key kept in the place of an address, which a webhook media type reads through `{ALERT.SENDTO}` (the integration key of a paging service, the user key of a push service): one run of 24 or more letters, digits, `-` and `_` that holds both letters and digits. A chat or channel ID, a name and a number are not of that form and are returned. An e-mail media holds a list of addresses: each is judged on its own.

**`http_proxy`.** The address of a proxy is data and is returned. One written with a password (`http://user:password@proxy:3128`) is masked as a whole, unless the password is a macro; an export that holds such a value is refused.

## What is not masked

- **An empty value.** `""` stays `""`: a marker there would claim that a secret exists.
- **A value made of macros only.** `{$SNMP_COMMUNITY}`, `{$API.TOKEN}`, `{ALERT.SENDTO}`, `{#PASSWORD}` and `Bearer {$API.TOKEN}` say where the secret is kept and are not secrets themselves. This is what the stock templates and media types hold, so their answers look as before and they can be read, changed and written back.
- **A placeholder in angle brackets.** `<PLACE BOT TOKEN>`, as the stock media types ship it, says that nothing was filled in yet.
- **Anything that is not in the table**: IDs, names, host names, item keys, the URL of Zabbix (`zabbix_url`) and of other systems (`jira_url`), user names (`username`, `ipmi_username`, `http_user`, `securityname`, `bind_dn`), public keys and certificates, the script of a webhook, the message and subject of an alert, history and trend values.

## Writes

A create, update, mass update or raw call whose parameters carry `********` in one of the fields of the table is refused, and nothing is sent to Zabbix. Without this a read followed by an update would store the marker as the password. The error names the field and says what to do:

```
mediatype.update was not sent: parameters[2].value is '********', the marker this server
returns in place of a stored credential ([server].mask_secrets is on), not the credential. ...
```

- **Leave the field out.** On an update Zabbix keeps the value it has stored for every property that is not sent. A list (`parameters`, `medias`, `interfaces`, `macros`) is replaced as a whole, so the whole list is left out, not one entry of it.
- **Send the real value**, if you have it.
- **Ask an administrator to switch the option off** for the change.

The same check runs for `action_confirm` when the prepared write is executed. A write that does not carry the marker is sent as before. A get call is never refused, whatever its filter holds.

## Configuration export and import

An export is one text (YAML, XML or JSON) that holds the same values, and an export with markers in it cannot be imported. So with the option on:

- **An export of media types is refused**, before it is asked for (`configuration_export` and `configuration.export` through `zabbix_raw_api_call` with `mediaTypes` in `options`): a media type is its parameters and its password.
- **Any other export is refused when it holds a credential**: one of the single-value fields of the table (`ipmi_password`, `password`, `http_password`, `tls_psk`, `community`, ...) with a value that is neither empty nor made of macros, or a name and value pair whose name says it is a credential. The error lists the field names, never the values.
- **An export without such a value is returned unchanged**, byte for byte. A template that keeps its credentials in macros (`{$PASSWORD}`), as the stock templates do, is exported as before.

To export what is refused, use the Zabbix frontend, or have the option switched off for the export.

`configuration_import` and `configuration_importcompare` refuse a source in which a value is exactly `********`, whatever the field is called (the export formats name their fields differently from the API).

The answer of `configuration_importcompare` is a comparison to read, not a text to import, so it is masked and not refused: in its `before` and `after` objects the values that would get an export refused are replaced by `********`.

## What the server reads for itself

Masking is for what a tool returns. The login to Zabbix, the version and time zone lookups, the health check and the frontend login of `graph_render` do not pass through the place where it is applied, and the data of `report_generate` is read without it.

## Limits

- It keeps credentials out of a conversation by accident. It is not a defence against a caller who is out to get them: a token that may write can change a media type, and `search` on a masked field still answers whether a text matches. The permissions of the Zabbix user behind the API token are what decides who may read what.
- A credential typed into a field that is not meant for one is not found: a token in the `url` of an HTTP agent item, in a raw request body (`posts` as one text), in the source of a script, in a description or in an ordinary text macro.
- `privatekey` of an item or a script is the name of a key file, not the key. It is masked all the same.
- A webhook parameter with a harmless value and a name that contains one of the words (`jira_project_key`) is masked too.
- A media address that is no credential but has the form of a key (24 or more letters and digits in one run) is masked too, and a key shorter than that, or made of digits only, is not found.
- A password that is exactly `********` cannot be written while the option is on.
- The export check reads the text of the export. It looks for the field names of the table and for name and value pairs; a credential under another name is not found.
