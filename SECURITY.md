# Security Policy

## Reporting a Vulnerability

If you discover a security vulnerability in Zabbix MCP Server, please report it responsibly.

**Do not open a public GitHub issue for security vulnerabilities.**

Instead, report it privately, in one of two ways:

- **GitHub (preferred):** the **Report a vulnerability** button on the [Security tab](https://github.com/initMAX/zabbix-mcp-server/security/advisories/new) of the repository. The report is visible only to you and to the maintainers, and the fix and the advisory are prepared in the same place.
- **Email:** [info@initmax.com](mailto:info@initmax.com), subject `[SECURITY] Zabbix MCP Server - <brief description>`

We will acknowledge your report within 48 hours and work with you on a fix.

## Security Considerations

### MCP Token Authentication

- Multi-token support via `[tokens.*]` sections in `config.toml` — each token is a named entry with independent permissions
- Tokens stored as SHA-256 hashes — raw tokens shown only once at creation, never stored
- **Scopes** — restrict which tool groups a token can access (e.g. `monitoring`, `alerts`)
- **Server binding** — restrict which Zabbix servers a token can reach (`allowed_servers`)
- **IP allowlist** - restrict token usage to specific IPs or CIDR ranges (`allowed_ips`); a token with a list is refused when the client address is unknown or is not an address
- **Expiry** — set `expires_at` (ISO 8601) for automatic token expiration
- **Read-only flag** — per-token write protection independent of server-level `read_only`
- **Revocation** — tokens can be revoked instantly via the admin portal; revoked tokens are rejected immediately
- Legacy `auth_token` automatically migrated to `[tokens.legacy]` on first v1.16 start

### Zabbix API Tokens

- Zabbix API tokens stored in `config.toml` should be protected with file permissions (`chmod 600`)
- The install script sets these permissions automatically — config directory is `chmod 750`
- Use environment variable references (`${ENV_VAR}`) to avoid storing tokens in plain text
- Tokens inherit the permissions of the Zabbix user they belong to — use the principle of least privilege

### Legacy password login (Zabbix 5.0 / 5.2 only, v1.37+)

Zabbix 5.0 and 5.2 have no API tokens (introduced in 5.4) and are out of upstream support. For those two releases only, a `[zabbix.X]` entry may authenticate with `username`/`password` via `user.login` - which means the MCP server holds a **user password** in its configuration instead of a revocable, scoped token. This is a deliberate, operator-chosen security risk and the whole path is best effort: it is not in our test matrix. The fences:

- It must be switched on explicitly with `legacy_auth = true`. A `username`/`password` pair without the flag is a configuration error, never a fallback, so password login cannot creep into an entry by omission.
- `legacy_auth` and `api_token` on the same entry is refused, so an entry carries exactly one credential.
- **Version lock:** on connect the server reads `apiinfo.version` and refuses legacy login against Zabbix 5.4 or newer. The same check runs in the admin portal's "Test connection". The flag therefore cannot be used to avoid tokens on a release that has them.
- The `zabbix-utils` version gate (refuses < 6.0) is relaxed only for entries marked `legacy_auth`, never for token authentication.
- Every start logs a `WARNING` per legacy entry naming the Zabbix version; the admin portal shows a red warning on the server card and in the Add / Edit form.
- The password is never sent back to the browser (edit form shows "leave empty to keep"), is not echoed into a form re-render on a validation error, is not logged, and supports `${ENV_VAR}` so it can live in the environment rather than the file. The same `chmod 600` advice as for tokens applies.
- Use a dedicated low-privilege Zabbix user and keep `read_only = true` unless writes are genuinely required. The `user.login` session expires; the server re-authenticates when Zabbix reports it, so no long-lived session is kept alive on purpose.

### Admin Portal Security

- Session-based authentication with scrypt password hashing (N=131072, r=8, p=1 for a password set in the portal; N=16384 for one set by the installer)
- Session cookies: `HttpOnly`, `SameSite=Strict`, `Secure` (on HTTPS) - prevents XSS and CSRF
- Portal sessions are kept over a restart (v1.51.2, `[admin] sessions_over_restart`) in `state/portal-sessions/sessions.json`, mode 0600: the session cookie as a SHA-256 digest only, with the user, role, password fingerprint and expiry. A session from the file is checked against its user in `config.toml` when the cookie is first presented, and the 8 hours keep counting while the server is down
- Login rate limiting: 5 failed attempts per IP inside a rolling 5-minute window; further attempts are refused until the oldest one leaves the window
- POST rate limiting: 30 requests per minute per client address (the TCP peer, or the address forwarded by a proxy; see Network Security for which proxy is believed)
- Password policy: minimum 10 characters, at least one uppercase letter and one digit
- Role-based access control: admin (full), operator (tokens/templates), viewer (read-only)
- OAuth-issued tokens carry the portal role of the user who consented: a `viewer`'s token is read-only at the MCP server (`TokenInfo.read_only`), whatever scopes were granted; `operator` and `admin` tokens may write. An unknown or missing role is treated as read-only. **Before v1.37.3 every OAuth token was writable** - the scope cap kept a viewer to `monitoring` / `extensions`, but `monitoring` includes host, item and trigger create / update / delete, so a viewer could write to any server not set `read_only = true`. Demoting a user does not shrink tokens already issued to them; revoke the client's tokens from the portal.
- MCP resources (`zabbix://<server>/hosts`, `/problems`, `/hostgroups`, `/templates`) run the same token authorization check as the tools (server binding and scope) since v1.37.3; before, they bypassed it.
- Jinja2 autoescape enabled on all templates - prevents XSS
- Config write-back uses atomic file operations with `threading.RLock`

### OAuth 2.1 Authorization Server (v1.28+)

- Authorization Code grant + PKCE S256 (mandatory; non-PKCE clients refused at startup)
- RFC 8707 audience binding: every issued access token's `aud` is bound to `[server].public_url`; tokens issued for one MCP deployment cannot be replayed against another
- Dynamic client registration (RFC 7591) - off via `[oauth].dynamic_registration_enabled = false` if you do not want untrusted callers registering clients
- Login rate limit on `/oauth/login`: 5 failed attempts per client address per 5-minute rolling window, counted together with the admin portal `/login`, and 500 per account from all addresses (`[limits].login_failures_per_account`)
- Login uses the existing `[admin.users.*]` table (scrypt-hashed) - no second identity store
- Authorization codes are one-shot, 10-minute TTL, in-memory
- Refresh tokens rotated on each use (OAuth 2.1 §4.3.1)
- Issuer URL must be HTTPS for non-localhost bindings (RFC 8414); the framework refuses to start otherwise
- Full setup walkthrough including reverse-proxy patterns (Apache, Nginx, Caddy) in [`docs/OAUTH.md`](docs/OAUTH.md)

### Network Security

- The server binds to `127.0.0.1` (localhost) by default — not accessible from the network
- If you bind to `0.0.0.0`, always configure MCP token authentication to protect the endpoint
- Native TLS support — set `tls_cert_file` and `tls_key_file` in config, or use a reverse proxy (nginx, Caddy)
- IP allowlist — set `allowed_hosts` to restrict access to specific IPs or CIDR ranges
- Behind a reverse proxy listed in `[server].trusted_proxies`, the client address is the right-most `X-Forwarded-For` entry that is not itself a trusted proxy: what the nearest trusted hop wrote, never what the client put in front of it (v1.42; before, the first entry was taken, which a proxy that appends leaves to the client). Every proxy between the client and the server belongs in the list, and only proxies: every host inside a listed network is believed like one
- **`X-Forwarded-*` is read from listed proxies only.** A peer that is not in `[server].trusted_proxies` is never believed, a proxy on the server's own host included: the HTTP server (uvicorn) runs without its own proxy handling, which believed every loopback peer whether it was listed or not (v1.42; before, a local proxy or relay that passed the client's header through let the client name its own address). `allowed_hosts`, a token's `allowed_ips`, the login limits, the audit log and the `Secure` flag of the portal cookie go by the address and the scheme a listed proxy reports. The proxy must set or append `X-Forwarded-For` itself (nginx: `proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;`): one that is listed and passes the client's header through still hands the client the choice of its address. A request from loopback that carries `X-Forwarded-For` while that address is not listed is a forwarded request whose client nobody vouched for: `allowed_hosts`, a token's `allowed_ips` and an OAuth client's allowlist refuse it, also where the list contains `127.0.0.1`. `allowed_hosts` goes by the client's address; a listed proxy on another host whose own address the list contains (by itself or inside a network) lets every client behind it through, as before v1.42
- CORS control — set `cors_origins` to restrict which web origins may access the server; omit to disable CORS entirely
- The `rate_limit` config option protects the Zabbix API from being overwhelmed (default: 300 calls/minute per client)
- Request body limit on the MCP port (v1.46): 64 KB for the OAuth sign-in form, 4 MiB for every other path, answered with HTTP 413 before the request is parsed, with or without a `Content-Length`. The admin portal has its own limits (v1.42)
- **The caller's own Zabbix token is off by default, twice** (v1.46): `[server].allow_user_token` for the installation and `[zabbix.<name>].user_token` for a Zabbix server. When on, the `X-Zabbix-Token` header of a request signs that request's Zabbix calls and nothing else: it is not stored, logged or kept for the session, a named token only reaches the server it names, and a token Zabbix refuses is never replaced by the shared one. The MCP token's scopes, `read_only`, `allowed_servers`, disabled tools and the rate limit are checked first, so it can narrow what a caller sees in Zabbix but not widen what this server allows. With `user_token = "required"` and the installation switch off, the server refuses that Zabbix server's tool calls instead of falling back to the shared token. Send it over HTTPS only
- SSRF prevention — server test endpoint validates URL scheme and resolves DNS to block private/loopback/reserved IPs

### Origin / Host validation (DNS rebinding protection)

Per the MCP spec (2025-11-25 and later), the server can reject requests whose `Origin` or `Host` header does not match the operator-declared allowlist (returns HTTP 403 / 421 respectively). This blocks DNS rebinding attacks against an MCP endpoint reachable from a browser context.

**Recommended minimum configuration for production**: set `[server].public_url` to the externally-reachable URL of the server, e.g.

```toml
[server]
public_url = "https://mcp.example.com"
```

The host (`mcp.example.com`) is auto-added to the Host allowlist, the origin (`https://mcp.example.com`) to the Origin allowlist, and DNS-rebinding protection flips on. No further config needed for the typical reverse-proxy deployment.

For additional origins (e.g. an internal admin dashboard at a different URL), populate `[server].allowed_origins`:

```toml
allowed_origins = ["https://app.example.com", "https://office.example.com:*"]
```

Clients that reach the server by a second address (by IP inside the network, by a container name) are listed in `additional_hosts`:

```toml
additional_hosts = ["10.1.2.3:8080", "zabbix-mcp"]
```

With `allowed_origins` alone on a server other machines reach, only the `Origin` header is checked: without `public_url` the addresses clients use are not known. When `public_url`, `allowed_origins` and `additional_hosts` are all unset on a non-localhost bind, protection stays off (backwards compat) and the server logs a startup warning pointing here. On a local address (`127.0.0.1`) only `localhost` is accepted until `public_url` names the public address. The admin portal shows what is enforced and what was refused on the Dashboard under "Client access".

### Read-Only Mode

- Servers are configured as `read_only = true` by default
- This blocks all write operations (create, update, delete, execute) at the MCP server level, including via the `zabbix_raw_api_call` tool
- Per-token `read_only` flag provides additional write protection
- Two-step write flow (`action_prepare` + `action_confirm`): the model gets a redacted preview and a confirmation token that expires after 5 minutes and only works for the caller that prepared it. This is a preview and caller binding, not human approval: the same client can confirm in its next call. If a person has to approve writes, that has to come from the MCP client's own tool-approval prompt or from a change process outside this server
- Set `read_only = false` only on servers where you explicitly need write access

### File Access and Uploads

- The `source_file` feature (for `configuration.import`) is disabled by default
- To enable it, configure `allowed_import_dirs` with specific directories from which files may be read
- Path traversal is blocked — only files within configured directories are accessible, validated with `Path.is_relative_to()`
- Symlinks are judged by where they resolve, not by being links: the path is resolved first, the containment check runs on the resolved target, the file is opened with `O_NOFOLLOW` (so a symlink swapped in as the final path component after the check is refused), and `fstat` then insists on a regular file (a directory, FIFO or device under an allowed directory is never read). A link inside an allowed directory is readable; one pointing outside is refused by the containment check. This narrows the check-to-open window rather than closing it: a directory symlink introduced higher up the path in that window would still be followed, and hard links are invisible to resolution. Both require write access to a directory under `allowed_import_dirs` on the host, which is why those directories should be writable only by the operator
- SVG uploads sanitized: script tags, event handlers, javascript: URLs, and dangerous data URIs stripped
- TLS private keys saved with `0600` permissions; TLS directory `0750`
- Report template preview uses `SandboxedEnvironment` — prevents server-side template injection (SSTI)

### Report Delivery (v1.35+)

`report_generate` can hand a finished PDF to a resource link, the filesystem, or a mailbox instead of returning it inline. All three are reachable from an AI client, so all three are fenced by the operator.

**Resource links** (`zabbix://reports/<id>`) hold the PDF between the tool call and `resources/read`: as a file in `state/reports` of the data directory (v1.51.2+, `[reporting].links_over_restart`, so a link outlives a restart), or in memory when that is switched off or the directory cannot be written. The directory is `0700` and a file `0600`, named by the SHA-256 digest of the report id and never by the id, so a listing of the directory is not a list of working links; the file holds the report itself. A file is deleted when its link expires or makes room for another, and what is read back is checked (name, size, times, a lifetime of at most 24 h) before it is served. The id is a random 122-bit token (uuid4 hex), not a filename or a sequence number, so links cannot be guessed or enumerated. Reads go through the same authenticated MCP endpoint as every other request - a link is not a public URL. The store is bounded by `[reporting].link_ttl` (default 1 h, max 24 h) and `[reporting].link_max_reports` (default 20, oldest evicted first), so a client cannot pin memory or disk by generating reports it never fetches.

**Download URLs** (`GET /reports/<id>.pdf`, v1.36+, on by default) publish the same report at an ordinary URL so a person can open it in a browser. This is a **capability URL**: the same random 122-bit id (uuid4) is the only credential, and the route is deliberately unauthenticated because an AI client hands the link to a human who has no bearer token. That trade is bounded by the link lifetime (`link_ttl`), the store cap, and the fact that one id yields exactly one report. Responses carry `Content-Disposition: attachment`, `Cache-Control: no-store, private`, `Referrer-Policy: no-referrer` (so the id does not leak through a `Referer` header) and `X-Content-Type-Options: nosniff`. Set `[reporting].download_urls = false` to serve the MCP resource link only.

A URL is only built from an address somebody explicitly vouched for: `[server].public_url`, or `X-Forwarded-Host` / `-Proto` sent by a peer listed in `[server].trusted_proxies`. Nothing is inferred - not from the local bind, and not from a bare `Host` header. Both would resolve to loopback in the very deployment where a link matters (a server bound to `127.0.0.1` behind a proxy; with no host allowlist configured the MCP SDK also rejects any non-loopback `Host` outright), and a remote user handed `http://127.0.0.1:8080/reports/<id>.pdf` would send a live report id to whatever answers on their own machine. A forwarded value is accepted only as a bare authority, so no header can smuggle a path, a query or a second origin into the link; the *last* element of a forwarded chain is taken, since a proxy that appends leaves the client's own value in front. No URL is emitted on stdio transport either - there is no HTTP listener.

The route is served outside the MCP endpoint's `TransportSecuritySettings`, so it carries no `Host` / `Origin` validation and no bearer requirement. Unless `[server].cors_origins` is configured - which wraps the whole application, this route included - it emits no CORS headers, so a hostile page cannot read a response even if it guessed an id. Serving these links over plaintext HTTP on a non-loopback bind logs a startup warning - the id travels as a bearer credential and the PDF is unencrypted in transit. Because the download route is served by the MCP backend, a reverse proxy that forwards an explicit list of paths must include `/reports/`.

**Filesystem** delivery is refused unless `[reporting].output_dir` names an absolute, existing directory. The AI client cannot supply a path or a filename: the name is generated server-side from report type, host group and timestamp, sanitised to `[A-Za-z0-9._-]`, and the resolved target is asserted to stay inside the configured directory before the write. Files are written `0640`.

**Email** delivery is refused unless `[reporting.email].enabled` is set **and** the recipient matches `allowed_recipients`. The allowlist is mandatory - the config loader and the admin form both refuse to enable email without it, because an LLM that can pick an arbitrary recipient is an exfiltration channel for monitoring data. Entries are exact addresses or `*@domain` globs; `*` disables the restriction entirely and should be a deliberate choice. Attachments are capped at 25 MB and SMTP failures are reported without echoing credentials. The SMTP password is stored in `config.toml` under the same `0640` permissions as the rest of the file, supports `${ENV_VAR}` indirection, and is never sent to the admin portal's browser session.

### Chart Links (v1.47+)

`graph_render` can store a rendered chart on the MCP server and answer with a link (`[charts].links`, **off by default**). What that opens and how it is fenced:

- **A capability URL.** `GET /charts/<id>.png` on the MCP port needs no bearer token, because a picture embedded in a chat is fetched by a browser that has none. The id is 192 random bits; whoever has the link sees the chart until it expires (`link_ttl`, 24 hours by default) or an administrator deletes it. Do not switch links on if a chart must not be readable outside the conversation it was made in. The IP allowlist (`allowed_hosts`) applies to the route as to every other.
- **The link is not bound to the caller.** With `[zabbix.<name>].user_token`, the right to see the graph is checked under the caller's own Zabbix token before it is rendered; the link that results can be opened by anyone it is passed to.
- **Only a PNG is stored and served.** The bytes come from the Zabbix frontend; anything that does not start with the PNG signature is refused, on the way in and again on the way out. The answer is `image/png` with `nosniff`, `no-store`, `no-referrer` and a `default-src 'none'` policy.
- **The id is checked against a fixed pattern before the disk is touched**, a chart file that is a symbolic link is neither loaded nor served, and files are written with mode 0640 into a 0750 directory. The directory is the server's own: anyone who can write there can already write the server's other state.
- **Bounded.** At most `max_charts` charts of at most 5 MiB each; files a crash left unfinished are removed at the next start. Charts set to be kept are never dropped automatically, a store full of them refuses a new link.
- **One caller cannot take the links of the others.** Where several MCP tokens or OAuth clients store charts, one of them holds at most half of `max_charts`; past that its own oldest chart makes room, and when the store is full the room is made at the expense of whoever holds the most. A caller that is alone in the store (one token, or no authentication) has all of it. Any token that may call `graph_render` may create links while they are switched on; there is no per-token switch for it yet.
- **A link is only built from an address somebody vouched for** (`public_url`, or forwarded headers from `trusted_proxies`), as for report downloads.
- **The portal page is for administrators only.** It shows every stored chart of every Zabbix server with its link. Storing a chart, and keeping, expiring or deleting one in the portal, are rows in the audit log, with the first 8 of the 32 characters of the id to tell charts apart; the whole id, which is the credential, is never written to the audit log or the server log.
- **Switching `links` off closes every link at once** (404), without a restart.

### Metrics and Telemetry (v1.51+)

Both are off until switched on. See [docs/TELEMETRY.md](docs/TELEMETRY.md) for every series and attribute.

- **`GET /metrics` needs a token with `allow_metrics`.** The answer names every MCP token and OAuth client with its call counts, so another token gets 403 and a request without one 401, also on a server without authentication. Only an admin of the portal can give a token that right, and only an admin can edit, revoke or regenerate a token that has it (since v1.51.1; in v1.51 an operator could when the token's scopes were within the operator's).
- **What is never in `/metrics` or in an export:** tool arguments, answers, token values, addresses, paths, lists of hosts or recipients, headers, keys and passwords. The settings series carry switches, numeric limits and seven fixed choices only.
- **Exported log records** carry the server's own messages. The text of an exception raised by another library is left out (its type and stack are sent), because such a text can quote a request. The record of a refused request follows the `telemetry_logs` switch of the token it belongs to.
- **Leaving a token or an OAuth client out of the export** is for an admin of the portal only; an operator sees the switches greyed out, and a copy of a token made by an operator starts with every signal included (since v1.51.1).
- **`protocol = "grpc+tls"` stays encrypted** whatever `OTEL_EXPORTER_OTLP_INSECURE` says. With `"https"` and `"grpc+tls"` the collector's certificate is checked, against `certificate_file` when one is set.
- **The collector receives who called which tool and when.** Send it to a collector you trust as much as the audit log.
- **An admin of the portal can read the environment of the server process.** A value with `${ENV_VAR}` (a telemetry header, a Zabbix API token, the SMTP password) is resolved by the server and sent to the address the same admin sets. This is how secrets are kept out of `config.toml`, and it means the portal admin role is as trusted as a shell account of the service user: keep secrets of other applications out of the environment of `zabbix-mcp-server`. Operators and viewers cannot change these settings.

### Audit Logging

- All admin portal and OAuth actions logged to `/var/log/zabbix-mcp/audit.log` (JSON lines)
- **MCP tool calls are in it since v1.46** (action `tool_call`): the MCP token or OAuth client, the tool, the Zabbix server, whether Zabbix was called under the shared API token or the caller's own, the outcome with the reason of a failure, the duration and the client address; since v1.46.1 also the first 8 characters of the MCP session id, the scopes of the calling token, the names of the arguments that were passed and the item count of a list answer. By default every call of a tool that changes something; `[server].audit_tool_calls = "all"` adds the reads, `"off"` switches it off. The argument values and the answer of a call are never written (only the names of the arguments the tool declares, and only the start of the session id: the whole id is what a client proves its session with), and in the reason of a failure every argument value the message quoted is replaced by `[argument]`, so a password or a macro value that passed through a tool does not end up in a log every portal role can read. A write also appears in Zabbix's own audit log, under the user that owns the token it was made with
- Tracked actions: login, logout, token CRUD, user CRUD, server CRUD, settings changes, uploads
- Log rotation at 50 MB with backup scheme; the portal reads the rotated files too
- Audit log viewable and exportable (CSV) via admin portal

## Supported Versions

Fixes, security fixes included, are released as a new version; older versions are not patched separately. Run the latest one.

| Version | Supported |
|---|---|
| 1.51.2 (latest) | Yes |
| 1.30 - 1.51.1 | Upgrade to the latest version |
| < 1.30 | No |

Releases that fixed a privately reported vulnerability (other releases carry smaller hardening too, see the Security sections of the changelog):

| Fixed in | Who should upgrade from an older version |
|---|---|
| 1.51.1 | Every installation with the admin portal or with OAuth enabled; installations with operator accounts first |
| 1.42.2 | Installations with operator accounts in the admin portal, OAuth, `[admin.ai]` with a server key, or tokens limited to reading |
| 1.37.3 | Installations with `[oauth] enabled = true` |

Not a security fix, but a reason to leave 1.44: with OAuth on a local http address (the shipped `docker-compose.yml`) 1.44 does not start, see the changelog of 1.45.

Upgrade with `./deploy/install.sh update` (or `pip install --upgrade zabbix-mcp-server`); config and tokens are preserved across updates. The details of every fix are in [CHANGELOG.md](CHANGELOG.md).
