# Installation Guide

Two ways to deploy the Zabbix MCP Server: **on-prem** (systemd service) or **Docker**.

---

## Prerequisites

Both methods require:

- Network access to your Zabbix server(s)
- A Zabbix [API token](https://www.zabbix.com/documentation/current/en/manual/web_interface/frontend_sections/users/api_tokens), created in the frontend: **Users → API tokens → Create API token**. (Zabbix 5.0 and 5.2 have no API tokens; for those two releases only there is an explicit, warned-about legacy password login - see the README section *Legacy auth* before using it)

## Option 1: On-Prem Installation (systemd)

### Requirements

- Linux server (RHEL 8+, Ubuntu 20.04+, Debian 11+, or similar)
- Python 3.10 or newer
- Root access (sudo)

### Step 1: Clone the repository

```bash
git clone https://github.com/initMAX/zabbix-mcp-server.git
cd zabbix-mcp-server
```

### Step 2: Run the installer

```bash
sudo ./deploy/install.sh
```

The installer will:

1. Detect the best available Python (>=3.10) — if none found, offers to install it automatically
2. Create a dedicated system user `zabbix-mcp` (no login shell)
3. Create a Python virtual environment in `/opt/zabbix-mcp/venv`
4. Install the server and all dependencies
5. Copy example config to `/etc/zabbix-mcp/config.toml`
6. Install a systemd service (`zabbix-mcp-server`) and logrotate config
7. Check for firewall/SELinux issues and report warnings

> **Tip:** Run `sudo ./deploy/install.sh --dry-run` first to check prerequisites without making any changes.

> **No Python 3.10+?** The installer will ask if you want to install Python automatically. Or use the `--install-python` flag to skip the prompt.

### Step 3: Configure

```bash
sudo nano /etc/zabbix-mcp/config.toml
```

Minimal configuration — fill in your Zabbix URL and API token:

```toml
[server]
transport = "http"
host = "127.0.0.1"
port = 8080

[zabbix.production]
url = "https://zabbix.example.com"
api_token = "your-zabbix-api-token-here"
read_only = true
```

See [`config.example.toml`](config.example.toml) for all available options with detailed descriptions.

### Step 4: Start the service

```bash
sudo systemctl start zabbix-mcp-server
sudo systemctl enable --now zabbix-mcp-initmax
```

`zabbix-mcp-initmax` is a second unit that the installer writes next to the server's own. It does nothing by itself: it starts `zabbix-mcp-server` at boot, and enabling or disabling it enables or disables both. `start`, `stop` and `restart` work under either name, and under the alias `zabbix-mcp` once the unit is enabled; the status and the journal are the server's, under `zabbix-mcp-server`. The second name is there because `zabbix-mcp-server.service` is also the unit name of the MCP server that Zabbix 8.0 packages, whose install and removal scripts enable, disable, start and stop whatever unit carries the name (see "The MCP server shipped with Zabbix 8.0" in the README). On a host without that package `systemctl enable zabbix-mcp-server` works as before.

### Step 5: Verify

```bash
# Check service status
sudo systemctl status zabbix-mcp-server

# Health check
curl http://localhost:8080/health
# → {"status":"ok"}

# View logs
tail -f /var/log/zabbix-mcp/server.log
```

### Upgrade

```bash
cd zabbix-mcp-server
git fetch origin && git reset --hard origin/main
sudo ./deploy/install.sh update
```

The `git fetch + reset` ensures a clean sync with upstream. The update preserves your config, upgrades the package, refreshes the systemd unit, checks file permissions, and restarts the service.

> **Note:** From v1.15+, `sudo ./deploy/install.sh update` handles git sync automatically — the explicit `git fetch + reset` is only needed when upgrading from older versions.

### Uninstall

```bash
sudo ./deploy/install.sh uninstall
```

Complete removal: stops and disables the service, removes the systemd unit, logrotate config, virtualenv, configuration, logs, and the system user. Requires explicit `yes` confirmation.

### Installer CLI reference

```
sudo ./deploy/install.sh [COMMAND] [OPTIONS]
```

| Command / Option | Description |
|---|---|
| `install` | Fresh installation (default) |
| `update` | Update existing installation, preserve config |
| `uninstall` | Complete removal — service, config, logs, virtualenv, system user |
| `--dry-run` | Check prerequisites without installing |
| `set-admin-password` | Reset admin portal password |
| `generate-token <name>` | Generate a new MCP bearer token and add it to config.toml |
| `--install-python` | Auto-install Python 3.12 if no suitable version found |
| `--with-reporting` | Install PDF reporting dependencies (default on fresh install) |
| `--without-reporting` | Skip PDF reporting dependencies |
| `-h`, `--help` | Show full help |

### File paths

| Path | Description |
|---|---|
| `/opt/zabbix-mcp/venv` | Python virtual environment |
| `/etc/zabbix-mcp/config.toml` | Server configuration |
| `/var/log/zabbix-mcp/server.log` | Log file |
| `/etc/systemd/system/zabbix-mcp-server.service` | Systemd unit of the server |
| `/etc/systemd/system/zabbix-mcp-initmax.service` | The unit the server is enabled through at boot (a name no other package uses); while it is enabled, systemd keeps the alias symlink `zabbix-mcp.service` next to it |
| `/etc/systemd/system/zabbix-mcp-initmax-recover.path`, `.service` | Start the server again when the `zabbix-mcp-server` package of Zabbix 8.0 is installed, upgraded or removed (its scripts stop the shared unit name) |
| `/etc/zabbix-mcp/assets/` | Uploaded logos |
| `/etc/zabbix-mcp/tls/` | TLS certificates and keys |
| `/etc/zabbix-mcp/templates/` | Custom report templates |
| `/etc/zabbix-mcp/state/` | Update-check cache (`version-cache.json`), stored charts (`charts/`), reports behind a link (`reports/`), background tasks (`tasks/`), the digests of OAuth refresh tokens (`oauth-refresh-tokens.jsonl`) and of portal sessions (`portal-sessions/`), and the last use of each MCP token (`token-activity.json`), each created on first use; the directory itself is created by the installer, owned by the service account (mode 0750). See [What a restart keeps](README.md#what-a-restart-keeps-and-what-it-resets) |
| `/etc/logrotate.d/zabbix-mcp` | Logrotate config (`/etc/logrotate.d/zabbix-mcp-server` before v1.42; moved by the next install or update, because that path belongs to the Zabbix 8.0 package of the same name) |

### Data directory

`assets/`, `tls/`, `templates/` and `state/` live in one data directory, decided at every start and logged (`Data directory: ...`). It is `/etc/zabbix-mcp` when `config.toml` lives there or that directory can be written, which is every install made by `deploy/install.sh` and the Docker image. Otherwise it is the directory of `config.toml` (the user-mode install, a server started by hand); once data is kept there it stays there. `ZABBIX_MCP_DATA_DIR=/absolute/path` in the environment overrides both; a value that is relative, is not a directory or cannot be written is ignored with a warning. Under the systemd unit of the installer the directory also has to be listed in `ReadWritePaths=` (the unit lists `/var/log/zabbix-mcp /etc/zabbix-mcp`; add it with `systemctl edit zabbix-mcp-server`), or the service cannot write to it. Paths already stored in `config.toml` (`template_file`, `report_logo`, `tls_cert_file`, `tls_key_file`) are not rewritten when the directory changes.

---

## Option 2: Docker

### Requirements

- Docker and Docker Compose
- No Python installation needed — the container uses its own

### Step 1: Clone and configure

```bash
git clone https://github.com/initMAX/zabbix-mcp-server.git
cd zabbix-mcp-server

# Create config from example
cp config.example.toml config.toml
nano config.toml
```

Minimal `config.toml` for Docker — note the transport must be `"http"`:

```toml
[server]
transport = "http"

# When using Docker, host and port are controlled by MCP_HOST/MCP_PORT
# in .env (see below). The values here are ignored.

[zabbix.production]
url = "https://zabbix.example.com"
api_token = "your-zabbix-api-token-here"
read_only = true
```

### Step 2: Configure Docker environment (optional)

```bash
cp .env.example .env
nano .env
```

Available environment variables:

```bash
MCP_HOST=127.0.0.1    # Host interface to bind (default: 127.0.0.1, use 0.0.0.0 for all)
MCP_PORT=8080          # Port inside container and on host (default: 8080)
ADMIN_PORT=9090        # Admin portal port published by Docker (default: 9090); must equal [admin].port in config.toml
MCP_AUTH_TOKEN=...     # Bearer token for authentication (optional but recommended)
```

> **Security:** Docker deployments are often exposed to the network. Set `MCP_AUTH_TOKEN` in `.env` and uncomment `auth_token = "${MCP_AUTH_TOKEN}"` in `config.toml` to require authentication (or create tokens in the admin portal, MCP Tokens).
>
> The two belong together. With the `auth_token` line uncommented, `MCP_AUTH_TOKEN` missing or empty in `.env`, and no other authentication (no token in `[tokens.*]`, OAuth off), the container does not start (`Configuration error: '[server].auth_token' is set but empty`): through v1.51 it started without authentication and said so only in the log. Give the variable a value, or comment the line out again. Once the server has tokens of its own (it stores the first `auth_token` as `[tokens.legacy]`), an empty variable only gets a warning.
>
> Without any token the endpoint is open to whatever reaches the published port; with the default `MCP_HOST=127.0.0.1` that is every account and program on the Docker host. Inside the container the server listens on `0.0.0.0`, so it cannot tell by the address that a request is local. A web page open in a browser on the Docker host is still kept out: while no client authentication is configured, a request that a browser sends (it carries `Origin` or `Sec-Fetch-Site`) is refused unless its `Host` is `localhost`, an IP address or the name in `public_url`. That closes DNS rebinding, where a page gives its own name the address 127.0.0.1. MCP clients are not browsers and are not affected; a browser-based client that reaches the server under a DNS name needs `public_url` set to that name, or a token.

### Step 3: Start

```bash
docker compose up -d
```

### Step 4: Verify

```bash
# Check container health
docker compose ps

# Health check
curl http://localhost:8080/health
# → {"status":"ok"}

# View logs
docker compose logs -f
```

### Upgrade

```bash
git pull
docker compose up -d --build
```

### Stop / Remove

```bash
# Stop
docker compose down

# Stop and remove log volume
docker compose down -v
```

### Docker details

- **Base image:** `python:3.13.5-slim` (multi-stage build)
- **Config:** `config.toml` mounted at `/etc/zabbix-mcp/config.toml`
- **Assets/TLS:** stored in Docker named volumes (`assets`, `tls`)
- **Logs:** stored in a Docker named volume (`logs`)
- **Health check:** built-in Docker HEALTHCHECK hitting `/health` every 30s
- **Restart policy:** `unless-stopped`
- **Security:** runs as non-root user `zabbix-mcp`

---

## Manual Installation (pip)

For advanced users who want full control:

```bash
# Create venv
python3 -m venv /opt/zabbix-mcp/venv

# Install from PyPI (since v1.48; "zabbix-mcp-server[reporting]" adds PDF reports, "[otel]" the OpenTelemetry export)
/opt/zabbix-mcp/venv/bin/pip install zabbix-mcp-server
# ... or from a checkout of the repository
/opt/zabbix-mcp/venv/bin/pip install /path/to/zabbix-mcp-server

# Run
/opt/zabbix-mcp/venv/bin/zabbix-mcp-server --config /path/to/config.toml
```

---

## Post-Installation

### Connect an AI client

The server listens on `http://127.0.0.1:8080/mcp` by default. Configure your MCP client:

```json
{
  "mcpServers": {
    "zabbix": {
      "type": "http",
      "url": "http://your-server:8080/mcp",
      "headers": {
        "Authorization": "Bearer your-auth-token"
      }
    }
  }
}
```

Omit the `headers` block if you didn't set `auth_token`.

### Security checklist

- [ ] `auth_token` set (required when exposed to network)
- [ ] TLS enabled or behind a reverse proxy with HTTPS
- [ ] `read_only = true` for production Zabbix servers
- [ ] Zabbix API token uses least-privilege permissions
- [ ] Firewall allows only necessary traffic to the MCP port

### TLS / HTTPS

For local clients (Claude Code, Cursor), self-signed certificates work fine. For remote MCP connections (Claude Desktop cloud, ChatGPT custom apps), you need a **publicly trusted certificate** (e.g. Let's Encrypt).

Two production paths:

**A. Reverse proxy terminates TLS** (Caddy / nginx / Cloudflare):

```
Client → Caddy/nginx (HTTPS, Let's Encrypt) → MCP Server (HTTP, localhost:8080)
```

Set `public_url = "https://mcp.example.com"` (the address clients use) under `[server]`: a server on a local address accepts only requests addressed to `localhost` until `public_url` names the public one, and a proxy that passes the public name on in `Host` (Caddy by default, nginx with `proxy_set_header Host $host`) is otherwise answered `421 Invalid Host header`.

List the proxy in `config.toml`, also when it runs on the same host: `trusted_proxies = ["127.0.0.1"]` under `[server]`. Only a listed proxy is believed when it reports the client's address and the scheme (`X-Forwarded-For`, `X-Forwarded-Proto`); without the line the server does not know who the clients are, and `allowed_hosts` and tokens with `allowed_ips` refuse what the proxy forwards. The proxy has to set or append `X-Forwarded-For` (see [docs/OAUTH.md](docs/OAUTH.md) for nginx, Caddy and Apache).

**B. Native TLS in the MCP server** - one-shot Let's Encrypt automation:

```bash
sudo ./deploy/install.sh request-tls --hostname mcp.example.com --email you@example.com
```

Runs certbot, symlinks the cert into `/etc/zabbix-mcp/tls/`, writes `tls_cert_file` + `tls_key_file` into `config.toml`, installs a deploy hook that reloads the service after each renewal of this certificate (it does not touch other certificates of the host), and enables auto-renewal. Re-run any time you rotate hostnames. Works with OAuth, bearer tokens, or no auth - it is general HTTPS, not OAuth-specific.

See the [TLS / HTTPS section](README.md#tls--https) in README for details.

### Admin Portal

The admin portal provides a web-based interface for managing MCP tokens, users, report templates, and server settings.

**Enable in config.toml:**

```toml
[admin]
enabled = true
port = 9090
```

The portal listens on the address of `[server].host` (it shares host and TLS with the MCP port); there is no `[admin].host`, and one written there is ignored. With `[server].host = "0.0.0.0"` the portal is reachable from the network on port 9090: limit it with a firewall rule on that port, or bind `[server].host` to one address.

**First-time setup:**

The installer generates an admin password automatically during `install` or `update`. To reset it:

```bash
sudo ./deploy/install.sh set-admin-password
```

**Access:** Open your admin portal URL (e.g. `http://your-server:9090/`) in your browser.

**Features:**
- MCP token management (create, revoke, scope control)
- Admin user management (admin/operator/viewer roles)
- Zabbix server status and connection testing
- Report template editor with live preview
- All config.toml settings editable via UI
- Audit log viewer with CSV export
- Dark/light mode with auto-detection

### MCP Token Management

Tokens authenticate MCP clients (Claude, Cursor, etc.) to the server. There are three ways to manage them:

**Option A: Installer command (recommended)**

```bash
sudo ./deploy/install.sh generate-token claude
```

This generates a random token, writes the hash to `config.toml`, displays the raw token once and applies it to the running server (no restart; since v1.45). One exception: the first token of a server that was started without any authentication. Authentication is built into the endpoint at start, so that server stays open until it is restarted, and the command says so.

**Option B: Admin portal**

Open your admin portal URL (e.g. `http://your-server:9090/`) → MCP Tokens → Create Token. The portal generates the token and shows it once.

**Option C: Manual (no install required)**

Generate a token and its hash:

```bash
python3 -c "import secrets,hashlib; t='zmcp_'+secrets.token_hex(32); print(f'Token: {t}\nHash:  sha256:{hashlib.sha256(t.encode()).hexdigest()}')"
```

Then add to `config.toml`:

```toml
[tokens.my_client]
name = "My MCP Client"
token_hash = "sha256:<paste hash here>"
scopes = ["*"]          # or specific groups: ["monitoring", "alerts"]
read_only = true
```

Use the token in your MCP client:

```json
{
  "mcpServers": {
    "zabbix": {
      "type": "http",
      "url": "http://your-server:8080/mcp",
      "headers": {
        "Authorization": "Bearer zmcp_<paste token here>"
      }
    }
  }
}
```

> **Note:** Tokens are optional. Without any `auth_token` or `[tokens.*]` sections, the server accepts unauthenticated connections (suitable for localhost-only deployments).

### Health monitoring

| Method | URL | Auth | Purpose |
|---|---|---|---|
| Liveness | `GET /health` | No | `{"status": "ok"}`: load balancer probes, the container health check. Never fails because of Zabbix |
| Liveness with detail | `GET /health` | MCP token | The same, plus the health of the Zabbix servers the token may use |
| Readiness | `GET /health/ready` | MCP token (none on a server without authentication) | 200 while a Zabbix server works, 503 when none does; status, kind of failure, response time, last check, last success and API token expiry per server |
| MCP tool | `health_check` | Yes | A fresh check from inside an MCP session |
| Admin portal | Dashboard | Portal login | "Zabbix server health" and "Configuration" cards |

The Zabbix servers are checked in the background every `health_check_interval` seconds (default 60). See [Health Check](README.md#health-check) in the README for the fields.

### Usage statistics

The admin portal's **Usage** page shows requests per MCP token and tool (how many, how many failed, how long, a trend, CSV export). The counts are kept in `/var/log/zabbix-mcp/usage/` for 30 days (`usage_retention_days`); `usage_stats = false` switches the counting off. No token value and no request content is stored. See [Usage statistics](README.md#usage-statistics).

### Metrics and OpenTelemetry

Off by default. `GET /metrics` on the MCP port (Prometheus text format) answers an MCP token with `allow_metrics = true`; `[telemetry]` sends traces, metrics and logs to an OpenTelemetry collector over HTTP or gRPC. The packages the export needs are part of the Docker image. On a native install add them to the server's environment, then restart:

```bash
sudo /opt/zabbix-mcp/venv/bin/pip install "zabbix-mcp-server[otel]"
```

See [docs/TELEMETRY.md](docs/TELEMETRY.md).

### Changing the configuration

A change saved in the admin portal is in effect at once. After editing `config.toml` by hand:

```bash
sudo ./deploy/install.sh reload            # checks the file, applies it, prints what was applied
sudo systemctl reload zabbix-mcp-server    # the same without the report
```

Nothing is restarted and no client is disconnected. The few settings that need a restart (listen address and port, transport, the tool catalog switches, switching TLS or OAuth on or off, the portal port) are named in the answer; see [Changing the configuration without a restart](README.md#changing-the-configuration-without-a-restart).
