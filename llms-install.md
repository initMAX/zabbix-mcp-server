# Installing the Zabbix MCP Server (for an AI agent setting it up)

The server connects an MCP client to a Zabbix frontend. It needs two values from the user: the address of the Zabbix frontend (`ZABBIX_URL`, for example `https://zabbix.example.com`) and a Zabbix API token (`ZABBIX_API_TOKEN`; in Zabbix: Users > API tokens). Ask for them; never invent them.

For a client on the user's own machine, run the server as a local process over stdio. Nothing listens on a port and nothing else has to be installed or configured.

## With Docker

```json
{
  "mcpServers": {
    "zabbix": {
      "command": "docker",
      "args": ["run", "-i", "--rm",
               "-e", "ZABBIX_URL", "-e", "ZABBIX_API_TOKEN",
               "ghcr.io/initmax/zabbix-mcp-server:latest",
               "--config", "/etc/zabbix-mcp/config.toml", "--transport", "stdio"],
      "env": {
        "ZABBIX_URL": "https://zabbix.example.com",
        "ZABBIX_API_TOKEN": "<Zabbix API token>"
      }
    }
  }
}
```

## With pip (Python 3.10 or newer)

```bash
python3 -m venv ~/.zabbix-mcp && ~/.zabbix-mcp/bin/pip install zabbix-mcp-server
mkdir -p ~/.config/zabbix-mcp
```

```json
{
  "mcpServers": {
    "zabbix": {
      "command": "~/.zabbix-mcp/bin/zabbix-mcp-server",
      "args": ["--config", "~/.config/zabbix-mcp/config.toml", "--transport", "stdio"],
      "env": {
        "ZABBIX_URL": "https://zabbix.example.com",
        "ZABBIX_API_TOKEN": "<Zabbix API token>"
      }
    }
  }
}
```

Write the two paths out in full (`/home/<user>/...`); a client does not expand `~`.

Do not create `config.toml` yourself. Create only its directory: when the file does not exist, the server writes it once from the two variables and starts. A file you wrote with `ZABBIX_URL = ...` lines in it is not a configuration and is refused.

## When the client cannot pass environment variables

Some clients register a stdio server as a bare command, with no place for variables. Then write the configuration file yourself, with these lines and nothing else, and register the command from the pip section without the `env` part:

```toml
[server]
transport = "stdio"

[zabbix.main]
url = "https://zabbix.example.com"
api_token = "<Zabbix API token>"
read_only = true

[admin]
enabled = false
```

The file holds the token, so make it readable by the user only (`chmod 600`). Check it without a client: `zabbix-mcp-server --config <path> --check-config` answers `OK: <path> is valid`.

### Cline CLI

The Cline CLI is such a client, and it has an option `--config` of its own that takes the one of the server. Register the server through a shell, as one argument:

```bash
cline mcp add zabbix --yes -- sh -c 'exec /home/<user>/.zabbix-mcp/bin/zabbix-mcp-server --config /home/<user>/.config/zabbix-mcp/config.toml --transport stdio'
```

`cline config --json` then lists `zabbix` under `mcp`, and the tool is called `zabbix__health_check` in a new session. (The Cline extension for VS Code takes the JSON form above, with `env`, in its `cline_mcp_settings.json`.)

## Options (environment variables)

| Variable | Meaning |
|---|---|
| `ZABBIX_READ_ONLY` | `false` to allow create, update and delete. Default `true`: the server only reads. |
| `ZABBIX_VERIFY_SSL` | `false` for a self-signed certificate of the Zabbix frontend. Default `true`. |

These are read when the config file is first written; later changes are made in that file.

## Check

Call the tool `health_check`: the Zabbix server is listed with `status` `ok` and its version. `reason` `auth` means the API token is refused, `tls` a certificate the server does not trust, `dns` / `refused` / `timeout` a wrong address.

## A shared server for a team

One server for several users (HTTP, tokens with scopes, OAuth, an admin portal) is installed on a host with `sudo ./deploy/install.sh`; see [INSTALL.md](INSTALL.md). That is not needed for one user and one client.
