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

"""MCP client metadata catalog for the Client Wizard.

Single source of truth for how each AI client wants its MCP server
configured. Used by ``views/wizard.py`` to render copy-paste-ready
config snippets and per-client install instructions.

Each entry shape::

    {
      "name":         human-readable display name,
      "format":       "json" | "toml" | "yaml" | "cli" | "text",
      "transports":   list of supported MCP transports (subset of
                      ["http", "sse", "stdio"]),
      "auth_modes":   list of supported authentication modes:
                          "bearer" -> static Authorization: Bearer header
                                      (the [tokens.X] flow),
                          "oauth"  -> OAuth 2.1 with discovery from the
                                      server's /.well-known/ documents.
                      Default ["bearer"].
      "header_modes": the auth modes in which the client can send a custom
                      request header (X-Zabbix-Token, the caller's own
                      Zabbix API token). Default: every mode the client has.
                      [] = the client cannot send one at all; the wizard
                      then says so instead of printing a header nobody can
                      enter.
      "config_paths": dict of OS -> file path where the snippet goes
                      (or {"cli": "<command>"} for CLI-only clients),
      "template":     Jinja2 template string for the *bearer* auth mode,
                      rendered with context:
                          server_key, transport, url, origin, token,
                          zabbix_token (the value of X-Zabbix-Token to put
                              in, or "" for none),
                          plain_http (the URL is http:// to a host that is
                              not this machine)
                      (token may be empty - the template handles that),
      "oauth_template":     OPTIONAL template for the oauth mode. Falls back
                      to ``template`` (rendered with an empty token).
      "instructions": list of ordered steps for the bearer auth mode,
      "oauth_instructions": OPTIONAL list of steps for the oauth auth mode.
                      Falls back to ``instructions`` when not present.
      "notes":        optional caveats,
      "checked":      when the snippet was last compared with the client's
                      own documentation (YYYY-MM), shown on the page.
    }

Adding a new client = append one dict entry. Formats change: when a client
is touched, read its current documentation and update ``checked``.
"""

from __future__ import annotations

# The header pair most JSON clients take: Authorization and, when asked for,
# the caller's own Zabbix API token.
_JSON_HEADERS = """{% if token or zabbix_token %},
      "headers": {
{%- if token %}
        "Authorization": "Bearer {{ token }}"{% if zabbix_token %},{% endif %}
{%- endif %}
{%- if zabbix_token %}
        "X-Zabbix-Token": "{{ zabbix_token }}"
{%- endif %}
      }{% endif %}"""

CLIENTS: dict[str, dict] = {
    # =====================================================================
    # Anthropic
    # =====================================================================
    "claude-code": {
        "name": "Claude Code",
        "vendor": "Anthropic",
        "format": "cli",
        # SSE is deprecated in Claude Code's own docs; kept because the
        # server still serves /sse.
        "transports": ["http", "sse", "stdio"],
        "auth_modes": ["bearer", "oauth"],
        "config_paths": {
            "cli": "Run the command in any terminal where Claude Code is installed.",
        },
        "template": """{% if transport == "stdio" %}claude mcp add --transport stdio {{ server_key }} -- /opt/zabbix-mcp/venv/bin/zabbix-mcp-server --config /etc/zabbix-mcp/config.toml{% else %}claude mcp add --transport {{ transport }} {{ server_key }} {{ url }}{% if token %} \\
  --header "Authorization: Bearer {{ token }}"{% endif %}{% if zabbix_token %} \\
  --header "X-Zabbix-Token: {{ zabbix_token }}"{% endif %}{% endif %}""",
        "instructions": [
            "Open a terminal where Claude Code is installed.",
            "Run the command shown here. Add `--scope user` to have the server in every project, not only the current one.",
            "Verify with `claude mcp list` - `{server_key}` should appear in the list.",
            "Open a Claude Code session and ask a Zabbix question - the tools are loaded automatically.",
        ],
        "oauth_instructions": [
            "Open a terminal where Claude Code is installed.",
            "Run the command shown here (no token in it).",
            "Sign in: run `claude mcp login {server_key}` in the shell, or `/mcp` inside a Claude Code session and pick `{server_key}`. A browser opens at the sign-in page of this server.",
            "Sign in with your Zabbix MCP admin-portal user and allow the access. Back in Claude Code the server shows as connected.",
        ],
        "notes": "Claude Code talks to an HTTP MCP server natively: plain HTTP on a LAN works, no bridge needed. For stdio the client starts its own server process, so the paths in the command must exist on the machine Claude Code runs on.",
        "checked": "2026-12",
    },
    "claude-desktop": {
        "name": "Claude Desktop / claude.ai",
        "vendor": "Anthropic",
        # Two paths. Bearer: the mcp-remote bridge in claude_desktop_config.json,
        # which runs on the user's machine and so reaches a LAN address.
        # OAuth: a custom connector, which connects from Anthropic's cloud.
        "format": "json",
        "transports": ["http", "sse"],
        "auth_modes": ["bearer", "oauth"],
        # a connector sends only header names Anthropic has approved
        "header_modes": ["bearer"],
        "config_paths": {
            "macos": "~/Library/Application Support/Claude/claude_desktop_config.json",
            "windows": "%APPDATA%\\Claude\\claude_desktop_config.json",
            "linux": "~/.config/Claude/claude_desktop_config.json",
        },
        # The header values live in "env": Claude Desktop on Windows does not
        # escape a space inside "args", and "Authorization: Bearer x" has two.
        "template": """{
  "mcpServers": {
    "{{ server_key }}": {
      "command": "npx",
      "args": [
        "-y",
        "mcp-remote",
        "{{ url }}"{% if plain_http %},
        "--allow-http"{% endif %}{% if token %},
        "--header",
        "Authorization:${AUTH_HEADER}"{% endif %}{% if zabbix_token %},
        "--header",
        "X-Zabbix-Token:${ZABBIX_TOKEN}"{% endif %}
      ]{% if token or zabbix_token %},
      "env": {
{%- if token %}
        "AUTH_HEADER": "Bearer {{ token }}"{% if zabbix_token %},{% endif %}
{%- endif %}
{%- if zabbix_token %}
        "ZABBIX_TOKEN": "{{ zabbix_token }}"
{%- endif %}
      }{% endif %}
    }
  }
}""",
        "instructions": [
            "Install Node.js 18 or newer if you do not have it (`mcp-remote` runs through `npx`).",
            "Quit Claude Desktop completely.",
            "Open `{config_path}` in a text editor (create it if it does not exist).",
            "Paste the snippet shown here; if the file already has `mcpServers`, merge the `{server_key}` entry into the existing object.",
            "Save and start Claude Desktop again. The Zabbix tools appear in the tools menu of a new chat.",
            "A certificate from your own CA: add `\"NODE_EXTRA_CA_CERTS\": \"/path/to/ca.pem\"` to the `env` block.",
        ],
        "oauth_template": """URL: {{ url }}

(nothing to put into a file: the connector is added in Claude's own settings)""",
        "oauth_instructions": [
            "In Claude (desktop app or claude.ai) open Customize → Connectors, click + Add and pick Add custom connector. On a Team or Enterprise plan an owner adds it under Organization settings → Connectors.",
            "Paste the URL shown here and continue.",
            "For the sign-in, pick OAuth. Claude registers itself with this server automatically.",
            "Click Add, then Connect. A browser opens at the sign-in page of this server: sign in with your Zabbix MCP admin-portal user and allow the access.",
            "Back in Claude the connector shows as connected and the Zabbix tools appear in a new chat.",
        ],
        "notes": "Two paths. (1) Bearer token through the `mcp-remote` bridge: it runs on your machine, so a LAN address and plain HTTP work, and custom headers can be sent. (2) A custom connector with OAuth: every person signs in as themselves, but the connection comes from Anthropic's cloud, so this server must be reachable from the public internet over HTTPS on port 443 with a publicly trusted certificate. A connector can also carry a static token (sign-in: API key, sent as Authorization: Bearer). It cannot send X-Zabbix-Token: Anthropic approves each custom header name.",
        "checked": "2026-12",
    },
    # =====================================================================
    # OpenAI
    # =====================================================================
    "codex": {
        "name": "OpenAI Codex",
        "vendor": "OpenAI",
        "format": "toml",
        "transports": ["http"],
        "auth_modes": ["bearer", "oauth"],
        "config_paths": {
            "macos": "~/.codex/config.toml",
            "linux": "~/.codex/config.toml",
            "windows": "%USERPROFILE%\\.codex\\config.toml",
        },
        "template": """[mcp_servers.{{ server_key }}]
url = "{{ url }}"
{%- if token or zabbix_token %}
http_headers = { {% if token %}Authorization = "Bearer {{ token }}"{% if zabbix_token %}, {% endif %}{% endif %}{% if zabbix_token %}"X-Zabbix-Token" = "{{ zabbix_token }}"{% endif %} }
{%- endif %}""",
        "instructions": [
            "Open `{config_path}` in a text editor (create it if it does not exist).",
            "Append the snippet shown here (or merge it into an existing `[mcp_servers.*]` table).",
            "Save the file.",
            "Verify with `codex mcp list`, or start `codex` and ask a Zabbix question.",
            "To keep the token out of the file, replace the `http_headers` line with `bearer_token_env_var = \"ZABBIX_MCP_TOKEN\"` and export that variable. Any other header from the environment: `env_http_headers = { \"X-Zabbix-Token\" = \"ZABBIX_API_TOKEN\" }`.",
        ],
        "oauth_instructions": [
            "Open `{config_path}` in a text editor and append the snippet shown here (the address only, no token).",
            "Run `codex mcp login {server_key}`. A browser opens at the sign-in page of this server; on a machine without a browser add `--no-browser`.",
            "Sign in with your Zabbix MCP admin-portal user and allow the access.",
            "Verify with `codex mcp list`.",
        ],
        "notes": "One file for the Codex CLI and the Codex IDE extension. Codex speaks Streamable HTTP and stdio; it has no SSE transport.",
        "checked": "2026-12",
    },
    "chatgpt": {
        "name": "ChatGPT (custom MCP server)",
        "vendor": "OpenAI",
        "format": "text",
        "transports": ["http", "sse"],
        "auth_modes": ["bearer", "oauth"],
        # ChatGPT's dialog has no field for a custom header
        "header_modes": [],
        "config_paths": {
            "web": "ChatGPT → Plugins → + → Add custom MCP server",
        },
        "template": """Name:            {{ server_key }}
MCP server URL:  {{ url }}{% if token %}
Authentication:  the token below, if the dialog offers an API key / bearer option
Token:           {{ token }}{% endif %}""",
        "instructions": [
            "ChatGPT documents OAuth and no authentication for a custom MCP server. If the dialog you get has no API key or bearer option, switch OAuth on for this server (OAuth Clients page) and use the OAuth tab of this wizard.",
            "In ChatGPT on the web open Plugins, select the plus button and pick Add custom MCP server. In an older workspace the same form is under Settings → Apps → Create.",
            "Fill in:",
            "  - Name: `{server_key}`",
            "  - Connection: the URL shown here",
            "  - Authentication: the token shown here",
            "Tick the risk acknowledgement, select Create as a plugin and review the tools ChatGPT discovered.",
        ],
        "oauth_template": """Name:            {{ server_key }}
MCP server URL:  {{ url }}
Authentication:  OAuth
(no token to paste - ChatGPT discovers the rest from {{ origin }}/.well-known/oauth-authorization-server)""",
        "oauth_instructions": [
            "In ChatGPT on the web open Plugins, select the plus button and pick Add custom MCP server. In an older workspace the same form is under Settings → Apps → Create.",
            "Fill in:",
            "  - Name: `{server_key}`",
            "  - Connection: the URL shown here",
            "  - Authentication: OAuth. Leave the client settings on automatic: ChatGPT registers itself with this server.",
            "Tick the risk acknowledgement and select Create as a plugin. ChatGPT opens the sign-in page of this server.",
            "Sign in with your Zabbix MCP admin-portal user and allow the access.",
            "Back in ChatGPT, review the discovered tools. They are then available in a chat.",
        ],
        "notes": "ChatGPT connects from OpenAI's cloud: this server needs a public HTTPS address with a publicly trusted certificate (for a server on a private network OpenAI offers its Secure MCP Tunnel). Custom MCP servers are a feature of the Business, Enterprise and Edu plans, on the web; who may add one is decided by the workspace's admins. ChatGPT cannot send X-Zabbix-Token.",
        "checked": "2026-12",
    },
    # =====================================================================
    # IDEs
    # =====================================================================
    "vscode-copilot": {
        "name": "VS Code / GitHub Copilot",
        "vendor": "Microsoft",
        "format": "json",
        "transports": ["http", "sse"],
        "auth_modes": ["bearer", "oauth"],
        "config_paths": {
            "user": "~/.copilot/mcp-config.json",
            "workspace (legacy)": ".vscode/mcp.json (top-level key `servers` instead of `mcpServers`)",
        },
        "template": """{
  "mcpServers": {
    "{{ server_key }}": {
      "type": "{{ transport }}",
      "url": "{{ url }}\"""" + _JSON_HEADERS + """
    }
  }
}""",
        "instructions": [
            "Open `{config_path}` in a text editor (create it if it does not exist).",
            "Paste the snippet shown here; merge the `{server_key}` entry into an existing `mcpServers` object.",
            "To keep the token out of the file, write `\"Bearer ${ZABBIX_MCP_TOKEN}\"` and set that environment variable.",
            "Start a new Copilot agent session - the Zabbix tools are available in it.",
            "The older per-workspace file `.vscode/mcp.json` takes the same entry under the key `servers`. VS Code documents that format as deprecated, to be removed in February 2027.",
        ],
        "oauth_instructions": [
            "Open `{config_path}` in a text editor and paste the snippet shown here (the address only, no token).",
            "Start a Copilot agent session. When the server asks for it, pick Authenticate in the server's actions: a browser opens at the sign-in page of this server.",
            "Sign in with your Zabbix MCP admin-portal user and allow the access.",
        ],
        "notes": "The same file serves GitHub Copilot in VS Code and the Copilot CLI (`copilot mcp add --transport http --header \"Authorization: Bearer ...\" <name> <url>` writes it for you).",
        "checked": "2026-12",
    },
    "cursor": {
        "name": "Cursor",
        "vendor": "Cursor",
        "format": "json",
        "transports": ["http", "sse"],
        "auth_modes": ["bearer", "oauth"],
        "config_paths": {
            "macos": "~/.cursor/mcp.json",
            "linux": "~/.cursor/mcp.json",
            "windows": "%USERPROFILE%\\.cursor\\mcp.json",
        },
        "template": """{
  "mcpServers": {
    "{{ server_key }}": {
      "url": "{{ url }}\"""" + _JSON_HEADERS + """
    }
  }
}""",
        "instructions": [
            "Open `{config_path}` in a text editor (create it if it does not exist). A file `.cursor/mcp.json` in a project applies to that project only.",
            "Paste the snippet shown here (merge with an existing `mcpServers`).",
            "Save the file and restart Cursor.",
            "The server and its tools are listed in Cursor's settings under MCP.",
        ],
        "oauth_instructions": [
            "Open `{config_path}` in a text editor and paste the snippet shown here (the address only, no token).",
            "Save and restart Cursor. In Cursor's MCP settings the server asks for a sign-in: a browser opens at the sign-in page of this server.",
            "Sign in with your Zabbix MCP admin-portal user and allow the access.",
        ],
        "notes": "To keep the token out of the file, write `\"Bearer ${env:ZABBIX_MCP_TOKEN}\"` and set that environment variable.",
        "checked": "2026-12",
    },
    "cline": {
        "name": "Cline",
        "vendor": "Cline",
        "format": "json",
        "transports": ["http", "sse"],
        "config_paths": {
            "ui": "Cline panel → MCP Servers icon → Configure tab → Configure MCP Servers (cline_mcp_settings.json)",
            "cli": "~/.cline/data/settings/cline_mcp_settings.json",
        },
        # Cline's own name for Streamable HTTP; without "type" it assumes SSE
        "template": """{
  "mcpServers": {
    "{{ server_key }}": {
      "type": "{% if transport == "http" %}streamableHttp{% else %}sse{% endif %}",
      "url": "{{ url }}\"""" + _JSON_HEADERS + """,
      "disabled": false
    }
  }
}""",
        "instructions": [
            "In your editor open the Cline panel and click the MCP Servers icon in its top toolbar.",
            "Open the Configure tab and click `Configure MCP Servers` - it opens `cline_mcp_settings.json`.",
            "Paste the snippet shown here (merge with an existing `mcpServers`).",
            "Save the file. Cline reloads its MCP servers automatically.",
        ],
        "notes": "Cline calls Streamable HTTP `streamableHttp`. An entry without `type` is treated as the old SSE transport and does not connect to the /mcp address.",
        "checked": "2026-12",
    },
    "roo-code": {
        "name": "Roo Code",
        "vendor": "Roo Code",
        "format": "json",
        "transports": ["http", "sse"],
        "config_paths": {
            "ui": "Roo Code panel → MCP Servers → Edit Global MCP (mcp_settings.json)",
            "workspace": ".roo/mcp.json (in your project root)",
        },
        "template": """{
  "mcpServers": {
    "{{ server_key }}": {
      "type": "{% if transport == "http" %}streamable-http{% else %}sse{% endif %}",
      "url": "{{ url }}\"""" + _JSON_HEADERS + """
    }
  }
}""",
        "instructions": [
            "In your editor open the Roo Code panel and its MCP Servers view.",
            "Click `Edit Global MCP` (every project) or `Edit Project MCP` (this project, `.roo/mcp.json`).",
            "Paste the snippet shown here (merge with an existing `mcpServers`).",
            "Save the file. Roo Code reloads its MCP servers automatically.",
        ],
        "notes": "Roo Code calls Streamable HTTP `streamable-http` (with a hyphen; Cline, which it descends from, spells it `streamableHttp`).",
        "checked": "2026-12",
    },
    "zed": {
        "name": "Zed",
        "vendor": "Zed Industries",
        "format": "json",
        "transports": ["http"],
        "auth_modes": ["bearer", "oauth"],
        "config_paths": {
            "macos": "~/.config/zed/settings.json",
            "linux": "~/.config/zed/settings.json",
            "windows": "%APPDATA%\\Zed\\settings.json",
        },
        "template": """{
  "context_servers": {
    "{{ server_key }}": {
      "url": "{{ url }}\"""" + _JSON_HEADERS + """
    }
  }
}""",
        "instructions": [
            "In Zed open the settings file (command palette: `zed: open settings`), which is `{config_path}`.",
            "Merge the `context_servers` entry shown here into it.",
            "Save. The server appears in the Agent Panel's settings with a green dot when it is connected.",
        ],
        "oauth_instructions": [
            "In Zed open the settings file (command palette: `zed: open settings`) and merge the entry shown here (the address only, no token).",
            "Save. Zed asks to authenticate the server: a browser opens at the sign-in page of this server.",
            "Sign in with your Zabbix MCP admin-portal user and allow the access.",
        ],
        "notes": "Zed calls MCP servers context servers.",
        "checked": "2026-12",
    },
    "jetbrains": {
        "name": "JetBrains AI Assistant",
        "vendor": "JetBrains",
        "format": "json",
        "transports": ["http", "sse"],
        "config_paths": {
            "ui": "Settings → Tools → AI Assistant → Model Context Protocol (MCP)",
        },
        "template": """{
  "mcpServers": {
    "{{ server_key }}": {
      "url": "{{ url }}\"""" + _JSON_HEADERS + """
    }
  }
}""",
        "instructions": [
            "Open your JetBrains IDE (IntelliJ IDEA, PyCharm, WebStorm, ...).",
            "Go to Settings → Tools → AI Assistant → Model Context Protocol (MCP).",
            "Add a server and switch the dialog to its JSON form.",
            "Paste the snippet shown here.",
            "Apply. The server appears in the list with its tools.",
        ],
        "notes": "Needs the AI Assistant plugin. Check the dialog of your IDE version: the labels have changed between releases.",
        "checked": "2026-12",
    },
    # =====================================================================
    # CLIs
    # =====================================================================
    "gemini-cli": {
        "name": "Gemini CLI",
        "vendor": "Google",
        # Gemini CLI tells Streamable HTTP from SSE by the NAME of the key:
        # "httpUrl" = Streamable HTTP, "url" = SSE.
        "format": "json",
        "transports": ["http", "sse"],
        "auth_modes": ["bearer", "oauth"],
        "config_paths": {
            "macos": "~/.gemini/settings.json",
            "linux": "~/.gemini/settings.json",
            "windows": "%USERPROFILE%\\.gemini\\settings.json",
        },
        "template": """{
  "mcpServers": {
    "{{ server_key }}": {
      {% if transport == "http" %}"httpUrl": "{{ url }}"{% else %}"url": "{{ url }}"{% endif %}""" + _JSON_HEADERS + """
    }
  }
}""",
        "instructions": [
            "Open `{config_path}` in a text editor (create it and the parent directory if needed).",
            "Paste the snippet shown here (merge with an existing `mcpServers`).",
            "Save and start a new `gemini` session. `/mcp` lists the server and its tools.",
        ],
        "oauth_instructions": [
            "Open `{config_path}` in a text editor and paste the snippet shown here (the address only, no token).",
            "Start `gemini` and run `/mcp auth {server_key}`. A browser opens at the sign-in page of this server.",
            "Sign in with your Zabbix MCP admin-portal user and allow the access.",
        ],
        "notes": "Gemini CLI uses the key `httpUrl` for Streamable HTTP and `url` for SSE: two different keys, not a type field.",
        "checked": "2026-12",
    },
    "opencode": {
        "name": "opencode",
        "vendor": "opencode",
        "format": "json",
        "transports": ["http"],
        "auth_modes": ["bearer", "oauth"],
        "config_paths": {
            "user": "~/.config/opencode/opencode.json",
            "project": "opencode.json (in your project root)",
        },
        "template": """{
  "$schema": "https://opencode.ai/config.json",
  "mcp": {
    "{{ server_key }}": {
      "type": "remote",
      "url": "{{ url }}",
      "enabled": true{% if token or zabbix_token %},
      "oauth": false,
      "headers": {
{%- if token %}
        "Authorization": "Bearer {{ token }}"{% if zabbix_token %},{% endif %}
{%- endif %}
{%- if zabbix_token %}
        "X-Zabbix-Token": "{{ zabbix_token }}"
{%- endif %}
      }{% endif %}
    }
  }
}""",
        "instructions": [
            "Open `{config_path}` in a text editor (create it if it does not exist).",
            "Merge the `mcp` entry shown here into it. `\"oauth\": false` tells opencode to use the header and not to start a sign-in.",
            "Save and start `opencode`. `opencode mcp list` shows the server.",
            "To keep the token out of the file, write `\"Bearer {env:ZABBIX_MCP_TOKEN}\"` and set that environment variable.",
        ],
        "oauth_instructions": [
            "Open `{config_path}` in a text editor and merge the entry shown here (the address only, no token).",
            "Run `opencode mcp auth {server_key}`. A browser opens at the sign-in page of this server.",
            "Sign in with your Zabbix MCP admin-portal user and allow the access.",
        ],
        "notes": "",
        "checked": "2026-12",
    },
    "kilo": {
        "name": "Kilo (Kilo Code)",
        "vendor": "Kilo",
        "format": "json",
        "transports": ["http"],
        "auth_modes": ["bearer", "oauth"],
        "config_paths": {
            "user": "~/.config/kilo/kilo.jsonc",
            "project": "kilo.jsonc or .kilo/kilo.jsonc (in your project root)",
            "ui": "Kilo panel → Settings → MCP → Add Server → Remote (HTTP)",
        },
        "template": """{
  "mcp": {
    "{{ server_key }}": {
      "type": "remote",
      "url": "{{ url }}",
      "enabled": true{% if token or zabbix_token %},
      "oauth": false,
      "headers": {
{%- if token %}
        "Authorization": "Bearer {{ token }}"{% if zabbix_token %},{% endif %}
{%- endif %}
{%- if zabbix_token %}
        "X-Zabbix-Token": "{{ zabbix_token }}"
{%- endif %}
      }{% endif %}
    }
  }
}""",
        "instructions": [
            "Open `{config_path}` in a text editor (create it if it does not exist). The VS Code extension and the Kilo CLI read the same file.",
            "Merge the `mcp` entry shown here into it. `\"oauth\": false` tells Kilo to use the header and not to start a sign-in.",
            "Save the file. The server appears in Kilo under Settings → MCP.",
            "Or add it in the extension instead: Settings → MCP → Add Server → Remote (HTTP), with the address and the `Authorization` header from the snippet.",
        ],
        "oauth_instructions": [
            "Open `{config_path}` in a text editor and merge the entry shown here (the address only, no token).",
            "Connect to the server in Kilo. It shows that the server needs a sign-in and offers to start it; a browser opens at the sign-in page of this server.",
            "Sign in with your Zabbix MCP admin-portal user and allow the access.",
        ],
        "notes": "This is the `kilo.jsonc` format of the current Kilo. An older Kilo Code with `mcp_settings.json` takes the Roo Code snippet.",
        "checked": "2026-12",
    },
    # =====================================================================
    # Standalone desktop and server apps
    # =====================================================================
    "goose": {
        "name": "goose",
        "vendor": "Agentic AI Foundation",
        # config.yaml is the single source of truth: the Desktop UI
        # ("Add Custom Extension") writes the same file.
        "format": "yaml",
        "transports": ["http"],
        "config_paths": {
            "macos": "~/.config/goose/config.yaml",
            "linux": "~/.config/goose/config.yaml",
            "windows": "%APPDATA%\\Block\\goose\\config\\config.yaml",
        },
        "template": """extensions:
  {{ server_key }}:
    enabled: true
    type: streamable_http
    name: {{ server_key }}
    description: Zabbix MCP server
    uri: {{ url }}
    timeout: 300{% if token or zabbix_token %}
    headers:{% if token %}
      Authorization: Bearer {{ token }}{% endif %}{% if zabbix_token %}
      X-Zabbix-Token: {{ zabbix_token }}{% endif %}{% endif %}""",
        "instructions": [
            "Open `{config_path}` in a text editor (create it and the parent directory if needed).",
            "Merge the snippet shown here under the top-level `extensions:` map.",
            "Save. Restart goose Desktop (or start a new `goose` session).",
            "Or in goose Desktop: Extensions → Add custom extension → type Streamable HTTP, and fill the form from the snippet. The Desktop UI writes the same `config.yaml`.",
        ],
        "notes": "goose is open source, started at Block and now a project of the Agentic AI Foundation. It works with any LLM provider. Its SSE transport is deprecated; use Streamable HTTP.",
        "checked": "2026-12",
    },
    "lm-studio": {
        "name": "LM Studio",
        "vendor": "LM Studio",
        "format": "json",
        "transports": ["http"],
        "config_paths": {
            "ui": "LM Studio → Program tab (right sidebar) → Install → Edit mcp.json",
        },
        "template": """{
  "mcpServers": {
    "{{ server_key }}": {
      "url": "{{ url }}\"""" + _JSON_HEADERS + """
    }
  }
}""",
        "instructions": [
            "In LM Studio open the Program tab in the right sidebar.",
            "Click Install → Edit mcp.json.",
            "Paste the snippet shown here (merge with an existing `mcpServers`) and save.",
            "Switch the server on in the Program tab. A local model needs tool-calling support to use it.",
        ],
        "notes": "MCP support is in LM Studio 0.3.17 and newer. With a small local model, limit the catalog: an MCP token scoped to `monitoring` exposes far fewer tools than the full set.",
        "checked": "2026-12",
    },
    "open-webui": {
        "name": "Open WebUI",
        "vendor": "Open WebUI",
        # The UI is form-based (Admin -> External Tools -> +), so the
        # snippet lists the field values.
        "format": "text",
        "transports": ["http"],
        "header_modes": [],
        "config_paths": {
            "ui": "Open WebUI → Admin Settings → External Tools → +",
        },
        "template": """Type:     MCP (Streamable HTTP)
URL:      {{ url }}
Name:     {{ server_key }}{% if token %}
Auth:     Bearer
Key:      {{ token }}{% else %}
Auth:     None{% endif %}""",
        "instructions": [
            "Open Open WebUI in your browser and sign in with an admin account.",
            "Go to Admin Settings → External Tools.",
            "Click the + button to add a new server.",
            "Fill the form using the values shown here:",
            "  - Type: `MCP (Streamable HTTP)` - not `OpenAPI`.",
            "  - URL: the MCP endpoint URL.",
            "  - Name: `{server_key}`.",
            "  - Auth: `Bearer` (or `None` if the server has no auth).",
            "  - Key: the raw `zmcp_...` token only - Open WebUI adds `Bearer ` itself.",
            "Save. The tools appear in the chat composer after a page refresh.",
        ],
        "notes": "Native MCP support needs Open WebUI v0.6.31 or newer. SSE needs the `mcpo` bridge (https://github.com/open-webui/mcpo). Set `WEBUI_SECRET_KEY` on the Open WebUI container, otherwise the stored tool credentials do not survive a restart. The form has one credential field, so X-Zabbix-Token cannot be added there.",
        "checked": "2026-12",
    },
    "librechat": {
        "name": "LibreChat",
        "vendor": "LibreChat",
        "format": "yaml",
        "transports": ["http", "sse"],
        "config_paths": {
            "server": "librechat.yaml (on the LibreChat server)",
        },
        # customUserVars: every LibreChat user enters their own Zabbix API
        # token once; LibreChat sends it for their requests only. With more
        # than one Zabbix server taking a caller's token (zabbix_token_vars)
        # it is one variable per server and the header in its name=token
        # form: the MCP server refuses a token without a server name then.
        "template": """mcpServers:
  {{ server_key }}:
    type: {% if transport == "http" %}streamable-http{% else %}sse{% endif %}
    url: {{ url }}
    timeout: 300000{% if token or zabbix_token %}
    headers:{% if token %}
      Authorization: "Bearer {{ token }}"{% endif %}{% if zabbix_token %}
      X-Zabbix-Token: "{% if zabbix_token_vars %}{% for v in zabbix_token_vars %}{{ v.name }}={{ '{{' ~ v.var ~ '}}' }}{% if not loop.last %}, {% endif %}{% endfor %}{% else %}{% raw %}{{ZABBIX_API_TOKEN}}{% endraw %}{% endif %}"
    customUserVars:{% if zabbix_token_vars %}{% for v in zabbix_token_vars %}
      {{ v.var }}:
        title: "Zabbix API token for {{ v.name }}"
        description: "Your own Zabbix API token on the Zabbix server {{ v.name }} (Zabbix: User settings, API tokens)"{% endfor %}{% else %}
      ZABBIX_API_TOKEN:
        title: "Zabbix API token"
        description: "Your own Zabbix API token (Zabbix: User settings, API tokens)"{% endif %}{% endif %}{% endif %}""",
        "instructions": [
            "On the LibreChat server open `librechat.yaml`.",
            "Merge the snippet shown here under the top-level `mcpServers:` map.",
            "Restart LibreChat. The server appears in the MCP menu of the chat.",
            "To keep the token out of the file, write `\"Bearer ${ZABBIX_MCP_TOKEN}\"` and set that variable in LibreChat's environment.",
        ],
        "notes": "LibreChat is a shared chat server, which is where the caller's own Zabbix token fits best: with it in the snippet, every LibreChat user is asked once for their own Zabbix API token (`customUserVars`) and LibreChat sends it with that user's requests only.",
        "checked": "2026-12",
    },
    "5ire": {
        "name": "5ire",
        "vendor": "5ire",
        "format": "json",
        "transports": ["http", "sse"],
        "config_paths": {
            "ui": "5ire → Tools → MCP Servers → Add Server",
        },
        "template": """{
  "name": "{{ server_key }}",
  "type": "{{ transport }}",
  "url": "{{ url }}"{% if token or zabbix_token %},
  "headers": {
{%- if token %}
    "Authorization": "Bearer {{ token }}"{% if zabbix_token %},{% endif %}
{%- endif %}
{%- if zabbix_token %}
    "X-Zabbix-Token": "{{ zabbix_token }}"
{%- endif %}
  }{% endif %}
}""",
        "instructions": [
            "Open the 5ire desktop app.",
            "Go to Tools → MCP Servers.",
            "Click `Add Server` and pick the remote (HTTP/SSE) kind.",
            "Fill in the values from the snippet shown here.",
            "Save. The server appears in the list of tools.",
        ],
        "notes": "5ire is an open source desktop chat client with MCP support. Its documentation for remote servers is thin: take the snippet as the values to enter, not as a file format.",
        "checked": "",
    },
    # =====================================================================
    # Workflow tools
    # =====================================================================
    "n8n": {
        "name": "n8n (workflow automation)",
        "vendor": "n8n",
        "format": "text",
        "transports": ["http", "sse"],
        "config_paths": {
            "ui": "n8n → Add Node → AI → MCP Client Tool",
        },
        "template": """Endpoint:        {{ url }}
Transport:       {% if transport == "http" %}HTTP Streamable{% else %}SSE{% endif %}{% if token and not zabbix_token %}
Authentication:  Bearer Auth
Token:           {{ token }}{% elif token or zabbix_token %}
Authentication:  Multiple Headers Auth{% if token %}
  Authorization:   Bearer {{ token }}{% endif %}{% if zabbix_token %}
  X-Zabbix-Token:  {{ zabbix_token }}{% endif %}{% else %}
Authentication:  None{% endif %}""",
        "instructions": [
            "In n8n add an AI Agent node and, as one of its tools, the `MCP Client Tool` node.",
            "Set the endpoint to the URL shown here and pick the transport from the snippet, where your n8n version offers the choice.",
            "Authentication: create the credential named in the snippet (Bearer Auth for the token alone; Multiple Headers Auth when X-Zabbix-Token is sent too).",
            "Under Tools to Include pick All, or select the Zabbix tools the workflow needs.",
            "Run the node - it lists the available tools.",
        ],
        "notes": "n8n 1.104 and newer speak Streamable HTTP. If the node of your version has only an SSE endpoint field, switch the transport above to SSE.",
        "checked": "2026-12",
    },
    # =====================================================================
    # Generic / catch-all
    # =====================================================================
    "generic": {
        "name": "Other / Generic MCP Client",
        "vendor": "",
        "format": "text",
        "transports": ["http", "sse", "stdio"],
        "auth_modes": ["bearer", "oauth"],
        "config_paths": {
            "any": "Refer to your client's MCP documentation.",
        },
        "template": """{% if transport == "stdio" %}Command:       /opt/zabbix-mcp/venv/bin/zabbix-mcp-server
Arguments:     --config /etc/zabbix-mcp/config.toml
Transport:     stdio (the client starts this process itself){% else %}URL:           {{ url }}
Transport:     {% if transport == "http" %}Streamable HTTP{% else %}SSE{% endif %}{% if token %}
Header:        Authorization: Bearer {{ token }}{% endif %}{% if zabbix_token %}
Header:        X-Zabbix-Token: {{ zabbix_token }}{% endif %}{% endif %}""",
        "instructions": [
            "Consult your MCP client's documentation for how to add a remote MCP server.",
            "Use the URL and the header(s) from the snippet shown here.",
            "Most MCP clients accept a server URL and custom headers.",
        ],
        "oauth_template": """URL:                {{ url }}
Authentication:     OAuth 2.1 (RFC 8414 / RFC 9728 discovery)
Authorization srv:  {{ origin }}/.well-known/oauth-authorization-server
Resource metadata:  {{ origin }}/.well-known/oauth-protected-resource
Authorize:          {{ origin }}/authorize
Token:              {{ origin }}/token
Register:           {{ origin }}/register   (RFC 7591 dynamic registration){% if zabbix_token %}
Header:             X-Zabbix-Token: {{ zabbix_token }}{% endif %}""",
        "oauth_instructions": [
            "A client that implements the MCP authorization specification needs only the URL shown here: it reads the .well-known documents and runs the flow on its own.",
            "A client that wants the endpoints by hand takes them from the snippet shown here.",
            "The sign-in is in a browser: the client opens the sign-in page of this server, you sign in with your admin-portal user, and the browser returns to the client.",
        ],
        "notes": "If your client is not listed, these are the essentials. The Model Context Protocol specification is at https://modelcontextprotocol.io.",
        "checked": "",
    },
}


def header_modes(meta: dict) -> list[str]:
    """The auth modes in which a client can send a custom request header."""
    modes = meta.get("header_modes")
    return list(meta.get("auth_modes") or ["bearer"]) if modes is None else list(modes)


# Tool-id catalog of clients that the wizard can route through the
# OAuth flow. Computed lazily so adding a client is one dict edit.
def clients_supporting_oauth() -> list[str]:
    """Return the ids of clients whose ``auth_modes`` includes ``"oauth"``."""
    return [
        cid for cid, meta in CLIENTS.items()
        if "oauth" in (meta.get("auth_modes") or ["bearer"])
    ]


def get_client(client_id: str) -> dict | None:
    """Return the metadata dict for a client, or None if unknown."""
    return CLIENTS.get(client_id)


def list_clients() -> list[tuple[str, dict]]:
    """Return [(id, meta), ...] in display order (preserves dict insertion)."""
    return list(CLIENTS.items())
