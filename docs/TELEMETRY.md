# Metrics and telemetry

Two ways to watch the MCP server itself with a monitoring system. Both are off by default, both can be used at the same time, and both can be switched on and off without a restart.

| | `GET /metrics` | `[telemetry]` |
|---|---|---|
| What | counters: calls, errors, durations, refused requests | the same counters, traces (each tool call with its requests to the Zabbix API) and the server's log |
| Direction | Zabbix, Prometheus or anything that reads the Prometheus text format asks the server | the server sends to an OpenTelemetry collector (OTLP) |
| Switched on by | `allow_metrics = true` on an MCP token | `[telemetry].enabled = true` |
| Needs | nothing | the optional packages of the `otel` extra (part of the Docker image) |

While both are off, nothing is counted, nothing is imported and `/metrics` does not exist.

## Contents

- [GET /metrics](#get-metrics)
- [The series](#the-series)
- [Zabbix: HTTP agent item](#zabbix-http-agent-item)
- [Prometheus](#prometheus)
- [OpenTelemetry export](#opentelemetry-export)
- [Where it is sent: http, https and gRPC](#where-it-is-sent-http-https-and-grpc)
- [Zabbix 8.0 as the receiver](#zabbix-80-as-the-receiver)
- [Environment variables](#environment-variables)
- [Leaving a token or a client out](#leaving-a-token-or-a-client-out)
- [What is sent, and what is not](#what-is-sent-and-what-is-not)
- [The log](#the-log)
- [When the collector is away](#when-the-collector-is-away)

## GET /metrics

```toml
[tokens.monitoring]
name = "Monitoring"
token_hash = "sha256:..."
scopes = ["monitoring"]
read_only = true
allow_metrics = true
```

In the admin portal: the switch "Allow reading /metrics" when a token is created or edited, for an admin only; an operator sees it greyed out. The change is applied at once.

```bash
curl -H "Authorization: Bearer $MCP_TOKEN" http://localhost:8080/metrics
```

The path is on the MCP port, behind the same checks as everything else there: `allowed_hosts`, the token's own `allowed_ips`, its expiry date.

| Request | Answer |
|---|---|
| a valid MCP token with `allow_metrics = true` | 200 and the metrics |
| a valid MCP token without it | 403 |
| an OAuth access token | 403. `allow_metrics` is an option of `[tokens.<id>]`; give the monitoring system a token of its own |
| no token, or one that is not valid | 401 |
| any request while no token has `allow_metrics` | 404, as for any path that does not exist |

- **A server without authentication does not show its metrics to anybody**: the names of the callers are in them. Once a token is in `config.toml` and the server was restarted (the first token of a server that started open waits for a restart), that token reads them.
- **The names of all tokens are visible** to a token with `allow_metrics`, whatever its scopes are. That is why it is a switch of its own.
- Over stdio there is no port and so no `/metrics`; the OpenTelemetry export works there.

## The series

```text
zabbix_mcp_build_info{version="1.51.2"} 1
zabbix_mcp_tool_calls_total{caller="Zabbix monitoring",kind="token",tool="host_get",result="ok"} 288
zabbix_mcp_tool_calls_total{caller="Zabbix monitoring",kind="token",tool="host_get",result="error"} 0
zabbix_mcp_tool_duration_seconds_bucket{tool="host_get",le="0.1"} 270
zabbix_mcp_tool_duration_seconds_bucket{tool="host_get",le="+Inf"} 288
zabbix_mcp_tool_duration_seconds_sum{tool="host_get"} 9.4
zabbix_mcp_tool_duration_seconds_count{tool="host_get"} 288
zabbix_mcp_caller_last_call_timestamp_seconds{caller="claude.ai",kind="oauth"} 1797350400
zabbix_mcp_auth_rejected_total{reason="invalid_token"} 12
zabbix_mcp_rate_limited_total{caller="claude.ai",kind="oauth"} 0
zabbix_mcp_sessions 2
zabbix_mcp_token_expiry_timestamp_seconds{token="ci-pipeline"} 1798761600
zabbix_mcp_zabbix_api_requests_total{server="production",result="ok"} 5120
zabbix_mcp_zabbix_api_requests_total{server="production",result="error"} 4
zabbix_mcp_setting_enabled{kind="server",name="MCP server",setting="telemetry_traces"} 1
zabbix_mcp_setting_enabled{kind="token",name="ci-pipeline",setting="write"} 0
zabbix_mcp_telemetry_delivery_up{signal="traces",transport="grpc"} 1
```

| Series | Type | Meaning |
|---|---|---|
| `zabbix_mcp_build_info` | gauge | always 1; the version is in the label |
| `zabbix_mcp_tool_calls_total` | counter | tool calls per caller, tool and result (`ok`, `error`) |
| `zabbix_mcp_tool_duration_seconds` | histogram | duration of the tool calls per tool; buckets 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10, 30 and 60 seconds |
| `zabbix_mcp_caller_last_call_timestamp_seconds` | gauge | when a caller last called a tool |
| `zabbix_mcp_auth_rejected_total` | counter | requests refused because of their token: `invalid_token`, `ip_not_allowed` (the token's `allowed_ips`), `expired`, `revoked`. A request without a token is not in it, nor one `allowed_hosts` stopped before its token was looked at |
| `zabbix_mcp_rate_limited_total` | counter | Zabbix API requests not made because the caller had used up `rate_limit` |
| `zabbix_mcp_sessions` | gauge | open MCP sessions (streamable HTTP transport; left out over SSE and stdio). A client of the 2026-07-28 protocol has no session |
| `zabbix_mcp_token_expiry_timestamp_seconds` | gauge | when an MCP token expires, for tokens with `expires_at`; a token that expired stays in it, a revoked one does not |
| `zabbix_mcp_zabbix_api_requests_total` | counter | requests to the Zabbix API made for callers, per Zabbix server. A tool call that fails because the server cannot be reached, does not answer in time or refuses the credentials is an `error`, also when it did not get as far as its own request. The server's own ones (health check, version, time zone, a connection that works) are not in it |
| `zabbix_mcp_setting_enabled` | gauge | what is switched on (1) or off (0) in the settings, as it is in force now: see below |
| `zabbix_mcp_setting_value` | gauge | limits and lifetimes of the settings as numbers: see below |
| `zabbix_mcp_setting_info` | gauge | choices of the settings: the choice is in the label `value` and the series is 1; a choice left empty is `not set` |
| `zabbix_mcp_telemetry_delivery_up` | gauge | whether the last export of `traces`, `metrics` or `logs` reached the collector (1, also before the first one) or not (0), for the signals that are switched on. `transport` is `http`, `https`, `grpc` or `grpc+tls`, and `none` when telemetry is on but could not start (the log says why) |

`zabbix_mcp_setting_enabled` by `kind`:

| `kind` | `name` | `setting` |
|---|---|---|
| `server` | `MCP server` | `authentication` (a token or OAuth exists), `authentication_required`, `oauth`, `oauth_dynamic_registration`, `user_token`, `tls`, `write_tools`, `mask_secrets`, `compact_output`, `validate_get_params`, `schema_constraints`, `reject_unknown_arguments`, `strip_write_params`, `usage_stats`, `chart_links`, `report_download_links`, `report_email`, `report_email_certificate_check`, `ai_generation`, `telemetry`, `telemetry_traces`, `telemetry_metrics`, `telemetry_logs` |
| `token` | the MCP token | `write`, `metrics`, `raw_json`, `report`, `report_email`, `telemetry_traces`, `telemetry_metrics`, `telemetry_logs` |
| `oauth` | id of the OAuth client | `telemetry_traces`, `telemetry_metrics`, `telemetry_logs` |
| `zabbix` | the Zabbix server | `write`, `certificate_check` |

`zabbix_mcp_setting_value` and `zabbix_mcp_setting_info` have the same three labels, with `kind="server"`:

| Series | `setting` |
|---|---|
| `zabbix_mcp_setting_value` | `rate_limit`, `response_max_chars`, `tools_list_cache_seconds`, `usage_retention_days`, `disabled_tools` (how many), `health_check_interval_seconds`, `health_check_timeout_seconds`, `chart_link_lifetime_seconds`, `chart_links_max`, `report_link_lifetime_seconds`, `report_links_max`, `telemetry_sample_ratio`, `ai_max_tokens`, `ai_timeout_seconds` |
| `zabbix_mcp_setting_info` | `transport`, `log_level`, `audit_tool_calls`, `problem_min_severity`, `chart_default_output`, `telemetry_protocol`, `ai_provider` |

```
zabbix_mcp_setting_value{kind="server",name="MCP server",setting="rate_limit"} 300
zabbix_mcp_setting_info{kind="server",name="MCP server",setting="log_level",value="info"} 1
```

Addresses, file paths, lists of hosts, origins and recipients, SMTP details, headers, keys and passwords are in none of the three.

1 always means that something is allowed or active: `write` is the opposite of `read_only`. A telemetry switch of a token is 0 as well while that signal is off for the whole server. Revoked tokens are left out, and so is everything beyond 500 tokens and 500 OAuth clients.

- **Counters start at 0** with the process, or when the first of the two features is switched on, and only grow until the next restart. They are not the numbers of the Usage page, which are kept per hour and survive a restart.
- **`caller`** is the name of the MCP token or the id of the OAuth client (`kind` is `token` or `oauth`), and `(no authentication)` on a server without any. Renaming a token starts a new series.
- **The number of series is bounded**: a call to a tool that does not exist is counted as `(unknown tool)`, and callers beyond the first 2000 as `(other)`.

## Zabbix: HTTP agent item

One item fetches the text, everything else depends on it. The token goes into a secret macro of the host, for example `{$MCP.TOKEN}`.

| Field | Value |
|---|---|
| Type | HTTP agent |
| Key | `mcp.metrics` |
| Type of information | Text |
| URL | `http://mcp.example.com:8080/metrics` |
| Headers | `Authorization`: `Bearer {$MCP.TOKEN}` |
| Required status codes | `200` |
| History | Do not store |

Dependent items take their value with the preprocessing step *Prometheus pattern*:

| Item | Pattern | Result | Next step |
|---|---|---|---|
| Calls per second | `zabbix_mcp_tool_calls_total` | function `sum` | Change per second |
| Failed calls per second | `zabbix_mcp_tool_calls_total{result="error"}` | function `sum` | Change per second |
| Refused tokens per second | `zabbix_mcp_auth_rejected_total` | function `sum` | Change per second |
| Open sessions | `zabbix_mcp_sessions` | value | |

Low-level discovery of tokens, tools or Zabbix servers: a dependent discovery rule with the step *Prometheus to JSON* and, for example, the pattern `zabbix_mcp_token_expiry_timestamp_seconds`. Its LLD macro `{#TOKEN}` is `$.labels.token`; the item prototype then takes the pattern `zabbix_mcp_token_expiry_timestamp_seconds{token="{#TOKEN}"}`, and a trigger on it can warn before a token expires:

```text
last(/Zabbix MCP/mcp.token.expiry[{#TOKEN}]) - now() < 14d
```

## Prometheus

```yaml
scrape_configs:
  - job_name: zabbix-mcp
    metrics_path: /metrics
    scheme: http                # https when the server has TLS
    authorization:
      type: Bearer
      credentials_file: /etc/prometheus/zabbix-mcp.token
    static_configs:
      - targets: ["mcp.example.com:8080"]
```

```text
# error rate per tool
sum by (tool) (rate(zabbix_mcp_tool_calls_total{result="error"}[5m]))
  / sum by (tool) (rate(zabbix_mcp_tool_calls_total[5m]))

# 95th percentile of the duration per tool
histogram_quantile(0.95, sum by (tool, le) (rate(zabbix_mcp_tool_duration_seconds_bucket[5m])))
```

## OpenTelemetry export

The packages are in the Docker image. Elsewhere, add them to the server's own Python environment and restart once:

```bash
/opt/zabbix-mcp/venv/bin/pip install "zabbix-mcp-server[otel]"
```

Without them the server starts and works; the log has one error that names the command, and nothing is sent.

```toml
[telemetry]
enabled = true
protocol = "http"
otlp_endpoint = "otel-collector.example.com:4318"
```

| Option | Default | |
|---|---|---|
| `enabled` | `false` | the switch |
| `otlp_endpoint` | `OTEL_EXPORTER_OTLP_ENDPOINT`, else `http://localhost:4318` (gRPC: `:4317`) | host and port of the collector. It has to be the final one: redirects are not followed |
| `protocol` | `OTEL_EXPORTER_OTLP_PROTOCOL`, else `"http"` | `"http"`, `"https"`, `"grpc"` or `"grpc+tls"` |
| `certificate_file` | `OTEL_EXPORTER_OTLP_CERTIFICATE`, else the public CAs | PEM file of a private CA |
| `client_certificate_file`, `client_key_file` | `OTEL_EXPORTER_OTLP_CLIENT_CERTIFICATE`, `_CLIENT_KEY` | PEM files this server identifies itself with, for a receiver that asks for a certificate (mutual TLS). Only together |
| `headers` | `OTEL_EXPORTER_OTLP_HEADERS` | sent with every export; gRPC: metadata. `${VAR}` in a value is resolved from the environment |
| `traces` | `true` | |
| `metrics` | `true` | sent every 60 seconds (`OTEL_METRIC_EXPORT_INTERVAL`, in milliseconds) |
| `logs` | `true` | the server's own log, see [The log](#the-log) |
| `sample_ratio` | `1.0` | share of the traces that is sent, 0.0 to 1.0. A trace the client began (`traceparent`) follows the client's decision. Metrics always count every call |
| `service_name` | `OTEL_SERVICE_NAME`, else `"zabbix-mcp-server"` | `service.name` |

In the admin portal: Settings - Telemetry (administrators only). Everything is applied without a restart.

## Where it is sent: http, https and gRPC

`protocol` says how the data travels and whether it is encrypted:

| `protocol` | | Encrypted | Usual port |
|---|---|---|---|
| `"http"` | OTLP over HTTP | no | 4318 |
| `"https"` | OTLP over HTTP with TLS | yes | 4318 |
| `"grpc"` | OTLP over gRPC | no | 4317 |
| `"grpc+tls"` | OTLP over gRPC with TLS | yes | 4317 |

`otlp_endpoint` is the host and the port. It may be written with `http://` or `https://` as well; one that contradicts the protocol is refused. The three files (`certificate_file`, `client_certificate_file`, `client_key_file`) are used by `https` and `grpc+tls` only; the others ignore them, and the portal greys them out.

Without `protocol`, and with `http/protobuf` as OpenTelemetry itself calls it, the address decides: `https://` is encrypted.

OTLP over HTTP. `/v1/traces`, `/v1/metrics` and `/v1/logs` are added to the address, so it is given without them:

```toml
[telemetry]
enabled = true
protocol = "http"
otlp_endpoint = "otel-collector.example.com:4318"
```

OTLP over HTTPS with a token and a private CA:

```toml
[telemetry]
enabled = true
protocol = "https"
otlp_endpoint = "otel-collector.example.com:4318"
certificate_file = "/etc/zabbix-mcp/tls/collector-ca.pem"
headers = { Authorization = "Bearer ${OTLP_TOKEN}" }
```

OTLP over gRPC, plain text:

```toml
[telemetry]
enabled = true
protocol = "grpc"
otlp_endpoint = "otel-collector.example.com:4317"
```

OTLP over gRPC with TLS:

```toml
[telemetry]
enabled = true
protocol = "grpc+tls"
otlp_endpoint = "otel-collector.example.com:4317"
certificate_file = "/etc/zabbix-mcp/tls/collector-ca.pem"   # only for a private CA
headers = { Authorization = "Bearer ${OTLP_TOKEN}" }
```

**A private CA needs the extension "key usage".** Python 3.13 and later (the Docker image) refuse a CA certificate without it, also when `curl` and other programs accept it; the log then says `CA cert does not include key usage extension`. With OpenSSL: `-addext "keyUsage=critical,keyCertSign,cRLSign"`.

A minimal OpenTelemetry Collector that takes all of it and prints it:

```yaml
receivers:
  otlp:
    protocols:
      http: { endpoint: 0.0.0.0:4318 }
      grpc: { endpoint: 0.0.0.0:4317 }
exporters:
  debug: { verbosity: detailed }
service:
  pipelines:
    traces: { receivers: [otlp], exporters: [debug] }
    metrics: { receivers: [otlp], exporters: [debug] }
    logs: { receivers: [otlp], exporters: [debug] }
```

## Zabbix 8.0 as the receiver

- Only a Zabbix **proxy** receives OTLP, with `StartAPMCollector=1` in its configuration; it listens on `APMListenPort` (4317).
- The port is opened only after APM data collection is switched on for that proxy in Zabbix (**Administration - Proxies**, the proxy); until then a connection to it is closed at once.
- It takes **gRPC only**: `protocol = "grpc"` or `"grpc+tls"`. An application that can send HTTP only needs an OpenTelemetry Collector in between; this server does not.
- With `APMTLSCAFile`, `APMTLSCertFile` and `APMTLSKeyFile` set on the proxy it is `"grpc+tls"`, and the proxy then demands a client certificate signed by that CA.
- The server keeps the data in ClickHouse (`TelemetryProvider` in its configuration).

```toml
[telemetry]
enabled = true
protocol = "grpc+tls"
otlp_endpoint = "zabbix-proxy.example.com:4317"
certificate_file = "/etc/zabbix-mcp/tls/zabbix-apm-ca.pem"
client_certificate_file = "/etc/zabbix-mcp/tls/otlp-client.pem"
client_key_file = "/etc/zabbix-mcp/tls/otlp-client.key"
```

## Environment variables

For a container it can be enough to set `enabled = true` and leave the rest to the standard variables of OpenTelemetry. The order is: the option in `config.toml`; the variable of the one signal (`OTEL_EXPORTER_OTLP_TRACES_ENDPOINT`, ...); the general variable (`OTEL_EXPORTER_OTLP_ENDPOINT`, ...); the default.

- Over HTTP, headers from the variables are sent next to those of `[telemetry].headers`, which win for the same name. Over gRPC the option replaces the variable.
- `OTEL_EXPORTER_OTLP_TIMEOUT` (seconds) replaces the 5 seconds an export may take, repeats included.
- `OTEL_EXPORTER_OTLP_COMPRESSION`, `OTEL_BSP_*` (the queue of the spans), `OTEL_BLRP_*` (the queue of the log records) and `OTEL_RESOURCE_ATTRIBUTES` work as OpenTelemetry describes them.
- `OTEL_EXPORTER_OTLP_INSECURE` is read only for gRPC to an address from the variables that has no `http://` or `https://`. With `protocol = "grpc+tls"` or `"grpc"` in `config.toml` the protocol decides and the variable changes nothing: what `zabbix_mcp_telemetry_delivery_up` names as the transport is what is used.
- `HTTP_PROXY`, `HTTPS_PROXY` and `NO_PROXY` are followed, as by every HTTP and gRPC client.
- The variables do not switch the export on by themselves; `OTEL_SDK_DISABLED=true` keeps it off.

## Leaving a token or a client out

Everything is sent for every caller unless a token or an OAuth client says otherwise:

```toml
[tokens.payroll]
# ...
telemetry_traces = false
telemetry_metrics = false
telemetry_logs = false
```

The same three options work in `[oauth_clients.<id>]`. Each is `true` by default and matters only while `[telemetry]` is enabled and that signal is on. Switched off:

| | |
|---|---|
| `telemetry_traces` | no span of its messages leaves, also when the client sends a `traceparent` that asks for it |
| `telemetry_metrics` | its calls are in none of the numbers sent: the counters per caller, the durations, the requests to Zabbix, the rate limit, its expiry date. What was counted while it was off is not sent later either |
| `telemetry_logs` | no log record written while one of its requests is served leaves, nor the record of a request that was refused because the token is revoked, has expired or came from an address outside `allowed_ips` |

`GET /metrics` is separate and always shows every caller, and the log file is not changed. `zabbix_mcp_auth_rejected_total` and `zabbix_mcp_sessions` name no caller and count everybody. A value that is not true or false leaves the caller out.

In the admin portal: the three switches on the page of a token and of an OAuth client, for an admin only: they decide what the monitoring sees of a caller. While the export, or one signal of it, is off for the whole server they are greyed out and keep their values. They are applied at once. A server without authentication, and stdio, follow `[telemetry]` alone.

## What is sent, and what is not

**A trace** is one message of an MCP client. The MCP library makes a span for it; for a tool call this server adds who called and which Zabbix server was asked, and a child span for every request to the Zabbix API:

```text
tools/call problem_active_get          412 ms   zabbix_mcp.caller=claude.ai  zabbix.server=production
  problem.get                          180 ms   rpc.method=problem.get
  trigger.get                          201 ms   rpc.method=trigger.get
```

| Span | Attributes |
|---|---|
| message of a client (`tools/call <tool>`, `tools/list`, `resources/read`, ...) | `mcp.method.name`, `mcp.protocol.version`, `jsonrpc.request.id` (a number or a UUID only), `gen_ai.operation.name`, `gen_ai.tool.name`, `zabbix_mcp.caller`, `zabbix_mcp.caller_kind`, `zabbix.server`; when it failed `error.type`, `error.message`, `rpc.response.status_code` |
| request to the Zabbix API (`host.get`, ...) | `rpc.system` = `jsonrpc`, `rpc.method`, `zabbix.server`, `server.address`, `server.port`; when it failed `error.type`, `error.message`, `rpc.response.status_code` (the error code of Zabbix, or the HTTP status) |

A request to the Zabbix API includes a reconnect, when one was needed. A client that sends W3C trace context (`traceparent` in `_meta`) gets these spans inside its own trace.

**Metrics** are [the series above](#the-series), the same numbers `GET /metrics` shows.

**Resource**: `service.name`, `service.version`, `service.instance.id` (stays the same after a restart; made from the host name, address, port and the path of `config.toml`, none of which can be read from it).

**Never sent**: the arguments of a call, the answer, a token value (MCP, Zabbix or OAuth), a Zabbix session, a password of the configuration, the stack trace as Python prints it. A span is put together from the attributes in the table and nothing else, whatever a library recorded:

- the name of a tool or method that does not exist is sent as `(unknown tool)` / `(unknown method)`, because it is text of the client;
- `error.message` follows the rules of the audit log (every value of an argument is replaced by `[argument]`), and then everything that looks like a credential is replaced by `********`, whether or not `[server].mask_secrets` is on, and so are the credentials in `config.toml` wherever one turns up;
- the `tracestate` of a client is not passed on.

What does leave the server are names: of the tokens, the OAuth clients, the Zabbix servers and their host names, and what Zabbix says when it refuses a request. Send it to a collector that may know them, and over `https://` when it is not on the same machine or network; with `http://` the headers (a token of the collector) travel in clear text, which the log points out.

## The log

The records of this server's own loggers (`zabbix_mcp.*`), INFO and above and not below `[server].log_level`. Records of the libraries it uses are not sent, nor those about the export itself. The log file stays as it is. Sending begins once the export has started, so the first lines of a start (the security status) are in the log file only.

| Part of a record | |
|---|---|
| body | the message |
| severity | `INFO`, `WARNING`, `ERROR`, `CRITICAL` with its number |
| scope name | the logger, e.g. `zabbix_mcp.server` |
| trace id, span id | of the tool call it was written in, when that is traced |
| attributes | `zabbix_mcp.caller`, `zabbix_mcp.caller_kind`, `zabbix.server` where they are known; for an error `exception.type`, `exception.stacktrace` (files, lines and functions only) and `exception.message`. The message is sent for the errors of this server, of the Zabbix library and of the operating system; of any other error (a value that could not be converted, a missing key) only the type and the stack, because its text quotes the value it stumbled over |

The wording of a message is a constant of the source and is sent as it is; every value put into it is cleaned on its own:

- a value the caller sent becomes `[argument]`. Names of the configured Zabbix servers and of API methods stay;
- a credential of the configuration, the caller's own Zabbix token, and whatever looks like a credential become `********`;
- a value that is marked in the source as not for sending becomes `[not sent]`: what a web page or an AI provider answered, and the name typed at a failed login.

The log does name portal users, the addresses of clients, hosts and file paths, as the log file does. Switch `logs` off if the collector may not know them.

## When the collector is away

- A tool call never waits for an export. Spans and log records go into a queue of at most 2048 each; a thread of its own cleans and sends them, spans every 5 seconds and log records every second, and an export gets 5 seconds, repeats included.
- What does not fit into the queue or cannot be sent is dropped. Metrics are cumulative, so the next export that gets through has the whole count.
- The log says so once, with the reason, then at most every five minutes, and once more when it works again.
- Stopping or restarting the server sends what is queued when the collector answered so far, and waits at most half a second for that.
