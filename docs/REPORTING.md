# PDF Reporting Guide

> **Status: BETA**
>
> Server-side PDF reporting was introduced in v1.16. The 4 built-in templates are stable, but the authoring API, the set of context variables, and the admin editor UI are still evolving. Feedback (what's missing, what's confusing, what should be configurable) is very welcome at [issues](https://github.com/initMAX/zabbix-mcp-server/issues).
>
> **Why server-side reports?** LLMs cannot reliably produce consistent, well-formatted reports on their own. Templates make the output deterministic: the model picks the report type and parameters, the server fetches data from Zabbix, fills a Jinja2 template, and renders it to PDF. Same input -> same output, every time.

## Contents

- [Architecture](#architecture)
- [Built-in templates](#built-in-templates)
- [The `report_generate` MCP tool](#the-report_generate-mcp-tool)
- [Branding](#branding)
- [Custom templates](#custom-templates)
  - [Authoring with the admin portal](#authoring-with-the-admin-portal)
  - [Authoring by hand](#authoring-by-hand)
  - [Available context variables](#available-context-variables)
  - [CSS classes provided by `base.html`](#css-classes-provided-by-basehtml)
  - [Worked example: simple problems summary](#worked-example-simple-problems-summary)
- [Migration: `/var/log` -> `/etc/zabbix-mcp/templates`](#migration-varlog---etczabbix-mcptemplates)
- [Limitations and roadmap](#limitations-and-roadmap)

---

## Architecture

```
LLM call -> report_generate tool
              |
              v
       data_fetcher.fetch_<type>_data()    <- queries Zabbix via JSON-RPC
              |
              v
       ReportEngine.generate_report()      <- merges with branding context
              |
              v
       Jinja2 template (HTML)              <- /src/zabbix_mcp/reporting/templates/
              |                                or /etc/zabbix-mcp/templates/ (custom; templates/ of the data directory)
              v
       WeasyPrint -> PDF bytes
              |
              v
       link to the PDF returned to client (zabbix://reports/<id>, download URL)
```

Key files in the source tree:

| File | Purpose |
|---|---|
| `src/zabbix_mcp/reporting/engine.py` | `ReportEngine` class, template registry, branding logic |
| `src/zabbix_mcp/reporting/data_fetcher.py` | One `fetch_<type>_data()` per report type |
| `src/zabbix_mcp/reporting/templates/base.html` | Common layout, CSS, header/footer, page numbering |
| `src/zabbix_mcp/reporting/templates/*.html` | One Jinja2 template per built-in report type |
| `src/zabbix_mcp/admin/views/templates.py` | Admin portal CRUD + Jinja2 preview with sample data |

Required Python packages: `jinja2`, `weasyprint`. Install with the optional extra:

```bash
pip install zabbix-mcp-server[reporting]
```

If either dependency is missing, the `report_generate` tool is not registered and a log line `PDF reporting disabled (install 'weasyprint' and 'jinja2' to enable)` is emitted at startup.

---

## Built-in templates

| Type | Description | Zabbix API methods used |
|---|---|---|
| `availability` | Host availability over a period: SLA gauge, total events, per-host availability table | `host.get`, `event.get` (problem + recovery) |
| `capacity_host` | CPU / memory / disk usage (avg, min, max) per host with colored bars | `host.get`, `item.get`, `trend.get` |
| `capacity_network` | Network bandwidth per interface (Mbit/s, derived from `net.if.in/out`) plus per-host CPU stats | `host.get`, `item.get`, `trend.get` |
| `backup` | Daily backup status matrix (hosts x days) - auto-detects backup item keys (`veeam`, `bacula`, `borg`, `restic`, `backup`); falls back to backup-named triggers | `host.get`, `item.get`, `history.get`, `trigger.get`, `event.get` |

### What each template needs from `data_fetcher`

The fetcher functions return a Python dict that becomes the Jinja2 context. Each fetcher accepts a `params` dict with `hostgroupid` (or `hostids`) plus `period_from` / `period_to` epoch timestamps. The `report_generate` tool builds these from the high-level `period` argument (`"7d"`, `"30d"`, `"90d"`).

---

## The `report_generate` MCP tool

```
report_generate(
    report_type: str,           # "availability" | "capacity_host" | "capacity_network" | "backup"
    hostgroupid: str,           # Zabbix host group ID
    period: str = "30d",        # "<int><d|h|m>" - days, hours, or minutes
    company: str | None = None, # overrides report_company from config
    server: str | None = None,  # multi-server: target Zabbix instance
    template: str | None = None, # a [report_templates.<name>] to render the data with
    as_link: bool = True,       # false: the PDF inline as a base64 data URI (small reports only)
    save_to_file: bool = False, # write the PDF into [reporting].output_dir
    email_to: str | None = None, # mail it; recipients must match [reporting.email].allowed_recipients
)
```

**Returns** a link to the PDF, not the PDF (the default since v1.36): a JSON document and, after it, an MCP resource link to the same `report_uri`.

```json
{
  "report_type": "availability",
  "pages": 4,
  "size_kb": 38.2,
  "report_uri": "zabbix://reports/0f3c...",
  "download_url": "https://mcp.example.com/reports/0f3c....pdf",
  "note": "Delivered as a link so the PDF stays out of the conversation context. Expires in 60 minutes. ..."
}
```

`download_url` is there when the server knows its public address (`[server].public_url`); without it the answer carries `download_url_unavailable` with the reason, and the `report_uri` resource still holds the file. Links expire after `[reporting].link_ttl`. With `as_link: false` the answer has `"report": "data:application/pdf;base64,..."` instead - when the encoded PDF fits under `response_max_chars`, otherwise it is a link again. `save_to_file` and `email_to` answer with `saved_to` / `emailed_to` and no PDF.

<a id="links-over-a-restart"></a>
**Links over a restart** (since v1.51.2, `[reporting] links_over_restart`, on by default). A report behind a link is a file in `state/reports` of the data directory, so `download_url` and `report_uri` still work after a restart, an upgrade or a recreated container (in Docker: with the `state` volume of `docker-compose.yml`), until the lifetime the link was given ends. That lifetime is counted on the clock, the time the server was down included.

- The file is named by a SHA-256 digest of the report id, not by the id: a listing of the directory is not a list of working links. The directory is `0700` and each file `0600`, for the service account only. The file holds the report itself, as readable as a report saved with `save_to_file`.
- `link_ttl`, `link_max_reports`, the share of one caller and the size limit of a report apply as before. Expired files are deleted when the server starts and whenever the store is used; at a start, reports over `link_max_reports` are deleted oldest first.
- A file that is damaged or was not written by the server is removed with one warning in the log; its link answers as an expired one. A directory that cannot be written does not stop reports: they are held in memory, with a warning, and are lost at the next restart.
- `links_over_restart = false` holds reports in memory only, as before v1.51.2: a restart ends every link and the files of an earlier run are deleted. The switch is also in **Settings -> Report Delivery** and applies at a reload.

**Authorization:** the call requires the same scope as `host_get` (the underlying API calls fetch hosts, items, events, and trends; a token without monitoring read access cannot generate reports).

---

## Branding

Three optional `[server]` keys control the look of the report header:

```toml
[server]
report_logo     = "/etc/zabbix-mcp/logo.png"     # PNG, JPG, JPEG, or SVG
report_company  = "ACME Corp"                    # appears in <h1>: "ACME Corp / Availability Report"
report_subtitle = "IT Monitoring Service"        # small subtitle in the header
```

**Logo handling:** the engine reads the file when a report is rendered, base64-encodes it, and embeds it as a data URI - so the file path does not need to be readable by WeasyPrint at render time. Symlinks are rejected (TOCTOU protection) and the extension allowlist is `.png`, `.jpg`, `.jpeg`, `.svg`.

The `company` value can be overridden per-call by passing the `company` argument to `report_generate`.

---

## Custom templates

### Authoring with the admin portal

The recommended flow:

1. Open the admin portal (`http://<host>:9090`) -> **Templates**.
2. Click **Create new** (or **Duplicate** on a built-in to start from a working template).
3. Edit in the GrapesJS visual editor (drag & drop blocks: Header, Title, Info Table, Host Table, SLA Gauge, Graph) or switch to the **HTML** tab for direct Jinja2.
4. Use **Preview** for a server-side render with sample data and the initMAX logo as a fallback.
5. Save - the portal writes the HTML to `/etc/zabbix-mcp/templates/<name>.html` and adds a `[report_templates.<name>]` section to `config.toml`. Where `/etc/zabbix-mcp` is not the data directory (a user-mode install, `ZABBIX_MCP_DATA_DIR`: see [Data directory](../INSTALL.md#data-directory)) the file goes to `templates/` of that directory instead, and the same holds for every `/etc/zabbix-mcp/templates/` path on this page. A name whose file already exists there without belonging to a template is refused.
6. The template is in use as soon as it is saved (since v1.45; before, the server had to be restarted). `report_generate` lists it in the description of its `template` parameter.

### Authoring by hand

If you prefer to work outside the portal:

1. Create the HTML file in `/etc/zabbix-mcp/templates/` (the template directory of the [data directory](../INSTALL.md#data-directory)):

   ```bash
   sudo install -m 640 -o zabbix-mcp -g zabbix-mcp my_template.html /etc/zabbix-mcp/templates/
   ```

2. Register it in `config.toml`:

   ```toml
   [report_templates.my_custom]
   display_name  = "My Custom Report"
   description   = "Brief description shown in the admin portal"
   template_file = "/etc/zabbix-mcp/templates/my_custom.html"
   ```

3. Apply the change (since v1.45 no restart is needed):

   ```bash
   sudo systemctl reload zabbix-mcp-server
   ```

   The startup log should show `Loaded N custom report templates`.

> **Important:** custom templates registered via `[report_templates.*]` reuse the existing built-in **data fetchers**. The fetcher is selected by the `report_type` you pass to `report_generate`, the custom template by `template` (e.g. `report_type=availability, template=my_custom`). A custom template named like a built-in one (`[report_templates.availability]`) replaces it for that report type. There is currently no way to register a custom fetcher from the config - if your template needs different data, you will need to base it on the same context that one of the built-in fetchers produces. Custom data fetchers are tracked in the [roadmap](#limitations-and-roadmap).

### Available context variables

Every template (built-in and custom) receives a common context plus the per-report fetcher output.

**Common context (always present):**

| Variable | Type | Description |
|---|---|---|
| `company` | str | From `report_company` config or `company` tool argument |
| `subtitle` | str | From `report_subtitle` config |
| `logo_base64` | str or None | Data URI for the configured logo, or None if not set |
| `generated_at` | str | Render timestamp in the report zone, formatted `YYYY-MM-DD HH:MM <zone>` (e.g. `2026-10-01 00:00 Europe/Prague`; UTC without a configured zone) |
| `timezone` | str | Name of the zone the report is rendered in |
| `page_label` | str | Localizable "Page" label used in the footer |

**Per-report context:**

`availability`:
| Variable | Type | Description |
|---|---|---|
| `hosts` | list of `{name, event_count, availability_pct}` | Per-host availability rows |
| `total_events` | int | Total number of problem events in the period |
| `availability_pct` | float | Average availability across all hosts |
| `gauge_arc_path` | str | Pre-computed SVG arc path for the gauge |
| `period_from` / `period_to` | str | Human-readable period boundaries |
| `service_hours` | str | From `params.service_hours` (default `"24x7"`) |
| `operational_hours` | str | From `params.operational_hours` (default `"24x7"`) |

`capacity_host`:
| Variable | Type | Description |
|---|---|---|
| `hosts` | list | Resolved Zabbix host objects |
| `metrics` | list of `{label, rows}` | One entry per metric (CPU, Memory, Disk); each `rows` is a list of `{endpoint, avg, min, max}` |
| `period_from` / `period_to` | str | Human-readable period boundaries |

`capacity_network`:
| Variable | Type | Description |
|---|---|---|
| `hosts` | list of `{name, interfaces}` | Per-host interface list; each interface is `{name, bandwidth_mbps, cpu_avg, cpu_min, cpu_max}` |
| `cpu_rows` | list of `{endpoint, avg, min, max}` | Per-host CPU summary |
| `period_from` / `period_to` | str | Human-readable period boundaries |

`backup`:
| Variable | Type | Description |
|---|---|---|
| `backup_matrix` | list of `{host, statuses}` | `statuses` is a `{day: bool}` map (True = success), keyed like the entries of `days`: the day number, or `"5.11."` when the period is longer than a month |
| `days` | list of int (or str) | The days of the period, oldest first: day numbers, or `"5.11."` labels when the period is longer than a month |
| `period_label` | str | From `params.period_label`, e.g. `"March 2026"` |

### CSS classes provided by `base.html`

If you `{% extends "base.html" %}`, the following classes are pre-styled:

| Class | Use |
|---|---|
| `.info-table` | Two-column key/value tables (gray header column) |
| `.metric-box` / `.metric-value` / `.metric-label` | Big-number summary tiles |
| `.gauge-container` | Wrapper for an SVG gauge (centered, margin) |
| `.bar` / `.bar-fill.green` / `.bar-fill.yellow` / `.bar-fill.red` | Inline progress bars; pick the color via a Jinja2 expression |
| `.check` / `.cross` | Green check / red cross glyphs |
| `.page-break` | Force a page break before the element |

The default font is Helvetica Neue / Arial 10pt, table headers use the initMAX red (`#d32f2f`), and pagination ("Page N/M") + `generated_at` are rendered automatically in the page footer via WeasyPrint `@page` rules.

### Worked example: simple problems summary

A minimal custom template that lists problem counts per host. It reuses the `availability` fetcher (so `report_type=availability` when calling), but only renders a subset of the data:

```html
{% extends "base.html" %}

{% block content %}
<h1>{{ company }} / Problems Summary</h1>

<table class="info-table">
    <tr><th>Period</th><td>{{ period_from }} - {{ period_to }}</td></tr>
    <tr><th>Total events</th><td>{{ total_events }}</td></tr>
    <tr><th>Hosts checked</th><td>{{ hosts | length }}</td></tr>
</table>

<h2>Top noisy hosts</h2>
<table>
    <thead>
        <tr><th>Host</th><th>Events</th><th>Availability</th></tr>
    </thead>
    <tbody>
        {% for h in hosts | sort(attribute='event_count', reverse=true) %}
        <tr>
            <td>{{ h.name }}</td>
            <td>{{ h.event_count }}</td>
            <td>
                <div class="bar" style="width: 200px;">
                    <div class="bar-fill {% if h.availability_pct > 99 %}green{% elif h.availability_pct > 95 %}yellow{% else %}red{% endif %}"
                         style="width: {{ h.availability_pct }}%;"></div>
                </div>
            </td>
        </tr>
        {% endfor %}
    </tbody>
</table>
{% endblock %}
```

Save as `/etc/zabbix-mcp/templates/problems_summary.html`, register it:

```toml
[report_templates.problems_summary]
display_name  = "Problems Summary"
description   = "Top noisy hosts by event count"
template_file = "/etc/zabbix-mcp/templates/problems_summary.html"
```

Reload the server (`sudo systemctl reload zabbix-mcp-server`). The new template appears in the admin portal next to the built-ins.

---

## Migration: `/var/log` -> `/etc/zabbix-mcp/templates`

Versions **v1.16** stored custom templates in `/var/log/zabbix-mcp/templates/` - an oversight from the beta release (config files do not belong in a log directory). From **v1.17** custom templates live in `/etc/zabbix-mcp/templates/`.

The installer migrates automatically on `sudo ./deploy/install.sh update`:

1. Creates `/etc/zabbix-mcp/templates/` with `zabbix-mcp:zabbix-mcp` ownership and `0750` permissions.
2. Moves every `*.html` from the old location to the new one (preserving timestamps, setting `0640` mode).
3. Rewrites `template_file` paths in `config.toml`'s `[report_templates.*]` sections via tomlkit (preserves comments and formatting).
4. Removes the now-empty old directory.

The migration is **idempotent** - safe to re-run, no-op if there is nothing to migrate. If a file with the same name already exists in the new location, the source is left in place and a warning is printed so you can resolve it manually.

After the update, verify your templates show up in the admin portal and that `report_generate` still works.

---

## Limitations and roadmap

**Current limitations:**

- Custom **data fetchers** cannot be registered from config - you can only swap the HTML template, not what data is loaded.
- The `period` argument is limited to a single suffix (`"30d"`, `"7d"`, `"24h"`); explicit `period_from` / `period_to` cannot be passed from the LLM.
- The `backup` fetcher uses heuristic key/trigger matching - works for common backup tools but may need a `backup_item_key` override for unusual setups (currently only settable from a Python call, not the MCP tool).
- The visual editor (GrapesJS) covers a fixed set of blocks; complex layouts still require switching to the HTML tab.
- One report covers at most 20000 hosts and a period of 3660 days; reading its data may take an hour, its HTML may come to 128 MiB and its PDF to 128 MiB. A report holds at most 200000 table rows (a network report has one for every interface). Every report is rendered in a process of its own that is ended after 30 minutes and has a ceiling on its memory; where that process cannot be started, a built-in template is rendered by the server itself and a custom template is refused. 16 reports are generated at the same time, 8 of one caller (one more waits up to 5 minutes for a place, without holding a worker thread), counted from the reading of the data to the PDF. A report past one of these bounds is refused with a message that names the bound.
- Internationalization is limited - templates are English-only and the date format is fixed (`YYYY-MM-DD HH:MM`, in the resolved time zone).

**Planned improvements:**

- Pluggable custom data fetchers (declared in config or a Python entry point).
- Richer block library in the visual editor.
- Optional caching of fetched data so subsequent renders are cheap.
- Localized date/time formatting and translatable labels.
- Built-in template for SLA reports based on Zabbix Services / SLA API.

If your use case is not covered by the built-ins, please open an issue describing what report you need and what data should be in it - this is exactly the feedback that drives the next iteration.
