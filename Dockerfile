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

FROM python:3.13.5-slim AS builder

WORKDIR /build
COPY . .
RUN python -m venv /opt/zabbix-mcp/venv \
    && /opt/zabbix-mcp/venv/bin/pip install --no-cache-dir --quiet ".[reporting,otel]"

FROM python:3.13.5-slim

LABEL maintainer="initMAX s.r.o. <info@initmax.com>"
LABEL org.opencontainers.image.title="Zabbix MCP Server"
LABEL org.opencontainers.image.description="MCP server for the complete Zabbix API"
LABEL org.opencontainers.image.source="https://github.com/initMAX/zabbix-mcp-server"
LABEL org.opencontainers.image.url="https://github.com/initMAX/zabbix-mcp-server"
LABEL org.opencontainers.image.documentation="https://github.com/initMAX/zabbix-mcp-server/blob/main/README.md"
LABEL org.opencontainers.image.vendor="initMAX s.r.o."
LABEL org.opencontainers.image.licenses="AGPL-3.0-only"
LABEL org.opencontainers.image.version="1.51.2"
# Artifact Hub reads these from the image
LABEL io.artifacthub.package.readme-url="https://raw.githubusercontent.com/initMAX/zabbix-mcp-server/main/README.md"
LABEL io.artifacthub.package.license="AGPL-3.0-only"
LABEL io.artifacthub.package.category="monitoring-logging"
LABEL io.artifacthub.package.keywords="zabbix,mcp,model-context-protocol,monitoring,ai"
# the official MCP Registry checks this against the name in server.json
LABEL io.modelcontextprotocol.server.name="io.github.initMAX/zabbix-mcp-server"

# System libs for weasyprint PDF rendering
RUN apt-get update && apt-get install -y --no-install-recommends \
    libcairo2 libpango-1.0-0 libpangocairo-1.0-0 libgdk-pixbuf2.0-0 \
    libffi8 shared-mime-info \
    && rm -rf /var/lib/apt/lists/*

RUN useradd --system --shell /usr/sbin/nologin --home-dir /opt/zabbix-mcp zabbix-mcp \
    && mkdir -p /var/log/zabbix-mcp /etc/zabbix-mcp \
    && mkdir -p /etc/zabbix-mcp/assets /etc/zabbix-mcp/tls /etc/zabbix-mcp/templates /etc/zabbix-mcp/state \
    && chown zabbix-mcp:zabbix-mcp /var/log/zabbix-mcp /etc/zabbix-mcp \
    && chown zabbix-mcp:zabbix-mcp /etc/zabbix-mcp/assets /etc/zabbix-mcp/tls /etc/zabbix-mcp/templates /etc/zabbix-mcp/state \
    && chmod 750 /etc/zabbix-mcp/tls /etc/zabbix-mcp/templates /etc/zabbix-mcp/state

COPY --from=builder /opt/zabbix-mcp/venv /opt/zabbix-mcp/venv

ENV PATH="/opt/zabbix-mcp/venv/bin:$PATH"

USER zabbix-mcp
EXPOSE 8080
EXPOSE 9090

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD ["python", "-m", "zabbix_mcp.healthcheck"]

ENTRYPOINT ["/opt/zabbix-mcp/venv/bin/zabbix-mcp-server"]
CMD ["--config", "/etc/zabbix-mcp/config.toml"]
