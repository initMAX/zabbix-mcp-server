#!/usr/bin/env bash
#
# Zabbix MCP Server - Install / Update script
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
# Usage:
#   sudo ./deploy/install.sh              # fresh install
#   sudo ./deploy/install.sh update       # update existing installation
#   sudo ./deploy/install.sh --dry-run    # check prerequisites without installing
#   ./deploy/install.sh -h                # show help
#
set -euo pipefail

INSTALL_DIR="/opt/zabbix-mcp"
CONFIG_DIR="/etc/zabbix-mcp"
LOG_DIR="/var/log/zabbix-mcp"
# generated reports: StateDirectory=zabbix-mcp/reports of the unit below
STATE_DIR="/var/lib/zabbix-mcp"
LETSENCRYPT_DIR="/etc/letsencrypt"
SERVICE_USER="zabbix-mcp"
SERVICE_NAME="zabbix-mcp-server"
# Not ${SERVICE_NAME}: the MCP server that ships with Zabbix 8.0 is packaged
# as zabbix-mcp-server too and owns /etc/logrotate.d/zabbix-mcp-server.
LOGROTATE_FILE="/etc/logrotate.d/zabbix-mcp"
# zabbix-mcp-server.service is also the unit name of the MCP server packaged
# with Zabbix 8.0, and that package's scripts act on the name, which on a host
# with this server means on this server (read from the 8.0.0 packages and
# played through on real systemd, Ubuntu 24.04 and AlmaLinux 9):
#   deb  install:           enables the name, starts it (a no-op while it runs)
#   deb  upgrade:           restarts it
#   deb  remove:            STOPS it
#   deb  purge:             deletes its boot symlink
#   rpm  first install:     applies the system preset, which DISABLES it
#   rpm  upgrade:           marks it for a restart
# Two things keep the server up through all of that:
#   - it is enabled at boot through a second unit under a name of its own
#     (GUARD_NAME, with an alias), which nothing else touches;
#   - a path unit watches the packaged unit file and starts the server again
#     when that package is installed, upgraded or removed (RECOVER_NAME).
GUARD_NAME="zabbix-mcp-initmax"
GUARD_ALIASES=("zabbix-mcp")
RECOVER_NAME="zabbix-mcp-initmax-recover"
PACKAGED_UNIT_DIRS=("/usr/lib/systemd/system" "/lib/systemd/system")
SCRIPT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
# Every Python this script starts itself gets -I (isolated mode). "python -c",
# "python -" and "python -m" put the directory the operator stands in first on
# the module path: run from a directory another account can write (the log
# directory of the service, /tmp), "import secrets" or "import tomlkit" loaded
# that account's file as root. -I leaves the current directory, PYTHONPATH
# and the user's site-packages out; the venv's own packages are still found.
DEFAULT_PORT=8080
PYTHON_BIN=""
DRY_RUN=false
AUTO_INSTALL_PYTHON=false
INSTALL_REPORTING=auto

# --------------------------------------------------------------------------- #
# Read port from config.toml (falls back to DEFAULT_PORT)
# --------------------------------------------------------------------------- #
# The lines of the [server] table only. "port" is a key of [admin] too: the
# first "port =" of the whole file was the portal's 9090 whenever [server]
# left its port at the default (or came after [admin]), and the health check,
# the firewall hint and the printed MCP endpoint then used the wrong port.
_server_section() {
    if ! command -v awk >/dev/null 2>&1; then
        cat "$1" 2>/dev/null    # no awk: the whole file, as before
        return 0
    fi
    # [ \t], not [[:space:]]: mawk 1.3.3 (Ubuntu 20.04, Debian 10) has no character classes
    awk '
        /^[ \t]*\[/ { inside = ($0 ~ /^[ \t]*\[[ \t]*server[ \t]*\][ \t\r]*(#.*)?$/); next }
        inside { print }
    ' "$1" 2>/dev/null
}

get_configured_port() {
    local config_file="$CONFIG_DIR/config.toml"
    if [[ -f "$config_file" ]]; then
        local port
        # the value only: a comment after it ("port = 8443  # proxy") is not part of it
        port=$(_server_section "$config_file" | grep -E '^\s*port\s*=' | head -1 | sed -e 's/^[^=]*=//' -e 's/#.*$//' | tr -d ' \t"'\''')
        if [[ -n "$port" && "$port" =~ ^[0-9]+$ ]]; then
            echo "$port"
            return
        fi
    fi
    echo "$DEFAULT_PORT"
}

get_configured_host() {
    local config_file="$CONFIG_DIR/config.toml"
    if [[ -f "$config_file" ]]; then
        local host
        host=$(_server_section "$config_file" | grep -E '^\s*host\s*=' | head -1 | sed -e 's/^[^=]*=//' -e 's/#.*$//' | LC_ALL=C tr -d ' \t"'\''\000-\037\177')
        if [[ -n "$host" ]]; then
            echo "$host"
            return
        fi
    fi
    echo "127.0.0.1"
}

# --------------------------------------------------------------------------- #
# Helpers
# --------------------------------------------------------------------------- #
# Only the coloured prefix is a format: the text is printed as it stands. With
# "echo -e" a backslash sequence in a value from config.toml or in a line of
# server.log (a user name from a failed login) became an escape sequence on
# root's terminal.
info()  { printf '\e[1;34m>>>\e[0m %s\n' "$*"; }
ok()    { printf '\e[1;32m>>>\e[0m %s\n' "$*"; }
warn()  { printf '\e[1;33m>>>\e[0m %s\n' "$*"; }
error() { printf '\e[1;31m>>>\e[0m %s\n' "$*" >&2; }

# Detect host IP addresses (IPv4 + IPv6)
_get_host_ips() {
    local ips=()
    if command -v hostname &>/dev/null; then
        while read -r ip; do
            [[ -n "$ip" ]] && ips+=("$ip")
        done <<< "$(hostname -I 2>/dev/null | tr ' ' '\n')"
    fi
    if [[ ${#ips[@]} -eq 0 ]] && command -v ip &>/dev/null; then
        while read -r ip; do
            [[ -n "$ip" ]] && ips+=("$ip")
        done <<< "$(ip -o addr show scope global 2>/dev/null | awk '{print $4}' | cut -d/ -f1)"
    fi
    # Fallback to localhost
    if [[ ${#ips[@]} -eq 0 ]]; then
        ips=("127.0.0.1")
    fi
    printf '%s\n' "${ips[@]}"
}

# Format IP:port as URL (brackets for IPv6)
_format_url() {
    local ip="$1" port="$2"
    if [[ "$ip" == *:* ]]; then
        echo "http://[${ip}]:${port}"
    else
        echo "http://${ip}:${port}"
    fi
}

# Run a command with a spinner — usage: spin "message" command [args...]
spin() {
    local msg="$1"; shift
    local frames=('⠋' '⠙' '⠹' '⠸' '⠼' '⠴' '⠦' '⠧' '⠇' '⠏')
    local i=0

    # Run command in background, capture output
    local tmpfile
    tmpfile=$(mktemp)
    "$@" > "$tmpfile" 2>&1 &
    local pid=$!

    # Animate spinner while command runs
    while kill -0 "$pid" 2>/dev/null; do
        printf "\r\e[1;34m %s \e[0m %s" "${frames[$i]}" "$msg"
        i=$(( (i + 1) % ${#frames[@]} ))
        sleep 0.1
    done

    # Get exit code - the `|| exit_code=$?` pattern is required for two reasons:
    #   1. `set -e` does not abort on commands followed by `||`, so the spinner
    #      cleanup and error reporting below always run even if the bg job failed.
    #   2. `wait`'s real exit code is captured directly. (Do NOT use
    #      `if ! wait; then exit_code=$?; fi` - that captures $? of the if, which
    #      is always 0 when the negation succeeds.)
    local exit_code=0
    wait "$pid" || exit_code=$?

    # Clear spinner line
    printf "\r\e[K"

    if [[ $exit_code -eq 0 ]]; then
        ok "$msg"
    else
        error "$msg - failed (exit $exit_code)"
        # Show captured output on failure so the user can see what went wrong
        if [[ -s "$tmpfile" ]]; then
            echo "--- command output ---" >&2
            cat "$tmpfile" >&2
            echo "--- end output ---" >&2
        fi
    fi

    rm -f "$tmpfile"
    return $exit_code
}

need_root() {
    if [[ $EUID -ne 0 ]]; then
        error "This script must be run as root (sudo)."
        exit 1
    fi
}

show_help() {
    cat <<'HELP'
Zabbix MCP Server — Install / Update script

Usage:
  sudo ./deploy/install.sh [COMMAND] [OPTIONS]

Commands:
  install             Fresh installation (default if no command given)
  update              Update existing installation, preserve config
  uninstall           Complete removal of the server and all its data
  set-admin-password  Reset the admin portal password
  generate-token      Generate a new MCP bearer token and add it to config.toml
  test-config         Validate config.toml syntax and report errors
  reload              Apply config.toml to the running server without a restart (it says what
                      was applied and what waits for a restart; a file that does not load changes nothing)
  request-tls         Obtain a Let's Encrypt cert via certbot, wire it into config.toml,
                      install a renewal hook (usage: request-tls --hostname mcp.example.com [--email you@example.com])

Options:
  --dry-run           Check prerequisites without installing anything
  --install-python      Automatically install Python if no suitable version found
  --without-reporting   Skip PDF reporting dependencies (weasyprint, jinja2)
  --with-reporting      Force-install PDF reporting even on update without it
  -h, --help            Show this help message

Examples:
  sudo ./deploy/install.sh                       # fresh install (includes reporting)
  sudo ./deploy/install.sh --without-reporting   # fresh install without PDF reports
  sudo ./deploy/install.sh update                # update (keeps reporting if installed)
  sudo ./deploy/install.sh update --with-reporting  # update + add PDF reports
  sudo ./deploy/install.sh uninstall             # complete removal
  sudo ./deploy/install.sh generate-token claude  # generate MCP bearer token
  sudo ./deploy/install.sh test-config            # validate config.toml
  sudo ./deploy/install.sh reload                 # apply config.toml without a restart
  sudo ./deploy/install.sh -T                     # same as test-config
  sudo ./deploy/install.sh --dry-run             # verify prerequisites

What it does:
  install:
    1. Creates system user 'zabbix-mcp'
    2. Detects suitable Python (>=3.10), creates virtualenv
    3. Installs the package from local git clone
    4. Copies config.example.toml → /etc/zabbix-mcp/config.toml
    5. Installs systemd unit and logrotate config
    6. Checks file permissions, firewall/SELinux and reports warnings

  update:
    1. Reinstalls the package into existing virtualenv
    2. Updates systemd unit and logrotate config
    3. Removes obsolete sudoers rule from older installs (no longer used)
    4. Checks and offers to fix file permissions
    5. Restarts the service if running

  uninstall:
    1. Stops and disables the systemd service
    2. Removes systemd unit and logrotate config
    3. Removes /opt/zabbix-mcp (virtualenv, binaries)
    4. Removes /etc/zabbix-mcp (config.toml)
    5. Removes /var/log/zabbix-mcp (logs)
    6. Removes /var/lib/zabbix-mcp/reports (generated reports)
    7. Removes the certbot renewal hook of request-tls; the certificates stay
    8. Removes the 'zabbix-mcp' system user

Paths:
  Install dir:  /opt/zabbix-mcp
  Config:       /etc/zabbix-mcp/config.toml
  Logs:         /var/log/zabbix-mcp/server.log
  Service:      zabbix-mcp-server.service
HELP
    exit 0
}

# --------------------------------------------------------------------------- #
# Python detection — find suitable Python >=3.10
# --------------------------------------------------------------------------- #
_try_python_candidates() {
    local candidates=("python3.13" "python3.12" "python3.11" "python3.10" "python3")
    local min_minor=10

    for candidate in "${candidates[@]}"; do
        if command -v "$candidate" &>/dev/null; then
            local version_output minor
            version_output=$("$candidate" --version 2>&1) || continue
            minor=$(echo "$version_output" | sed -n 's/Python 3\.\([0-9]*\)\..*/\1/p')
            if [[ -n "$minor" && "$minor" -ge "$min_minor" ]]; then
                PYTHON_BIN="$candidate"
                info "Using $candidate ($version_output)"
                return 0
            fi
        fi
    done
    return 1
}

_get_install_cmd() {
    # Returns the package manager command to install Python 3.12 + venv
    if [[ -f /etc/redhat-release ]]; then
        echo "dnf install -y python3.12"
    elif [[ -f /etc/debian_version ]]; then
        echo "apt-get update && apt-get install -y python3.12 python3.12-venv"
    elif command -v zypper >/dev/null 2>&1; then
        # openSUSE Leap / SLES 15: the system python3 is 3.6, a newer one is a package of its own
        echo "zypper --non-interactive install python311 python311-pip"
    else
        echo ""
    fi
}

_install_python() {
    local install_cmd
    install_cmd=$(_get_install_cmd)

    if [[ -z "$install_cmd" ]]; then
        error "Automatic Python installation is not supported on this OS."
        error "Install Python 3.10+ manually using your system package manager."
        exit 1
    fi

    info "Installing Python: $install_cmd"
    if eval "$install_cmd"; then
        ok "Python installed successfully."
    else
        error "Failed to install Python."
        error "Try installing manually: $install_cmd"
        exit 1
    fi
}

find_python() {
    # First try: find an existing suitable Python
    if _try_python_candidates; then
        return 0
    fi

    # No suitable Python found
    error "No suitable Python interpreter found! Python >=3.10 is required."
    echo
    error "Available Python versions on this system:"
    for cmd in python3 python3.9 python3.10 python3.11 python3.12 python3.13; do
        if command -v "$cmd" &>/dev/null; then
            error "  $cmd → $($cmd --version 2>&1)"
        fi
    done
    echo

    local install_cmd
    install_cmd=$(_get_install_cmd)

    if [[ -z "$install_cmd" ]]; then
        error "Install Python 3.10+ using your system package manager."
        exit 1
    fi

    # Auto-install if --install-python flag was given
    if $AUTO_INSTALL_PYTHON; then
        _install_python
        # Retry detection after install
        if _try_python_candidates; then
            return 0
        fi
        error "Python was installed but still not detected. Check your PATH."
        exit 1
    fi

    # Interactive prompt (only if stdin is a terminal)
    if [[ -t 0 ]]; then
        echo -e "\e[1;33mWould you like to install Python 3.12 automatically?\e[0m"
        echo -e "  Command: \e[1m$install_cmd\e[0m"
        echo
        read -rp "Install now? [y/N] " answer
        if [[ "$answer" =~ ^[Yy]$ ]]; then
            _install_python
            # Retry detection after install
            if _try_python_candidates; then
                return 0
            fi
            error "Python was installed but still not detected. Check your PATH."
            exit 1
        fi
    fi

    # User declined or non-interactive — show manual instructions
    echo
    if [[ -f /etc/redhat-release ]]; then
        error "RHEL/CentOS/Rocky — install Python 3.12:"
        error "  sudo dnf install python3.12"
    elif [[ -f /etc/debian_version ]]; then
        error "Debian/Ubuntu — install Python 3.12:"
        error "  sudo apt update && sudo apt install python3.12 python3.12-venv"
    elif command -v zypper >/dev/null 2>&1; then
        error "openSUSE / SLES - install Python 3.11:"
        error "  sudo zypper install python311 python311-pip"
    fi
    error ""
    error "Or re-run with: sudo ./deploy/install.sh --install-python"
    exit 1
}

# --------------------------------------------------------------------------- #
# Firewall & SELinux checks
# --------------------------------------------------------------------------- #
check_firewall_and_selinux() {
    local port="${1:-$DEFAULT_PORT}"
    local warnings=0

    echo

    # --- SELinux ---
    if command -v getenforce &>/dev/null; then
        local selinux_status
        selinux_status=$(getenforce 2>/dev/null || echo "unknown")
        if [[ "$selinux_status" == "Enforcing" ]]; then
            warn "SELinux is ENFORCING — you may need to allow port $port:"
            echo -e "  \e[1;33msudo semanage port -a -t http_port_t -p tcp $port\e[0m"
            echo -e "  \e[1;33msudo restorecon -Rv $INSTALL_DIR\e[0m"
            warnings=$((warnings + 1))
        else
            ok "SELinux: $selinux_status"
        fi
    fi

    # --- Firewall detection ---
    local firewall_detected=false

    # firewalld
    if command -v firewall-cmd &>/dev/null; then
        local fw_state
        fw_state=$(firewall-cmd --state 2>/dev/null || echo "not running")
        if [[ "$fw_state" == "running" ]]; then
            firewall_detected=true
            # Check if port is open
            if firewall-cmd --query-port="${port}/tcp" &>/dev/null; then
                ok "firewalld: port $port/tcp is open"
            else
                error "WARNING: Port $port/tcp is NOT open in firewalld!"
                echo -e "  \e[1;31msudo firewall-cmd --add-port=${port}/tcp --permanent && sudo firewall-cmd --reload\e[0m"
                warnings=$((warnings + 1))
            fi
        fi
    fi

    # ufw
    if command -v ufw &>/dev/null && ! $firewall_detected; then
        local ufw_status
        ufw_status=$(ufw status 2>/dev/null | head -1 || echo "")
        if [[ "$ufw_status" == *"active"* ]]; then
            firewall_detected=true
            if ufw status | grep -qE "^${port}/tcp\s+ALLOW"; then
                ok "ufw: port $port/tcp is allowed"
            else
                error "WARNING: Port $port/tcp may be blocked by ufw!"
                echo -e "  \e[1;31msudo ufw allow ${port}/tcp\e[0m"
                warnings=$((warnings + 1))
            fi
        fi
    fi

    # Port already in use?
    if command -v ss &>/dev/null; then
        if ss -tlnp 2>/dev/null | grep -q ":${port} "; then
            warn "Port $port is already in use by another process!"
            ss -tlnp 2>/dev/null | grep ":${port} " | head -3
            warnings=$((warnings + 1))
        fi
    fi

    if [[ $warnings -eq 0 ]]; then
        ok "No firewall/SELinux issues detected"
    fi
    echo
}

# --------------------------------------------------------------------------- #
# Permission check — detect and optionally fix ownership issues
# --------------------------------------------------------------------------- #
check_permissions() {
    info "Checking file permissions..."
    local issues=()
    local fix_paths=()
    local fix_mkdir=false

    # Check LOG_DIR ownership
    if [[ -d "$LOG_DIR" ]]; then
        local dir_owner
        dir_owner=$(stat -c '%U:%G' "$LOG_DIR" 2>/dev/null)
        if [[ "$dir_owner" != "$SERVICE_USER:$SERVICE_USER" ]]; then
            issues+=("$LOG_DIR is owned by $dir_owner (expected $SERVICE_USER:$SERVICE_USER)")
            fix_paths+=("$LOG_DIR")
        fi
    else
        issues+=("$LOG_DIR does not exist")
        fix_mkdir=true
    fi

    # Check log file ownership (if it exists)
    local log_file="$LOG_DIR/server.log"
    if [[ -f "$log_file" ]]; then
        local file_owner
        file_owner=$(stat -c '%U:%G' "$log_file" 2>/dev/null)
        if [[ "$file_owner" != "$SERVICE_USER:$SERVICE_USER" ]]; then
            issues+=("$log_file is owned by $file_owner (expected $SERVICE_USER:$SERVICE_USER)")
            fix_paths+=("$log_file")
        fi
    fi

    # Check config ownership
    if [[ -f "$CONFIG_DIR/config.toml" ]]; then
        local config_owner
        config_owner=$(stat -c '%U:%G' "$CONFIG_DIR/config.toml" 2>/dev/null)
        if [[ "$config_owner" != "$SERVICE_USER:$SERVICE_USER" ]]; then
            issues+=("$CONFIG_DIR/config.toml is owned by $config_owner (expected $SERVICE_USER:$SERVICE_USER)")
            fix_paths+=("$CONFIG_DIR/config.toml")
        fi
    fi

    if [[ ${#issues[@]} -eq 0 ]]; then
        ok "File permissions OK"
        return 0
    fi

    warn "Permission issues found:"
    for issue in "${issues[@]}"; do
        warn "  - $issue"
    done
    echo

    if [[ -t 0 ]]; then
        read -rp "$(echo -e '\e[1;33m>>>\e[0m') Fix permissions now? [Y/n] " answer
        if [[ ! "$answer" =~ ^[Nn]$ ]]; then
            if $fix_mkdir; then
                mkdir -p "$LOG_DIR"
            fi
            for p in "${fix_paths[@]}"; do
                # -h: the entry itself, never what a link in its place points to
                chown -h "$SERVICE_USER:$SERVICE_USER" "$p"
            done
            ok "Permissions fixed."
        else
            warn "Skipped — fix manually if the service fails to start."
        fi
    else
        warn "Non-interactive mode — fix manually:"
        if $fix_mkdir; then
            warn "  mkdir -p $LOG_DIR"
        fi
        for p in "${fix_paths[@]}"; do
            warn "  chown $SERVICE_USER:$SERVICE_USER $p"
        done
    fi
}

# server.log and audit.log are for the service user and its group only.
# server.log holds the id of every stored report, which is all a download
# link needs, and the user name of every failed sign-in; audit.log says who
# called which tool. The directory and the files used to be created with the
# umask of root (0755 / 0644), readable by every account of the host.
#
# Only the access of "other" is taken away, so a mode the operator made
# stricter stays, and the owner is not touched: the service keeps writing its
# own logs. Run on install and on update (rotated files included). Nothing
# here stops the run: without the directory there is nothing to do.
secure_log_modes() {
    if [[ ! -d "$LOG_DIR" ]]; then
        return 0
    fi
    chmod o-rwx "$LOG_DIR" || warn "Could not restrict $LOG_DIR - run: chmod 750 $LOG_DIR"
    find "$LOG_DIR" -maxdepth 1 -type f -exec chmod o-rwx {} + \
        || warn "Could not restrict the log files - run: chmod 640 $LOG_DIR/*"
    return 0
}

# $CONFIG_DIR and $LOG_DIR belong to the service account, and this script
# runs as root. A symbolic link put there by that account (a server process
# somebody took over) led root's copy, chown, chmod or rewrite to a file of
# the account's choosing: /etc/shadow read into a file it owns, a file under
# /etc/cron.d handed to it. Nothing this installer creates there is a link,
# apart from the two request-tls makes inside tls/, so a link in one of these
# places stops the run before anything is written.
refuse_links() {
    local path
    for path in "$@"; do
        if [[ -L "$path" ]]; then
            error "$path is a symbolic link."
            error "The installer runs as root and does not write, chown or chmod through a link in a"
            error "directory the service account owns. Put the file or directory itself in its place"
            error "(or remove the link), then run this command again. Nothing was changed."
            exit 1
        fi
    done
    return 0
}

# copy_as_new SRC DST: copy SRC to DST as a file that this step creates, or
# fail. DST lies in a directory the service account owns, so its name can be
# taken in advance by a link. A plain redirect follows such a link, and so
# does one under noclobber when the link points to a device or a FIFO. The
# copy is therefore written in a directory only root can enter, next to
# $CONFIG_DIR, and given its name with a hard link: link(2) never follows DST
# and fails when anything has that name. Where no hard link can be made (the
# config directory is a file system of its own) the noclobber redirect is the
# fallback, for a name that does not exist.
copy_as_new() {
    local src="$1" dst="$2" hold
    [[ -f "$src" && ! -L "$src" ]] || return 1
    if hold=$(mktemp -d "$(dirname "$CONFIG_DIR")/.zabbix-mcp-copy.XXXXXX" 2>/dev/null); then
        if (umask 077; cat "$src" > "$hold/copy") 2>/dev/null && ln "$hold/copy" "$dst" 2>/dev/null; then
            rm -rf "$hold"
            return 0
        fi
        rm -rf "$hold"
    fi
    [[ -e "$dst" || -L "$dst" ]] && return 1
    (set -o noclobber; umask 077; cat "$src" > "$dst") 2>/dev/null
}

# --------------------------------------------------------------------------- #
# Health check after installation
# --------------------------------------------------------------------------- #
check_health() {
    local port="${1:-$DEFAULT_PORT}"
    local configured_host="${2:-127.0.0.1}"
    # Ask the address the server listens on. 0.0.0.0 includes 127.0.0.1 and
    # "::" includes ::1; a server bound to one address (192.0.2.10, ::1, a host
    # name) answers on that address only. Asking 127.0.0.1 whatever the host
    # made every update of such a server end with "the server does not answer".
    local curl_host="$configured_host"
    case "$curl_host" in
        ""|0.0.0.0) curl_host="127.0.0.1" ;;
        ::)         curl_host="[::1]" ;;
        \[*)        ;;
        *:*)        curl_host="[${curl_host}]" ;;
    esac

    # Detect whether TLS is enabled in config.toml (via tls_cert_file)
    # so the health poll hits the right scheme. Before v1.21 we always
    # polled http://, which returned "Empty reply from server" when
    # the admin had enabled TLS and made every upgrade look like a
    # broken install. Parse via grep/awk rather than firing up Python
    # so we do not depend on the venv existing yet during the first
    # install step.
    local scheme="http"
    local curl_opts=()
    # The rest of install.sh uses $CONFIG_DIR/config.toml; an earlier
    # version of this block referenced an undefined $CONFIG_FILE and
    # aborted under `set -euo pipefail` with
    # "CONFIG_FILE: unbound variable" right after the actual update
    # finished. Use the correct variable so the TLS detection is a
    # simple opportunistic check, not a hard failure.
    local config_toml="$CONFIG_DIR/config.toml"
    if [[ -r "$config_toml" ]] && grep -qE "^[[:space:]]*tls_cert_file[[:space:]]*=[[:space:]]*(\"[^\"]+\"|'[^']+')" "$config_toml" 2>/dev/null; then
        scheme="https"
        # Self-signed certs are common in test installs; skip cert
        # validation here since we are hitting the loopback interface.
        curl_opts+=("-k")
    fi
    local url="${scheme}://${curl_host}:${port}/health"

    local display_host="$configured_host"
    if [[ "$display_host" == "0.0.0.0" ]]; then
        display_host=$(_get_host_ips | head -1)
    fi
    info "Server configured on ${display_host}:${port} (${scheme})"

    if ! command -v curl &>/dev/null; then
        warn "curl is not installed - skipping health check."
        warn "Install curl and test manually: curl ${curl_opts[*]} $url"
        return
    fi

    # Bumped from 5 to 30 attempts in v1.21 after G0nz0uk and others
    # reported the installer giving up before the new os._exit(1)
    # restart path finished respawning under systemd + warming the
    # venv + importing ~230 tool modules. Total wait window is now
    # up to 1 + (30 * 2) = 61 s, which covers slow hosts / WAN-mounted
    # /opt / first boot cold-cache scenarios while still clearly
    # failing when the service genuinely cannot start.
    local max_attempts=30
    local attempt=1

    info "Waiting for service to start..."
    sleep 1

    while [[ $attempt -le $max_attempts ]]; do
        if curl -sf --max-time 3 "${curl_opts[@]}" "$url" &>/dev/null; then
            ok "Health check passed: $url -> OK"
            return
        fi
        warn "Health check attempt $attempt/$max_attempts failed - retrying..."
        ((attempt++))
        sleep 2
    done

    error "Health check failed after $max_attempts attempts!"
    error "Test manually: curl ${curl_opts[*]} $url"
    error "Check logs:    tail -f $LOG_DIR/server.log"
    return 1
}

# --------------------------------------------------------------------------- #
# Embedded: systemd unit
# --------------------------------------------------------------------------- #
install_systemd_unit() {
    if [[ ! -d /etc/systemd/system ]]; then
        warn "No systemd detected — skipping unit installation."
        return 0
    fi
    info "Installing systemd unit..."
    cat > "/etc/systemd/system/${SERVICE_NAME}.service" <<'UNIT'
[Unit]
Description=Zabbix MCP Server
Documentation=https://github.com/initMAX/zabbix-mcp-server
After=network.target
# stopping or restarting zabbix-mcp-initmax.service stops or restarts this one
PartOf=zabbix-mcp-initmax.service
# watches the unit file of the Zabbix 8.0 package of the same name: removing
# that package stops this unit name, the watcher starts the server again
Wants=zabbix-mcp-initmax-recover.path

[Service]
Type=simple
User=zabbix-mcp
Group=zabbix-mcp

ExecStart=/opt/zabbix-mcp/venv/bin/zabbix-mcp-server \
    --config /etc/zabbix-mcp/config.toml
# 'systemctl reload': the server reads config.toml again and applies what a
# running process can take (tokens, Zabbix servers, access lists, limits, a
# renewed TLS certificate) without dropping client connections. A file that
# does not load changes nothing. Since v1.45.
ExecReload=/bin/kill -HUP $MAINPID

Restart=always
RestartSec=5
# Restart=always is required so the admin portal can trigger a restart
# by exiting the current process. The previous Restart=on-failure value
# treated clean SIGTERM exits as success and did not respawn.

# File descriptor limit. systemd's default soft limit is 1024 which is
# not enough once a few MCP clients connect simultaneously - each
# request needs an accept() socket plus a cached ZabbixAPI HTTP socket
# per backend, and a few admin portal htmx swaps on top. Reported
# 2026-04-29: production crashed with "OSError: [Errno 24] Too many
# open files" in asyncio's accept loop, lsof showed ~1000 sockets.
# 65535 is way above any realistic concurrent-client count and well
# under the kernel's hard limit (524288 on this distro).
LimitNOFILE=65535

# Logging — application writes to log_file from config.toml directly.
# Startup errors (before logging init) go to journal:
#   journalctl -u zabbix-mcp-server
# The files it creates (server.log, audit.log) are not for other accounts
# of the host: owner and group only.
UMask=0027

# Security hardening
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictSUIDSGID=yes
RestrictNamespaces=yes
ReadWritePaths=/var/log/zabbix-mcp /etc/zabbix-mcp

# Report output directory for [reporting].output_dir. StateDirectory
# creates it with the right ownership on every start AND makes it
# writable under ProtectSystem=strict - without this the whole
# filesystem is read-only to the service and saving a report fails
# with EROFS no matter how the directory is owned.
# An operator pointing output_dir somewhere else must add that path
# here (systemctl edit zabbix-mcp-server) for the same reason.
StateDirectory=zabbix-mcp/reports
StateDirectoryMode=0750

[Install]
WantedBy=multi-user.target
UNIT
    install_guard_unit
    if (( ! GUARD_INSTALLED )); then
        # zabbix-mcp-initmax.service is somebody else's unit here: the server
        # is not tied to it, and there is no watcher to pull in
        sed -i \
            -e '/^# stopping or restarting zabbix-mcp-initmax.service /d' \
            -e '/^PartOf=zabbix-mcp-initmax.service$/d' \
            -e '/^# watches the unit file of the Zabbix 8.0 package /,/^Wants=zabbix-mcp-initmax-recover.path$/d' \
            "/etc/systemd/system/${SERVICE_NAME}.service"
    fi
    if command -v systemctl &>/dev/null; then
        if spin "Reloading systemd" systemctl daemon-reload; then
            refresh_boot_enablement
            start_recover_watch
        else
            warn "systemctl daemon-reload failed — if running in a container, this is expected."
        fi
    else
        warn "systemctl not found - skipping daemon-reload (no systemd on this system)."
    fi
}

# --------------------------------------------------------------------------- #
# Embedded: logrotate
# --------------------------------------------------------------------------- #
install_logrotate() {
    if [[ ! -d /etc/logrotate.d ]]; then
        warn "No logrotate detected — skipping logrotate configuration."
        return 0
    fi
    info "Installing logrotate config..."
    if remove_legacy_logrotate; then
        ok "Logrotate config moved from /etc/logrotate.d/${SERVICE_NAME} to $LOGROTATE_FILE"
    fi
    # server.log only. The glob *.log took audit.log with it: copytruncate
    # emptied it every night, and it is the only source of the portal's
    # audit page (the audit writer rotates its own file by size).
    # su: the directory belongs to the service account, so the rotation runs
    # as that account and not as root among entries the account can replace.
    cat > "$LOGROTATE_FILE" <<'LOGROTATE'
/var/log/zabbix-mcp/server.log {
    su zabbix-mcp zabbix-mcp
    daily
    rotate 30
    compress
    delaycompress
    missingok
    notifempty
    copytruncate
    create 0640 zabbix-mcp zabbix-mcp
}
LOGROTATE
}

# zabbix-mcp-initmax.service: the unit this server is enabled through. It does
# nothing itself; it requires zabbix-mcp-server.service, so starting it (at
# boot, once it is enabled) starts the server, and the server is PartOf it,
# so stopping or restarting it stops or restarts the server. Enabling it also
# enables the server's own unit (Also=), disabling it disables both.
#
# What this buys: whatever another package does to the name
# zabbix-mcp-server.service (see the comment at GUARD_NAME), the server still
# starts at boot. Seen on real systemd with the Zabbix 8.0 package: without
# this unit, installing its RPM next to this server, or purging its deb, left
# the server disabled, and nothing ran after the next reboot.
#
# zabbix-mcp.service is declared as an alias of it (systemd creates the
# symlink on enable and removes it on disable); a name that already belongs
# to another unit is left alone.
GUARD_INSTALLED=0
GUARD_ALIASES_DECLARED=()

unit_name_is_free() {
    # $1: unit name without .service. Free = no unit of that name anywhere,
    # or a leftover of ours (a symlink to one of this project's two units).
    local name="$1" path="/etc/systemd/system/$1.service" dir
    if [[ -L "$path" ]]; then
        case "$(readlink "$path")" in
            *"${SERVICE_NAME}.service"|*"${GUARD_NAME}.service") return 0 ;;
            *) return 1 ;;
        esac
    fi
    [[ -e "$path" ]] && return 1
    for dir in /usr/lib/systemd/system /lib/systemd/system /run/systemd/system; do
        [[ -e "$dir/$name.service" ]] && return 1
    done
    return 0
}

install_guard_unit() {
    local guard="/etc/systemd/system/${GUARD_NAME}.service" alias path
    GUARD_INSTALLED=0
    GUARD_ALIASES_DECLARED=()
    if [[ -f "$guard" && ! -L "$guard" ]] && ! grep -q "^Requires=${SERVICE_NAME}.service" "$guard" 2>/dev/null; then
        warn "Unit name ${GUARD_NAME}.service belongs to another unit; the server is enabled under ${SERVICE_NAME}.service only."
        return 0
    fi
    # an alias symlink of an earlier layout must go first: writing through it
    # would overwrite the unit it points to
    rm -f "$guard"
    for alias in "${GUARD_ALIASES[@]}"; do
        path="/etc/systemd/system/${alias}.service"
        if unit_name_is_free "$alias"; then
            [[ -L "$path" ]] && rm -f "$path"   # systemd makes it again, pointing at the right unit
            GUARD_ALIASES_DECLARED+=("$alias")
        else
            warn "Unit name ${alias}.service belongs to another unit; not used as an alias."
        fi
    done
    cat > "$guard" <<UNIT
[Unit]
Description=Zabbix MCP Server (initMAX): starts ${SERVICE_NAME}.service at boot under a name no other package touches
Documentation=https://github.com/initMAX/zabbix-mcp-server
Requires=${SERVICE_NAME}.service
After=${SERVICE_NAME}.service

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/bin/true

[Install]
WantedBy=multi-user.target
Also=${SERVICE_NAME}.service
UNIT
    if (( ${#GUARD_ALIASES_DECLARED[@]} )); then
        echo "Alias=${GUARD_ALIASES_DECLARED[*]/%/.service}" >> "$guard"
    fi
    GUARD_INSTALLED=1
    install_recover_units
}

# zabbix-mcp-initmax-recover.path / .service: the deb of the Zabbix 8.0
# package stops the unit name zabbix-mcp-server.service when it is removed
# (its prerm), and on this host that name is this server. Nothing in systemd
# tells that stop from an operator's own, so it cannot be refused; what can be
# seen is its cause: the packaged unit file changes (it is deleted right after
# the stop, replaced on an upgrade, created on an install). The path unit
# watches that file and then starts the server again, when the server is
# enabled at boot (an operator who disabled it keeps it down). It runs
# whenever the server has been started (Wants= in the server's unit).
#
# A stop by hand is left alone: no package touched the file. The one case
# where the server comes back unasked is a stop by hand followed, in the same
# boot, by installing, upgrading or removing that package while the server is
# still enabled; the package's own scripts start the shared name on install
# and upgrade anyway.
install_recover_units() {
    # One watch per real directory a package may put the unit in: on a merged
    # /usr, /lib is a symlink to /usr/lib and would be the same file twice.
    local dir watched=""
    for dir in "${PACKAGED_UNIT_DIRS[@]}"; do
        if [[ -d "$dir" && "$(readlink -f "$dir" 2>/dev/null)" == "$dir" ]]; then
            watched+="PathChanged=${dir}/${SERVICE_NAME}.service"$'\n'
        fi
    done
    [[ -n "$watched" ]] || watched="PathChanged=${PACKAGED_UNIT_DIRS[0]}/${SERVICE_NAME}.service"$'\n'
    cat > "/etc/systemd/system/${RECOVER_NAME}.path" <<UNIT
[Unit]
Description=Zabbix MCP Server (initMAX): watches the unit file of the zabbix-mcp-server package that ships with Zabbix 8.0
Documentation=https://github.com/initMAX/zabbix-mcp-server

[Path]
${watched}Unit=${RECOVER_NAME}.service
UNIT
    cat > "/etc/systemd/system/${RECOVER_NAME}.service" <<UNIT
[Unit]
Description=Zabbix MCP Server (initMAX): start the server again after the zabbix-mcp-server package of Zabbix 8.0 was installed, upgraded or removed
Documentation=https://github.com/initMAX/zabbix-mcp-server

[Service]
Type=oneshot
ExecStart=/bin/sh -c 'if systemctl is-enabled --quiet ${GUARD_NAME}.service; then systemctl start --no-block ${GUARD_NAME}.service; fi'
UNIT
}

# The watcher starts with the server; a server that is running already (an
# update that did not restart it yet) gets it now. The unit the server is
# enabled through is started as well, so that its state says what is true
# without waiting for the next boot; the server is running, so this starts
# nothing else.
start_recover_watch() {
    (( GUARD_INSTALLED )) || return 0
    command -v systemctl &>/dev/null || return 0
    if systemctl is-active --quiet "$SERVICE_NAME" 2>/dev/null; then
        systemctl start "${RECOVER_NAME}.path" &>/dev/null || true
        if systemctl is-enabled --quiet "$GUARD_NAME" 2>/dev/null; then
            systemctl start "$GUARD_NAME" &>/dev/null || true
        fi
    fi
    return 0
}

# A server that is enabled already (an update of an existing installation, or
# the Zabbix 8.0 package enabled the shared name before this installer took
# it over) is enabled through the guard unit as well.
refresh_boot_enablement() {
    (( GUARD_INSTALLED )) || return 0
    command -v systemctl &>/dev/null || return 0
    if systemctl is-enabled --quiet "$SERVICE_NAME" 2>/dev/null || systemctl is-enabled --quiet "$GUARD_NAME" 2>/dev/null; then
        if systemctl enable "$GUARD_NAME" &>/dev/null; then
            ok "Enabled at boot through ${GUARD_NAME}.service (a unit name of its own)"
        else
            warn "Could not enable ${GUARD_NAME}.service; run: sudo systemctl enable $GUARD_NAME"
        fi
    fi
    return 0
}

remove_guard_unit() {
    local guard="/etc/systemd/system/${GUARD_NAME}.service" alias path
    if [[ -f "/etc/systemd/system/${RECOVER_NAME}.path" || -f "/etc/systemd/system/${RECOVER_NAME}.service" ]]; then
        if command -v systemctl &>/dev/null; then
            systemctl stop "${RECOVER_NAME}.path" "${RECOVER_NAME}.service" &>/dev/null || true
        fi
        rm -f "/etc/systemd/system/${RECOVER_NAME}.path" "/etc/systemd/system/${RECOVER_NAME}.service"
    fi
    if [[ -f "$guard" || -L "$guard" ]] && { [[ -L "$guard" ]] || grep -q "^Requires=${SERVICE_NAME}.service" "$guard" 2>/dev/null; }; then
        if command -v systemctl &>/dev/null; then
            systemctl disable --now "$GUARD_NAME" &>/dev/null || true
        fi
        rm -f "$guard"
    fi
    for alias in "${GUARD_ALIASES[@]}" "$GUARD_NAME"; do
        path="/etc/systemd/system/${alias}.service"
        if [[ -L "$path" ]]; then
            case "$(readlink "$path")" in
                *"${SERVICE_NAME}.service"|*"${GUARD_NAME}.service") rm -f "$path" ;;
            esac
        fi
    done
    rm -f "/etc/systemd/system/multi-user.target.wants/${GUARD_NAME}.service"
}

# What uninstall left behind outside its three directories.
#
# The reports: the unit's StateDirectory, PDFs with monitoring data. Only the
# reports directory is this server's; the parent goes when nothing else is in it.
remove_report_dir() {
    if [[ -d "$STATE_DIR/reports" ]]; then
        rm -rf "$STATE_DIR/reports"
        rmdir "$STATE_DIR" 2>/dev/null || true
        ok "Removed $STATE_DIR/reports"
    fi
}

# What request-tls did: the certbot hook restarts the unit name
# zabbix-mcp-server after every renewal (once this server is gone that is the
# server packaged with Zabbix 8.0, or an error in every renewal), and the
# Let's Encrypt directories and private keys were handed to the service group.
# The group is deleted with the user; its number would stay on the keys, for
# whichever group is given that number next. Certbot's own modes are put back.
# Has to run while the group still exists.
remove_tls_grants() {
    local hook="$LETSENCRYPT_DIR/renewal-hooks/deploy/zabbix-mcp-server.sh"
    if [[ -f "$hook" ]] && grep -q 'install.sh request-tls' "$hook" 2>/dev/null; then
        rm -f "$hook"
        ok "Removed certbot renewal hook $hook"
    fi
    local dir found=""
    for dir in "$LETSENCRYPT_DIR/live" "$LETSENCRYPT_DIR/archive"; do
        [[ -d "$dir" ]] || continue
        if [[ -n "$(find "$dir" -maxdepth 0 -group "$SERVICE_USER" 2>/dev/null)" ]]; then
            chgrp 0 "$dir" && chmod 0700 "$dir" && found=1
        fi
    done
    if [[ -d "$LETSENCRYPT_DIR/archive" ]]; then
        local key
        while IFS= read -r -d '' key; do
            chgrp 0 "$key" && chmod 0600 "$key" && found=1
        done < <(find "$LETSENCRYPT_DIR/archive" -mindepth 2 -maxdepth 2 -type f -name 'privkey*.pem' -group "$SERVICE_USER" -print0 2>/dev/null)
    fi
    if [[ -n "$found" ]]; then
        ok "Let's Encrypt private keys and directories are root-only again (the certificates are kept)"
    fi
    return 0
}

# Before v1.42 the logrotate config was /etc/logrotate.d/zabbix-mcp-server,
# the path the Zabbix 8.0 package of the same name ships. Remove it only when
# it is ours (it rotates /var/log/zabbix-mcp), never the packaged one.
remove_legacy_logrotate() {
    local legacy="/etc/logrotate.d/${SERVICE_NAME}"
    if [[ -f "$legacy" ]] && grep -q '/var/log/zabbix-mcp/' "$legacy" 2>/dev/null; then
        rm -f "$legacy"
        return 0
    fi
    return 1
}

# Zabbix 8.0 comes with an MCP server of its own, packaged as
# zabbix-mcp-server: /usr/lib/systemd/system/zabbix-mcp-server.service. The
# unit this installer writes to /etc/systemd/system has the same name and
# takes precedence: this server takes the name over, on purpose, and the
# packaged one no longer starts by it. The package's files are not touched
# and its process is not stopped here; the operator is told what the name
# means from now on and how to run the packaged server next to this one.
#
# This installer never puts a unit under /usr/lib or /lib, so a unit of
# that name found there belongs to somebody else's package.
packaged_unit_path() {
    local unit dir
    for dir in "${PACKAGED_UNIT_DIRS[@]}"; do
        unit="${dir}/${SERVICE_NAME}.service"
        if [[ -f "$unit" ]]; then
            echo "$unit"
            return 0
        fi
    done
    return 1
}

# True when the unit name is active and its main process is not this server:
# the packaged server, started before this installer's unit took the name.
foreign_server_running() {
    command -v systemctl &>/dev/null || return 1
    systemctl is-active --quiet "$SERVICE_NAME" 2>/dev/null || return 1
    local pid cmd
    pid="$(systemctl show -p MainPID --value "$SERVICE_NAME" 2>/dev/null || true)"
    [[ -n "$pid" && "$pid" != "0" && -r "/proc/$pid/cmdline" ]] || return 1
    cmd="$(tr '\0' ' ' < "/proc/$pid/cmdline" 2>/dev/null || true)"
    [[ -n "$cmd" && "$cmd" != *"$INSTALL_DIR"* ]]
}

# The packaged server does not start until it is configured (its default
# config lacks the mandatory FrontendURL), and its unit has Restart=on-failure:
# once somebody tried to start it, or the host was rebooted with the unit
# enabled (the package enables it), systemd retries it every ten seconds. The
# moment this installer's unit takes the name, the next retry would start THIS
# server, before its config has been edited. A unit of that name that is
# failing is therefore stopped first; one that runs properly is left alone.
quiesce_failing_packaged_unit() {
    packaged_unit_path >/dev/null || return 0
    command -v systemctl &>/dev/null || return 0
    [[ -f "/etc/systemd/system/${SERVICE_NAME}.service" ]] && return 0   # the name is already ours
    local state
    state="$(systemctl show -p ActiveState --value "$SERVICE_NAME" 2>/dev/null || true)"
    if [[ "$state" == "activating" || "$state" == "failed" ]]; then
        systemctl stop "$SERVICE_NAME" &>/dev/null || true
        systemctl reset-failed "$SERVICE_NAME" &>/dev/null || true
        info "The packaged ${SERVICE_NAME}.service was failing to start (it is not configured);"
        info "its restart loop was stopped, so that it does not start this server before you have"
        info "edited the config."
    fi
    return 0
}

warn_packaged_zabbix_mcp_server() {
    local unit
    unit="$(packaged_unit_path)" || return 0
    warn "Another ${SERVICE_NAME}.service is on this host: $unit"
    warn "(Zabbix 8.0 ships an MCP server of its own under the same package and unit name)."
    warn "This server takes the name over: the unit in /etc/systemd/system has precedence, so"
    warn "'systemctl start|restart|enable ${SERVICE_NAME}' means THIS server from now on."
    if foreign_server_running; then
        warn "The packaged server is running under that name right now. It keeps running until the"
        warn "unit is restarted: 'sudo systemctl restart ${SERVICE_NAME}' replaces it with this server"
        warn "('start' does nothing while it runs)."
    fi
    warn "The package's files are not touched. To run the packaged server as well, give it a unit"
    warn "name of its own; see README: The MCP server shipped with Zabbix 8.0."
    return 0
}

# --------------------------------------------------------------------------- #
# Install Python package from local git clone
# --------------------------------------------------------------------------- #
check_venv_health() {
    # Verify the existing venv is internally consistent. Returns 0 if healthy,
    # 1 if it needs to be recreated.
    #
    # The most common corruption pattern: an older installer (or a manual
    # 'python3.X -m venv --upgrade' call) added new Python binaries to an
    # existing venv without updating the default python / python3 symlinks,
    # so bin/python and bin/pip end up running different Python versions.
    # pip then installs packages into one site-packages directory while
    # bin/python reads from another. The service may still start (because
    # the systemd ExecStart uses bin/zabbix-mcp-server which has its own
    # shebang to a specific python), but every helper script that uses
    # bin/python directly fails with "ModuleNotFoundError" on packages that
    # ARE installed - including the validate_config step.
    #
    # This silently rots installations across system Python upgrades and
    # is the root cause of the "No module named 'tomlkit'" failure that
    # would otherwise be impossible (tomlkit is an unconditional runtime
    # dependency).
    local venv="$INSTALL_DIR/venv"
    [[ -d "$venv" ]] || return 0  # No venv at all - install_package creates one fresh

    local py="$venv/bin/python"
    local pip_bin="$venv/bin/pip"

    # 1. The default python symlink must exist and run
    if [[ ! -e "$py" ]]; then
        warn "Venv health: $py is missing"
        return 1
    fi
    local py_ver
    if ! py_ver=$("$py" -I -c 'import sys; print(f"{sys.version_info.major}.{sys.version_info.minor}")' 2>/dev/null); then
        warn "Venv health: $py exists but cannot run (likely a dangling symlink)"
        return 1
    fi

    # 2. The default pip must exist, run, and report the SAME Python version
    if [[ ! -e "$pip_bin" ]]; then
        warn "Venv health: $pip_bin is missing"
        return 1
    fi
    local pip_ver_line pip_py_ver
    if ! pip_ver_line=$("$pip_bin" --version 2>/dev/null); then
        warn "Venv health: $pip_bin cannot run"
        return 1
    fi
    # Parse "pip X.Y.Z from /path/.../pythonM.N/site-packages/pip (python M.N)"
    pip_py_ver=$(echo "$pip_ver_line" | sed -n 's/.*(python \([0-9][0-9]*\.[0-9][0-9]*\)).*/\1/p')
    if [[ -z "$pip_py_ver" ]]; then
        warn "Venv health: cannot parse Python version from pip output: $pip_ver_line"
        return 1
    fi

    if [[ "$py_ver" != "$pip_py_ver" ]]; then
        error "Venv corrupted: bin/python is Python $py_ver but bin/pip is Python $pip_py_ver"
        error "This happens when system Python is upgraded under a running venv,"
        error "or an installer ran 'python3.X -m venv --upgrade' incorrectly."
        return 1
    fi

    return 0
}

# Debian and Ubuntu ship Python's venv module without ensurepip unless the
# pythonX.Y-venv package is installed. "python -m venv" then fails half-way
# with the distribution's own hint, after the installer had already created
# the user and the directories (a stock Debian 12 server, v1.44 and before).
ensure_venv_module() {
    "$PYTHON_BIN" -I -c "import ensurepip" 2>/dev/null && return 0
    local ver
    ver=$("$PYTHON_BIN" -I -c 'import sys; print("%d.%d" % sys.version_info[:2])' 2>/dev/null || echo "3")
    if command -v apt-get >/dev/null 2>&1; then
        spin "Installing the venv module of Python ${ver} (python${ver}-venv)" bash -c "
            apt-get install -y python${ver}-venv \
            || (apt-get update && apt-get install -y python${ver}-venv) \
            || apt-get install -y python3-venv
        " || true
    fi
    if ! "$PYTHON_BIN" -I -c "import ensurepip" 2>/dev/null; then
        error "$PYTHON_BIN cannot create a virtual environment: its venv module is incomplete (no ensurepip)."
        if command -v apt-get >/dev/null 2>&1; then
            error "Install it and run the installer again:  sudo apt-get install python${ver}-venv"
        else
            error "Install the venv package of your distribution for Python ${ver} and run the installer again."
        fi
        exit 1
    fi
}

install_package() {
    # Detect and recover from a corrupted venv (e.g. mixed Python versions
    # left over from a system Python upgrade). The check is a no-op for
    # fresh installs (venv doesn't exist yet) and for healthy venvs.
    # A venv that is thrown away below cannot be asked afterwards whether it
    # had PDF reporting, and its python may not run: look for the package on
    # disk first, so that an update keeps reporting on a recreated venv too.
    local had_reporting=false
    if [[ -d "$INSTALL_DIR/venv" ]]; then
        if ! check_venv_health; then
            if compgen -G "$INSTALL_DIR/venv/lib/python*/site-packages/weasyprint" >/dev/null; then
                had_reporting=true
            fi
            warn "Recreating venv at $INSTALL_DIR/venv from scratch"
            # Capture a diagnostic of the broken state before destroying it
            # mktemp: a new file under a name nobody could prepare. A fixed
            # name in /tmp could be a link another account had put there, and
            # root wrote through it.
            local diag
            diag=$(mktemp "${TMPDIR:-/tmp}/zabbix-mcp-broken-venv-$(date +%Y%m%d_%H%M%S).XXXXXXXX" 2>/dev/null || true)
            [[ -n "$diag" ]] && {
                echo "# Captured by zabbix-mcp installer when recreating broken venv"
                echo "# Date: $(date)"
                echo "# Reason: check_venv_health failed (see installer log above)"
                echo
                echo "## ls -la $INSTALL_DIR/venv/bin/"
                ls -la "$INSTALL_DIR/venv/bin/" 2>&1 || true
                echo
                echo "## bin/python --version"
                "$INSTALL_DIR/venv/bin/python" --version 2>&1 || true
                echo "## bin/pip --version"
                "$INSTALL_DIR/venv/bin/pip" --version 2>&1 || true
                echo
                echo "## bin/pip list"
                "$INSTALL_DIR/venv/bin/pip" list 2>&1 || true
            } > "$diag" 2>/dev/null || true
            if [[ -n "$diag" ]]; then
                ok "Diagnostic saved to $diag"
            else
                warn "No diagnostic of the broken venv was saved (mktemp failed)"
            fi
            rm -rf "$INSTALL_DIR/venv"
        fi
    fi

    if [[ ! -d "$INSTALL_DIR/venv" ]]; then
        ensure_venv_module
        spin "Creating virtual environment" "$PYTHON_BIN" -I -m venv "$INSTALL_DIR/venv"
    fi

    spin "Upgrading pip" "$INSTALL_DIR/venv/bin/pip" install --upgrade pip --quiet
    spin "Installing zabbix-mcp-server from ${SCRIPT_DIR}" "$INSTALL_DIR/venv/bin/pip" install --upgrade "$SCRIPT_DIR" --quiet

    # Resolve "auto" reporting flag:
    #   install: default ON (include reporting)
    #   update:  detect whether reporting is already installed
    if [[ "$INSTALL_REPORTING" == "auto" ]]; then
        if [[ -d "$INSTALL_DIR/venv" ]] && "$INSTALL_DIR/venv/bin/python" -I -c "import weasyprint" 2>/dev/null; then
            INSTALL_REPORTING=true   # already installed → keep it
        elif $had_reporting; then
            INSTALL_REPORTING=true   # was installed in the venv recreated above → keep it
        elif [[ "$COMMAND" == "install" ]]; then
            INSTALL_REPORTING=true   # fresh install → include by default
        else
            INSTALL_REPORTING=false  # update without existing reporting → don't add
        fi
    fi

    # Install reporting dependencies
    if [[ "$INSTALL_REPORTING" == "true" ]]; then
        # Use the same spinner the rest of the installer uses so the
        # operator sees activity instead of a static "Installing..."
        # line that looked like a hang while apt-get / dnf was actually
        # working in the background (reported as #43).
        if [[ -f /etc/redhat-release ]]; then
            spin "Installing PDF reporting system libraries (dnf)" \
                bash -c "dnf install -y cairo pango gdk-pixbuf2 libffi-devel" || \
                warn "Some system libraries for reporting may be missing. Install: dnf install cairo pango gdk-pixbuf2"
        elif [[ -f /etc/debian_version ]]; then
            spin "Refreshing apt indexes" bash -c "apt-get update -qq" || true
            # libgdk-pixbuf2.0-0 renamed to libgdk-pixbuf-2.0-0 in Debian 13+/Ubuntu 25+
            spin "Installing PDF reporting system libraries (apt)" bash -c '
                apt-get install -y libcairo2 libpango-1.0-0 libpangocairo-1.0-0 libffi-dev libgdk-pixbuf-2.0-0 \
                || apt-get install -y libcairo2 libpango-1.0-0 libpangocairo-1.0-0 libffi-dev libgdk-pixbuf2.0-0
            ' || warn "Some system libraries for reporting may be missing. Install: apt-get install libcairo2 libpango-1.0-0 libpangocairo-1.0-0 libgdk-pixbuf-2.0-0"
        fi
        spin "Installing PDF reporting Python dependencies" "$INSTALL_DIR/venv/bin/pip" install --upgrade "$SCRIPT_DIR[reporting]" --quiet
    fi

    local version
    version=$("$INSTALL_DIR/venv/bin/zabbix-mcp-server" --version 2>&1 || true)
    ok "Installed: $version"

    # Symlink the venv binary into /usr/local/bin so an operator can
    # run `zabbix-mcp-server --version` without remembering the
    # /opt/zabbix-mcp/venv/bin path. Reported as part of #43.
    # ln -sfn replaces an existing symlink atomically; we never
    # follow into a real file, so a hand-installed binary at the
    # same path keeps its precedence (-e check below).
    if [[ -d /usr/local/bin ]] && [[ ! -e /usr/local/bin/zabbix-mcp-server || -L /usr/local/bin/zabbix-mcp-server ]]; then
        ln -sfn "$INSTALL_DIR/venv/bin/zabbix-mcp-server" /usr/local/bin/zabbix-mcp-server 2>/dev/null \
            && ok "Symlinked CLI: /usr/local/bin/zabbix-mcp-server -> $INSTALL_DIR/venv/bin/zabbix-mcp-server"
    fi

    # Check if reporting is available
    if "$INSTALL_DIR/venv/bin/python" -I -c "import weasyprint, jinja2" 2>/dev/null; then
        ok "PDF reporting: enabled"
    else
        info "PDF reporting: disabled (install with --with-reporting to enable)"
    fi
}

# --------------------------------------------------------------------------- #
# Dry run — check prerequisites only
# --------------------------------------------------------------------------- #
do_dry_run() {
    info "=== Zabbix MCP Server - Dry Run (prerequisite check) ==="
    echo

    # Root check
    if [[ $EUID -ne 0 ]]; then
        warn "Not running as root — install/update would require sudo."
    else
        ok "Running as root"
    fi

    # Repo check
    if [[ -f "$SCRIPT_DIR/pyproject.toml" ]]; then
        ok "Found pyproject.toml in $SCRIPT_DIR"
    else
        error "Cannot find pyproject.toml in $SCRIPT_DIR"
    fi

    # Python detection
    find_python

    # Existing installation?
    if [[ -d "$INSTALL_DIR/venv" ]]; then
        local old_version
        old_version=$("$INSTALL_DIR/venv/bin/zabbix-mcp-server" --version 2>&1 || echo "unknown")
        info "Existing installation found: $old_version"
    else
        info "No existing installation at $INSTALL_DIR"
    fi

    # Config?
    if [[ -f "$CONFIG_DIR/config.toml" ]]; then
        ok "Config exists at $CONFIG_DIR/config.toml"
    else
        info "No config yet — will be created on install"
    fi

    # Firewall & SELinux
    check_firewall_and_selinux "$(get_configured_port)"

    echo
    ok "=== Dry run complete — no changes made ==="
}

# --------------------------------------------------------------------------- #
# Fresh install
# --------------------------------------------------------------------------- #
do_install() {
    info "=== Zabbix MCP Server - Installation ==="
    echo

    # Before anything is replaced: a later step would stop here with the
    # package and the unit already installed.
    refuse_links "$CONFIG_DIR/config.toml"

    # Verify we're in the repo
    if [[ ! -f "$SCRIPT_DIR/pyproject.toml" ]]; then
        error "Cannot find pyproject.toml in $SCRIPT_DIR"
        error "Run this script from the git repository root: sudo ./deploy/install.sh"
        exit 1
    fi

    # Find suitable Python
    find_python

    # Service user + group
    if ! id "$SERVICE_USER" &>/dev/null; then
        info "Creating system user '$SERVICE_USER'..."
        if ! getent group "$SERVICE_USER" &>/dev/null; then
            groupadd --system "$SERVICE_USER"
        fi
        useradd --system --shell /usr/sbin/nologin --home-dir "$INSTALL_DIR" \
            --gid "$SERVICE_USER" "$SERVICE_USER"
    fi

    # Directories
    info "Creating directories..."
    mkdir -p "$INSTALL_DIR" "$CONFIG_DIR" "$LOG_DIR"
    # On a run over an existing installation the two directories already
    # belong to the service account, and nothing in them is followed: what is
    # chowned is the entry itself (-h), a link is not chmod-ed, server.log is
    # not created through one, and a config.toml that is a link stops the run
    # (it is written below and by the steps after).
    refuse_links "$CONFIG_DIR/config.toml"
    mkdir -p "$CONFIG_DIR/assets" "$CONFIG_DIR/tls"
    chown "$SERVICE_USER:$SERVICE_USER" "$LOG_DIR"
    chown "$SERVICE_USER:$SERVICE_USER" "$CONFIG_DIR"
    chown -h "$SERVICE_USER:$SERVICE_USER" "$CONFIG_DIR/assets" "$CONFIG_DIR/tls"
    chmod 750 "$CONFIG_DIR"
    # chmod has no "-h": a link in place of tls/ is left alone
    [[ -L "$CONFIG_DIR/tls" ]] || chmod 750 "$CONFIG_DIR/tls"
    if [[ ! -e "$LOG_DIR/server.log" && ! -L "$LOG_DIR/server.log" ]]; then
        # created with its owner and mode in one step; "touch" followed a link
        install -o "$SERVICE_USER" -g "$SERVICE_USER" -m 0640 /dev/null "$LOG_DIR/server.log"
    else
        chown -h "$SERVICE_USER:$SERVICE_USER" "$LOG_DIR/server.log"
    fi
    secure_log_modes

    # Config - copy BEFORE install_package so a slow/failing pip install
    # does not leave the user without /etc/zabbix-mcp/config.toml.
    if [[ ! -f "$CONFIG_DIR/config.toml" ]]; then
        if [[ ! -f "$SCRIPT_DIR/config.example.toml" ]]; then
            error "Cannot find config.example.toml in $SCRIPT_DIR"
            exit 1
        fi
        info "Copying example config to $CONFIG_DIR/config.toml..."
        cp "$SCRIPT_DIR/config.example.toml" "$CONFIG_DIR/config.toml"
        # Set transport to http for systemd deployment
        if ! sed -i 's/^transport = "stdio"/transport = "http"/' "$CONFIG_DIR/config.toml"; then
            warn "Failed to set transport to http - edit $CONFIG_DIR/config.toml manually."
        fi
        chmod 600 "$CONFIG_DIR/config.toml"
        chown -h "$SERVICE_USER:$SERVICE_USER" "$CONFIG_DIR/config.toml"
    else
        warn "Config already exists at $CONFIG_DIR/config.toml - not overwriting."
    fi

    # Package
    install_package

    # systemd + logrotate
    quiesce_failing_packaged_unit
    install_systemd_unit
    install_logrotate
    warn_packaged_zabbix_mcp_server

    # Verify permissions (catches issues from re-runs or partial earlier installs)
    check_permissions

    # Firewall & SELinux checks
    local active_port active_host
    active_port=$(get_configured_port)
    active_host=$(get_configured_host)
    check_firewall_and_selinux "$active_port"

    # Setup admin portal (generate password, write [admin] section)
    backup_config
    setup_admin
    migrate_legacy_token
    migrate_report_templates
    ensure_state_dir
    validate_config || exit 1

    echo
    ok "=== Installation complete ==="
    echo
    echo "  Next steps:"
    echo "  1. Edit config:      sudo nano $CONFIG_DIR/config.toml"
    if foreign_server_running; then
        # 'start' is a no-op while the packaged server holds the name
        echo "  2. Start service:    sudo systemctl restart $SERVICE_NAME"
        echo "                       (restart, not start: it replaces the MCP server packaged with"
        echo "                       Zabbix 8.0, which is running under this unit name)"
    else
        echo "  2. Start service:    sudo systemctl start $SERVICE_NAME"
    fi
    if (( GUARD_INSTALLED )); then
        echo "  3. Enable on boot:   sudo systemctl enable --now $GUARD_NAME"
        echo "                       (a unit name of its own that starts $SERVICE_NAME; 'systemctl enable"
        echo "                       $SERVICE_NAME' works too, but another package can switch that one off)"
    else
        echo "  3. Enable on boot:   sudo systemctl enable $SERVICE_NAME"
    fi
    echo "  4. Check status:     sudo systemctl status $SERVICE_NAME"
    echo "  5. View logs:        tail -f $LOG_DIR/server.log"
    echo "  6. Health check:     curl http://localhost:$active_port/health"
    echo
    echo "  Endpoints (listening on ${active_host}:${active_port}):"
    if [[ "$active_host" == "0.0.0.0" ]]; then
        local _first=true
        while read -r _ip; do
            [[ -z "$_ip" ]] && continue
            local _mcp_url _admin_url
            _mcp_url=$(_format_url "$_ip" "$active_port")
            _admin_url=$(_format_url "$_ip" 9090)
            if $_first; then
                echo "    MCP endpoint:   ${_mcp_url}/mcp"
                echo "    Admin portal:   ${_admin_url}"
                _first=false
            else
                echo "                    ${_mcp_url}/mcp"
                echo "                    ${_admin_url}"
            fi
        done <<< "$(_get_host_ips)"
    else
        echo "    MCP endpoint:   http://${active_host}:${active_port}/mcp"
        echo "    Admin portal:   http://${active_host}:9090"
    fi
    echo
    echo "  Changelog:    https://github.com/initMAX/zabbix-mcp-server/blob/main/CHANGELOG.md"
    echo "  (new features, security fixes, new config options)"
    echo
    echo "  Feedback:     https://github.com/initMAX/zabbix-mcp-server/issues"
    echo "  Discussions:  https://github.com/initMAX/zabbix-mcp-server/discussions"
    echo "  We appreciate bug reports, feature requests, and community feedback!"
    echo
    echo "  Note: This git repository ($SCRIPT_DIR) is not required"
    echo "  for the server to run — it can be moved or removed."
    echo "  To upgrade later, clone the repo again and run:"
    echo "    sudo ./deploy/install.sh update"
    echo
}

# --------------------------------------------------------------------------- #
# Update existing installation
# --------------------------------------------------------------------------- #
do_update() {
    info "=== Zabbix MCP Server - Update ==="
    echo

    # Before anything is replaced: a later step would stop here with the
    # package, the unit and the logrotate rule already new.
    refuse_links "$CONFIG_DIR/config.toml"

    if [[ ! -d "$INSTALL_DIR/venv" ]]; then
        error "No existing installation found at $INSTALL_DIR"
        error "Run without 'update' for a fresh install."
        exit 1
    fi

    if [[ ! -f "$SCRIPT_DIR/pyproject.toml" ]]; then
        error "Cannot find pyproject.toml in $SCRIPT_DIR"
        error "Run this script from the git repository root: sudo ./deploy/install.sh update"
        exit 1
    fi

    # Pull latest code if we're in a git repo (skip on re-exec — already pulled)
    if [[ -d "$SCRIPT_DIR/.git" ]] && [[ -z "${WMCP_REEXEC:-}" ]]; then
        if command -v git &>/dev/null; then
            # Modern git (2.35+) refuses to operate on a repo whose
            # checkout is owned by a different uid than the caller.
            # When `sudo ./deploy/install.sh update` is run on a tree
            # cloned by a non-root user, this aborts the upgrade with
            # "fatal: detected dubious ownership" - reported in #43.
            # Mark the path safe for root before any other git call.
            git config --global --add safe.directory "$SCRIPT_DIR" 2>/dev/null || true
            local need_reexec=false
            local pull_output
            if ! git -C "$SCRIPT_DIR" symbolic-ref -q HEAD >/dev/null 2>&1; then
                # A tag or commit was checked out on purpose (git checkout v1.43):
                # install exactly that. The pull below failed on it and the
                # fallback then reset the tree to the newest origin code, so
                # there was no way to go back to a release after a bad update.
                info "Source is at $(git -C "$SCRIPT_DIR" describe --tags --always 2>/dev/null || echo 'a fixed commit') (not on a branch): installing this version, no git pull."
                info "To follow new releases again: cd $SCRIPT_DIR && git checkout main"
            elif pull_output=$(git -C "$SCRIPT_DIR" pull --ff-only 2>&1); then
                if [[ "$pull_output" != *"Already up to date"* ]]; then
                    need_reexec=true
                fi
                ok "Git pull: $pull_output"
            else
                warn "Fast-forward pull failed (diverged history or local changes)."
                local current_branch
                current_branch=$(git -C "$SCRIPT_DIR" rev-parse --abbrev-ref HEAD 2>/dev/null || echo "main")
                # --prune drops remote-tracking refs for branches deleted
                # upstream. Without it a checkout left on a merged-and-
                # deleted release branch keeps resetting to the last
                # cached commit of a dead branch and the operator stays
                # pinned to an old version with no visible error (#60).
                git -C "$SCRIPT_DIR" fetch --prune origin 2>&1 || \
                    warn "git fetch failed — working with cached refs."
                if ! git -C "$SCRIPT_DIR" rev-parse --verify --quiet \
                        "refs/remotes/origin/${current_branch}" >/dev/null; then
                    warn "Branch '${current_branch}' no longer exists on origin (merged and deleted?)."
                    info "Falling back to origin/main."
                    current_branch="main"
                fi
                info "Trying: reset to origin/${current_branch}..."
                if git -C "$SCRIPT_DIR" checkout "${current_branch}" 2>&1 && \
                   git -C "$SCRIPT_DIR" reset --hard "origin/${current_branch}" 2>&1; then
                    ok "Repository synced to latest origin/${current_branch}."
                    need_reexec=true
                else
                    warn "Git sync failed — continuing with current local version."
                    warn "To fix manually: cd $SCRIPT_DIR && git fetch --prune origin && git checkout main && git reset --hard origin/main"
                fi
            fi
            # Re-exec with updated script to ensure new code runs new installer
            if $need_reexec && [[ -z "${WMCP_REEXEC:-}" ]]; then
                info "Re-executing installer from updated source..."
                export WMCP_REEXEC=1
                exec "$SCRIPT_DIR/deploy/install.sh" "${ORIGINAL_ARGS[@]}"
            fi
        else
            warn "git is not installed — skipping pull. Using existing source in $SCRIPT_DIR."
        fi
    fi

    # Show current version
    local old_version
    old_version=$("$INSTALL_DIR/venv/bin/zabbix-mcp-server" --version 2>&1 || echo "unknown")
    info "Current version: $old_version"

    # Find suitable Python (in case venv needs recreation)
    find_python

    # Update package
    install_package

    # Config is NOT overwritten — notify about new options
    if [[ -f "$CONFIG_DIR/config.toml" ]]; then
        ok "Config preserved at $CONFIG_DIR/config.toml (not overwritten)."
        info "Check config.example.toml for any new parameters added in this version."
    fi

    # Update systemd + logrotate (in case they changed)
    install_systemd_unit
    install_logrotate
    warn_packaged_zabbix_mcp_server

    # Remove obsolete sudoers rule from older installs (no longer used —
    # the admin portal now triggers restart by exiting the process and
    # letting systemd's Restart=always respawn it).
    if [[ -f "/etc/sudoers.d/${SERVICE_NAME}" ]]; then
        rm -f "/etc/sudoers.d/${SERVICE_NAME}"
        info "Removed obsolete sudoers rule (restart now uses self-exit)."
    fi

    # Check and fix file permissions (catches issues from failed earlier installs)
    refuse_links "$CONFIG_DIR/config.toml"
    check_permissions
    # Logs of an installation made before v1.51.1 are readable by everybody
    secure_log_modes
    # A renewal hook written before v1.51.1 acted on every certificate of the host
    refresh_tls_hook

    # Setup admin portal if not yet configured
    backup_config
    setup_admin
    migrate_legacy_token
    migrate_report_templates
    ensure_state_dir
    validate_config || exit 1

    # Restart service if running
    if command -v systemctl &>/dev/null; then
        if systemctl is-active --quiet "$SERVICE_NAME" 2>/dev/null; then
            if foreign_server_running; then
                warn "Replacing the MCP server packaged with Zabbix 8.0, which was running as ${SERVICE_NAME}.service"
            fi
            spin "Restarting $SERVICE_NAME" systemctl restart "$SERVICE_NAME"
            # Health check after restart
            check_health "$(get_configured_port)" "$(get_configured_host)" || health_failed=1
        else
            warn "Service is not running. Start with: sudo systemctl start $SERVICE_NAME"
        fi
    else
        warn "systemctl not found - restart the server manually."
    fi

    if [[ "${health_failed:-0}" == 1 ]]; then
        # It used to say "Update complete" and exit 0 with the service down.
        echo
        error "=== Update installed, but the server does not answer ==="
        error "The new version is in place and the service was restarted; it did not come up."
        error "Logs:  journalctl -u $SERVICE_NAME -n 50   and   tail -n 50 $LOG_DIR/server.log"
        error "Your config.toml is unchanged apart from the backup made above."
        error "To go back to the release that ran before (${old_version:-see CHANGELOG.md}):"
        error "  cd $SCRIPT_DIR && git checkout v<that version> && sudo ./deploy/install.sh update"
        exit 1
    fi

    echo
    ok "=== Update complete ==="
    echo
    echo "  Changelog:    https://github.com/initMAX/zabbix-mcp-server/blob/main/CHANGELOG.md"
    echo "  (new features, security fixes, new config options)"
    echo
    echo "  Feedback:     https://github.com/initMAX/zabbix-mcp-server/issues"
    echo "  Discussions:  https://github.com/initMAX/zabbix-mcp-server/discussions"
    echo "  We appreciate bug reports, feature requests, and community feedback!"
    echo
}

# --------------------------------------------------------------------------- #
# Uninstall — complete removal
# --------------------------------------------------------------------------- #
do_uninstall() {
    info "=== Zabbix MCP Server - Uninstall ==="
    echo

    warn "This will permanently remove:"
    echo "  - Systemd service:  ${SERVICE_NAME}.service"
    echo "  - Install dir:      $INSTALL_DIR (virtualenv, binaries)"
    echo "  - Config dir:       $CONFIG_DIR (config.toml)"
    echo "  - Log dir:          $LOG_DIR (server.log and rotated logs)"
    echo "  - Reports:          $STATE_DIR/reports (generated PDF reports)"
    if [[ -f "$LETSENCRYPT_DIR/renewal-hooks/deploy/zabbix-mcp-server.sh" ]]; then
        echo "  - Certbot hook:     $LETSENCRYPT_DIR/renewal-hooks/deploy/zabbix-mcp-server.sh"
        echo "                      (the certificates stay; their private keys become root-only again)"
    fi
    echo "  - Logrotate config: $LOGROTATE_FILE"
    echo "  - Sudoers rule:     /etc/sudoers.d/${SERVICE_NAME}"
    echo "  - System user:      $SERVICE_USER"
    echo

    local answer
    if [[ -t 0 ]]; then
        read -rp "$(echo -e '\e[1;31m>>>\e[0m') Are you sure? Type 'yes' to confirm: " answer
    else
        read -r answer
    fi

    if [[ "$answer" != "yes" ]]; then
        info "Uninstall cancelled."
        exit 0
    fi

    echo

    # Stop and disable service
    if command -v systemctl &>/dev/null; then
        if systemctl is-active --quiet "$SERVICE_NAME" 2>/dev/null; then
            spin "Stopping $SERVICE_NAME" systemctl stop "$SERVICE_NAME"
        fi
        if systemctl is-enabled --quiet "$SERVICE_NAME" 2>/dev/null; then
            spin "Disabling $SERVICE_NAME" systemctl disable "$SERVICE_NAME"
        fi
    fi

    # Remove the unit the server is enabled through, then the server's own
    remove_guard_unit
    if [[ -f "/etc/systemd/system/${SERVICE_NAME}.service" ]]; then
        rm -f "/etc/systemd/system/${SERVICE_NAME}.service"
        ok "Removed systemd unit"
        if command -v systemctl &>/dev/null; then
            systemctl daemon-reload &>/dev/null || true
        fi
    fi

    # The name is shared with the MCP server packaged with Zabbix 8.0: what was
    # stopped and disabled above by name is, from here on, that package's unit.
    local packaged_unit=""
    packaged_unit="$(packaged_unit_path)" || true
    if [[ -n "$packaged_unit" ]]; then
        warn "The unit name ${SERVICE_NAME}.service now means $packaged_unit again"
        warn "(the MCP server packaged with Zabbix 8.0; its files were not touched). The name was"
        warn "stopped and disabled above; if that server should run:"
        warn "  sudo systemctl enable --now ${SERVICE_NAME}"
    fi

    # Remove logrotate config (and the pre-1.42 file name, if it is ours)
    if [[ -f "$LOGROTATE_FILE" ]]; then
        rm -f "$LOGROTATE_FILE"
        ok "Removed logrotate config"
    fi
    remove_legacy_logrotate || true

    # Remove sudoers rule
    if [[ -f "/etc/sudoers.d/${SERVICE_NAME}" ]]; then
        rm -f "/etc/sudoers.d/${SERVICE_NAME}"
        ok "Removed sudoers rule"
    fi

    # Remove /usr/local/bin symlink the install added.
    if [[ -L /usr/local/bin/zabbix-mcp-server ]]; then
        rm -f /usr/local/bin/zabbix-mcp-server
        ok "Removed /usr/local/bin/zabbix-mcp-server"
    fi

    # Remove install directory (venv, binaries)
    if [[ -d "$INSTALL_DIR" ]]; then
        rm -rf "$INSTALL_DIR"
        ok "Removed $INSTALL_DIR"
    fi

    # Remove config directory
    if [[ -d "$CONFIG_DIR" ]]; then
        rm -rf "$CONFIG_DIR"
        ok "Removed $CONFIG_DIR"
    fi

    # Remove log directory
    if [[ -d "$LOG_DIR" ]]; then
        rm -rf "$LOG_DIR"
        ok "Removed $LOG_DIR"
    fi

    # Remove what lives outside the three directories: the reports, and what
    # request-tls set up (before the user and its group go)
    remove_report_dir
    remove_tls_grants

    # Remove system user
    if id "$SERVICE_USER" &>/dev/null; then
        if userdel "$SERVICE_USER" 2>/dev/null; then
            ok "Removed system user '$SERVICE_USER'"
        else
            warn "Could not remove user '$SERVICE_USER' — remove manually: userdel $SERVICE_USER"
        fi
    fi

    echo
    ok "=== Uninstall complete ==="
    echo
    echo "  Note: The git repository ($SCRIPT_DIR) was NOT removed."
    echo "  You can safely delete it manually if no longer needed."
    echo
}

# --------------------------------------------------------------------------- #
# Admin portal setup — generate password, write [admin] section
# --------------------------------------------------------------------------- #
_generate_password() {
    # Generate a random 16-char password using Python (always available after install)
    "$INSTALL_DIR/venv/bin/python" -I -c "
import secrets, string
alphabet = string.ascii_letters + string.digits
print(''.join(secrets.choice(alphabet) for _ in range(16)))
"
}

_hash_password() {
    local password="$1"
    # Pass password via stdin to avoid shell/Python injection via special characters
    printf '%s' "$password" | "$INSTALL_DIR/venv/bin/python" -I -c "
import hashlib, os, sys
password = sys.stdin.read()
salt = os.urandom(16)
derived = hashlib.scrypt(password.encode(), salt=salt, n=16384, r=8, p=1, dklen=32)
print(f'scrypt:16384:8:1\${salt.hex()}\${derived.hex()}')
"
}

setup_admin() {
    # Check if [admin] section already exists in config
    local config_file="$CONFIG_DIR/config.toml"
    if [[ ! -f "$config_file" ]]; then
        return
    fi

    if grep -q '^\[admin\]' "$config_file" 2>/dev/null; then
        # [admin] section exists — check if users are configured
        if grep -q '^\[admin\.users\.' "$config_file" 2>/dev/null; then
            ok "Admin portal already configured"
            return
        fi
    fi

    info "Setting up admin portal..."

    # Generate admin password
    local admin_password
    admin_password=$(_generate_password)
    local password_hash
    password_hash=$(_hash_password "$admin_password")

    # Add admin user to config.toml using tomlkit (safe for $-containing hashes, no duplicates)
    # The hash goes in on standard input like the password before it: an
    # argument is readable by every account in the process list, and a hash
    # of a password somebody chose can be guessed at offline.
    printf '%s' "$password_hash" | "$INSTALL_DIR/venv/bin/python" -I -c "
import sys

config_file = sys.argv[1]
password_hash = sys.stdin.read()

try:
    import tomlkit
    with open(config_file, 'r', encoding='utf-8') as f:
        doc = tomlkit.load(f)

    # Ensure [admin] section exists
    if 'admin' not in doc:
        doc.add(tomlkit.comment('Admin Portal (auto-generated by installer)'))
        admin = tomlkit.table()
        admin.add('enabled', True)
        admin.add('port', 9090)
        doc.add('admin', admin)

    admin = doc['admin']

    # Ensure [admin.users] super-table exists
    if 'users' not in admin:
        admin.add('users', tomlkit.table(is_super_table=True))

    # Create or overwrite [admin.users.admin]
    user_table = tomlkit.table()
    user_table.add('password_hash', password_hash)
    user_table.add('role', 'admin')
    admin['users']['admin'] = user_table

    with open(config_file, 'w', encoding='utf-8') as f:
        f.write(tomlkit.dumps(doc))

except ImportError:
    # Fallback without tomlkit — simple append (only if no admin user exists)
    with open(config_file, 'r') as f:
        content = f.read()
    if '[admin.users.admin]' not in content:
        block = ''
        if '[admin]' not in content:
            block += '\n[admin]\nenabled = true\nport = 9090\n'
        block += '\n[admin.users.admin]\npassword_hash = \"' + password_hash + '\"\nrole = \"admin\"\n'
        with open(config_file, 'a') as f:
            f.write(block)
    else:
        print('Warning: [admin.users.admin] already exists, skipping (install tomlkit for safe update)')
" "$config_file"

    chown -h "$SERVICE_USER:$SERVICE_USER" "$config_file"

    # Match the URL list to the actual bind host. With the default
    # `host = 127.0.0.1` the server is loopback-only and listing the
    # box's public IPs in the banner is misleading - the operator
    # would type http://<public-ip>:9090 in the browser and get
    # connection refused. Reported 2026-04-27 from a fresh install on
    # a public VPS where the credentials banner showed the public IP
    # while the server was bound to 127.0.0.1.
    local lines=()
    local bind_host
    bind_host=$(get_configured_host)
    if [[ "$bind_host" == "0.0.0.0" || "$bind_host" == "::" ]]; then
        # Listening on all interfaces - list every detected IP so the
        # operator can pick the one their browser can reach.
        local first_ip=true
        while IFS= read -r ip; do
            [[ -z "$ip" ]] && continue
            local url
            url=$(_format_url "$ip" 9090)
            if $first_ip; then
                lines+=("  URL:      $url")
                first_ip=false
            else
                lines+=("            $url")
            fi
        done <<< "$(_get_host_ips)"
        if $first_ip; then
            lines+=("  URL:      http://127.0.0.1:9090")
        fi
    else
        # Bound to a specific interface (default 127.0.0.1). Show
        # exactly that, plus a hint how to expose externally if
        # that's what the operator actually wants.
        lines+=("  URL:      $(_format_url "$bind_host" 9090)")
        if [[ "$bind_host" == "127.0.0.1" || "$bind_host" == "::1" ]]; then
            lines+=("            (loopback only - to expose externally:")
            lines+=("             set [server].host = \"0.0.0.0\" in $CONFIG_DIR/config.toml")
            lines+=("             and configure [server].public_url for OAuth discovery,")
            lines+=("             then run: sudo systemctl restart $SERVICE_NAME)")
        fi
    fi
    lines+=(
        "  Username: admin"
        "  Password: $admin_password"
        ""
        "  Save this password — it will not be shown again."
        "  Forgot it? Run: sudo $0 set-admin-password"
    )
    local title="Admin Portal Credentials"
    # Find widest line
    local max_w=${#title}
    for line in "${lines[@]}"; do
        (( ${#line} > max_w )) && max_w=${#line}
    done
    local w=$((max_w + 4))  # padding
    local bar
    bar=$(printf '═%.0s' $(seq 1 $w))
    local title_pad=$(( (w - ${#title}) / 2 ))
    local title_line
    title_line=$(printf '%*s%s%*s' $title_pad '' "$title" $((w - title_pad - ${#title})) '')

    # Only the frame is a format. A line holds [server].host of config.toml
    # (and the password): with "echo -e" a backslash sequence in it became an
    # escape sequence on root's terminal.
    echo
    printf '  \e[1;32m╔%s╗\e[0m\n' "$bar"
    printf '  \e[1;32m║\e[0m%s\e[1;32m║\e[0m\n' "$title_line"
    printf '  \e[1;32m╠%s╣\e[0m\n' "$bar"
    for line in "${lines[@]}"; do
        local pad=$((w - ${#line}))
        printf '  \e[1;32m║\e[0m%s%*s\e[1;32m║\e[0m\n' "$line" "$pad" ''
    done
    printf '  \e[1;32m╚%s╝\e[0m\n' "$bar"
    echo
}

validate_config() {
    # Full config validation — TOML syntax + semantic checks (port, transport, URLs, etc.)
    local config_file="$CONFIG_DIR/config.toml"
    if [[ ! -f "$config_file" ]]; then
        return
    fi
    local result
    local exit_code=0
    result=$("$INSTALL_DIR/venv/bin/python" -I -c "
import sys
config_path = sys.argv[1]

# Step 1: Full validation via the same loader the server uses.
# load_config does its own TOML parsing (tomllib on 3.11+, tomli on 3.10),
# so this single call covers both syntax AND semantic validation. If the
# venv is broken (e.g. ImportError on tomli/tomllib because system Python
# was upgraded under the venv), the message tells the user exactly what
# is missing - and check_venv_health in install_package should have
# already fixed that case before we got here.
try:
    from zabbix_mcp.config import load_config
    load_config(config_path)
except ImportError as e:
    print(f'venv broken: {e} - rerun the installer to recreate the venv')
    sys.exit(1)
except Exception as e:
    msg = str(e)
    err_type = type(e).__name__
    if 'Environment variable' in msg and 'is not set' in msg:
        # \${VAR} in config.toml is resolved in the environment of the
        # service, which this (root, sudo) shell does not have. Stopping
        # here left an update half done: new files, old process.
        print('Warning: ' + msg + ' - not checked here: the variable belongs to the environment of the service')
        sys.exit(0)
    if 'TOML' in err_type or 'Toml' in err_type or 'toml' in msg.lower():
        print(f'TOML syntax error: {msg}')
    else:
        print(msg)
    sys.exit(1)

# Step 2: Re-parse the raw TOML for admin section sanity warnings.
# This is best-effort: if no parser is available we skip the warnings,
# because load_config already proved the config is valid.
raw = None
try:
    try:
        import tomllib
        with open(config_path, 'rb') as f:
            raw = tomllib.load(f)
    except ModuleNotFoundError:
        try:
            import tomli
            with open(config_path, 'rb') as f:
                raw = tomli.load(f)
        except ModuleNotFoundError:
            import tomlkit
            with open(config_path, 'r', encoding='utf-8') as f:
                raw = tomlkit.parse(f.read())
except Exception:
    pass  # Skip warnings; primary validation already passed

if raw is not None:
    admin = raw.get('admin', {})
    if admin.get('enabled'):
        users = admin.get('users', {})
        if not users:
            print('Warning: [admin] is enabled but no admin users configured - portal will be inaccessible')
            sys.exit(0)
        for username, user in users.items():
            if 'password_hash' not in user:
                print(f'Warning: admin user \"{username}\" has no password_hash')

print('OK')
" "$config_file" 2>&1) || exit_code=$?
    # The answer quotes values of config.toml, a file the service account
    # writes: it is text for the operator, not something for root's terminal
    # to act on (an escape sequence rewrote what was printed above). Line
    # breaks and tabs stay.
    result=$(printf '%s' "$result" | LC_ALL=C tr -d '\000-\010\013-\037\177')
    # (|| exit_code: under set -e a failing assignment ended the script right
    # here when the function was called on its own, so "test-config" on an
    # invalid file exited 1 without printing why)
    if [[ $exit_code -eq 0 && "$result" == "OK" ]]; then
        ok "Config validation passed"
    elif [[ $exit_code -eq 0 ]]; then
        # Warnings only
        warn "$result"
        ok "Config validation passed (with warnings)"
    else
        error "Config validation FAILED:"
        error "  $result"
        error ""
        error "Fix: sudo nano $config_file"
        error "Reference: config.example.toml"
        return 1
    fi
}

backup_config() {
    # Create timestamped backup of config.toml before modifications.
    #
    # The directory belongs to the service account and the name of the backup
    # can be told in advance: a link or a file prepared under that name made
    # root's "cp" write the config over the target of the link, or into a
    # file the account owns. The backup is therefore created by this step and
    # by nothing else (copy_as_new: a hard link to a copy made where only root
    # writes, which follows no link and takes no existing name), for root
    # alone; a name that is taken gets a number. A config.toml that is a link is refused: the steps after this
    # one rewrite the file and hand it to the service account.
    local config_file="$CONFIG_DIR/config.toml"
    refuse_links "$config_file"
    if [[ -f "$config_file" ]]; then
        local stamp backup n
        stamp=$(date +%Y%m%d_%H%M%S)
        for n in "" .1 .2 .3 .4 .5 .6 .7 .8 .9; do
            backup="${config_file}.bak.${stamp}${n}"
            if copy_as_new "$config_file" "$backup"; then
                info "Config backup: $backup"
                return 0
            fi
        done
        error "Could not create a backup of $config_file (tried ${config_file}.bak.${stamp} and nine more names)."
        error "Nothing was changed in config.toml. Check the free space and what is in $CONFIG_DIR, then run again."
        exit 1
    fi
}

migrate_legacy_token() {
    # Migrate auth_token to [tokens.legacy] if it exists and no tokens defined
    local config_file="$CONFIG_DIR/config.toml"
    if [[ ! -f "$config_file" ]]; then
        return
    fi

    # Check if auth_token exists and no [tokens.*] sections
    if grep -qE '^\s*auth_token\s*=' "$config_file" && ! grep -q '^\[tokens\.' "$config_file"; then
        local auth_token
        # Read with a TOML parser: cutting the line with sed took a
        # trailing comment into the token and cut a token with "=" in it,
        # so the hash written below was of another string.
        auth_token=$("$INSTALL_DIR/venv/bin/python" -I -c "
import sys
try:
    import tomllib
except ModuleNotFoundError:
    import tomli as tomllib
with open(sys.argv[1], 'rb') as f:
    value = tomllib.load(f).get('server', {}).get('auth_token', '')
sys.stdout.write(value if isinstance(value, str) else '')
" "$config_file" 2>/dev/null || true)
        if [[ -n "$auth_token" && "$auth_token" != '${'* ]]; then
            info "Migrating legacy auth_token to [tokens.legacy]..."
            # Use tomlkit for safe, idempotent write
            printf '%s' "$auth_token" | "$INSTALL_DIR/venv/bin/python" -I -c "
import sys, hashlib

config_file = sys.argv[1]
token = sys.stdin.read()
token_hash = f'sha256:{hashlib.sha256(token.encode()).hexdigest()}'

try:
    import tomlkit
    with open(config_file, 'r', encoding='utf-8') as f:
        doc = tomlkit.load(f)

    # Skip if [tokens.legacy] already exists
    if 'tokens' in doc and 'legacy' in doc.get('tokens', {}):
        sys.exit(0)

    if 'tokens' not in doc:
        doc.add(tomlkit.comment('MCP Tokens (migrated from auth_token by installer)'))
        doc.add('tokens', tomlkit.table(is_super_table=True))

    legacy = tomlkit.table()
    legacy.add('name', 'Legacy config.toml token')
    legacy.add('token_hash', token_hash)
    legacy.add('scopes', ['*'])
    legacy.add('read_only', False)
    legacy.add('is_legacy', True)
    doc['tokens']['legacy'] = legacy

    with open(config_file, 'w', encoding='utf-8') as f:
        f.write(tomlkit.dumps(doc))

except ImportError:
    # Fallback: simple append (only if not already present)
    with open(config_file, 'r') as f:
        content = f.read()
    if '[tokens.legacy]' in content:
        sys.exit(0)
    with open(config_file, 'a') as f:
        f.write(f'''
[tokens.legacy]
name = \"Legacy config.toml token\"
token_hash = \"{token_hash}\"
scopes = [\"*\"]
read_only = false
is_legacy = true
''')
" "$config_file"
            ok "Legacy auth_token migrated to [tokens.legacy]"
        fi
    fi
}

ensure_state_dir() {
    # What the server keeps over a restart (OAuth and portal sign-ins, report
    # links, tasks, stored charts, the last use of each token, the update
    # check) lives in $CONFIG_DIR/state. The service account cannot create it
    # where $CONFIG_DIR belongs to root (installations made before the
    # installer handed the directory over), and the server then keeps all of
    # it in memory with a warning in the log. Root creates nothing behind a
    # link, and a directory that exists keeps what is in it.
    local state_dir="$CONFIG_DIR/state"
    if [[ -L "$state_dir" ]]; then
        warn "$state_dir is a symbolic link - it is left as it is; the server uses it only if it leads to a directory the service account may write."
        return 0
    fi
    if [[ -e "$state_dir" && ! -d "$state_dir" ]]; then
        warn "$state_dir is not a directory - sign-ins, report links and tasks are lost at every restart until it is one."
        return 0
    fi
    if [[ ! -d "$state_dir" ]]; then
        # with its owner and mode in one step
        install -d -o "$SERVICE_USER" -g "$SERVICE_USER" -m 0750 "$state_dir"
        info "Created $state_dir (what the server keeps over a restart)"
        return 0
    fi
    # the entry itself only: what is inside was written by the service
    chown -h "$SERVICE_USER:$SERVICE_USER" "$state_dir"
    [[ -L "$state_dir" ]] || chmod 750 "$state_dir"
}

migrate_report_templates() {
    # Migrate custom report templates from legacy /var/log/zabbix-mcp/templates
    # to /etc/zabbix-mcp/templates. The old location was an oversight from the
    # beta reporting feature in v1.16 (storing config in a log directory). Files
    # are moved, ownership/permissions reset, and template_file paths in
    # config.toml's [report_templates.*] sections rewritten via tomlkit.
    #
    # Idempotent: safe to re-run. No-op if old dir is missing or already empty.
    local old_dir="/var/log/zabbix-mcp/templates"
    local new_dir="$CONFIG_DIR/templates"
    local config_file="$CONFIG_DIR/config.toml"

    # Root copies into this directory: not through a link (see refuse_links)
    if [[ -L "$new_dir" ]]; then
        warn "$new_dir is a symbolic link - report templates are not migrated or created there by the installer."
        return 0
    fi

    # Always ensure new dir exists with correct ownership (covers fresh installs too)
    if [[ ! -d "$new_dir" ]]; then
        mkdir -p "$new_dir"
        chown -h "$SERVICE_USER:$SERVICE_USER" "$new_dir"
        [[ -L "$new_dir" ]] || chmod 750 "$new_dir"
    fi

    # No legacy directory -> nothing to migrate
    if [[ ! -d "$old_dir" ]]; then
        return 0
    fi

    # Count *.html files in the old dir; bail out if none
    local file_count
    file_count=$(find "$old_dir" -maxdepth 1 -type f -name '*.html' 2>/dev/null | wc -l | tr -d ' ')
    if [[ "$file_count" == "0" ]]; then
        # Empty leftover directory -> remove it silently
        rmdir "$old_dir" 2>/dev/null || true
        return 0
    fi

    info "Migrating report templates: $old_dir -> $new_dir ($file_count file(s))..."

    # Move files. Use cp + rm rather than mv so a partial failure leaves the
    # source intact and the operation can be safely retried.
    local moved=0
    local skipped=0
    while IFS= read -r -d '' src; do
        local base
        base=$(basename "$src")
        local dst="$new_dir/$base"
        if [[ -e "$dst" || -L "$dst" ]]; then
            warn "  $base already exists at $new_dir, leaving source untouched"
            skipped=$((skipped + 1))
            continue
        fi
        # the copy is a new file of root's making, never a link or a file
        # somebody put under this name a moment ago; a source that became a
        # link is not read (copy_as_new)
        if copy_as_new "$src" "$dst"; then
            chown -h "$SERVICE_USER:$SERVICE_USER" "$dst"
            [[ -L "$dst" ]] || chmod 640 "$dst"
            rm -f "$src"
            moved=$((moved + 1))
        else
            warn "  Failed to copy $base, skipping"
            skipped=$((skipped + 1))
        fi
    done < <(find "$old_dir" -maxdepth 1 -type f -name '*.html' -print0 2>/dev/null)

    # Rewrite [report_templates.*].template_file paths in config.toml.
    if [[ -f "$config_file" ]] && [[ -x "$INSTALL_DIR/venv/bin/python" ]]; then
        if "$INSTALL_DIR/venv/bin/python" -I - "$config_file" "$old_dir" "$new_dir" <<'PY'
import sys
config_file, old_dir, new_dir = sys.argv[1], sys.argv[2], sys.argv[3]
try:
    import tomlkit
except ImportError:
    sys.exit(0)  # tomlkit unavailable -> leave config alone
with open(config_file, 'r', encoding='utf-8') as f:
    doc = tomlkit.load(f)
templates = doc.get('report_templates')
if not templates:
    sys.exit(0)
changed = False
for key, tbl in templates.items():
    path = tbl.get('template_file', '')
    if isinstance(path, str) and path.startswith(old_dir + '/'):
        tbl['template_file'] = new_dir + path[len(old_dir):]
        changed = True
if changed:
    with open(config_file, 'w', encoding='utf-8') as f:
        f.write(tomlkit.dumps(doc))
    print('updated')
PY
        then
            ok "  Updated template_file paths in $config_file"
        else
            warn "  Failed to update template paths in config.toml - check [report_templates.*] sections manually"
        fi
    fi

    # Remove the old directory if it's now empty
    if [[ -d "$old_dir" ]]; then
        if rmdir "$old_dir" 2>/dev/null; then
            ok "  Removed empty $old_dir"
        else
            warn "  $old_dir not empty (non-template files remain), left in place"
        fi
    fi

    if [[ $moved -gt 0 ]]; then
        ok "Migrated $moved report template(s) to $new_dir"
    fi
    if [[ $skipped -gt 0 ]]; then
        warn "$skipped template(s) skipped - review manually"
    fi
}

do_generate_token() {
    info "=== Zabbix MCP Server - Generate MCP Token ==="
    echo

    if [[ ! -d "$INSTALL_DIR/venv" ]]; then
        error "No installation found at $INSTALL_DIR"
        exit 1
    fi

    local config_file="$CONFIG_DIR/config.toml"
    local token_name=""

    # Accept name as argument or prompt
    if [[ -n "${1:-}" ]]; then
        token_name="$1"
    elif [[ -t 0 ]]; then
        read -rp "$(echo -e '\e[1;34m>>>\e[0m') Token name (e.g. claude, ci_pipeline): " token_name
    fi

    if [[ -z "$token_name" ]]; then
        error "Token name is required."
        echo "Usage: sudo ./deploy/install.sh generate-token <name>"
        exit 1
    fi

    # Sanitize name for TOML key
    local token_id
    token_id=$(echo "$token_name" | tr '[:upper:]' '[:lower:]' | sed 's/[^a-z0-9_]/_/g' | cut -c1-50)
    if [[ ! "$token_id" =~ ^[a-z] ]]; then
        token_id="t_${token_id}"
    fi

    # Generate token + hash using Python
    local result
    result=$("$INSTALL_DIR/venv/bin/python" -I -c "
import secrets, hashlib
raw = 'zmcp_' + secrets.token_hex(32)
hash_str = 'sha256:' + hashlib.sha256(raw.encode()).hexdigest()
print(raw)
print(hash_str)
")
    local raw_token
    raw_token=$(echo "$result" | head -1)
    local token_hash
    token_hash=$(echo "$result" | tail -1)

    # Write to config.toml if it exists
    if [[ -f "$config_file" ]]; then
        # Check for collision
        if grep -q "^\[tokens\.${token_id}\]" "$config_file" 2>/dev/null; then
            error "Token '${token_id}' already exists in config.toml"
            exit 1
        fi

        "$INSTALL_DIR/venv/bin/python" -I -c "
import json, sys
config_file = sys.argv[1]
token_id = sys.argv[2]
token_hash = sys.argv[3]
# as a TOML basic string: a quote or a backslash typed into the name would
# otherwise make config.toml unparsable (JSON escapes are TOML escapes)
token_name = json.dumps(sys.argv[4], ensure_ascii=False)[1:-1]
from datetime import datetime, timezone
created = datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')

with open(config_file, 'r') as f:
    content = f.read()

content += '''
[tokens.''' + token_id + ''']
name = \"''' + token_name + '''\"
token_hash = \"''' + token_hash + '''\"
scopes = [\"*\"]
read_only = true
created_at = \"''' + created + '''\"
'''

with open(config_file, 'w') as f:
    f.write(content)
" "$config_file" "$token_id" "$token_hash" "$token_name"

        ok "Token written to $config_file as [tokens.${token_id}]"
    fi

    echo
    # Build box with dynamic width
    local _client_hint="\"headers\": {\"Authorization\": \"Bearer <TOKEN>\"}"
    local lines=(
        ""
        "  Name:   $token_name"
        ""
        "  TOKEN (use in MCP client — copy this!):"
        "    $raw_token"
        ""
        "  HASH (saved to config.toml — do not share):"
        "    $token_hash"
        ""
        "  Save the TOKEN now — it will NOT be shown again!"
        ""
        "  MCP client config:"
        "    $_client_hint"
    )
    local title="MCP Token Generated"
    local max_w=${#title}
    for line in "${lines[@]}"; do
        (( ${#line} > max_w )) && max_w=${#line}
    done
    local w=$((max_w + 4))
    local bar
    bar=$(printf '═%.0s' $(seq 1 $w))
    local title_pad=$(( (w - ${#title}) / 2 ))
    local title_line
    title_line=$(printf '%*s%s%*s' $title_pad '' "$title" $((w - title_pad - ${#title})) '')

    echo -e "  \e[1;32m╔${bar}╗\e[0m"
    echo -e "  \e[1;32m║\e[0m${title_line}\e[1;32m║\e[0m"
    echo -e "  \e[1;32m╠${bar}╣\e[0m"
    for line in "${lines[@]}"; do
        local pad=$((w - ${#line}))
        # Colorize specific lines
        if [[ "$line" == *"TOKEN"*"copy"* ]]; then
            echo -e "  \e[1;32m║\e[0m  \e[1;33m▸ ${line:2}\e[0m$(printf '%*s' $((pad - 2)) '')\e[1;32m║\e[0m"
        elif [[ "$line" == "    $raw_token" ]]; then
            echo -e "  \e[1;32m║\e[0m    \e[1;97m${raw_token}\e[0m$(printf '%*s' $((pad - 4)) '')\e[1;32m║\e[0m"
        elif [[ "$line" == *"HASH"*"config.toml"* ]]; then
            echo -e "  \e[1;32m║\e[0m  \e[0;36m▸ ${line:2}\e[0m$(printf '%*s' $((pad - 2)) '')\e[1;32m║\e[0m"
        elif [[ "$line" == "    $token_hash" ]]; then
            echo -e "  \e[1;32m║\e[0m    \e[0;90m${token_hash}\e[0m$(printf '%*s' $((pad - 4)) '')\e[1;32m║\e[0m"
        elif [[ "$line" == *"Save the TOKEN"* ]]; then
            echo -e "  \e[1;32m║\e[0m  \e[1;31m⚠  ${line:2}\e[0m$(printf '%*s' $((pad - 3)) '')\e[1;32m║\e[0m"
        else
            echo -e "  \e[1;32m║\e[0m${line}$(printf '%*s' $pad '')\e[1;32m║\e[0m"
        fi
    done
    echo -e "  \e[1;32m╚${bar}╝\e[0m"
    echo

    if command -v systemctl &>/dev/null && systemctl is-active --quiet "$SERVICE_NAME" 2>/dev/null; then
        # v1.45+: the running server takes the token over, clients stay connected
        info "Applying the token to the running server..."
        local rc=0
        signal_reload || rc=$?
        if [[ $rc -eq 1 ]]; then
            warn "Restart the service to apply: sudo systemctl restart $SERVICE_NAME"
        fi
    fi
}

do_set_admin_password() {
    info "=== Zabbix MCP Server - Set Admin Password ==="
    echo

    if [[ ! -d "$INSTALL_DIR/venv" ]]; then
        error "No installation found at $INSTALL_DIR"
        exit 1
    fi

    local config_file="$CONFIG_DIR/config.toml"
    if [[ ! -f "$config_file" ]]; then
        error "Config file not found at $config_file"
        exit 1
    fi

    local password
    if [[ -t 0 ]]; then
        read -rsp "Enter new admin password (min 10 chars, must include uppercase + digit): " password
        echo
        if [[ ${#password} -lt 10 ]]; then
            error "Password must be at least 10 characters."
            exit 1
        fi
        if ! [[ "$password" =~ [A-Z] ]]; then
            error "Password must contain at least one uppercase letter."
            exit 1
        fi
        if ! [[ "$password" =~ [0-9] ]]; then
            error "Password must contain at least one digit."
            exit 1
        fi
        local confirm
        read -rsp "Confirm password: " confirm
        echo
        if [[ "$password" != "$confirm" ]]; then
            error "Passwords do not match."
            exit 1
        fi
    else
        read -r password
        if [[ ${#password} -lt 10 ]]; then
            error "Password must be at least 10 characters."
            exit 1
        fi
    fi

    local password_hash
    password_hash=$(_hash_password "$password")

    # Update or create [admin.users.admin] in config using tomlkit (safe, no duplicates)
    # on standard input, not as an argument (see setup_admin)
    printf '%s' "$password_hash" | "$INSTALL_DIR/venv/bin/python" -I -c "
import sys
config_file = sys.argv[1]
password_hash = sys.stdin.read()

try:
    import tomlkit
    with open(config_file, 'r', encoding='utf-8') as f:
        doc = tomlkit.load(f)

    if 'admin' not in doc:
        admin = tomlkit.table()
        admin.add('enabled', True)
        admin.add('port', 9090)
        doc.add('admin', admin)

    admin = doc['admin']
    if 'users' not in admin:
        admin.add('users', tomlkit.table(is_super_table=True))

    if 'admin' not in admin['users']:
        admin['users'].add('admin', tomlkit.table())

    admin['users']['admin']['password_hash'] = password_hash
    admin['users']['admin']['role'] = 'admin'

    with open(config_file, 'w', encoding='utf-8') as f:
        f.write(tomlkit.dumps(doc))
except ImportError:
    import re
    with open(config_file, 'r') as f:
        content = f.read()
    if '[admin.users.admin]' in content:
        content = re.sub(
            r'(\[admin\.users\.admin\][^\[]*?)password_hash\s*=\s*\"[^\"]*\"',
            r'\1password_hash = \"' + password_hash + '\"',
            content, count=1, flags=re.DOTALL)
    else:
        if '[admin]' not in content:
            content += '\n[admin]\nenabled = true\nport = 9090\n'
        content += '\n[admin.users.admin]\npassword_hash = \"' + password_hash + '\"\nrole = \"admin\"\n'
    with open(config_file, 'w') as f:
        f.write(content)
" "$config_file"

    ok "Admin password updated successfully."
    info "Restart the server to apply: sudo systemctl restart $SERVICE_NAME"
}

# The certbot deploy hook of this server, for the certificate of one hostname.
#
# certbot runs every hook in renewal-hooks/deploy for every certificate of
# the host that was renewed, with RENEWED_LINEAGE set to the directory of
# that certificate. The hook used to take whatever lineage it was given: at
# the next renewal the private key of every other certificate of the host
# (the Zabbix frontend, a mail server) became readable by the service group,
# and with it by anybody who can make the server read a file. Now the
# lineage request-tls was run for is written into the hook, and a renewal of
# any other certificate ends the hook before it touches anything.
#
# $1 is a hostname that passed the check of do_request_tls (letters, digits,
# dots, hyphens): it is written into a script that root runs.
write_tls_hook() {
    local hostname="$1"
    if [[ ! "$hostname" =~ ^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?$ ]]; then
        error "Not a hostname: the renewal hook was not written."
        return 1
    fi
    local hook_dir="$LETSENCRYPT_DIR/renewal-hooks/deploy"
    mkdir -p "$hook_dir"
    local hook_path="$hook_dir/zabbix-mcp-server.sh"
    cat > "$hook_path" <<HOOK
#!/usr/bin/env bash
# Reload zabbix-mcp-server after a successful Let's Encrypt renewal.
# Auto-installed by zabbix-mcp-server install.sh request-tls.
#
# certbot runs this hook for every certificate of the host that is renewed
# and names it in RENEWED_LINEAGE. The hook is for one certificate, the one
# request-tls was run for: the renewal of any other certificate is none of
# its business, and it ends before it changes a file or restarts anything.
set -e
ZMCP_LINEAGE="$LETSENCRYPT_DIR/live/$hostname"
ZMCP_ARCHIVE="$LETSENCRYPT_DIR/archive/$hostname"
lineage="\${RENEWED_LINEAGE:-}"
lineage="\${lineage%/}"
if [[ -n "\$lineage" && "\$lineage" != "\$ZMCP_LINEAGE" ]]; then
    exit 0
fi
if [[ -n "\$lineage" && -d "\$ZMCP_ARCHIVE" ]]; then
    # certbot resets privkey to 0600 root:root on every renewal,
    # so we re-grant read to \$SERVICE_USER here. Without this the
    # service would crash on the next boot with PermissionError.
    # 0440 = read-only for both root and service user; root keeps
    # full access via CAP_DAC_OVERRIDE; certbot only ever writes
    # NEW privkeyN.pem files, so the read-only mode is safe.
    chgrp "$SERVICE_USER" "\$ZMCP_ARCHIVE"/privkey*.pem 2>/dev/null || true
    chmod 0440 "\$ZMCP_ARCHIVE"/privkey*.pem 2>/dev/null || true
fi
# Re-apply the 0710 root:\$SERVICE_USER directory mode in case certbot
# reset it. Group has --x (traversal only) - the service user can open
# /etc/letsencrypt/live/<host>/<file> by full path but cannot 'ls' the
# directory, so even an MCP RCE cannot enumerate which domains live
# on the host.
chgrp "$SERVICE_USER" "$LETSENCRYPT_DIR/live" "$LETSENCRYPT_DIR/archive" 2>/dev/null || true
chmod 0710 "$LETSENCRYPT_DIR/live" "$LETSENCRYPT_DIR/archive" 2>/dev/null || true
systemctl reload-or-restart "$SERVICE_NAME" 2>/dev/null || systemctl restart "$SERVICE_NAME"
HOOK
    chmod 755 "$hook_path"
}

# On update: a hook written by request-tls of an earlier version (it acted on
# every renewed certificate) is written again for the one certificate this
# server uses. Which one that is, is read from the link request-tls left in
# $CONFIG_DIR/tls. Private keys of other certificates the old hook already
# handed to the service group are named, not changed: the operator may have
# pointed [server].tls_key_file at one of them by hand.
refresh_tls_hook() {
    local hook="$LETSENCRYPT_DIR/renewal-hooks/deploy/zabbix-mcp-server.sh"
    if [[ ! -f "$hook" || -L "$hook" ]] || ! grep -q 'install.sh request-tls' "$hook" 2>/dev/null; then
        return 0
    fi
    if grep -q '^ZMCP_LINEAGE=' "$hook" 2>/dev/null; then
        return 0    # already for one certificate
    fi
    local link="$CONFIG_DIR/tls/privkey.pem" target="" hostname=""
    local pattern="^$LETSENCRYPT_DIR/live/([A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?)/privkey\\.pem\$"
    if [[ -L "$link" ]]; then
        target=$(readlink "$link" 2>/dev/null || true)
        if [[ "$target" =~ $pattern ]]; then
            hostname="${BASH_REMATCH[1]}"
        fi
    fi
    if [[ -z "$hostname" ]] || ! write_tls_hook "$hostname"; then
        warn "The certbot renewal hook $hook was written by an earlier version: at a renewal it makes the"
        warn "private key of EVERY certificate of this host readable by the group $SERVICE_USER. The certificate"
        warn "this server uses could not be told from $link, so the hook was left as it is."
        warn "Run again:  sudo $0 request-tls --hostname <the name of this server>"
        return 0
    fi
    ok "Certbot renewal hook rewritten: it now acts on the certificate of $hostname only ($hook)"
    local key others=()
    while IFS= read -r -d '' key; do
        [[ "$key" == "$LETSENCRYPT_DIR/archive/$hostname/"* ]] || others+=("$key")
    done < <(find "$LETSENCRYPT_DIR/archive" -mindepth 2 -maxdepth 2 -type f -name 'privkey*.pem' -group "$SERVICE_USER" -print0 2>/dev/null)
    if (( ${#others[@]} > 0 )); then
        warn "The old hook made these private keys of OTHER certificates readable by the group $SERVICE_USER:"
        for key in "${others[@]}"; do
            warn "  $key"
        done
        warn "Unless [server].tls_key_file of this server points at one of them, put certbot's modes back:"
        warn "  sudo chgrp root <file> && sudo chmod 0600 <file>"
    fi
    return 0
}

# --------------------------------------------------------------------------- #
# Request a Let's Encrypt cert via certbot, wire it into config.toml,
# install a deploy-hook so renewal automatically restarts the MCP server.
# --------------------------------------------------------------------------- #
do_request_tls() {
    # before certbot is asked for anything: these are refused further down as well
    refuse_links "$CONFIG_DIR/tls" "$CONFIG_DIR/config.toml"
    local hostname=""
    local email=""
    local mode="auto"  # auto | standalone | webroot
    local webroot=""
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --hostname=*) hostname="${1#*=}"; shift ;;
            --hostname)   hostname="$2"; shift 2 ;;
            --email=*)    email="${1#*=}"; shift ;;
            --email)      email="$2"; shift 2 ;;
            --standalone) mode="standalone"; shift ;;
            --webroot=*)  mode="webroot"; webroot="${1#*=}"; shift ;;
            --webroot)    mode="webroot"; webroot="$2"; shift 2 ;;
            *) shift ;;
        esac
    done

    info "=== Zabbix MCP Server - Let's Encrypt cert request ==="
    echo

    if [[ -z "$hostname" ]]; then
        error "Missing --hostname. Example:"
        error "  sudo ./deploy/install.sh request-tls --hostname mcp.example.com --email you@example.com"
        exit 1
    fi

    # Sanity check the hostname looks fully qualified.
    if [[ "$hostname" != *.* ]] || [[ "$hostname" =~ ^[0-9.]+$ ]]; then
        error "--hostname must be a fully-qualified domain that resolves to this host."
        error "  Got: '$hostname' (looks like an IP or unqualified name; Let's Encrypt will reject it)"
        exit 1
    fi

    # Letters, digits, dots and hyphens only: the name becomes part of paths
    # and is written into the renewal hook, a script root runs.
    if [[ ! "$hostname" =~ ^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?$ ]] || (( ${#hostname} > 253 )); then
        error "--hostname may hold letters, digits, dots and hyphens only (one name, no wildcard)."
        exit 1
    fi

    # Check that certbot is installed; offer to install on the spot.
    if ! command -v certbot &>/dev/null; then
        info "certbot not found. Installing..."
        if [[ -f /etc/redhat-release ]]; then
            spin "Installing certbot (dnf)" bash -c "dnf install -y epel-release && dnf install -y certbot" \
                || { error "Failed to install certbot via dnf. Install manually and re-run."; exit 1; }
        elif [[ -f /etc/debian_version ]]; then
            spin "Refreshing apt indexes" bash -c "apt-get update -qq" || true
            spin "Installing certbot (apt)" bash -c "apt-get install -y certbot" \
                || { error "Failed to install certbot via apt. Install manually and re-run."; exit 1; }
        else
            error "Unsupported OS. Install certbot manually (https://certbot.eff.org) and re-run."
            exit 1
        fi
    fi

    # Auto-detect mode if not explicitly chosen.
    if [[ "$mode" == "auto" ]]; then
        # Heuristic: if anything is bound to :80 already, prefer webroot
        # over standalone (avoids certbot needing to take over the port).
        if ss -ltn 2>/dev/null | awk '{print $4}' | grep -qE ':80$'; then
            mode="webroot"
            # Common webroot - operators can override with --webroot=PATH.
            if [[ -d /usr/share/zabbix/ui ]]; then
                webroot="${webroot:-/usr/share/zabbix/ui}"
            elif [[ -d /var/www/html ]]; then
                webroot="${webroot:-/var/www/html}"
            else
                webroot="${webroot:-/var/www/letsencrypt}"
                mkdir -p "$webroot"
            fi
            info "Detected another service on :80 - using certbot webroot mode (--webroot $webroot)"
        else
            mode="standalone"
            info "Port :80 is free - using certbot standalone mode"
        fi
    fi

    # Compose certbot args.
    local certbot_args=(certonly --non-interactive --agree-tos --no-eff-email --keep-until-expiring)
    if [[ -n "$email" ]]; then
        certbot_args+=(--email "$email")
    else
        certbot_args+=(--register-unsafely-without-email)
        info "No --email supplied - skipping registration email. Let's Encrypt won't be able to email you about renewal failures, but renewal still works automatically."
    fi
    certbot_args+=(--domains "$hostname")
    case "$mode" in
        standalone) certbot_args+=(--standalone) ;;
        webroot)    certbot_args+=(--webroot --webroot-path "$webroot") ;;
    esac

    info "Running: certbot ${certbot_args[*]}"
    if ! certbot "${certbot_args[@]}"; then
        error "certbot failed. Common causes:"
        error "  - hostname does not resolve to this host's public IP (DNS not propagated yet)"
        error "  - port 80 / 443 is not reachable from the public Internet"
        error "  - rate-limited by Let's Encrypt (5 certs per registered domain per week)"
        exit 1
    fi
    ok "Certificate issued for $hostname"

    # Symlink the cert + key into our TLS dir so an operator who later
    # rotates the certbot install does not have to chase the new path.
    local fullchain="/etc/letsencrypt/live/$hostname/fullchain.pem"
    local privkey="/etc/letsencrypt/live/$hostname/privkey.pem"
    if [[ ! -f "$fullchain" ]] || [[ ! -f "$privkey" ]]; then
        error "certbot reported success but the expected files are missing: $fullchain"
        exit 1
    fi
    refuse_links "$CONFIG_DIR/tls" "$CONFIG_DIR/config.toml"
    mkdir -p "$CONFIG_DIR/tls"
    ln -sfn "$fullchain" "$CONFIG_DIR/tls/fullchain.pem"
    ln -sfn "$privkey"   "$CONFIG_DIR/tls/privkey.pem"
    chown -h "$SERVICE_USER:$SERVICE_USER" "$CONFIG_DIR/tls/fullchain.pem" "$CONFIG_DIR/tls/privkey.pem" 2>/dev/null || true
    ok "Symlinks: $CONFIG_DIR/tls/{fullchain,privkey}.pem -> /etc/letsencrypt/live/$hostname/"

    # Permissions: certbot defaults to root:root 0600 on privkey.pem
    # which the unprivileged $SERVICE_USER cannot read - the service
    # crashes on boot with PermissionError on ctx.load_cert_chain().
    # Minimum-privilege fix:
    #   - privkey -> 0440 root:$SERVICE_USER. Read-only for both
    #     (root keeps full access via CAP_DAC_OVERRIDE; certbot writes
    #     a new privkeyN.pem on each renewal, never modifies existing).
    #   - live/ + archive/ dirs -> 0710 root:$SERVICE_USER. Group has
    #     ONLY traversal (--x) so $SERVICE_USER can open the specific
    #     /etc/letsencrypt/live/<host>/privkey.pem path it knows but
    #     cannot 'ls' the directory - no certificate-subject enumeration
    #     even for the service user, defense-in-depth against an MCP
    #     RCE wanting to scan which domains are hosted on the box.
    chgrp "$SERVICE_USER" /etc/letsencrypt/live /etc/letsencrypt/archive 2>/dev/null || true
    chmod 0710 /etc/letsencrypt/live /etc/letsencrypt/archive 2>/dev/null || true
    if [[ -d "/etc/letsencrypt/archive/$hostname" ]]; then
        chgrp "$SERVICE_USER" /etc/letsencrypt/archive/"$hostname"/privkey*.pem 2>/dev/null || true
        chmod 0440 /etc/letsencrypt/archive/"$hostname"/privkey*.pem 2>/dev/null || true
        ok "Permissions: privkey 0440 root:$SERVICE_USER, live/+archive/ at 0710 (group traversal-only, no listing)"
    fi

    # Wire the symlinks into config.toml. Idempotent: existing keys are
    # rewritten in place; missing keys are inserted under [server].
    if [[ ! -f "$CONFIG_DIR/config.toml" ]]; then
        warn "$CONFIG_DIR/config.toml does not exist - skipping config update."
    else
        # The venv's Python (a RHEL 8 box may have no "python3" at all), and
        # a copy to go back to: with TLS on, the loader refuses an http://
        # public_url, and the restart below then left the service down.
        local tls_python="python3"
        [[ -x "$INSTALL_DIR/venv/bin/python" ]] && tls_python="$INSTALL_DIR/venv/bin/python"
        # The copy is root's own file outside the directory of the service
        # account. It used to be config.toml.pre-tls next to the config, a
        # fixed name: a link prepared there was written through by "cp -p",
        # which also gave the target the owner and mode of config.toml.
        local pre_tls
        pre_tls=$(mktemp "${TMPDIR:-/tmp}/zabbix-mcp-config-pre-tls.XXXXXX")
        cat "$CONFIG_DIR/config.toml" > "$pre_tls"
        "$tls_python" -I - "$CONFIG_DIR/config.toml" "$CONFIG_DIR/tls/fullchain.pem" "$CONFIG_DIR/tls/privkey.pem" "$hostname" <<'PY'
import os, re, sys
path, cert, key, hostname = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]
# the file itself, never what a link in its place points to
nofollow = getattr(os, "O_NOFOLLOW", 0)
with os.fdopen(os.open(path, os.O_RDONLY | nofollow), "r") as f:
    c = f.read()
# public_url = "http://<this hostname>..." becomes https: the same address, now served with TLS
m = re.search(r'^([ \t]*public_url[ \t]*=[ \t]*")http://(' + re.escape(hostname) + r')((?::\d+)?/?")', c, re.MULTILINE | re.IGNORECASE)
if m:
    c = c[:m.start()] + m.group(1) + "https://" + m.group(2) + m.group(3) + c[m.end():]
    print("config.toml: public_url switched to https://")
def upsert(c, key_name, value):
    pattern = re.compile(r'^[ \t]*' + re.escape(key_name) + r'[ \t]*=.*$', re.MULTILINE)
    new_line = f'{key_name} = "{value}"'
    if pattern.search(c):
        return pattern.sub(new_line, c, count=1)
    # Insert right after [server] header
    return re.sub(r'(\[server\][ \t]*\n)', r'\1' + new_line + '\n', c, count=1)
c = upsert(c, "tls_cert_file", cert)
c = upsert(c, "tls_key_file", key)
with os.fdopen(os.open(path, os.O_WRONLY | os.O_TRUNC | nofollow), "w") as f:
    f.write(c)
print("config.toml: tls_cert_file + tls_key_file written")
PY
        if validate_config; then
            ok "Updated $CONFIG_DIR/config.toml ([server].tls_cert_file / tls_key_file)"
            rm -f "$pre_tls"
        else
            # written back into the file as it is (owner and mode stay), not through a link
            if [[ -L "$CONFIG_DIR/config.toml" ]] || ! cat "$pre_tls" > "$CONFIG_DIR/config.toml"; then
                error "config.toml could not be put back. The copy made before the change is kept: $pre_tls"
                exit 1
            fi
            rm -f "$pre_tls"
            error "config.toml was put back as it was: with the TLS settings the server would not start (see above)."
            error "The certificate is in $CONFIG_DIR/tls/. Fix the setting named above (usually [server].public_url"
            error "has to be the https:// address), then run request-tls again."
            exit 1
        fi
    fi

    # Install a certbot deploy-hook so a renewed cert auto-restarts the
    # MCP server.  Hook lives at /etc/letsencrypt/renewal-hooks/deploy/
    # and runs once per renewal, after certbot updates the symlinks.
    write_tls_hook "$hostname"
    ok "Renewal hook: $LETSENCRYPT_DIR/renewal-hooks/deploy/zabbix-mcp-server.sh (re-applies privkey perms when the certificate of $hostname is renewed)"

    # Make sure certbot's renewal timer is enabled (most distro packages
    # ship one; just nudge it on).
    if systemctl list-unit-files 2>/dev/null | grep -q "^certbot.timer"; then
        systemctl enable --now certbot.timer 2>/dev/null && ok "certbot.timer enabled (auto-renewal active)" || true
    elif systemctl list-unit-files 2>/dev/null | grep -q "^snap.certbot.renew.timer"; then
        systemctl enable --now snap.certbot.renew.timer 2>/dev/null && ok "snap.certbot.renew.timer enabled" || true
    fi

    # Restart the MCP server right now so the new cert is picked up.
    if systemctl is-active --quiet "$SERVICE_NAME"; then
        spin "Restarting $SERVICE_NAME to load the new cert" \
            systemctl restart "$SERVICE_NAME" || warn "Service restart returned non-zero - check journalctl -u $SERVICE_NAME"
    else
        info "$SERVICE_NAME is not running; start it with: sudo systemctl start $SERVICE_NAME"
    fi

    echo
    ok "Let's Encrypt setup complete. The cert auto-renews every 60 days; the deploy hook restarts the MCP server when a new cert lands."
    echo
    info "Verify with:"
    info "  curl -v https://$hostname/health"
    info "Renewal will run automatically; force-test with:"
    info "  sudo certbot renew --dry-run"
}

# --------------------------------------------------------------------------- #
# reload - apply config.toml to the running server (SIGHUP), no restart
# --------------------------------------------------------------------------- #
# Ask the running server to read config.toml again and print what it made
# of it. Returns 0 when applied, 2 when something waits for a restart, 1 when
# it could not be done. 'systemctl reload' is used on purpose: on a unit
# without ExecReload (written by an installer before v1.45) it fails without
# touching the process, where a bare SIGHUP would end a server that has no
# handler for it.
signal_reload() {
    if ! "$INSTALL_DIR/venv/bin/python" -I -c "import zabbix_mcp.reload" 2>/dev/null; then
        error "The installed server is older than v1.45 and cannot reload its configuration."
        error "Update first:  sudo ./deploy/install.sh update   (or restart: sudo systemctl restart $SERVICE_NAME)"
        return 1
    fi
    if ! command -v systemctl >/dev/null 2>&1 || ! systemctl is-active --quiet "$SERVICE_NAME" 2>/dev/null; then
        error "$SERVICE_NAME is not running. Start it: sudo systemctl start $SERVICE_NAME"
        return 1
    fi
    local log_file="$LOG_DIR/server.log"
    # The answer is the line the reload itself writes for this signal, from
    # the start of the line on: time, level, the logger zabbix_mcp.reload,
    # "(SIGHUP)". Any line with "Configuration reload" in it was taken before,
    # and a user name typed into the portal's sign-in form is in the log too.
    local answer='^[0-9]{4}-[0-9]{2}-[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2},[0-9]{3} \[[A-Z]+\] zabbix_mcp\.reload: Configuration reload \(SIGHUP\)'
    local before=0
    [[ -f "$log_file" ]] && before=$(grep -cE "$answer" "$log_file" 2>/dev/null || true)
    local since
    since=$(date '+%Y-%m-%d %H:%M:%S')
    if ! systemctl reload "$SERVICE_NAME" 2>/dev/null; then
        error "systemctl reload $SERVICE_NAME failed (a unit file from before v1.45?)."
        error "Run: sudo ./deploy/install.sh update   (or restart: sudo systemctl restart $SERVICE_NAME)"
        return 1
    fi
    # what the server made of it: one line in its log
    local line="" i
    for i in 1 2 3 4 5 6 7 8 9 10 11 12; do
        sleep 0.5
        if [[ -f "$log_file" ]] && [[ "$(grep -cE "$answer" "$log_file" 2>/dev/null || true)" -gt "${before:-0}" ]]; then
            line=$(grep -E "$answer" "$log_file" | tail -1)
            break
        fi
        if command -v journalctl >/dev/null 2>&1; then
            # -o cat: the message alone, so that the line starts as it does in the file
            line=$(journalctl -u "$SERVICE_NAME" --since "$since" --no-pager -o cat 2>/dev/null | grep -E "$answer" | tail -1 || true)
            [[ -n "$line" ]] && break
        fi
    done
    # what the line carries from config.toml is text, not something for the terminal to act on
    line=$(printf '%s' "$line" | LC_ALL=C tr -d '\000-\037\177')
    if [[ -z "$line" ]]; then
        warn "The reload was requested; no answer in the log yet. Check: tail $log_file (or journalctl -u $SERVICE_NAME)"
        return 0
    fi
    if [[ "$line" == *"zabbix_mcp.reload: Configuration reload (SIGHUP) failed"* ]]; then
        error "${line#*zabbix_mcp.reload: }"
        return 1
    fi
    ok "${line#*zabbix_mcp.reload: }"
    if [[ "$line" == *"Waiting for a restart"* ]]; then
        warn "What waits takes effect after: sudo systemctl restart $SERVICE_NAME"
        return 2
    fi
    return 0
}

do_reload() {
    echo "=== Zabbix MCP Server - Reload configuration ==="
    if [[ ! -d "$INSTALL_DIR/venv" ]]; then
        error "No installation found at $INSTALL_DIR"
        exit 1
    fi
    local check_rc=0
    validate_config || check_rc=$?
    if [[ $check_rc -ne 0 ]]; then
        error "config.toml does not load. Nothing was reloaded; the server keeps the configuration it runs with."
        exit 1
    fi
    local rc=0
    signal_reload || rc=$?
    # 2 = applied, with something waiting for a restart: not a failure
    [[ $rc -eq 1 ]] && exit 1
    exit 0
}

# --------------------------------------------------------------------------- #
# Main — parse arguments
# --------------------------------------------------------------------------- #
COMMAND=""
ORIGINAL_ARGS=("$@")
for arg in "$@"; do
    case "$arg" in
        -h|--help)
            show_help
            ;;
        --dry-run)
            DRY_RUN=true
            ;;
        --install-python)
            AUTO_INSTALL_PYTHON=true
            ;;
        --with-reporting)
            INSTALL_REPORTING=true
            ;;
        --without-reporting)
            INSTALL_REPORTING=false
            ;;
        -T|--test-config)
            COMMAND="test-config"
            ;;
        test-config|install|update|upgrade|uninstall|set-admin-password|generate-token|request-tls|reload)
            # after generate-token / request-tls a word is that command's own
            # argument: a token named "update" is a name, not a command
            if [[ "$COMMAND" == "generate-token" || "$COMMAND" == "request-tls" ]]; then
                continue
            fi
            COMMAND="$arg"
            ;;
        *)
            # request-tls accepts --hostname=X / --email=X / --standalone /
            # --webroot / --webroot=X options that the loop above does not
            # recognise on its own. Defer unknown args to the action handler
            # rather than rejecting them here so request-tls can parse them.
            # generate-token takes the token name the same way
            # ("generate-token claude" was refused here as an unknown
            # argument, in every release that documented it).
            if [[ "$COMMAND" == "request-tls" || "$COMMAND" == "generate-token" ]]; then
                continue
            fi
            error "Unknown argument: $arg"
            echo "Run '$0 --help' for usage information."
            exit 1
            ;;
    esac
done

# Default command
COMMAND="${COMMAND:-install}"

# Dry run does not require root
if $DRY_RUN; then
    do_dry_run
    exit 0
fi

# test-config does not require root
if [[ "$COMMAND" == "test-config" ]]; then
    if [[ ! -d "$INSTALL_DIR/venv" ]]; then
        error "No installation found at $INSTALL_DIR"
        exit 1
    fi
    validate_config
    exit $?
fi

# All other commands require root
need_root

case "$COMMAND" in
    update|upgrade)
        do_update
        ;;
    uninstall)
        do_uninstall
        ;;
    set-admin-password)
        do_set_admin_password
        ;;
    generate-token)
        do_generate_token "${ORIGINAL_ARGS[@]:1}"
        ;;
    install)
        do_install
        ;;
    request-tls)
        do_request_tls "${ORIGINAL_ARGS[@]:1}"
        ;;
    reload)
        do_reload
        ;;
esac
