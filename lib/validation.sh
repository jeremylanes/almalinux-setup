#!/usr/bin/env bash
# shellcheck shell=bash
# =============================================================================
# lib/validation.sh: Input, configuration, OS, SSH key, and sudo validators
# =============================================================================

if [[ -n "${_ALMALINUX_SETUP_VALIDATION_LOADED:-}" ]]; then
    return 0
fi
readonly _ALMALINUX_SETUP_VALIDATION_LOADED=1

validate_os_almalinux10() {
    local release_file="${1:-${OS_RELEASE_FILE:-/etc/os-release}}"
    if [[ ! -f "$release_file" ]]; then
        log_error "Cannot find OS release file: ${release_file}"
        return 1
    fi

    local os_id="" os_version_id=""
    while IFS='=' read -r k v; do
        v="${v#\"}"
        v="${v%\"}"
        v="${v#\'}"
        v="${v%\'}"
        case "$k" in
            ID) os_id="${v,,}" ;;
            VERSION_ID) os_version_id="$v" ;;
        esac
    done <"$release_file"

    if [[ "$os_id" != "almalinux" ]]; then
        log_error "Unsupported OS ID '${os_id}'. Expected 'almalinux'."
        return 1
    fi

    if [[ ! "$os_version_id" =~ ^10(\.[0-9]+)?$ ]]; then
        log_error "Unsupported AlmaLinux version '${os_version_id}'. Expected 10.x."
        return 1
    fi

    return 0
}

# Statically validate KEY="value" / KEY='value' / KEY=value configuration files
# BEFORE sourcing them. Blocks command substitutions, backticks, variable
# expansions, and shell control operators.
validate_config_file() {
    local file="$1"
    if [[ ! -f "$file" ]]; then
        log_error "Config file not found: ${file}"
        return 1
    fi

    local line_no=0
    local line=""
    local errors=0

    while IFS= read -r line || [[ -n "$line" ]]; do
        line_no=$((line_no + 1))

        # Trim CR for safety
        line="${line%$'\r'}"

        # Skip blank lines and comments
        if [[ "$line" =~ ^[[:space:]]*$ || "$line" =~ ^[[:space:]]*# ]]; then
            continue
        fi

        # Reject command substitution, backticks, or variable expansion anywhere
        if [[ "$line" == *'$('* || "$line" == *'`'* || "$line" == *'$'* ]]; then
            log_error "Unsafe shell expansion rejected in ${file}:${line_no}"
            errors=1
            continue
        fi

        # Must be a simple uppercase assignment: KEY="val", KEY='val', or KEY=val
        if [[ "$line" =~ ^[A-Z_][A-Z0-9_]*=\"[^\"]*\"$ ]]; then
            continue
        elif [[ "$line" =~ ^[A-Z_][A-Z0-9_]*=\'[^\']*\'$ ]]; then
            continue
        elif [[ "$line" =~ ^[A-Z_][A-Z0-9_]*=[a-zA-Z0-9._/:,+=-]*$ ]]; then
            continue
        else
            log_error "Invalid assignment syntax in ${file}:${line_no}: ${line}"
            errors=1
        fi
    done <"$file"

    [[ "$errors" -eq 0 ]]
}

validate_positive_int() {
    local val="$1"
    [[ "$val" =~ ^[1-9][0-9]*$ ]]
}

validate_port() {
    local port="$1"
    if [[ ! "$port" =~ ^[0-9]+$ ]]; then
        return 1
    fi
    (( port >= 1 && port <= 65535 ))
}

validate_bool() {
    local val="$1"
    [[ "$val" == "true" || "$val" == "false" ]]
}

validate_username() {
    local user="$1"
    [[ "$user" =~ ^[a-z_][a-z0-9_-]{0,31}$ ]]
}

validate_hostname() {
    local host="$1"
    if [[ -z "$host" || "${#host}" -gt 63 ]]; then
        return 1
    fi
    [[ "$host" =~ ^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$ ]]
}

validate_fqdn() {
    local domain="$1"
    if [[ -z "$domain" || "${#domain}" -gt 253 ]]; then
        return 1
    fi
    [[ "$domain" =~ ^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$ ]]
}

validate_path_safe() {
    local path="$1"
    if [[ -z "$path" ]]; then
        return 1
    fi
    if [[ "$path" != /* ]]; then
        return 1
    fi
    if [[ "$path" == *".."* || "$path" == *$'\n'* ]]; then
        return 1
    fi
    [[ "$path" =~ ^/[a-zA-Z0-9._/-]+$ ]]
}

validate_ssh_pubkey() {
    local key="$1"
    if [[ -z "$key" ]]; then
        return 1
    fi
    if [[ "$key" == *$'\n'* || "$key" == *"PRIVATE KEY"* ]]; then
        log_error "Rejected invalid SSH public key (private key or multi-line data detected)."
        return 1
    fi

    # Accept standard OpenSSH public key types (including FIDO2 hardware keys)
    local key_re='^(ssh-ed25519|sk-ssh-ed25519@openssh\.com|ecdsa-sha2-nistp(256|384|521)|sk-ecdsa-sha2-nistp256@openssh\.com|ssh-rsa)[[:space:]]+[A-Za-z0-9+/]+={0,3}([[:space:]]+.*)?$'
    if [[ ! "$key" =~ $key_re ]]; then
        log_error "Rejected SSH public key: unsupported or malformed key format."
        return 1
    fi

    if command -v ssh-keygen >/dev/null 2>&1; then
        local tmp_key
        tmp_key="$(mktemp)"
        if declare -f register_temp_path >/dev/null 2>&1; then
            register_temp_path "$tmp_key"
        fi
        chmod 0600 "$tmp_key"
        printf '%s\n' "$key" >"$tmp_key"
        if ! ssh-keygen -lf "$tmp_key" >/dev/null 2>&1; then
            rm -f "$tmp_key"
            log_error "Rejected SSH public key: ssh-keygen fingerprint validation failed."
            return 1
        fi
        rm -f "$tmp_key"
    fi

    return 0
}

# Validate sudo command paths to prevent shell escapes, wildcards, and trivial
# privilege escalation via GTFOBins-class binaries.
validate_sudo_command() {
    local cmd="$1"

    if [[ -z "$cmd" || "$cmd" != /* ]]; then
        log_error "Sudo command must be an absolute path: ${cmd}"
        return 1
    fi

    # Reject wildcards, spaces, traversal, and shell metacharacters
    if [[ "$cmd" == *".."* || "$cmd" == *"*"* || "$cmd" == *"?"* || "$cmd" == *"["* || "$cmd" == *"]"* ]]; then
        log_error "Sudo command must not contain wildcards or path traversal: ${cmd}"
        return 1
    fi
    if [[ ! "$cmd" =~ ^/[a-zA-Z0-9._/-]+$ || "$cmd" == */ ]]; then
        log_error "Sudo command contains disallowed characters: ${cmd}"
        return 1
    fi

    local base
    base="$(basename "$cmd")"
    case "$base" in
        sh|bash|dash|zsh|csh|tcsh|ksh|fish|ash|busybox|\
        vi|vim|nvim|nano|emacs|ed|ex|joe|pico|\
        less|more|most|man|info|pager|\
        tar|zip|unzip|gzip|rsync|scp|sftp|ssh|ftp|curl|wget|nc|ncat|netcat|socat|openssl|\
        find|xargs|env|nice|nohup|timeout|stdbuf|watch|strace|ltrace|gdb|script|screen|tmux|herdr|\
        awk|gawk|mawk|nawk|sed|tee|dd|cp|mv|ln|rm|chmod|chown|chgrp|setfacl|\
        mount|umount|fdisk|parted|mkfs|losetup|\
        git|docker|podman|nerdctl|kubectl|helm|ansible|terraform|\
        su|sudo|pkexec|doas|visudo|passwd|chpasswd|useradd|usermod|userdel|groupadd|groupmod|groupdel|\
        semanage|setenforce|setsebool|semodule|auditctl|iptables|ip6tables|nft|firewall-cmd|\
        systemctl|journalctl|service|crontab|at|systemd-run|nsenter|chroot|unshare|\
        gcc|cc|g++|make|ld)
            log_error "Refusing unsafe sudo command '${cmd}' (known shell-escape or root-equivalent binary)."
            return 1
            ;;
    esac

    if [[ "$base" =~ ^(python|perl|ruby|node|nodejs|php|lua|tclsh|wish|irb)[0-9.]*$ ]]; then
        log_error "Refusing unsafe sudo command '${cmd}' (interpreter enables arbitrary code execution)."
        return 1
    fi

    return 0
}

validate_all_configs() {
    local errors=0

    # Absolute security invariant: SELinux must remain enforcing
    if [[ "${SELINUX_MODE:-}" != "enforcing" ]]; then
        log_error "Security invariant violated: SELINUX_MODE must be 'enforcing' (got '${SELINUX_MODE:-}')."
        errors=1
    fi

    # Crypto policy must be DEFAULT or FUTURE (never LEGACY)
    case "${CRYPTO_POLICY:-}" in
        DEFAULT|FUTURE) ;;
        *)
            log_error "Invalid CRYPTO_POLICY '${CRYPTO_POLICY:-}'. Allowed: DEFAULT, FUTURE."
            errors=1
            ;;
    esac

    # Admin user validation
    if ! validate_username "${ADMIN_USER:-}"; then
        log_error "Invalid ADMIN_USER '${ADMIN_USER:-}'."
        errors=1
    elif [[ "${ADMIN_USER}" == "root" ]]; then
        log_error "Security invariant violated: ADMIN_USER cannot be 'root'."
        errors=1
    fi

    if [[ -n "${SERVER_NAME:-}" ]] && ! validate_hostname "${SERVER_NAME}"; then
        log_error "Invalid SERVER_NAME '${SERVER_NAME}'. Use lowercase alphanumeric and hyphens only."
        errors=1
    fi

    if [[ -n "${SERVER_DEFAULT_NAME:-}" ]] && ! validate_hostname "${SERVER_DEFAULT_NAME}"; then
        log_error "Invalid SERVER_DEFAULT_NAME '${SERVER_DEFAULT_NAME}'. Use lowercase alphanumeric and hyphens only."
        errors=1
    fi

    if [[ -n "${SERVER_DOMAIN:-}" ]] && ! validate_fqdn "${SERVER_DOMAIN}"; then
        log_error "Invalid SERVER_DOMAIN '${SERVER_DOMAIN}'. Must be a valid lowercase DNS domain."
        errors=1
    fi

    if ! validate_bool "${ADMIN_SUDO_NOPASSWD:-}"; then
        log_error "ADMIN_SUDO_NOPASSWD must be 'true' or 'false'."
        errors=1
    fi

    if ! validate_bool "${HERDR_OPTIONAL:-false}"; then
        log_error "HERDR_OPTIONAL must be 'true' or 'false'."
        errors=1
    fi

    if ! validate_bool "${TOOLS_ALLOW_MISSING:-false}"; then
        log_error "TOOLS_ALLOW_MISSING must be 'true' or 'false'."
        errors=1
    fi

    if ! validate_bool "${ENABLE_FISH_SHELL:-true}"; then
        log_error "ENABLE_FISH_SHELL must be 'true' or 'false'."
        errors=1
    fi

    if ! validate_bool "${NEOVIM_INSTALL_OFFICIAL:-true}"; then
        log_error "NEOVIM_INSTALL_OFFICIAL must be 'true' or 'false'."
        errors=1
    fi

    if ! validate_bool "${ENABLE_LAZYVIM:-true}"; then
        log_error "ENABLE_LAZYVIM must be 'true' or 'false'."
        errors=1
    fi

    if [[ "${NEOVIM_INSTALL_OFFICIAL:-true}" == "true" ]]; then
        if [[ ! "${NEOVIM_VERSION:-}" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
            log_error "Invalid NEOVIM_VERSION '${NEOVIM_VERSION:-}' (expected semantic tag like v0.13.0)."
            errors=1
        fi
        if [[ -n "${NEOVIM_SHA256_X86_64:-}" && ! "${NEOVIM_SHA256_X86_64,,}" =~ ^[0-9a-f]{64}$ ]]; then
            log_error "Invalid NEOVIM_SHA256_X86_64 (expected 64 lowercase hex characters)."
            errors=1
        fi
        if [[ -n "${NEOVIM_SHA256_ARM64:-}" && ! "${NEOVIM_SHA256_ARM64,,}" =~ ^[0-9a-f]{64}$ ]]; then
            log_error "Invalid NEOVIM_SHA256_ARM64 (expected 64 lowercase hex characters)."
            errors=1
        fi
    fi

    case "${FIREWALL_ZONE_TARGET:-default}" in
        default|DROP) ;;
        *)
            log_error "Invalid FIREWALL_ZONE_TARGET '${FIREWALL_ZONE_TARGET:-}'. Allowed: default, DROP."
            errors=1
            ;;
    esac

    if ! validate_bool "${FIREWALL_ALLOW_DHCPV6:-false}"; then
        log_error "FIREWALL_ALLOW_DHCPV6 must be 'true' or 'false'."
        errors=1
    fi

    if ! validate_bool "${FIREWALL_ALLOW_MASQUERADE:-false}"; then
        log_error "FIREWALL_ALLOW_MASQUERADE must be 'true' or 'false'."
        errors=1
    fi

    if ! validate_bool "${FIREWALL_PRUNE_UNKNOWN_RICH_RULES:-false}"; then
        log_error "FIREWALL_PRUNE_UNKNOWN_RICH_RULES must be 'true' or 'false'."
        errors=1
    fi

    if ! validate_bool "${FIREWALL_ICMP_BLOCK_INVERSION:-false}"; then
        log_error "FIREWALL_ICMP_BLOCK_INVERSION must be 'true' or 'false'."
        errors=1
    fi

    if ! validate_bool "${FIREWALL_STRICT_AUDIT:-true}"; then
        log_error "FIREWALL_STRICT_AUDIT must be 'true' or 'false'."
        errors=1
    fi

    if ! validate_bool "${FIREWALL_MOVE_PRIMARY_IFACE:-false}"; then
        log_error "FIREWALL_MOVE_PRIMARY_IFACE must be 'true' or 'false'."
        errors=1
    fi

    # SSH validations
    if ! validate_port "${SSH_PORT:-}"; then
        log_error "Invalid SSH_PORT '${SSH_PORT:-}'. Must be 1-65535."
        errors=1
    fi
    if ! validate_positive_int "${SSH_MAX_AUTH_TRIES:-}"; then
        log_error "SSH_MAX_AUTH_TRIES must be a positive integer."
        errors=1
    fi
    if ! validate_positive_int "${SSH_LOGIN_GRACE_TIME:-}"; then
        log_error "SSH_LOGIN_GRACE_TIME must be a positive integer."
        errors=1
    fi
    if ! validate_bool "${SSH_REQUIRE_PQC_KEX:-}"; then
        log_error "SSH_REQUIRE_PQC_KEX must be 'true' or 'false'."
        errors=1
    fi

    # DNF automatic validation
    case "${DNF_AUTOMATIC_UPGRADE_TYPE:-}" in
        security|default) ;;
        *)
            log_error "Invalid DNF_AUTOMATIC_UPGRADE_TYPE '${DNF_AUTOMATIC_UPGRADE_TYPE:-}'."
            errors=1
            ;;
    esac
    case "${DNF_AUTOMATIC_REBOOT:-}" in
        never|when-changed|when-needed) ;;
        *)
            log_error "Invalid DNF_AUTOMATIC_REBOOT '${DNF_AUTOMATIC_REBOOT:-}'."
            errors=1
            ;;
    esac

    # Container security invariant
    if [[ "${CONTAINER_ENGINE:-}" != "docker" ]]; then
        log_error "Unsupported CONTAINER_ENGINE '${CONTAINER_ENGINE:-}'. Expected 'docker'."
        errors=1
    fi
    if ! validate_bool "${DOCKER_ADD_ADMIN_USER:-true}"; then
        log_error "DOCKER_ADD_ADMIN_USER must be 'true' or 'false'."
        errors=1
    fi
    if [[ "${DOCKER_AUTO_ADD_USERS:-}" != "false" ]]; then
        log_error "Security invariant violated: DOCKER_AUTO_ADD_USERS must remain 'false'."
        errors=1
    fi
    if [[ -n "${DOCKER_PUBLIC_PROXY_PORTS:-}" ]]; then
        local _dp
        for _dp in ${DOCKER_PUBLIC_PROXY_PORTS}; do
            if ! validate_port "$_dp"; then
                log_error "Invalid port '${_dp}' in DOCKER_PUBLIC_PROXY_PORTS."
                errors=1
            fi
        done
    fi
    if [[ -z "${DOCKER_PUBLIC_PROXY_IMAGES:-}" ]]; then
        log_error "DOCKER_PUBLIC_PROXY_IMAGES must not be empty."
        errors=1
    fi

    # Auditd numeric checks
    for num_var in AUDIT_MAX_LOG_FILE AUDIT_NUM_LOGS AUDIT_SPACE_LEFT AUDIT_ADMIN_SPACE_LEFT; do
        if ! validate_positive_int "${!num_var:-}"; then
            log_error "${num_var} must be a positive integer."
            errors=1
        fi
    done

    # Sysctl checks
    if ! validate_bool "${SYSCTL_ENABLE_IP_FORWARD:-}"; then
        log_error "SYSCTL_ENABLE_IP_FORWARD must be 'true' or 'false'."
        errors=1
    fi
    case "${SYSCTL_RP_FILTER:-}" in
        1|2) ;;
        *)
            log_error "SYSCTL_RP_FILTER must be '1' or '2'."
            errors=1
            ;;
    esac

    # Remote syslog TLS validation when enabled
    if [[ "${RSYSLOG_REMOTE_ENABLED:-false}" == "true" ]]; then
        if [[ -z "${RSYSLOG_REMOTE_HOST:-}" ]]; then
            log_error "RSYSLOG_REMOTE_HOST is required when RSYSLOG_REMOTE_ENABLED=true."
            errors=1
        fi
        if ! validate_port "${RSYSLOG_REMOTE_PORT:-}"; then
            log_error "Invalid RSYSLOG_REMOTE_PORT '${RSYSLOG_REMOTE_PORT:-}'."
            errors=1
        fi
        if [[ -z "${RSYSLOG_REMOTE_CA_CERT:-}" ]]; then
            log_error "RSYSLOG_REMOTE_CA_CERT is required for TLS remote logging."
            errors=1
        fi
    fi

    [[ "$errors" -eq 0 ]]
}
