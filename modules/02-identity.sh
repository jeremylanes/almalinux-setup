#!/usr/bin/env bash
# shellcheck shell=bash
set -Eeuo pipefail
# =============================================================================
# modules/02-identity.sh: Persistent server UUID, Marvel name, and hostname
# =============================================================================

_read_identity_value() {
    local file="$1"
    local key="$2"
    [[ -f "$file" ]] || return 0
    awk -F'=' -v k="$key" '$1 == k { sub(/^[^=]*=/, ""); print; exit }' "$file"
}

# Generate a cryptographically random 7-digit numeric server ID (1000000-9999999).
_generate_numeric_host_id() {
    local raw_num=""
    if [[ -r /dev/urandom ]] && command -v od >/dev/null 2>&1; then
        raw_num="$(od -An -N4 -tu4 /dev/urandom | tr -d '[:space:]')"
    fi
    if [[ ! "$raw_num" =~ ^[0-9]+$ ]]; then
        raw_num="$(( (RANDOM * 32768) + RANDOM ))"
    fi
    printf '%07d' "$(( (raw_num % 9000000) + 1000000 ))"
}

# Prevent cloud-init (present on most VPS platforms) from reverting the
# configured hostname after reboot. No-op if cloud-init directory is absent.
ensure_cloud_init_preserve_hostname() {
    local cloud_dir="${1:-/etc/cloud}"
    if [[ ! -d "$cloud_dir" ]]; then
        return 0
    fi

    local dropin="${cloud_dir}/cloud.cfg.d/99-almalinux-setup-preserve-hostname.cfg"
    local tmp_ci
    tmp_ci="$(mktemp)"
    register_temp_path "$tmp_ci"
    cat >"$tmp_ci" <<'EOF'
# Managed by almalinux-setup. Prevent cloud-init from reverting hostname on reboot.
preserve_hostname: true
EOF
    write_file_atomic "$tmp_ci" "$dropin" 0644 root:root
    rm -f "$tmp_ci"
    log_ok "Configured cloud-init hostname persistence: ${dropin}"
}

# Reusable, testable identity initializer. Never regenerates an existing UUID.
ensure_server_identity() {
    local identity_file="${1:-${SERVER_IDENTITY_FILE:-/etc/server-identity}}"
    local requested_name="${2:-${CLI_SERVER_NAME:-${SERVER_NAME:-}}}"
    local apply_hostnamectl="${3:-true}"

    local existing_uuid="" existing_host_id="" existing_name="" existing_hostname=""
    if [[ -f "$identity_file" ]]; then
        existing_uuid="$(_read_identity_value "$identity_file" "UUID")"
        existing_host_id="$(_read_identity_value "$identity_file" "HOST_ID")"
        existing_name="$(_read_identity_value "$identity_file" "NAME")"
        existing_hostname="$(_read_identity_value "$identity_file" "HOSTNAME")"
    fi

    local final_uuid="$existing_uuid"
    if [[ -z "$final_uuid" ]]; then
        if ! command -v uuidgen >/dev/null 2>&1; then
            log_error "Required command 'uuidgen' not found (install util-linux)."
            return "$EXIT_PREREQ"
        fi
        final_uuid="$(uuidgen | tr '[:upper:]' '[:lower:]')"
        log_info "Generated new server UUID: ${final_uuid}"
    else
        log_ok "Preserving existing server UUID: ${final_uuid}"
    fi

    local final_name="${existing_name:-$requested_name}"
    if [[ -z "$final_name" ]]; then
        if [[ "${NON_INTERACTIVE:-0}" -eq 1 || ! -t 0 ]]; then
            log_error "Server name is required (use --server-name <name> or set SERVER_NAME in config/server.conf)."
            return "$EXIT_VALIDATION"
        fi
        local default_name="${SERVER_DEFAULT_NAME:-stark}"
        local attempt=0
        while true; do
            attempt=$((attempt + 1))
            if (( attempt > 5 )); then
                log_error "Too many invalid server name attempts."
                return "$EXIT_VALIDATION"
            fi
            printf '\n' >&2
            read -r -p "Server name (Marvel-inspired, lowercase letters/digits/hyphens) [${default_name}]: " final_name
            final_name="${final_name,,}"
            final_name="${final_name#"${final_name%%[![:space:]]*}"}"
            final_name="${final_name%"${final_name##*[![:space:]]}"}"
            if [[ -z "$final_name" ]]; then
                final_name="$default_name"
            fi
            if validate_hostname "$final_name"; then
                break
            fi
            log_warn "Invalid server name '${final_name}'. Use lowercase letters, digits, and hyphens only (e.g., stark, shuri, vision)."
        done
    else
        final_name="${final_name,,}"
        if ! validate_hostname "$final_name"; then
            log_error "Invalid server name '${final_name}'. Must match RFC 1123 hostname label."
            return "$EXIT_VALIDATION"
        fi
    fi

    local final_host_id="$existing_host_id"
    local final_hostname="$existing_hostname"
    if [[ -z "$final_hostname" ]]; then
        if [[ -z "$final_host_id" ]]; then
            final_host_id="$(_generate_numeric_host_id)"
            log_info "Generated numeric server ID: ${final_host_id}"
        fi
        final_hostname="${final_name}-${final_host_id}"
        if ! validate_hostname "$final_hostname"; then
            log_error "Generated hostname '${final_hostname}' exceeds RFC 1123 limits (keep base server name <= 55 characters)."
            return "$EXIT_VALIDATION"
        fi
        if [[ -n "${SERVER_DOMAIN:-}" ]]; then
            if ! validate_fqdn "${SERVER_DOMAIN}"; then
                log_error "Invalid SERVER_DOMAIN '${SERVER_DOMAIN}'."
                return "$EXIT_VALIDATION"
            fi
            final_hostname="${final_hostname}.${SERVER_DOMAIN}"
        fi
    elif [[ -z "$final_host_id" && "$final_hostname" =~ -([0-9]{7})(\.|$) ]]; then
        final_host_id="${BASH_REMATCH[1]}"
    fi

    local tmp_id
    tmp_id="$(mktemp)"
    register_temp_path "$tmp_id"
    cat >"$tmp_id" <<EOF
UUID=${final_uuid}
HOST_ID=${final_host_id}
NAME=${final_name}
HOSTNAME=${final_hostname}
EOF

    write_file_atomic "$tmp_id" "$identity_file" 0644 root:root
    rm -f "$tmp_id"

    if [[ "$apply_hostnamectl" == "true" ]]; then
        if command -v hostnamectl >/dev/null 2>&1; then
            local current_host
            current_host="$(hostnamectl --static 2>/dev/null || hostname -s 2>/dev/null || true)"
            if [[ "$current_host" != "$final_hostname" ]]; then
                run_cmd hostnamectl set-hostname "$final_hostname"
                log_ok "Hostname set to '${final_hostname}'."
            else
                log_ok "Hostname already set to '${final_hostname}'."
            fi
        fi

        if [[ -f /etc/hosts ]]; then
            if grep -Eq "^127\.0\.1\.1[[:space:]]+${final_hostname}([[:space:]]|$)" /etc/hosts; then
                log_debug "/etc/hosts already contains 127.0.1.1 ${final_hostname}"
            elif [[ "$DRY_RUN" -eq 1 ]]; then
                log_dryrun "Would update /etc/hosts with 127.0.1.1 ${final_hostname}"
            else
                local tmp_hosts
                tmp_hosts="$(mktemp)"
                register_temp_path "$tmp_hosts"
                awk -v h="$final_hostname" '
                    BEGIN { done = 0 }
                    /^127\.0\.1\.1[[:space:]]+/ { print "127.0.1.1 " h; done = 1; next }
                    { print }
                    END { if (!done) print "127.0.1.1 " h }
                ' /etc/hosts >"$tmp_hosts"
                write_file_atomic "$tmp_hosts" "/etc/hosts" 0644 root:root
                rm -f "$tmp_hosts"
            fi
        fi

        ensure_cloud_init_preserve_hostname "/etc/cloud"
    fi

    log_ok "Server identity verified (${identity_file}): UUID=${final_uuid} HOSTNAME=${final_hostname}"
}

module_02_identity() {
    log_section "Module 02: Server Identity"
    ensure_server_identity "${SERVER_IDENTITY_FILE:-/etc/server-identity}" "${CLI_SERVER_NAME:-${SERVER_NAME:-}}" "true"
}

if [[ "${BASH_SOURCE[0]}" == "${0}" ]]; then
    SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
    # shellcheck source=../lib/logging.sh
    source "${SCRIPT_DIR}/lib/logging.sh"
    # shellcheck source=../lib/validation.sh
    source "${SCRIPT_DIR}/lib/validation.sh"
    # shellcheck source=../lib/backup.sh
    source "${SCRIPT_DIR}/lib/backup.sh"
    # shellcheck source=../lib/common.sh
    source "${SCRIPT_DIR}/lib/common.sh"
    load_configs "${SCRIPT_DIR}/config"
    module_02_identity
fi
