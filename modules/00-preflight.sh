#!/usr/bin/env bash
# shellcheck shell=bash
set -Eeuo pipefail
# =============================================================================
# modules/00-preflight.sh: Pre-flight OS, privilege, disk, SSH, and port checks
# =============================================================================

_module_00_inspect_ssh_existing() {
    if [[ -d /etc/ssh/sshd_config.d ]]; then
        local existing=()
        local f
        for f in /etc/ssh/sshd_config.d/*.conf; do
            [[ -e "$f" ]] || continue
            existing+=("$(basename "$f")")
        done
        if [[ "${#existing[@]}" -gt 0 ]]; then
            log_info "Existing SSH drop-in files: ${existing[*]}"
        else
            log_info "No existing drop-in files in /etc/ssh/sshd_config.d/"
        fi
    else
        log_warn "/etc/ssh/sshd_config.d/ does not exist yet."
    fi

    if [[ -f /etc/ssh/sshd_config ]]; then
        if grep -Eq '^[[:space:]]*Include[[:space:]]+/etc/ssh/sshd_config\.d/\*\.conf' /etc/ssh/sshd_config; then
            log_ok "/etc/ssh/sshd_config includes /etc/ssh/sshd_config.d/*.conf"
        else
            log_warn "/etc/ssh/sshd_config does not explicitly include /etc/ssh/sshd_config.d/*.conf."
        fi
    else
        log_warn "/etc/ssh/sshd_config not found (is openssh-server installed?)."
    fi
}

_module_00_inspect_ports() {
    if ! command -v ss >/dev/null 2>&1; then
        log_warn "Command 'ss' not available yet; skipping listening port inspection."
        return 0
    fi
    local listening
    listening="$(ss -tulpnH 2>/dev/null || true)"
    if [[ -n "$listening" ]]; then
        log_info "Currently listening TCP/UDP sockets detected:"
        local line
        while IFS= read -r line; do
            log_debug "  ${line}"
        done <<<"$listening"

        local ssh_port="${SSH_PORT:-22}"
        if printf '%s\n' "$listening" | awk '{print $5}' | grep -Eq "(:|\\])${ssh_port}$"; then
            log_info "Port ${ssh_port} is currently bound (expected if sshd is running)."
        fi
    else
        log_info "No active listening TCP/UDP sockets reported."
    fi
}

_module_00_check_disk() {
    local avail_kb
    avail_kb="$(df -Pk / | awk 'NR==2 {print $4}')"
    if [[ -n "$avail_kb" ]]; then
        local avail_mb=$((avail_kb / 1024))
        if (( avail_mb < 2048 )); then
            log_warn "Low free disk space on /: ${avail_mb} MiB available (recommended >= 2048 MiB)."
        else
            log_ok "Disk space on /: ${avail_mb} MiB available."
        fi
    fi
}

_module_00_check_admin_key_hint() {
    local admin_user="${ADMIN_USER:-lane}"
    if [[ -n "${CLI_SSH_PUBKEY:-}" ]]; then
        if ! validate_ssh_pubkey "${CLI_SSH_PUBKEY}"; then
            log_error "SSH public key passed via --ssh-pubkey is invalid. Fix it before proceeding."
            return "$EXIT_VALIDATION"
        fi
        log_ok "CLI SSH public key validated."
    elif [[ -n "${ADMIN_SSH_PUBKEY:-}" ]]; then
        if ! validate_ssh_pubkey "${ADMIN_SSH_PUBKEY}"; then
            log_error "SSH public key in ADMIN_SSH_PUBKEY is invalid."
            return "$EXIT_VALIDATION"
        fi
        log_ok "Configured SSH public key validated."
    elif [[ -n "${CLI_SSH_PUBKEY_FILE:-}" || -n "${ADMIN_SSH_PUBKEY_FILE:-}" ]]; then
        log_ok "SSH public key file path provided via CLI or configuration."
    elif [[ -s "/home/${admin_user}/.ssh/authorized_keys" ]]; then
        log_ok "Existing authorized_keys found for '${admin_user}'."
    elif [[ "${NON_INTERACTIVE:-0}" -eq 0 && -t 0 ]]; then
        log_info "No SSH public key pre-configured; you will be prompted during Module 03 (Users)."
    else
        log_warn "No SSH public key detected yet for '${admin_user}'. SSH hardening will refuse to run until a key is available."
    fi
}

module_00_preflight() {
    log_section "Module 00: Pre-flight Checks"

    if ! validate_os_almalinux10 "${OS_RELEASE_FILE:-/etc/os-release}"; then
        if [[ "${DRY_RUN:-0}" -eq 1 ]]; then
            log_warn "Dry-run proceeding despite non-AlmaLinux 10 host (simulation only)."
        else
            log_error "Aborting: almalinux-setup requires AlmaLinux 10."
            return "$EXIT_PREREQ"
        fi
    else
        log_ok "Operating system verified: AlmaLinux 10."
    fi

    if [[ "${CHECK_ONLY:-0}" -eq 0 && "${DRY_RUN:-0}" -eq 0 ]]; then
        require_root || return "$EXIT_PREREQ"
        log_ok "Running with root privileges."
    elif [[ "${EUID:-$(id -u)}" -ne 0 ]]; then
        log_warn "Running without root privileges (read-only/dry-run mode)."
    fi

    local base_cmds=(bash awk sed grep stat chmod chown cmp mktemp find date)
    if ! require_cmd "${base_cmds[@]}"; then
        return "$EXIT_PREREQ"
    fi
    log_ok "Core POSIX/Bash utilities verified."

    _module_00_check_disk
    _module_00_inspect_ssh_existing
    _module_00_inspect_ports
    _module_00_check_admin_key_hint

    log_ok "Pre-flight checks completed."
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
    module_00_preflight
fi
