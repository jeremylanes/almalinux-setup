#!/usr/bin/env bash
# shellcheck shell=bash
set -Eeuo pipefail
# =============================================================================
# modules/08-fail2ban.sh: Fail2ban SSH protection with firewalld/nftables
# =============================================================================

_SCRIPT_ROOT_08="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

module_08_fail2ban() {
    log_section "Module 08: Fail2ban (SSH Protection)"

    local f2b_pkgs=(fail2ban fail2ban-firewalld)
    if pkg_available fail2ban-systemd; then
        f2b_pkgs+=(fail2ban-systemd)
    fi
    install_packages "${f2b_pkgs[@]}"

    local ignore_ips="${FAIL2BAN_IGNOREIP:-127.0.0.1/8 ::1}"
    if [[ -n "${FIREWALL_TRUSTED_CIDRS:-}" ]]; then
        ignore_ips="${ignore_ips} ${FIREWALL_TRUSTED_CIDRS}"
    fi

    local jail_file="/etc/fail2ban/jail.d/01-almalinux-setup-sshd.local"
    local tmp_jail
    tmp_jail="$(mktemp)"
    register_temp_path "$tmp_jail"

    render_template "${_SCRIPT_ROOT_08}/templates/fail2ban-sshd.local" "$tmp_jail" \
        "FAIL2BAN_BANTIME=${FAIL2BAN_BANTIME:-1h}" \
        "FAIL2BAN_FINDTIME=${FAIL2BAN_FINDTIME:-10m}" \
        "FAIL2BAN_MAXRETRY=${FAIL2BAN_MAXRETRY:-5}" \
        "FAIL2BAN_IGNOREIP=${ignore_ips}" \
        "FAIL2BAN_BANACTION=${FAIL2BAN_BANACTION:-firewallcmd-rich-rules}" \
        "SSH_PORT=${SSH_PORT:-22}"

    if [[ "$DRY_RUN" -eq 1 ]]; then
        log_dryrun "Would install ${jail_file}, validate with 'fail2ban-client -t', and enable fail2ban."
        rm -f "$tmp_jail"
        return 0
    fi

    write_file_atomic "$tmp_jail" "$jail_file" 0644 root:root
    rm -f "$tmp_jail"

    if command -v fail2ban-client >/dev/null 2>&1; then
        if ! fail2ban-client -t >/dev/null 2>&1; then
            log_error "fail2ban-client -t validation failed. Rolling back ${jail_file}."
            fail2ban-client -t 2>&1 || true
            rollback_file "$jail_file" || true
            return "$EXIT_VALIDATION"
        fi
        log_ok "fail2ban-client -t configuration test passed."
    fi

    enable_and_start_service fail2ban
    if is_service_active fail2ban; then
        systemctl reload fail2ban >/dev/null 2>&1 || systemctl restart fail2ban
    fi

    if command -v fail2ban-client >/dev/null 2>&1; then
        log_info "Fail2ban status:"
        fail2ban-client status 2>/dev/null | sed 's/^/  /' || true
        if ! fail2ban-client status sshd >/dev/null 2>&1; then
            log_error "Fail2ban 'sshd' jail failed to initialize or is inactive!"
            return "$EXIT_VALIDATION"
        fi
        fail2ban-client status sshd | sed 's/^/  /'
        log_ok "Fail2ban 'sshd' jail verified active."
    fi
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
    module_08_fail2ban
fi
