#!/usr/bin/env bash
# shellcheck shell=bash
set -Eeuo pipefail
# =============================================================================
# modules/11-updates.sh: DNF Automatic security updates (DNF4 on AlmaLinux 10)
# =============================================================================

_SCRIPT_ROOT_11="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

module_11_updates() {
    log_section "Module 11: Automatic Security Updates (DNF Automatic)"

    install_packages dnf-automatic

    local server_label="${CLI_SERVER_NAME:-${SERVER_NAME:-almalinux-10}}"
    if [[ -f "${SERVER_IDENTITY_FILE:-/etc/server-identity}" ]]; then
        local id_host id_name
        id_host="$(awk -F= '$1=="HOSTNAME"{print $2; exit}' "${SERVER_IDENTITY_FILE:-/etc/server-identity}" || true)"
        id_name="$(awk -F= '$1=="NAME"{print $2; exit}' "${SERVER_IDENTITY_FILE:-/etc/server-identity}" || true)"
        if [[ -n "$id_host" ]]; then
            server_label="$id_host"
        elif [[ -n "$id_name" ]]; then
            server_label="$id_name"
        fi
    fi

    local auto_conf="/etc/dnf/automatic.conf"
    local tmp_auto
    tmp_auto="$(mktemp)"
    register_temp_path "$tmp_auto"

    render_template "${_SCRIPT_ROOT_11}/templates/dnf-automatic.conf" "$tmp_auto" \
        "DNF_AUTOMATIC_UPGRADE_TYPE=${DNF_AUTOMATIC_UPGRADE_TYPE:-security}" \
        "DNF_AUTOMATIC_DOWNLOAD=${DNF_AUTOMATIC_DOWNLOAD:-yes}" \
        "DNF_AUTOMATIC_APPLY=${DNF_AUTOMATIC_APPLY:-yes}" \
        "DNF_AUTOMATIC_REBOOT=${DNF_AUTOMATIC_REBOOT:-never}" \
        "DNF_AUTOMATIC_REBOOT_COMMAND=${DNF_AUTOMATIC_REBOOT_COMMAND:-shutdown -r +5 'Rebooting after security updates'}" \
        "DNF_AUTOMATIC_EMIT_VIA=${DNF_AUTOMATIC_EMIT_VIA:-stdio}" \
        "SERVER_NAME=${server_label}"

    write_file_atomic "$tmp_auto" "$auto_conf" 0644 root:root
    rm -f "$tmp_auto"

    enable_and_start_service dnf-automatic.timer

    if [[ "$DRY_RUN" -eq 0 ]]; then
        log_info "Active dnf-automatic timer schedule:"
        systemctl list-timers --all 'dnf-automatic*' --no-pager 2>/dev/null | sed 's/^/  /' || true

        log_info "Checking pending updates (dnf check-update):"
        local rc=0
        dnf check-update -q >/dev/null 2>&1 || rc=$?
        case "$rc" in
            0) log_ok "System is up to date (no pending updates)." ;;
            100) log_info "Updates are available and will be handled according to upgrade_type='${DNF_AUTOMATIC_UPGRADE_TYPE:-security}'." ;;
            *) log_warn "dnf check-update exited with status ${rc}." ;;
        esac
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
    module_11_updates
fi
