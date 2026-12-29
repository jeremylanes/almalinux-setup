#!/usr/bin/env bash
# shellcheck shell=bash
set -Eeuo pipefail
# =============================================================================
# modules/01-system.sh: Base system, repos, timezone/chrony, umask, services
# =============================================================================

_module_01_enable_repos() {
    if [[ "${ENABLE_CRB:-true}" == "true" ]]; then
        if dnf repolist --enabled 2>/dev/null | grep -qiE '^crb[[:space:]]'; then
            log_ok "CRB repository already enabled."
        elif command -v dnf >/dev/null 2>&1; then
            if [[ "$DRY_RUN" -eq 1 ]]; then
                log_dryrun "Would enable CRB repository (dnf config-manager --set-enabled crb)."
            else
                log_info "Enabling CRB repository..."
                if ! dnf config-manager --set-enabled crb; then
                    log_error "Failed to enable CRB repository (required for EPEL 10 dependencies)."
                    return "$EXIT_PREREQ"
                fi
                log_ok "CRB repository enabled."
            fi
        fi
    fi

    if [[ "${ENABLE_EPEL:-true}" == "true" ]]; then
        if pkg_installed epel-release; then
            log_ok "EPEL repository package already installed."
        else
            install_packages epel-release
        fi
    fi
}

_module_01_configure_chrony() {
    local tz="${SERVER_TIMEZONE:-UTC}"
    if command -v timedatectl >/dev/null 2>&1; then
        local current_tz
        current_tz="$(timedatectl show --property=Timezone --value 2>/dev/null || true)"
        if [[ "$current_tz" != "$tz" ]]; then
            run_cmd timedatectl set-timezone "$tz"
            log_ok "Timezone configured to ${tz}."
        else
            log_ok "Timezone already set to ${tz}."
        fi
    fi

    install_packages chrony
    if [[ "${CHRONY_USE_SYSTEM_POOL:-true}" == "true" && -f /etc/chrony.conf ]]; then
        if grep -Eq '^[[:space:]]*(pool|server)[[:space:]]+' /etc/chrony.conf; then
            log_ok "Verified distribution NTP pool/server directive in /etc/chrony.conf."
        else
            log_warn "No active pool/server directive found in /etc/chrony.conf; review NTP sources manually."
        fi
    fi
    enable_and_start_service chronyd

    if [[ "$DRY_RUN" -eq 0 ]] && command -v chronyc >/dev/null 2>&1; then
        log_info "Verifying time synchronization with chronyc..."
        if chronyc tracking 2>/dev/null | sed 's/^/  /'; then
            chronyc sources -v 2>/dev/null | head -n 12 | sed 's/^/  /' || true
        else
            log_warn "chronyc tracking not yet synchronized (normal briefly after boot)."
        fi
    fi
}

_module_01_configure_umask() {
    local umask_val="${USER_DEFAULT_UMASK:-027}"
    local tmp_umask
    tmp_umask="$(mktemp)"
    register_temp_path "$tmp_umask"
    cat >"$tmp_umask" <<EOF
# Managed by almalinux-setup. Restrictive default umask for interactive/login shells.
if [ "\$(id -u)" -ge 1000 ]; then
    umask ${umask_val}
fi
EOF
    write_file_atomic "$tmp_umask" "/etc/profile.d/99-almalinux-setup-umask.sh" 0644 root:root
    rm -f "$tmp_umask"

    if [[ -f /etc/login.defs ]]; then
        if grep -Eq "^UMASK[[:space:]]+${umask_val}$" /etc/login.defs; then
            log_ok "/etc/login.defs UMASK already set to ${umask_val}."
        elif [[ "$DRY_RUN" -eq 1 ]]; then
            log_dryrun "Would set UMASK ${umask_val} in /etc/login.defs"
        else
            local tmp_ld
            tmp_ld="$(mktemp)"
            register_temp_path "$tmp_ld"
            awk -v u="$umask_val" '
                BEGIN { done = 0 }
                /^[[:space:]]*UMASK[[:space:]]+/ { print "UMASK " u; done = 1; next }
                { print }
                END { if (!done) print "UMASK " u }
            ' /etc/login.defs >"$tmp_ld"
            write_file_atomic "$tmp_ld" "/etc/login.defs" 0644 root:root
            rm -f "$tmp_ld"
        fi
    fi
}

_module_01_disable_unnecessary_services() {
    local candidates=(cockpit.socket avahi-daemon.service cups.service rpcbind.service rpcbind.socket)
    local svc
    for svc in "${candidates[@]}"; do
        if systemctl list-unit-files "$svc" --no-legend 2>/dev/null | grep -q "^${svc}"; then
            if systemctl is-enabled --quiet "$svc" 2>/dev/null || is_service_active "$svc"; then
                if [[ "$DRY_RUN" -eq 1 ]]; then
                    log_dryrun "Would disable unnecessary service: ${svc}"
                elif confirm_action "Disable unnecessary network service '${svc}'?" "true"; then
                    systemctl disable --now "$svc" >/dev/null 2>&1 || true
                    log_ok "Disabled unnecessary service: ${svc}"
                fi
            else
                log_debug "Service already disabled: ${svc}"
            fi
        fi
    done
}

module_01_system() {
    log_section "Module 01: Base System & Time Synchronization"

    local core_pkgs=(
        sudo
        dnf-plugins-core
        util-linux
        acl
        ca-certificates
        policycoreutils
        policycoreutils-python-utils
    )
    install_packages "${core_pkgs[@]}"
    _module_01_enable_repos
    _module_01_configure_chrony
    _module_01_configure_umask
    _module_01_disable_unnecessary_services

    log_ok "Base system configuration completed."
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
    module_01_system
fi
