#!/usr/bin/env bash
# shellcheck shell=bash
set -Eeuo pipefail
# =============================================================================
# modules/07-selinux.sh: Enforce SELinux, manage contexts, inspect AVC denials
# =============================================================================

_selinux_type_exists() {
    local sel_type="$1"
    if command -v seinfo >/dev/null 2>&1; then
        seinfo -t "$sel_type" >/dev/null 2>&1
        return $?
    fi
    return 0
}

_ensure_fcontext() {
    local path_regex="$1"
    local sel_type="$2"
    local restore_dir="$3"

    if ! command -v semanage >/dev/null 2>&1; then
        return 0
    fi

    if ! _selinux_type_exists "$sel_type"; then
        log_warn "SELinux type '${sel_type}' is not defined in current policy yet; deferring fcontext for ${path_regex}."
        return 0
    fi

    local existing_line
    existing_line="$(semanage fcontext -l -C 2>/dev/null | awk -v p="$path_regex" '$1 == p { print; exit }' || true)"
    if [[ -n "$existing_line" ]]; then
        if printf '%s\n' "$existing_line" | grep -q ":${sel_type}:"; then
            log_debug "SELinux fcontext already set to ${sel_type} for ${path_regex}"
        else
            run_cmd semanage fcontext -m -t "$sel_type" "$path_regex"
            log_ok "Updated SELinux fcontext to ${sel_type} for ${path_regex}"
        fi
    else
        run_cmd semanage fcontext -a -t "$sel_type" "$path_regex"
        log_ok "Added SELinux fcontext ${sel_type} for ${path_regex}"
    fi

    if [[ -d "$restore_dir" && "$DRY_RUN" -eq 0 ]]; then
        restorecon -RF "$restore_dir" >/dev/null 2>&1 || log_warn "restorecon reported warnings on ${restore_dir}"
    fi
}

module_07_selinux() {
    log_section "Module 07: SELinux (Enforcing)"

    local se_pkgs=(policycoreutils policycoreutils-python-utils selinux-policy-targeted setools-console)
    if pkg_available container-selinux; then
        se_pkgs+=(container-selinux)
    fi
    install_packages "${se_pkgs[@]}"

    local selinux_conf="/etc/selinux/config"
    if [[ -f "$selinux_conf" ]]; then
        if grep -Eq '^SELINUX=enforcing$' "$selinux_conf"; then
            log_ok "${selinux_conf} already set to SELINUX=enforcing."
        elif [[ "$DRY_RUN" -eq 1 ]]; then
            log_dryrun "Would set SELINUX=enforcing in ${selinux_conf}."
        else
            local tmp_se
            tmp_se="$(mktemp)"
            register_temp_path "$tmp_se"
            awk '
                BEGIN { done = 0 }
                /^[[:space:]]*SELINUX=/ { print "SELINUX=enforcing"; done = 1; next }
                { print }
                END { if (!done) print "SELINUX=enforcing" }
            ' "$selinux_conf" >"$tmp_se"
            write_file_atomic "$tmp_se" "$selinux_conf" 0644 root:root
            rm -f "$tmp_se"
        fi
    fi

    if command -v getenforce >/dev/null 2>&1; then
        local mode
        mode="$(getenforce)"
        case "$mode" in
            Enforcing)
                log_ok "SELinux runtime mode is Enforcing."
                ;;
            Permissive)
                log_warn "SELinux runtime mode is Permissive; switching to Enforcing."
                run_cmd setenforce 1
                ;;
            Disabled)
                log_error "SELinux is Disabled at boot. Never leave SELinux disabled; reboot required after setting SELINUX=enforcing."
                if [[ "$DRY_RUN" -eq 0 ]]; then
                    return "$EXIT_VALIDATION"
                fi
                ;;
        esac
    else
        log_error "getenforce command not available; cannot confirm SELinux Enforcing mode."
        if [[ "$DRY_RUN" -eq 0 ]]; then
            return "$EXIT_PREREQ"
        fi
    fi

    # Configure contexts for application and custom log directories
    local apps_dir="${APPS_BASE_DIR:-/opt/apps}"
    _ensure_fcontext "${apps_dir}(/.*)?" "container_file_t" "$apps_dir"
    _ensure_fcontext "/var/log/security(/.*)?" "var_log_t" "/var/log/security"
    _ensure_fcontext "/var/log/applications(/.*)?" "var_log_t" "/var/log/applications"
    _ensure_fcontext "/var/log/system(/.*)?" "var_log_t" "/var/log/system"

    # Surface recent AVC denials for human review (never auto-generate audit2allow policies)
    if [[ "$DRY_RUN" -eq 0 ]] && command -v ausearch >/dev/null 2>&1; then
        local avc_count
        # grep -c returns exit 1 when count is 0
        avc_count="$(ausearch -m AVC,USER_AVC -ts recent 2>/dev/null | grep -c 'type=AVC' || true)"
        if [[ "${avc_count:-0}" -gt 0 ]]; then
            log_warn "Detected ${avc_count} recent SELinux AVC denial(s). Review with: sudo ausearch -m AVC,USER_AVC -ts recent"
        else
            log_ok "No recent SELinux AVC denials found."
        fi
    fi

    log_info "Reminder: label Docker bind-mount volumes with ':z' (shared) or ':Z' (private) instead of disabling SELinux."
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
    module_07_selinux
fi
