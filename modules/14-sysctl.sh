#!/usr/bin/env bash
# shellcheck shell=bash
set -Eeuo pipefail
# =============================================================================
# modules/14-sysctl.sh: Kernel sysctl hardening and core dump restriction
# =============================================================================

_SCRIPT_ROOT_14="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

# Comment out any sysctl parameter whose /proc/sys key is absent on this kernel.
_filter_available_sysctl_keys() {
    local file="$1"
    local tmp_out
    tmp_out="$(mktemp)"
    register_temp_path "$tmp_out"

    local line key proc_path
    while IFS= read -r line || [[ -n "$line" ]]; do
        if [[ "$line" =~ ^[[:space:]]*([a-z0-9_.-]+)[[:space:]]*= ]]; then
            key="${BASH_REMATCH[1]}"
            proc_path="/proc/sys/${key//.//}"
            if [[ -e "$proc_path" ]]; then
                printf '%s\n' "$line" >>"$tmp_out"
            else
                printf '# [unavailable on this kernel] %s\n' "$line" >>"$tmp_out"
                log_debug "Skipped unavailable sysctl key: ${key}"
            fi
        else
            printf '%s\n' "$line" >>"$tmp_out"
        fi
    done <"$file"

    mv "$tmp_out" "$file"
}

module_14_sysctl() {
    log_section "Module 14: Kernel Hardening (sysctl & core dumps)"

    local ip_fwd_int="1"
    if [[ "${SYSCTL_ENABLE_IP_FORWARD:-true}" != "true" ]]; then
        ip_fwd_int="0"
    fi

    local sysctl_file="/etc/sysctl.d/99-almalinux-setup-hardening.conf"
    local tmp_sys
    tmp_sys="$(mktemp)"
    register_temp_path "$tmp_sys"

    render_template "${_SCRIPT_ROOT_14}/templates/sysctl-hardening.conf" "$tmp_sys" \
        "SYSCTL_IP_FORWARD_INT=${ip_fwd_int}" \
        "SYSCTL_RP_FILTER=${SYSCTL_RP_FILTER:-1}"

    if [[ "$DRY_RUN" -eq 0 ]]; then
        _filter_available_sysctl_keys "$tmp_sys"
    fi

    write_file_atomic "$tmp_sys" "$sysctl_file" 0644 root:root
    rm -f "$tmp_sys"

    # Disable unnecessary core dumps via limits.d and systemd-coredump
    local limits_file="/etc/security/limits.d/99-almalinux-setup-coredump.conf"
    local tmp_lim
    tmp_lim="$(mktemp)"
    register_temp_path "$tmp_lim"
    cat >"$tmp_lim" <<'EOF'
# Managed by almalinux-setup. Prevent sensitive memory leaks via core dumps.
* hard core 0
* soft core 0
EOF
    write_file_atomic "$tmp_lim" "$limits_file" 0644 root:root
    rm -f "$tmp_lim"

    local coredump_file="/etc/systemd/coredump.conf.d/10-almalinux-setup.conf"
    local tmp_cd
    tmp_cd="$(mktemp)"
    register_temp_path "$tmp_cd"
    cat >"$tmp_cd" <<'EOF'
# Managed by almalinux-setup. Disable systemd core dump storage.
[Coredump]
Storage=none
ProcessSizeMax=0
EOF
    write_file_atomic "$tmp_cd" "$coredump_file" 0644 root:root
    rm -f "$tmp_cd"

    if [[ "$DRY_RUN" -eq 1 ]]; then
        log_dryrun "Would run 'sysctl --system' and verify applied parameters."
        return 0
    fi

    sysctl --system >/dev/null
    log_ok "Applied sysctl parameters via 'sysctl --system'."

    # Spot-check key runtime values
    local check_keys=(net.ipv4.tcp_syncookies fs.protected_hardlinks fs.protected_symlinks fs.suid_dumpable kernel.kptr_restrict)
    local k val
    for k in "${check_keys[@]}"; do
        val="$(sysctl -n "$k" 2>/dev/null || echo 'unavailable')"
        log_debug "sysctl ${k} = ${val}"
    done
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
    module_14_sysctl
fi
