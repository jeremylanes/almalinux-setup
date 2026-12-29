#!/usr/bin/env bash
# shellcheck shell=bash
set -Eeuo pipefail
# =============================================================================
# modules/09-audit.sh: auditd configuration and persistent syscall/watch rules
# =============================================================================

_SCRIPT_ROOT_09="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

_build_arch_syscall_rules() {
    local arch
    arch="$(uname -m)"
    local rules=""

    case "$arch" in
        x86_64)
            rules="$(cat <<'EOF'
-a always,exit -F arch=b64 -S adjtimex,settimeofday,clock_settime -k time_change
-a always,exit -F arch=b32 -S adjtimex,settimeofday,stime,clock_settime -k time_change
-a always,exit -F arch=b64 -S chmod,fchmod,fchmodat -F auid>=1000 -F auid!=unset -k perm_mod
-a always,exit -F arch=b64 -S chown,fchown,fchownat,lchown -F auid>=1000 -F auid!=unset -k perm_mod
-a always,exit -F arch=b64 -S setxattr,lsetxattr,fsetxattr,removexattr,lremovexattr,fremovexattr -F auid>=1000 -F auid!=unset -k perm_mod
-a always,exit -F arch=b64 -S init_module,finit_module,delete_module -k kernel_modules
-a always,exit -F arch=b64 -S execve -C uid!=euid -F euid=0 -F auid>=1000 -F auid!=unset -k priv_exec
-a always,exit -F arch=b64 -S sethostname,setdomainname -k network_modifications
EOF
)"
            ;;
        aarch64|arm64)
            rules="$(cat <<'EOF'
-a always,exit -F arch=b64 -S adjtimex,settimeofday,clock_settime -k time_change
-a always,exit -F arch=b64 -S fchmod,fchmodat -F auid>=1000 -F auid!=unset -k perm_mod
-a always,exit -F arch=b64 -S fchown,fchownat -F auid>=1000 -F auid!=unset -k perm_mod
-a always,exit -F arch=b64 -S setxattr,lsetxattr,fsetxattr,removexattr,lremovexattr,fremovexattr -F auid>=1000 -F auid!=unset -k perm_mod
-a always,exit -F arch=b64 -S init_module,finit_module,delete_module -k kernel_modules
-a always,exit -F arch=b64 -S execve -C uid!=euid -F euid=0 -F auid>=1000 -F auid!=unset -k priv_exec
-a always,exit -F arch=b64 -S sethostname,setdomainname -k network_modifications
EOF
)"
            ;;
        *)
            rules="# Unknown architecture (${arch}); relying on file watch rules only."
            ;;
    esac

    printf '%s' "$rules"
}

# Build execution audit rules for sensitive administrative binaries that actually exist.
_build_privileged_cmd_rules() {
    local candidates=(
        /usr/bin/sudo
        /usr/bin/su
        /usr/bin/passwd
        /usr/sbin/useradd
        /usr/sbin/usermod
        /usr/sbin/userdel
        /usr/sbin/visudo
        /usr/bin/setfacl
        /usr/sbin/semanage
        /usr/sbin/setenforce
        /usr/bin/firewall-cmd
        /usr/sbin/nft
    )
    local bin
    local lines=()
    for bin in "${candidates[@]}"; do
        if [[ -x "$bin" ]]; then
            lines+=("-a always,exit -F path=${bin} -F perm=x -F auid>=1000 -F auid!=unset -k privileged")
        fi
    done
    if [[ "${#lines[@]}" -eq 0 ]]; then
        printf '# No matching privileged binaries found on this host.'
    else
        printf '%s\n' "${lines[@]}"
    fi
}

# Filter -w watch rules so paths absent on disk (e.g. Docker before module 13)
# do not cause augenrules/auditctl to abort with ENOENT. Exported for testing.
filter_existing_audit_watch_rules() {
    local file="$1"
    local root_prefix="${2:-}"
    local tmp_out
    tmp_out="$(mktemp)"
    register_temp_path "$tmp_out"

    local line watch_path check_path
    while IFS= read -r line || [[ -n "$line" ]]; do
        if [[ "$line" =~ ^-w[[:space:]]+([^[:space:]]+) ]]; then
            watch_path="${BASH_REMATCH[1]}"
            check_path="${root_prefix}${watch_path}"
            if [[ -e "$check_path" ]]; then
                printf '%s\n' "$line" >>"$tmp_out"
            else
                printf '# [path absent] %s\n' "$line" >>"$tmp_out"
                log_debug "Deferred audit watch for absent path: ${watch_path}"
            fi
        else
            printf '%s\n' "$line" >>"$tmp_out"
        fi
    done <"$file"

    mv "$tmp_out" "$file"
}

_configure_auditd_conf() {
    local conf="/etc/audit/auditd.conf"
    if [[ ! -f "$conf" ]]; then
        log_warn "${conf} not found; skipping auditd.conf tuning."
        return 0
    fi

    local tmp_conf
    tmp_conf="$(mktemp)"
    register_temp_path "$tmp_conf"
    awk \
        -v max_log="${AUDIT_MAX_LOG_FILE:-50}" \
        -v num_logs="${AUDIT_NUM_LOGS:-10}" \
        -v space_left="${AUDIT_SPACE_LEFT:-100}" \
        -v space_action="${AUDIT_SPACE_LEFT_ACTION:-SYSLOG}" \
        -v admin_space="${AUDIT_ADMIN_SPACE_LEFT:-50}" \
        -v admin_action="${AUDIT_ADMIN_SPACE_LEFT_ACTION:-SUSPEND}" \
        -v disk_full="${AUDIT_DISK_FULL_ACTION:-SUSPEND}" '
        function emit(k, v) { print k " = " v; seen[k] = 1 }
        /^[[:space:]]*max_log_file[[:space:]]*=/ { emit("max_log_file", max_log); next }
        /^[[:space:]]*num_logs[[:space:]]*=/ { emit("num_logs", num_logs); next }
        /^[[:space:]]*max_log_file_action[[:space:]]*=/ { emit("max_log_file_action", "ROTATE"); next }
        /^[[:space:]]*space_left[[:space:]]*=/ { emit("space_left", space_left); next }
        /^[[:space:]]*space_left_action[[:space:]]*=/ { emit("space_left_action", space_action); next }
        /^[[:space:]]*admin_space_left[[:space:]]*=/ { emit("admin_space_left", admin_space); next }
        /^[[:space:]]*admin_space_left_action[[:space:]]*=/ { emit("admin_space_left_action", admin_action); next }
        /^[[:space:]]*disk_full_action[[:space:]]*=/ { emit("disk_full_action", disk_full); next }
        /^[[:space:]]*log_format[[:space:]]*=/ { emit("log_format", "ENRICHED"); next }
        { print }
        END {
            if (!seen["max_log_file"]) emit("max_log_file", max_log)
            if (!seen["num_logs"]) emit("num_logs", num_logs)
            if (!seen["max_log_file_action"]) emit("max_log_file_action", "ROTATE")
            if (!seen["space_left"]) emit("space_left", space_left)
            if (!seen["space_left_action"]) emit("space_left_action", space_action)
            if (!seen["admin_space_left"]) emit("admin_space_left", admin_space)
            if (!seen["admin_space_left_action"]) emit("admin_space_left_action", admin_action)
            if (!seen["disk_full_action"]) emit("disk_full_action", disk_full)
            if (!seen["log_format"]) emit("log_format", "ENRICHED")
        }
    ' "$conf" >"$tmp_conf"

    write_file_atomic "$tmp_conf" "$conf" 0640 root:root
    rm -f "$tmp_conf"

    # auditd.service sets RefuseManualStop=yes on RHEL/AlmaLinux 10; reload via SIGHUP
    if [[ "${LAST_WRITE_CHANGED:-0}" -eq 1 && "$DRY_RUN" -eq 0 ]] && is_service_active auditd; then
        systemctl kill -s HUP auditd >/dev/null 2>&1 || service auditd reload >/dev/null 2>&1 || log_warn "Could not reload auditd.conf via HUP; changes apply on next reboot."
    fi
}

# Render, filter, install, and load audit rules. Callable from later modules
# (e.g., 13-containers.sh) so newly installed Docker paths are watched immediately.
audit_refresh_rules() {
    local syscall_rules priv_rules
    syscall_rules="$(_build_arch_syscall_rules)"
    priv_rules="$(_build_privileged_cmd_rules)"
    local final_mode="# Rules remain mutable until AUDIT_IMMUTABLE_RULES=true is set."
    if [[ "${AUDIT_IMMUTABLE_RULES:-false}" == "true" ]]; then
        final_mode="-e 2"
        log_warn "AUDIT_IMMUTABLE_RULES=true: loaded audit rules will be immutable until next reboot."
    fi

    local rules_file="/etc/audit/rules.d/50-almalinux-setup.rules"
    local tmp_rules
    tmp_rules="$(mktemp)"
    register_temp_path "$tmp_rules"

    render_template "${_SCRIPT_ROOT_09}/templates/auditd-hardening.rules" "$tmp_rules" \
        "AUDIT_PRIVILEGED_RULES=${priv_rules}" \
        "AUDIT_SYSCALL_RULES=${syscall_rules}" \
        "AUDIT_FINAL_MODE=${final_mode}"

    if [[ "$DRY_RUN" -eq 1 ]]; then
        log_dryrun "Would install filtered audit rules to ${rules_file} and run 'augenrules --load'."
        rm -f "$tmp_rules"
        return 0
    fi

    filter_existing_audit_watch_rules "$tmp_rules"
    write_file_atomic "$tmp_rules" "$rules_file" 0640 root:root
    rm -f "$tmp_rules"

    if command -v augenrules >/dev/null 2>&1; then
        if ! augenrules --load; then
            log_error "augenrules --load failed. Inspect rule compatibility with kernel."
            return "$EXIT_VALIDATION"
        fi
        log_ok "Compiled and loaded persistent audit rules via augenrules."
    else
        log_error "augenrules not found (on AlmaLinux 10, install package 'audit-rules'). Audit rules were NOT loaded!"
        return "$EXIT_PREREQ"
    fi
}

module_09_audit() {
    log_section "Module 09: Auditd & Traceability"

    local audit_pkgs=(audit)
    # AlmaLinux 10 / RHEL 10 (audit 4.x) splits auditctl & augenrules into audit-rules
    if pkg_available audit-rules; then
        audit_pkgs+=(audit-rules)
    fi
    if pkg_available audispd-plugins; then
        audit_pkgs+=(audispd-plugins)
    fi
    install_packages "${audit_pkgs[@]}"

    _configure_auditd_conf
    enable_and_start_service auditd
    audit_refresh_rules || return "$EXIT_VALIDATION"

    if [[ "$DRY_RUN" -eq 0 ]]; then
        if ! command -v auditctl >/dev/null 2>&1; then
            log_error "auditctl not found after installing audit packages (install 'audit-rules')."
            return "$EXIT_PREREQ"
        fi
        local rule_count
        rule_count="$(auditctl -l 2>/dev/null | grep -cv '^No rules' || true)"
        if [[ "${rule_count:-0}" -eq 0 ]]; then
            log_error "auditd is running but 0 active audit rules are loaded."
            return "$EXIT_VALIDATION"
        fi
        log_ok "Active audit rules loaded: ${rule_count}"
        auditctl -s 2>/dev/null | sed 's/^/  /' || true
    fi

    log_warn "Security limit: local auditd logs can be tampered with by a compromised root account. Configure remote TLS syslog forwarding (config/logging.conf) to an independent append-only/WORM collector."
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
    module_09_audit
fi
