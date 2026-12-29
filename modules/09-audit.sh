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
-a always,exit -F arch=b64 -S execve -C uid!=euid -F euid=0 -k priv_exec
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
-a always,exit -F arch=b64 -S execve -C uid!=euid -F euid=0 -k priv_exec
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
}

module_09_audit() {
    log_section "Module 09: Auditd & Traceability"

    install_packages audit
    if pkg_available audispd-plugins; then
        install_packages audispd-plugins
    fi

    _configure_auditd_conf

    local syscall_rules
    syscall_rules="$(_build_arch_syscall_rules)"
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
        "AUDIT_SYSCALL_RULES=${syscall_rules}" \
        "AUDIT_FINAL_MODE=${final_mode}"

    if [[ "$DRY_RUN" -eq 1 ]]; then
        log_dryrun "Would install ${rules_file}, run 'augenrules --load', and enable auditd."
        rm -f "$tmp_rules"
        return 0
    fi

    write_file_atomic "$tmp_rules" "$rules_file" 0640 root:root
    rm -f "$tmp_rules"

    enable_and_start_service auditd

    if command -v augenrules >/dev/null 2>&1; then
        if ! augenrules --load; then
            log_error "augenrules --load failed. Inspect rule compatibility with kernel."
            return "$EXIT_VALIDATION"
        fi
        log_ok "Compiled and loaded persistent audit rules via augenrules."
    fi

    if command -v auditctl >/dev/null 2>&1; then
        local rule_count
        rule_count="$(auditctl -l 2>/dev/null | grep -cv '^No rules' || true)"
        log_ok "Active audit rules loaded: ${rule_count}"
        auditctl -s 2>/dev/null | sed 's/^/  /' || true
    fi

    log_warn "Security limit: local auditd logs can be tampered with by root. Configure remote TLS syslog forwarding (config/logging.conf) to an independent append-only/WORM collector."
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
