#!/usr/bin/env bash
# shellcheck shell=bash
# =============================================================================
# lib/backup.sh: Pre-modification backups, operation ledger, and honest rollback
# =============================================================================

if [[ -n "${_ALMALINUX_SETUP_BACKUP_LOADED:-}" ]]; then
    return 0
fi
readonly _ALMALINUX_SETUP_BACKUP_LOADED=1

BACKUP_BASE_DIR="${BACKUP_BASE_DIR:-/var/backups/almalinux-setup}"
BACKUP_SESSION_DIR="${BACKUP_SESSION_DIR:-}"

init_backup_session() {
    if [[ "${DRY_RUN:-0}" -eq 1 ]]; then
        BACKUP_SESSION_DIR=""
        log_dryrun "Would initialize backup session under ${BACKUP_BASE_DIR}"
        return 0
    fi

    local ts
    ts="$(date -u +"%Y%m%dT%H%M%SZ")"
    mkdir -p "$BACKUP_BASE_DIR"
    chmod 0700 "$BACKUP_BASE_DIR"
    local session_dir
    session_dir="$(mktemp -d "${BACKUP_BASE_DIR}/${ts}-$$.XXXXXX")"
    mkdir -p "${session_dir}/files"
    chmod 0700 "$session_dir" "${session_dir}/files"
    : >"${session_dir}/manifest.tsv"
    : >"${session_dir}/operations.tsv"
    : >"${session_dir}/shell-backup.tsv"
    chmod 0600 "${session_dir}/manifest.tsv" "${session_dir}/operations.tsv" "${session_dir}/shell-backup.tsv"
    BACKUP_SESSION_DIR="$session_dir"
    log_debug "Initialized backup session: ${BACKUP_SESSION_DIR}"
}

# Record a user's original login shell once per session so rollback can safely
# restore it without modifying or deleting the user account itself.
record_shell_backup() {
    local user="$1"
    local old_shell="$2"

    if [[ "${DRY_RUN:-0}" -eq 1 ]]; then
        log_dryrun "Would record previous login shell for '${user}': ${old_shell}"
        return 0
    fi
    if [[ -z "${BACKUP_SESSION_DIR:-}" ]]; then
        init_backup_session
    fi
    local shell_file="${BACKUP_SESSION_DIR}/shell-backup.tsv"
    touch "$shell_file"
    chmod 0600 "$shell_file"
    if awk -F'\t' -v u="$user" '$1 == u { found = 1; exit } END { exit !found }' "$shell_file"; then
        return 0
    fi
    printf '%s\t%s\n' "$user" "$old_shell" >>"$shell_file"
    log_debug "Recorded previous login shell for '${user}': ${old_shell}"
}

# Safely restore login shells recorded in shell-backup.tsv.
# Validates that each original shell is still executable and listed in /etc/shells.
rollback_login_shells() {
    local session_dir="${1:-${BACKUP_SESSION_DIR:-}}"
    local shell_file="${session_dir}/shell-backup.tsv"
    if [[ ! -s "$shell_file" ]]; then
        return 0
    fi

    local user old_shell cur_shell
    while IFS=$'\t' read -r user old_shell; do
        [[ -z "$user" || -z "$old_shell" ]] && continue
        if [[ "${EUID:-$(id -u)}" -ne 0 ]]; then
            log_warn "Skipping login shell restore for '${user}' (requires root privileges)."
            continue
        fi
        if ! id "$user" >/dev/null 2>&1; then
            log_warn "Skipping login shell restore: user '${user}' no longer exists."
            continue
        fi
        if [[ ! -x "$old_shell" ]] || { [[ -f /etc/shells ]] && ! grep -Fxq "$old_shell" /etc/shells; }; then
            log_warn "Refusing to restore invalid/unlisted shell '${old_shell}' for '${user}'."
            continue
        fi
        cur_shell="$(getent passwd "$user" | cut -d: -f7 || true)"
        if [[ "$cur_shell" != "$old_shell" ]]; then
            usermod -s "$old_shell" "$user"
            log_ok "Restored login shell of '${user}' to '${old_shell}' (was '${cur_shell}')."
        fi
    done <"$shell_file"
}

# Record a system operation in the session ledger with explicit reversibility.
# Usage: record_operation <category> <reversible|partial|non-reversible> <description>
record_operation() {
    local category="$1"
    local reversibility="$2"
    shift 2
    local description="$*"

    if [[ "${DRY_RUN:-0}" -eq 1 ]]; then
        return 0
    fi
    if [[ -z "${BACKUP_SESSION_DIR:-}" ]]; then
        init_backup_session
    fi
    local ops_file="${BACKUP_SESSION_DIR}/operations.tsv"
    local ts
    ts="$(date -u +"%Y-%m-%dT%H:%M:%SZ")"
    # Strip tabs/newlines to keep TSV clean
    description="${description//$'\t'/ }"
    description="${description//$'\n'/ }"
    printf '%s\t%s\t%s\t%s\n' "$ts" "$category" "$reversibility" "$description" >>"$ops_file"
}

# Back up a file once per session (preserving its original pre-run state).
# Manifest format (tab-separated):
#   original_path \t rel_backup_path \t mode \t owner \t group \t existed(1|0)
backup_file() {
    local target="$1"

    if [[ "${DRY_RUN:-0}" -eq 1 ]]; then
        log_dryrun "Would back up: ${target}"
        return 0
    fi

    if [[ -z "${BACKUP_SESSION_DIR:-}" ]]; then
        init_backup_session
    fi

    local manifest="${BACKUP_SESSION_DIR}/manifest.tsv"

    # Preserve only the first snapshot of each target in the session so rollback
    # always restores the true pre-run state even across multiple writes.
    if awk -F'\t' -v t="$target" '$1 == t { found = 1; exit } END { exit !found }' "$manifest"; then
        log_debug "Backup already recorded in session for: ${target}"
        return 0
    fi

    if [[ -e "$target" || -L "$target" ]]; then
        local rel_path="files/${target#/}"
        local dest="${BACKUP_SESSION_DIR}/${rel_path}"
        mkdir -p "$(dirname "$dest")"
        cp -a "$target" "$dest"

        local mode owner group
        mode="$(stat -c '%a' "$target")"
        owner="$(stat -c '%U' "$target")"
        group="$(stat -c '%G' "$target")"
        printf '%s\t%s\t%s\t%s\t%s\t1\n' "$target" "$rel_path" "$mode" "$owner" "$group" >>"$manifest"
        log_debug "Backed up existing file: ${target} -> ${dest}"
    else
        printf '%s\t-\t-\t-\t-\t0\n' "$target" >>"$manifest"
        log_debug "Recorded newly created file target for rollback: ${target}"
    fi
}

rollback_file() {
    local target="$1"
    local session_dir="${2:-${BACKUP_SESSION_DIR:-}}"

    if [[ -z "$session_dir" || ! -f "${session_dir}/manifest.tsv" ]]; then
        log_error "No valid backup manifest found for rollback (session: ${session_dir:-unset})."
        return 1
    fi

    local entry
    entry="$(awk -F'\t' -v t="$target" '$1 == t { print; exit }' "${session_dir}/manifest.tsv")"
    if [[ -z "$entry" ]]; then
        log_warn "No backup entry found for ${target} in ${session_dir}"
        return 1
    fi

    local orig_path rel_path mode owner group existed
    IFS=$'\t' read -r orig_path rel_path mode owner group existed <<<"$entry"

    if [[ "$existed" == "1" ]]; then
        local src="${session_dir}/${rel_path}"
        if [[ ! -e "$src" && ! -L "$src" ]]; then
            log_error "Backup payload missing: ${src}"
            return 1
        fi
        local parent_dir
        parent_dir="$(dirname "$orig_path")"
        mkdir -p "$parent_dir"

        if [[ -L "$src" ]]; then
            cp -a "$src" "$orig_path"
        else
            local staged
            staged="$(mktemp "${parent_dir}/.almalinux-rollback.XXXXXX")"
            cp -a "$src" "$staged"
            chmod "$mode" "$staged"
            if [[ "${EUID:-$(id -u)}" -eq 0 ]]; then
                chown "${owner}:${group}" "$staged"
            fi
            mv -f "$staged" "$orig_path"
        fi

        if command -v restorecon >/dev/null 2>&1; then
            # Non-fatal on non-SELinux test filesystems
            restorecon -F "$orig_path" >/dev/null 2>&1 || true
        fi
        log_ok "Restored ${orig_path} (mode=${mode}, owner=${owner}:${group}) from backup."
    else
        if [[ -e "$orig_path" || -L "$orig_path" ]]; then
            rm -f "$orig_path"
            log_ok "Removed newly created file during rollback: ${orig_path}"
        fi
    fi
}

# Print and persist a transparent rollback report separating restored files/
# permissions/owners/SELinux contexts, restored login shells, service/firewall
# reloads, non-reversible operations, and required human verifications.
_emit_rollback_report() {
    local session_dir="$1"
    local restored_list="$2"
    local shells_list="$3"
    local partial_list="$4"
    local human_list="$5"

    local ops_file="${session_dir}/operations.tsv"
    local nonrev_lines=""
    local partial_ops=""
    if [[ -f "$ops_file" ]]; then
        nonrev_lines="$(awk -F'\t' '$3 == "non-reversible" { printf "  - [%s] %s (%s)\n", $2, $4, $1 }' "$ops_file" || true)"
        partial_ops="$(awk -F'\t' '$3 == "partial" { printf "  - [%s] %s (%s)\n", $2, $4, $1 }' "$ops_file" || true)"
    fi

    local report_file="${session_dir}/rollback-report.txt"
    {
        printf '================================================================================\n'
        printf 'ALMALINUX-SETUP ROLLBACK REPORT\n'
        printf 'Session       : %s\n' "$session_dir"
        printf 'Generated UTC : %s\n' "$(date -u +"%Y-%m-%dT%H:%M:%SZ")"
        printf '================================================================================\n\n'
        printf '1. Restored Files (Content, Permissions, Ownership, SELinux Contexts)\n'
        if [[ -n "$restored_list" ]]; then
            printf '%s\n' "$restored_list"
        else
            printf '  - None recorded in manifest.\n'
        fi
        printf '\n2. Restored User Login Shells\n'
        if [[ -n "$shells_list" ]]; then
            printf '%s\n' "$shells_list"
        else
            printf '  - None.\n'
        fi
        printf '\n3. Restored Services & Firewall Runtime State (Partial)\n'
        if [[ -n "$partial_list" ]]; then
            printf '%s\n' "$partial_list"
        fi
        if [[ -n "$partial_ops" ]]; then
            printf '%s\n' "$partial_ops"
        fi
        if [[ -z "$partial_list" && -z "$partial_ops" ]]; then
            printf '  - None.\n'
        fi
        printf '\n4. Non-Reversible Operations (Intentionally NOT Auto-Undone)\n'
        printf '   Note: Packages are never auto-uninstalled and users/groups are never auto-deleted.\n'
        if [[ -n "$nonrev_lines" ]]; then
            printf '%s\n' "$nonrev_lines"
        else
            printf '  - None recorded in operation ledger.\n'
        fi
        printf '\n5. Human Verification / Intervention Required\n'
        if [[ -n "$human_list" ]]; then
            printf '%s\n' "$human_list"
        else
            printf '  - Verify active services and network state before closing your admin session.\n'
        fi
        printf '================================================================================\n'
    } | tee "$report_file"
}

rollback_session() {
    local session_dir="${1:-}"
    if [[ -z "$session_dir" ]]; then
        session_dir="$(find "$BACKUP_BASE_DIR" -mindepth 1 -maxdepth 1 -type d 2>/dev/null | sort | tail -n 1)"
    fi

    if [[ -z "$session_dir" || ! -f "${session_dir}/manifest.tsv" ]]; then
        log_error "No valid backup session found for rollback."
        return 1
    fi

    log_info "Rolling back changes from session: ${session_dir}"
    local lines=()
    local line
    while IFS= read -r line; do
        [[ -n "$line" ]] && lines+=("$line")
    done <"${session_dir}/manifest.tsv"

    local errors=0
    local touched_ssh=0 touched_fw=0 touched_f2b=0 touched_rsyslog=0 touched_sysctl=0 touched_audit=0
    local restored_list="" shells_list="" partial_list="" human_list=""
    local i orig_path rel_path mode owner group existed
    for (( i=${#lines[@]}-1; i>=0; i-- )); do
        IFS=$'\t' read -r orig_path rel_path mode owner group existed <<<"${lines[$i]}"
        if ! rollback_file "$orig_path" "$session_dir"; then
            errors=1
        else
            if [[ "$existed" == "1" ]]; then
                restored_list+="  - Restored file: ${orig_path} (mode=${mode}, owner=${owner}:${group}, SELinux restorecon attempted)"$'\n'
            else
                restored_list+="  - Removed newly created file: ${orig_path}"$'\n'
            fi
            case "$orig_path" in
                /etc/ssh/*) touched_ssh=1 ;;
                /etc/firewalld/*) touched_fw=1 ;;
                /etc/fail2ban/*) touched_f2b=1 ;;
                /etc/rsyslog*) touched_rsyslog=1 ;;
                /etc/sysctl.d/*) touched_sysctl=1 ;;
                /etc/audit/*) touched_audit=1 ;;
            esac
        fi
    done

    # Restore recorded login shells if safe
    if [[ -s "${session_dir}/shell-backup.tsv" ]]; then
        if rollback_login_shells "$session_dir"; then
            local su_user su_old
            while IFS=$'\t' read -r su_user su_old; do
                [[ -z "$su_user" ]] && continue
                shells_list+="  - Login shell rollback evaluated for '${su_user}' -> '${su_old}'"$'\n'
            done <"${session_dir}/shell-backup.tsv"
        else
            human_list+="  - Verify login shell(s) recorded in ${session_dir}/shell-backup.tsv"$'\n'
        fi
    fi

    # Safely reload affected critical daemons on a live root host
    if [[ "${EUID:-$(id -u)}" -eq 0 && "$errors" -eq 0 ]]; then
        if [[ "$touched_ssh" -eq 1 ]] && command -v sshd >/dev/null 2>&1; then
            if sshd -t >/dev/null 2>&1; then
                systemctl reload sshd >/dev/null 2>&1 && partial_list+="  - Reloaded sshd after sshd -t validation"$'\n' \
                    || human_list+="  - Manually verify and reload sshd (sudo sshd -t && sudo systemctl reload sshd)"$'\n'
            else
                human_list+="  - sshd -t failed after rollback; inspect /etc/ssh/sshd_config.d/ immediately"$'\n'
            fi
        fi
        if [[ "$touched_fw" -eq 1 ]] && command -v firewall-cmd >/dev/null 2>&1 && systemctl is-active --quiet firewalld 2>/dev/null; then
            if firewall-cmd --reload >/dev/null 2>&1; then
                partial_list+="  - Reloaded firewalld from restored /etc/firewalld/ XML files"$'\n'
            else
                human_list+="  - Manually verify firewalld and nftables rules (sudo firewall-cmd --list-all && sudo nft list ruleset)"$'\n'
            fi
        fi
        if [[ "$touched_audit" -eq 1 ]] && command -v augenrules >/dev/null 2>&1 && systemctl is-active --quiet auditd 2>/dev/null; then
            if augenrules --load >/dev/null 2>&1; then
                partial_list+="  - Reloaded auditd rules via augenrules --load"$'\n'
            else
                human_list+="  - Inspect /etc/audit/rules.d/ and reload audit rules manually"$'\n'
            fi
        fi
        if [[ "$touched_f2b" -eq 1 ]] && systemctl is-active --quiet fail2ban 2>/dev/null; then
            systemctl restart fail2ban >/dev/null 2>&1 && partial_list+="  - Restarted fail2ban"$'\n' \
                || human_list+="  - Manually restart fail2ban"$'\n'
        fi
        if [[ "$touched_rsyslog" -eq 1 ]] && systemctl is-active --quiet rsyslog 2>/dev/null; then
            systemctl restart rsyslog >/dev/null 2>&1 && partial_list+="  - Restarted rsyslog"$'\n' \
                || human_list+="  - Manually restart rsyslog"$'\n'
        fi
        if [[ "$touched_sysctl" -eq 1 ]] && command -v sysctl >/dev/null 2>&1; then
            sysctl --system >/dev/null 2>&1 && partial_list+="  - Reapplied sysctl --system"$'\n' \
                || human_list+="  - Manually verify sysctl parameters"$'\n'
        fi
    fi

    human_list+="  - Review installed RPM packages, created users/groups, SELinux fcontext rules, and live network connections if a full reset is needed."$'\n'
    _emit_rollback_report "$session_dir" "${restored_list%$'\n'}" "${shells_list%$'\n'}" "${partial_list%$'\n'}" "${human_list%$'\n'}"

    [[ "$errors" -eq 0 ]]
}

list_backups() {
    if [[ ! -d "$BACKUP_BASE_DIR" ]]; then
        log_info "No backup directory found at ${BACKUP_BASE_DIR}."
        return 0
    fi
    find "$BACKUP_BASE_DIR" -mindepth 1 -maxdepth 1 -type d | sort
}
