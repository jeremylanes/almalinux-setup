#!/usr/bin/env bash
# shellcheck shell=bash
# =============================================================================
# lib/backup.sh: Pre-modification backups and manifest-driven rollback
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
    chmod 0600 "${session_dir}/manifest.tsv"
    BACKUP_SESSION_DIR="$session_dir"
    log_debug "Initialized backup session: ${BACKUP_SESSION_DIR}"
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
        log_ok "Restored ${orig_path} from backup."
    else
        if [[ -e "$orig_path" || -L "$orig_path" ]]; then
            rm -f "$orig_path"
            log_ok "Removed newly created file during rollback: ${orig_path}"
        fi
    fi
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
    local touched_ssh=0 touched_fw=0 touched_f2b=0 touched_rsyslog=0 touched_sysctl=0
    local i orig_path
    for (( i=${#lines[@]}-1; i>=0; i-- )); do
        IFS=$'\t' read -r orig_path _ <<<"${lines[$i]}"
        if ! rollback_file "$orig_path" "$session_dir"; then
            errors=1
        else
            case "$orig_path" in
                /etc/ssh/*) touched_ssh=1 ;;
                /etc/firewalld/*) touched_fw=1 ;;
                /etc/fail2ban/*) touched_f2b=1 ;;
                /etc/rsyslog*) touched_rsyslog=1 ;;
                /etc/sysctl.d/*) touched_sysctl=1 ;;
            esac
        fi
    done

    # Safely reload affected critical daemons on a live root host
    if [[ "${EUID:-$(id -u)}" -eq 0 && "$errors" -eq 0 ]]; then
        if [[ "$touched_ssh" -eq 1 ]] && command -v sshd >/dev/null 2>&1 && sshd -t >/dev/null 2>&1; then
            systemctl reload sshd >/dev/null 2>&1 || log_warn "Could not reload sshd after rollback."
        fi
        if [[ "$touched_fw" -eq 1 ]] && command -v firewall-cmd >/dev/null 2>&1 && systemctl is-active --quiet firewalld 2>/dev/null; then
            firewall-cmd --reload >/dev/null 2>&1 || log_warn "Could not reload firewalld after rollback."
        fi
        if [[ "$touched_f2b" -eq 1 ]] && systemctl is-active --quiet fail2ban 2>/dev/null; then
            systemctl restart fail2ban >/dev/null 2>&1 || log_warn "Could not restart fail2ban after rollback."
        fi
        if [[ "$touched_rsyslog" -eq 1 ]] && systemctl is-active --quiet rsyslog 2>/dev/null; then
            systemctl restart rsyslog >/dev/null 2>&1 || log_warn "Could not restart rsyslog after rollback."
        fi
        if [[ "$touched_sysctl" -eq 1 ]] && command -v sysctl >/dev/null 2>&1; then
            sysctl --system >/dev/null 2>&1 || log_warn "Could not reapply sysctl after rollback."
        fi
    fi

    [[ "$errors" -eq 0 ]]
}

list_backups() {
    if [[ ! -d "$BACKUP_BASE_DIR" ]]; then
        log_info "No backup directory found at ${BACKUP_BASE_DIR}."
        return 0
    fi
    find "$BACKUP_BASE_DIR" -mindepth 1 -maxdepth 1 -type d | sort
}
